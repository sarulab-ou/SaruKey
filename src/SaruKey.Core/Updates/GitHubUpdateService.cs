using System.Net;
using System.Net.Http.Headers;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.RegularExpressions;

namespace SaruKey.Core.Updates;

public enum UpdateCheckStatus { UpToDate, UpdateAvailable, NoPublishedRelease, UnsupportedRelease, Failed }
public sealed record UpdateRelease(string Version, string ReleaseNotes, string HtmlUrl, string AssetName, Uri DownloadUrl, Uri ChecksumsUrl);
public sealed record UpdateCheckResult(UpdateCheckStatus Status, UpdateRelease? Release, string Message);
public sealed record UpdateDownloadProgress(long BytesReceived, long? TotalBytes, string Phase);

public sealed class GitHubUpdateService : IDisposable
{
    public const string Repository = "sarulab-ou/SaruKey";
    public const long MaximumPackageBytes = 200L * 1024 * 1024;
    private readonly HttpClient _client;
    private readonly bool _ownsClient;
    private readonly string _updatesRoot;
    private static readonly Uri LatestRelease = new($"https://api.github.com/repos/{Repository}/releases/latest");

    public GitHubUpdateService(HttpClient? client = null) : this(client, UpdatePackage.UpdatesRoot) { }

    internal GitHubUpdateService(HttpClient? client, string updatesRoot)
    {
        _ownsClient = client is null;
        _updatesRoot = Path.GetFullPath(updatesRoot);
        _client = client ?? new HttpClient(new HttpClientHandler { AllowAutoRedirect = false }) { Timeout = TimeSpan.FromMinutes(10) };
    }

    public async Task<UpdateCheckResult> CheckAsync(string currentVersion, CancellationToken cancellationToken = default)
    {
        if (!SemanticVersion.TryParse(currentVersion, out var current))
            return new(UpdateCheckStatus.Failed, null, "現在のバージョン番号を確認できません。");
        try
        {
            using var timeout = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
            timeout.CancelAfter(TimeSpan.FromSeconds(30));
            using var response = await SendAsync(LatestRelease, true, timeout.Token).ConfigureAwait(false);
            if (response.StatusCode == HttpStatusCode.NotFound)
                return new(UpdateCheckStatus.NoPublishedRelease, null, "公開済みの正式リリースはありません。");
            if (response.StatusCode == HttpStatusCode.Forbidden || (int)response.StatusCode == 429)
                return new(UpdateCheckStatus.Failed, null, "GitHub の利用制限に達しました。時間をおいて再確認してください。");
            response.EnsureSuccessStatusCode();
            using var json = JsonDocument.Parse(await ReadLimitedAsync(response, 2 * 1024 * 1024, timeout.Token).ConfigureAwait(false));
            var root = json.RootElement;
            var tag = root.GetProperty("tag_name").GetString();
            if (root.GetProperty("prerelease").GetBoolean() || root.GetProperty("draft").GetBoolean() ||
                !SemanticVersion.TryParse(tag, out var latest) || latest!.PreRelease is not null)
                return new(UpdateCheckStatus.UnsupportedRelease, null, "正式なバージョン番号のリリースが見つかりませんでした。");
            if (latest.CompareTo(current) <= 0)
                return new(UpdateCheckStatus.UpToDate, null, $"SaruKey {currentVersion} は最新です。");
            var version = latest.ToString();
            var assetName = $"SaruKey-{version}-win-x64.zip";
            Uri? download = null, checksums = null;
            foreach (var asset in root.GetProperty("assets").EnumerateArray())
            {
                var name = asset.GetProperty("name").GetString();
                if (name != assetName && name != "SHA256SUMS") continue;
                var uri = new Uri(asset.GetProperty("browser_download_url").GetString()!);
                ValidateReleaseAssetUri(uri);
                if (name == assetName) download = uri; else checksums = uri;
            }
            if (download is null || checksums is null)
                return new(UpdateCheckStatus.UnsupportedRelease, null, $"バージョン {version} には Windows x64 用の更新ファイルまたは SHA256SUMS がありません。");
            var html = root.TryGetProperty("html_url", out var htmlProperty) ? htmlProperty.GetString() : null;
            if (!Uri.TryCreate(html, UriKind.Absolute, out var htmlUri) || htmlUri.Scheme != "https" || htmlUri.Host != "github.com" ||
                !htmlUri.AbsolutePath.StartsWith($"/{Repository}/releases/", StringComparison.Ordinal))
                html = $"https://github.com/{Repository}/releases";
            var notes = root.TryGetProperty("body", out var body) ? body.GetString() ?? "" : "";
            return new(UpdateCheckStatus.UpdateAvailable, new(version, notes, html!, assetName, download, checksums), $"バージョン {version} に更新できます。");
        }
        catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested) { throw; }
        catch (Exception ex) when (ex is HttpRequestException or IOException or JsonException or InvalidOperationException or KeyNotFoundException or UriFormatException or OperationCanceledException or InvalidDataException)
        {
            return new(UpdateCheckStatus.Failed, null, "更新情報を取得できませんでした。ネットワーク接続または GitHub の公開状態を確認してください。");
        }
    }

    public async Task<string> DownloadAndStageAsync(UpdateRelease release, IProgress<UpdateDownloadProgress>? progress = null, CancellationToken cancellationToken = default)
    {
        if (!SemanticVersion.TryParse(release.Version, out var version) || version!.PreRelease is not null ||
            release.AssetName != $"SaruKey-{version}-win-x64.zip") throw new InvalidDataException("更新バージョンまたはファイル名が不正です。");
        ValidateReleaseAssetUri(release.DownloadUrl);
        ValidateReleaseAssetUri(release.ChecksumsUrl);
        if (Uri.UnescapeDataString(release.DownloadUrl.Segments[^1]) != release.AssetName ||
            Uri.UnescapeDataString(release.ChecksumsUrl.Segments[^1]) != "SHA256SUMS" ||
            new Uri(release.DownloadUrl, ".") != new Uri(release.ChecksumsUrl, "."))
            throw new InvalidDataException("更新ファイルと検証ファイルのリリースが一致しません。");
        using var checksumsResponse = await SendAsync(release.ChecksumsUrl, false, cancellationToken).ConfigureAwait(false);
        checksumsResponse.EnsureSuccessStatusCode();
        var checksumsText = Encoding.UTF8.GetString(await ReadLimitedAsync(checksumsResponse, 1024 * 1024, cancellationToken).ConfigureAwait(false));
        var expectedHash = ParseChecksum(checksumsText, release.AssetName);
        Directory.CreateDirectory(_updatesRoot);
        UpdatePackage.EnsureNoReparsePoints(_updatesRoot);
        var job = Path.Combine(_updatesRoot, $"{version}-{Guid.NewGuid():N}");
        Directory.CreateDirectory(job);
        var archivePath = Path.Combine(job, "download.zip");
        try
        {
            using var response = await SendAsync(release.DownloadUrl, false, cancellationToken).ConfigureAwait(false);
            response.EnsureSuccessStatusCode();
            if (response.Content.Headers.ContentLength > MaximumPackageBytes) throw new InvalidDataException("更新ファイルが上限を超えています。");
            await using (var output = new FileStream(archivePath, FileMode.CreateNew, FileAccess.Write, FileShare.None, 81920, true))
            await using (var input = await response.Content.ReadAsStreamAsync(cancellationToken).ConfigureAwait(false))
            using (var hash = IncrementalHash.CreateHash(HashAlgorithmName.SHA256))
            {
                var buffer = new byte[81920];
                long count = 0;
                int read;
                while ((read = await input.ReadAsync(buffer, cancellationToken).ConfigureAwait(false)) != 0)
                {
                    count += read;
                    if (count > MaximumPackageBytes) throw new InvalidDataException("更新ファイルが上限を超えています。");
                    hash.AppendData(buffer, 0, read);
                    await output.WriteAsync(buffer.AsMemory(0, read), cancellationToken).ConfigureAwait(false);
                    progress?.Report(new(count, response.Content.Headers.ContentLength, "ダウンロード中"));
                }
                if (!CryptographicOperations.FixedTimeEquals(hash.GetHashAndReset(), Convert.FromHexString(expectedHash)))
                    throw new InvalidDataException("SHA-256 が一致しません。更新ファイルは使用しません。");
            }
            var stage = Path.Combine(job, "staged");
            progress?.Report(new(0, null, "更新ファイルを検証中"));
            await UpdatePackage.ExtractAsync(archivePath, stage, release.Version, cancellationToken).ConfigureAwait(false);
            File.Delete(archivePath);
            progress?.Report(new(1, 1, "更新の準備ができました"));
            return stage;
        }
        catch
        {
            // This is a newly-created, uniquely named updater job, never the installation directory.
            if (Directory.Exists(job)) { UpdatePackage.EnsureNoReparsePoints(job); Directory.Delete(job, true); }
            throw;
        }
    }

    public static string ParseChecksum(string manifest, string assetName)
    {
        string? result = null;
        foreach (var line in manifest.Split('\n'))
        {
            var match = Regex.Match(line.TrimEnd('\r'), @"^([0-9A-Fa-f]{64}) [ *](.+)$", RegexOptions.CultureInvariant);
            if (!match.Success || match.Groups[2].Value != assetName) continue;
            if (result is not null) throw new InvalidDataException("検証ファイルに同名の項目が複数あります。");
            result = match.Groups[1].Value;
        }
        return result ?? throw new InvalidDataException("更新ファイルの SHA-256 がありません。");
    }

    public static void ValidateReleaseAssetUri(Uri uri)
    {
        if (uri.Scheme != Uri.UriSchemeHttps || uri.Host != "github.com" || !uri.IsDefaultPort || uri.UserInfo.Length != 0 ||
            !uri.AbsolutePath.StartsWith($"/{Repository}/releases/download/", StringComparison.Ordinal) || uri.Query.Length != 0 || uri.Fragment.Length != 0)
            throw new InvalidDataException("信頼できない更新URLです。");
    }

    private static bool IsAllowedDownloadHost(Uri uri) => uri.Scheme == "https" && uri.IsDefaultPort && uri.UserInfo.Length == 0 &&
        uri.Host is "github.com" or "release-assets.githubusercontent.com" or "objects.githubusercontent.com";

    private async Task<HttpResponseMessage> SendAsync(Uri uri, bool api, CancellationToken ct)
    {
        for (var redirect = 0; redirect < 6; redirect++)
        {
            if (api ? uri != LatestRelease : !IsAllowedDownloadHost(uri)) throw new InvalidDataException("許可されていない更新先です。");
            using var request = new HttpRequestMessage(HttpMethod.Get, uri);
            request.Headers.UserAgent.ParseAdd("SaruKey-Updater/0.1.0");
            request.Headers.Accept.Add(new MediaTypeWithQualityHeaderValue(api ? "application/vnd.github+json" : "application/octet-stream"));
            if (api) request.Headers.Add("X-GitHub-Api-Version", "2022-11-28");
            var response = await _client.SendAsync(request, HttpCompletionOption.ResponseHeadersRead, ct).ConfigureAwait(false);
            var final = response.RequestMessage?.RequestUri ?? uri;
            if (api ? final != LatestRelease : !IsAllowedDownloadHost(final)) { response.Dispose(); throw new InvalidDataException("許可されていないリダイレクトです。"); }
            if ((int)response.StatusCode is 301 or 302 or 303 or 307 or 308)
            {
                var location = response.Headers.Location;
                response.Dispose();
                if (location is null) throw new InvalidDataException("更新URLの転送先がありません。");
                uri = location.IsAbsoluteUri ? location : new Uri(uri, location);
                continue;
            }
            return response;
        }
        throw new InvalidDataException("更新URLのリダイレクトが多すぎます。");
    }

    private static async Task<byte[]> ReadLimitedAsync(HttpResponseMessage response, int limit, CancellationToken ct)
    {
        if (response.Content.Headers.ContentLength > limit) throw new InvalidDataException("更新情報が上限を超えています。");
        await using var input = await response.Content.ReadAsStreamAsync(ct).ConfigureAwait(false);
        using var output = new MemoryStream();
        var buffer = new byte[8192];
        int read;
        while ((read = await input.ReadAsync(buffer, ct).ConfigureAwait(false)) != 0)
        {
            if (output.Length + read > limit) throw new InvalidDataException("更新情報が上限を超えています。");
            output.Write(buffer, 0, read);
        }
        return output.ToArray();
    }

    public void Dispose() { if (_ownsClient) _client.Dispose(); }
}
