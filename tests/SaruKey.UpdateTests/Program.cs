using System.Buffers.Binary;
using System.Net;
using System.Security.Cryptography;
using System.Text.Json;
using SaruKey.Core.Updates;
using SaruKey.Windows.Updates;

var count = 0;
void Assert(bool value, string label) { if (!value) throw new Exception(label); count++; Console.WriteLine("PASS " + label); }
SemanticVersion Parse(string value) => SemanticVersion.TryParse(value, out var result) ? result! : throw new Exception("Invalid test version");
async Task Reject(Func<Task> action, string label)
{
    try { await action(); }
    catch (Exception ex) when (ex is IOException or InvalidDataException or ArgumentException) { Assert(true, label); return; }
    throw new Exception("Not rejected: " + label);
}
Assert(Parse("1.10.0").CompareTo(Parse("1.9.9")) > 0, "numeric version comparison");
Assert(Parse("v1.2.3+build.1").CompareTo(Parse("1.2.3")) == 0, "tag and build metadata");
Assert(Parse("1.2.3").CompareTo(Parse("1.2.3-rc.2")) > 0, "stable supersedes prerelease");
Assert(Parse("1.2.3-rc.10").CompareTo(Parse("1.2.3-rc.2")) > 0, "numeric prerelease identifiers");
foreach (var bad in new[] { "01.2.3", "1.2", "1.2.3-01", "1.2.3/evil", "999999999999.0.0", "1.2.3-" })
    Assert(!SemanticVersion.TryParse(bad, out _), "reject version " + bad);
var hash = new string('a', 64);
Assert(GitHubUpdateService.ParseChecksum(hash + "  SaruKey_0.3.0_x64-setup.exe\n", "SaruKey_0.3.0_x64-setup.exe") == hash, "setup checksum selected");
await Reject(() => Task.FromResult(GitHubUpdateService.ParseChecksum(hash + "  a\n" + hash + "  a\n", "a")), "duplicate hashes");
await Reject(() => Task.FromResult(GitHubUpdateService.ParseChecksum(hash + "  other\n", "wanted")), "missing hash");
foreach (var url in new[] { "http://github.com/sarulab-ou/SaruKey/releases/download/v1/x.exe", "https://github.com.evil.test/sarulab-ou/SaruKey/releases/download/v1/x.exe", "https://github.com/other/repo/releases/download/v1/x.exe", "https://user@github.com/sarulab-ou/SaruKey/releases/download/v1/x.exe" })
    await Reject(() => { GitHubUpdateService.ValidateReleaseAssetUri(new(url)); return Task.CompletedTask; }, "untrusted release URL");
string Metadata(string version, bool prerelease = false, bool zipOnly = false, bool checksums = true) => JsonSerializer.Serialize(new
{
    tag_name = "v" + version, prerelease, draft = false, body = "Test notes", html_url = "https://github.com/sarulab-ou/SaruKey/releases/tag/v" + version,
    assets = new[] {
        new { name = zipOnly ? $"SaruKey-{version}-win-x64.zip" : $"SaruKey_{version}_x64-setup.exe", browser_download_url = $"https://github.com/sarulab-ou/SaruKey/releases/download/v{version}/" + (zipOnly ? $"SaruKey-{version}-win-x64.zip" : $"SaruKey_{version}_x64-setup.exe") },
        new { name = checksums ? "SHA256SUMS" : "missing", browser_download_url = $"https://github.com/sarulab-ou/SaruKey/releases/download/v{version}/SHA256SUMS" }
    }
});
async Task<UpdateCheckResult> Check(HttpStatusCode code, string json)
{
    using var client = new HttpClient(new Handler(_ => new(code) { Content = new StringContent(json) }));
    using var service = new GitHubUpdateService(client); return await service.CheckAsync("0.2.0");
}
Assert((await Check(HttpStatusCode.NotFound, "")).Status == UpdateCheckStatus.NoPublishedRelease, "unpublished repository");
Assert((await Check(HttpStatusCode.OK, Metadata("0.2.0"))).Status == UpdateCheckStatus.UpToDate, "latest installed");
Assert((await Check(HttpStatusCode.OK, Metadata("0.1.1"))).Status == UpdateCheckStatus.UpToDate, "no downgrade");
Assert((await Check(HttpStatusCode.OK, Metadata("0.3.0"))).Release?.AssetName == "SaruKey_0.3.0_x64-setup.exe", "machine setup selected");
Assert((await Check(HttpStatusCode.OK, Metadata("0.3.0", zipOnly: true))).Status == UpdateCheckStatus.UnsupportedRelease, "ZIP-only release cannot update service installation");
Assert((await Check(HttpStatusCode.OK, Metadata("0.3.0", checksums: false))).Status == UpdateCheckStatus.UnsupportedRelease, "checksums required");
Assert((await Check(HttpStatusCode.OK, Metadata("0.3.0-beta.1", true))).Status == UpdateCheckStatus.UnsupportedRelease, "prerelease ignored");
Assert((await Check(HttpStatusCode.Forbidden, "")).Status == UpdateCheckStatus.Failed, "API rate limit");
Assert((await Check(HttpStatusCode.OK, "{}")).Status == UpdateCheckStatus.Failed, "malformed metadata");
using (var client = new HttpClient(new Handler(_ => { var r = new HttpResponseMessage(HttpStatusCode.Redirect); r.Headers.Location = new("http://evil.test/"); return r; })))
using (var service = new GitHubUpdateService(client))
    Assert((await service.CheckAsync("0.2.0")).Status == UpdateCheckStatus.Failed, "unsafe API redirect");

var root = Path.Combine(Path.GetTempPath(), "SaruKey-update-tests-" + Guid.NewGuid().ToString("N"));
Directory.CreateDirectory(root);
try
{
    foreach (var path in new[] { "../escape", "C:/escape", "a:stream", "NUL.txt", "folder./x", "x ", "a//b", "a\\..\\b" })
        await Reject(() => Task.FromResult(UpdatePackage.ContainedPath(root, path)), "unsafe cache path");
    var bytes = new byte[128]; bytes[0] = (byte)'M'; bytes[1] = (byte)'Z'; BinaryPrimitives.WriteInt32LittleEndian(bytes.AsSpan(60), 64);
    "PE\0\0"u8.CopyTo(bytes.AsSpan(64));
    var expected = Convert.ToHexString(SHA256.HashData(bytes));
    var release = new UpdateRelease("0.3.0", "", "https://github.com/sarulab-ou/SaruKey/releases/tag/v0.3.0", "SaruKey_0.3.0_x64-setup.exe",
        new("https://github.com/sarulab-ou/SaruKey/releases/download/v0.3.0/SaruKey_0.3.0_x64-setup.exe"),
        new("https://github.com/sarulab-ou/SaruKey/releases/download/v0.3.0/SHA256SUMS"));
    HttpClient Download(byte[] payload, string checksum, bool redirect = false) => new(new Handler(request =>
    {
        if (request.RequestUri!.AbsolutePath.EndsWith("SHA256SUMS")) return new(HttpStatusCode.OK) { Content = new StringContent(checksum + "  " + release.AssetName + "\n") };
        if (redirect) { var response = new HttpResponseMessage(HttpStatusCode.Redirect); response.Headers.Location = new("https://evil.test/installer.exe"); return response; }
        return new(HttpStatusCode.OK) { Content = new ByteArrayContent(payload) };
    }));
    var cache = Path.Combine(root, "downloads");
    InstallerDownload verified;
    using (var client = Download(bytes, expected))
    using (var service = new GitHubUpdateService(client, cache))
        verified = await service.DownloadInstallerAsync(release);
    Assert(File.ReadAllBytes(verified.Path).SequenceEqual(bytes), "verified installer remains exact downloaded bytes");
    var start = UpdateInstaller.CreateStartInfo(verified);
    Assert(start.UseShellExecute && start.Verb == "runas", "update requires Windows elevation");
    Assert(start.FileName == verified.Path && start.Arguments == "/UPDATE", "launch only validated setup without shell command");
    using (var file = new FileStream(verified.Path, FileMode.Open, FileAccess.Read, FileShare.Read))
    {
        InstallerValidation.Verify(file, verified.Sha256);
        Assert(true, "revalidation before execution");
        if (OperatingSystem.IsWindows()) await Reject(() => File.WriteAllTextAsync(verified.Path, "tampered"), "locked verified executable cannot change during UAC approval");
    }
    File.WriteAllBytes(verified.Path, bytes.Concat(new byte[] { 1 }).ToArray());
    await Reject(() => { using var file = File.OpenRead(verified.Path); InstallerValidation.Verify(file, verified.Sha256); return Task.CompletedTask; }, "post-download tampering rejected");
    using (var client = Download(bytes, new string('0', 64)))
    using (var service = new GitHubUpdateService(client, cache))
        await Reject(() => service.DownloadInstallerAsync(release), "download hash mismatch rejected");
    using (var client = Download(bytes, expected, true))
    using (var service = new GitHubUpdateService(client, cache))
        await Reject(() => service.DownloadInstallerAsync(release), "unsafe asset redirect rejected");
    var malformed = new byte[128];
    using (var client = Download(malformed, Convert.ToHexString(SHA256.HashData(malformed))))
    using (var service = new GitHubUpdateService(client, cache))
        await Reject(() => service.DownloadInstallerAsync(release), "non-PE download rejected even with matching hash");
    Assert(Directory.GetDirectories(cache).Length == 1, "failed downloads leave no executable job");
    await Reject(() => Task.FromResult(UpdateInstaller.CreateStartInfo(verified with { Path = Path.Combine(root, "other.exe") })), "arbitrary executable not launched");
    await Reject(() => Task.FromResult(UpdateInstaller.CreateStartInfo(verified with { Version = "0.3.0-beta.1" })), "prerelease setup launch rejected");
}
finally
{
    var full = Path.GetFullPath(root);
    if (Path.GetDirectoryName(full) != Path.GetTempPath().TrimEnd(Path.DirectorySeparatorChar) || !Path.GetFileName(full).StartsWith("SaruKey-update-tests-", StringComparison.Ordinal)) throw new Exception("Unsafe cleanup");
    UpdatePackage.EnsureNoReparsePoints(full); Directory.Delete(full, true);
}
Console.WriteLine($"All {count} updater assertions passed (no elevation or service changes performed).");
sealed class Handler(Func<HttpRequestMessage, HttpResponseMessage> respond) : HttpMessageHandler
{
    protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
    { var response = respond(request); response.RequestMessage = request; return Task.FromResult(response); }
}
