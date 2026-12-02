using System.IO.Compression;
using System.Net;
using System.Reflection;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using SaruKey.Core.Updates;
using SaruKey.Windows.Updates;

var count = 0;
void Assert(bool value, string label) { if (!value) throw new Exception(label); count++; Console.WriteLine("PASS " + label); }
SemanticVersion Parse(string text) => SemanticVersion.TryParse(text, out var v) ? v! : throw new Exception("Invalid test version");
async Task Reject(Func<Task> action, string label)
{
    try { await action(); }
    catch (Exception ex) when (ex is InvalidDataException or IOException) { Assert(true, label); return; }
    throw new Exception("Not rejected: " + label);
}
Assert(Parse("1.10.0").CompareTo(Parse("1.9.9")) > 0, "numeric version comparison");
Assert(Parse("v1.2.3+build.1").CompareTo(Parse("1.2.3")) == 0, "tag prefix and build metadata");
Assert(Parse("1.2.3").CompareTo(Parse("1.2.3-rc.2")) > 0, "stable supersedes prerelease");
Assert(Parse("1.2.3-rc.10").CompareTo(Parse("1.2.3-rc.2")) > 0, "numeric prerelease identifiers");
foreach (var value in new[] { "01.2.3", "1.2", "1.2.3-01", "1.2.3/evil", "999999999999.0.0", "1.2.3-" })
    Assert(!SemanticVersion.TryParse(value, out _), "reject invalid version " + value);
var hash = new string('a', 64);
Assert(GitHubUpdateService.ParseChecksum(hash + "  SaruKey-1.0.0-win-x64.zip\n", "SaruKey-1.0.0-win-x64.zip") == hash, "checksum manifest parsing");
Assert(GitHubUpdateService.ParseChecksum(new string('b', 64) + "  SaruKey_0.1.1_x64-setup.exe\n" + hash + "  SaruKey-0.1.1-win-x64.zip\n", "SaruKey-0.1.1-win-x64.zip") == hash,
    "combined installer and ZIP manifest selects the ZIP checksum");
await Reject(() => Task.FromResult(GitHubUpdateService.ParseChecksum(hash + "  a\n" + hash + "  a\n", "a")), "duplicate checksums");
await Reject(() => Task.FromResult(GitHubUpdateService.ParseChecksum(hash + "  other\n", "wanted")), "missing checksum");
foreach (var uri in new[] { "http://github.com/sarulab-ou/SaruKey/releases/download/v1/x.zip", "https://github.com.evil.test/sarulab-ou/SaruKey/releases/download/v1/x.zip", "https://github.com/other/repo/releases/download/v1/x.zip", "https://user@github.com/sarulab-ou/SaruKey/releases/download/v1/x.zip" })
    await Reject(() => { GitHubUpdateService.ValidateReleaseAssetUri(new Uri(uri)); return Task.CompletedTask; }, "reject unsafe asset URL");

string ReleaseJson(string version, bool prerelease = false, bool includeAssets = true) => JsonSerializer.Serialize(new
{
    tag_name = "v" + version, prerelease, draft = false, body = "Test notes", html_url = "https://github.com/sarulab-ou/SaruKey/releases/tag/v" + version,
    assets = includeAssets ? new[] {
        new { name = $"SaruKey-{version}-win-x64.zip", browser_download_url = $"https://github.com/sarulab-ou/SaruKey/releases/download/v{version}/SaruKey-{version}-win-x64.zip" },
        new { name = "SHA256SUMS", browser_download_url = $"https://github.com/sarulab-ou/SaruKey/releases/download/v{version}/SHA256SUMS" }
    } : []
});
async Task<UpdateCheckResult> Check(HttpStatusCode status, string json)
{
    using var client = new HttpClient(new Handler(_ => new(status) { Content = new StringContent(json) }));
    using var service = new GitHubUpdateService(client);
    return await service.CheckAsync("0.1.0");
}
Assert((await Check(HttpStatusCode.NotFound, "")).Status == UpdateCheckStatus.NoPublishedRelease, "no published release");
Assert((await Check(HttpStatusCode.OK, ReleaseJson("0.1.0"))).Status == UpdateCheckStatus.UpToDate, "already latest");
Assert((await Check(HttpStatusCode.OK, ReleaseJson("0.0.9"))).Status == UpdateCheckStatus.UpToDate, "never downgrade");
Assert((await Check(HttpStatusCode.OK, ReleaseJson("0.2.0"))).Release?.Version == "0.2.0", "new release with required assets");
Assert((await Check(HttpStatusCode.OK, ReleaseJson("0.2.0-beta.1", true))).Status == UpdateCheckStatus.UnsupportedRelease, "ignore prerelease");
Assert((await Check(HttpStatusCode.OK, ReleaseJson("0.2.0", includeAssets: false))).Status == UpdateCheckStatus.UnsupportedRelease, "missing release assets");
Assert((await Check(HttpStatusCode.Forbidden, "")).Status == UpdateCheckStatus.Failed, "GitHub rate limit");
Assert((await Check(HttpStatusCode.OK, "{}" )).Status == UpdateCheckStatus.Failed, "malformed metadata");
using (var client = new HttpClient(new Handler(_ => { var r = new HttpResponseMessage(HttpStatusCode.Redirect); r.Headers.Location = new Uri("http://evil.test/"); return r; })))
using (var service = new GitHubUpdateService(client))
    Assert((await service.CheckAsync("0.1.0")).Status == UpdateCheckStatus.Failed, "unsafe API redirect");

var testRoot = Path.Combine(Path.GetTempPath(), "SaruKey-update-tests-" + Guid.NewGuid().ToString("N"));
Directory.CreateDirectory(testRoot);
try
{
    foreach (var path in new[] { "../escape", "a/../../escape", "C:/escape", "a:stream", "NUL.txt", "folder./x", "x ", "a//b", "a\\..\\b" })
        await Reject(() => Task.FromResult(UpdatePackage.ContainedPath(testRoot, path)), "reject unsafe path " + path);
    string Archive(params (string Name, byte[] Content, int? Attributes)[] entries)
    {
        var zip = Path.Combine(testRoot, Guid.NewGuid().ToString("N") + ".zip");
        using var stream = File.Create(zip);
        using var archive = new ZipArchive(stream, ZipArchiveMode.Create);
        foreach (var (name, bytes, attributes) in entries)
        {
            var entry = archive.CreateEntry(name);
            if (attributes.HasValue) entry.ExternalAttributes = attributes.Value;
            using var output = entry.Open(); output.Write(bytes);
        }
        return zip;
    }
    var exe = Encoding.UTF8.GetBytes("test payload");
    var valid = Archive(("SaruKey.exe", exe, null), ("runtimes/test.dll", exe, null));
    var packageBytes = File.ReadAllBytes(valid);
    var packageHash = Convert.ToHexString(SHA256.HashData(packageBytes));
    var release = new UpdateRelease("0.2.0", "", "https://github.com/sarulab-ou/SaruKey/releases/tag/v0.2.0", "SaruKey-0.2.0-win-x64.zip",
        new("https://github.com/sarulab-ou/SaruKey/releases/download/v0.2.0/SaruKey-0.2.0-win-x64.zip"),
        new("https://github.com/sarulab-ou/SaruKey/releases/download/v0.2.0/SHA256SUMS"));
    HttpClient DownloadClient(string checksum, bool unsafeRedirect = false) => new(new Handler(request =>
    {
        if (request.RequestUri!.AbsolutePath.EndsWith("SHA256SUMS"))
            return new(HttpStatusCode.OK) { Content = new StringContent(checksum + "  " + release.AssetName + "\n") };
        if (unsafeRedirect)
        {
            var redirect = new HttpResponseMessage(HttpStatusCode.Redirect);
            redirect.Headers.Location = new Uri("https://evil.test/asset.zip");
            return redirect;
        }
        return new(HttpStatusCode.OK) { Content = new ByteArrayContent(packageBytes) };
    }));
    var downloads = Path.Combine(testRoot, "downloads");
    using (var client = DownloadClient(packageHash))
    using (var service = new GitHubUpdateService(client, downloads))
    {
        var downloadedStage = await service.DownloadAndStageAsync(release);
        Assert(UpdatePackage.ValidateStagedDirectory(downloadedStage).Version == "0.2.0", "download verifies SHA-256 and stages the real package");
    }
    using (var client = DownloadClient(new string('0', 64)))
    using (var service = new GitHubUpdateService(client, downloads))
        await Reject(() => service.DownloadAndStageAsync(release), "reject downloaded checksum mismatch");
    using (var client = DownloadClient(packageHash, unsafeRedirect: true))
    using (var service = new GitHubUpdateService(client, downloads))
        await Reject(() => service.DownloadAndStageAsync(release), "reject unsafe asset redirect");
    var stage = Path.Combine(testRoot, "valid");
    await UpdatePackage.ExtractAsync(valid, stage, "0.2.0");
    Assert(UpdatePackage.ValidateStagedDirectory(stage).Files.Length == 2, "extract and validate nested package");
    File.AppendAllText(Path.Combine(stage, "SaruKey.exe"), "changed");
    await Reject(() => Task.FromResult(UpdatePackage.ValidateStagedDirectory(stage)), "detect staging tampering");
    foreach (var bad in new[] {
        Archive(("../outside", exe, null)),
        Archive(("SaruKey.exe", exe, null), ("sarukey.exe", exe, null)),
        Archive(("SaruKey.exe", exe, null), ("link", exe, unchecked((int)(0xa1ffu << 16)))),
        Archive(("SaruKey.exe", exe, null), (".sarukey-update-manifest.json", exe, null)),
        Archive(("missing.exe", exe, null)),
        Archive(("SaruKey.exe", new byte[2 * 1024 * 1024], null)) })
        await Reject(() => UpdatePackage.ExtractAsync(bad, Path.Combine(testRoot, Guid.NewGuid().ToString("N")), "0.2.0"), "reject unsafe ZIP");
    Assert(!File.Exists(Path.Combine(testRoot, "outside")), "ZIP traversal did not create external file");

    // Parse the generated helper without invoking its installer logic.
    var script = (string)typeof(UpdateInstaller).GetField("HelperScript", BindingFlags.Static | BindingFlags.NonPublic)!.GetRawConstantValue()!;
    var scriptFile = Path.Combine(testRoot, "helper.ps1");
    File.WriteAllText(scriptFile, script, new UTF8Encoding(true));
    if (OperatingSystem.IsWindows())
    {
        var start = new System.Diagnostics.ProcessStartInfo("powershell.exe") { UseShellExecute = false, CreateNoWindow = true, RedirectStandardError = true, RedirectStandardOutput = true };
        start.ArgumentList.Add("-NoProfile"); start.ArgumentList.Add("-NonInteractive"); start.ArgumentList.Add("-Command");
        start.ArgumentList.Add("$tokens=$null; $parseErrors=$null; [System.Management.Automation.Language.Parser]::ParseFile($env:SARUKEY_PARSE_FILE,[ref]$tokens,[ref]$parseErrors) | Out-Null; if ($parseErrors.Count) { $parseErrors | Out-String | Write-Error; exit 1 }");
        start.Environment["SARUKEY_PARSE_FILE"] = scriptFile;
        using var process = System.Diagnostics.Process.Start(start)!;
        var error = await process.StandardError.ReadToEndAsync();
        await process.WaitForExitAsync();
        Assert(process.ExitCode == 0, "PowerShell helper parses without executing: " + error);
    }
}
finally
{
    // Owned, random test-only directory under the temp root; no installation is touched.
    var full = Path.GetFullPath(testRoot);
    if (!full.StartsWith(Path.GetFullPath(Path.GetTempPath()), StringComparison.OrdinalIgnoreCase) || !Path.GetFileName(full).StartsWith("SaruKey-update-tests-", StringComparison.Ordinal)) throw new Exception("Unsafe test cleanup");
    UpdatePackage.EnsureNoReparsePoints(full);
    Directory.Delete(full, true);
}
if (args.Contains("--installer-integration", StringComparer.Ordinal))
    count += await InstallerIntegrationTests.RunAsync(Console.WriteLine);
Console.WriteLine($"All {count} updater assertions passed.");

sealed class Handler(Func<HttpRequestMessage, HttpResponseMessage> respond) : HttpMessageHandler
{
    protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
    { var response = respond(request); response.RequestMessage = request; return Task.FromResult(response); }
}
