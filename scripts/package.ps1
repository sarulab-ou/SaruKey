param([string]$Version, [string]$OutputDirectory, [string]$NsisPath)
$ErrorActionPreference = 'Stop'
$env:CI = 'true'
$env:PYTHONUTF8 = '1'
$env:PYTHONIOENCODING = 'utf-8'
$env:DOTNET_CLI_TELEMETRY_OPTOUT = '1'
$repositoryRoot = Split-Path -Parent $PSScriptRoot
if ([string]::IsNullOrWhiteSpace($Version)) {
    [xml]$buildProperties = Get-Content -Raw -LiteralPath (Join-Path $repositoryRoot 'Directory.Build.props')
    $Version = [string]$buildProperties.Project.PropertyGroup.Version
}
if ($Version -notmatch '^(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)$') { throw 'Version must be a stable semantic version, such as 0.1.0.' }
$artifactRoot = Join-Path $repositoryRoot 'artifacts'
$publishDirectory = Join-Path $artifactRoot ('publish-' + $Version + '-' + [guid]::NewGuid().ToString('N'))
$releaseDirectory = if ([string]::IsNullOrWhiteSpace($OutputDirectory)) { Join-Path $artifactRoot ('release-' + $Version) } else { [System.IO.Path]::GetFullPath($OutputDirectory) }
if (!$releaseDirectory.StartsWith([System.IO.Path]::GetFullPath($artifactRoot) + [System.IO.Path]::DirectorySeparatorChar, [StringComparison]::OrdinalIgnoreCase)) { throw 'Package output must be inside the repository artifacts directory.' }
if (Test-Path -LiteralPath $releaseDirectory) { throw "Release output already exists: $releaseDirectory. Preserve it or remove it explicitly before packaging again." }
New-Item -ItemType Directory -Force -Path $publishDirectory | Out-Null
Push-Location -LiteralPath $repositoryRoot
try {
    $setupHelperDirectory = $null
    foreach ($project in @('SaruKey.App', 'SaruKey.Receiver', 'SaruKey.Broker', 'SaruKey.InputAgent', 'SaruKey.Setup')) {
        $componentDirectory = Join-Path $artifactRoot ('component-' + $project + '-' + [guid]::NewGuid().ToString('N'))
        & dotnet publish ('src/' + $project + '/' + $project + '.csproj') -c Release -r win-x64 --self-contained true -p:PublishSingleFile=false -p:PublishTrimmed=false -p:DebugType=None -p:DebugSymbols=false "-p:Version=$Version" -o $componentDirectory --nologo
        if ($LASTEXITCODE -ne 0) { throw "Publish failed: $project" }
        if ($project -eq 'SaruKey.Setup') { $setupHelperDirectory = $componentDirectory }
        foreach ($file in Get-ChildItem -LiteralPath $componentDirectory -Recurse -File) {
            $relative = $file.FullName.Substring($componentDirectory.Length + 1)
            $destination = Join-Path $publishDirectory $relative
            if (Test-Path -LiteralPath $destination) {
                if ((Get-FileHash -LiteralPath $destination -Algorithm SHA256).Hash -ne (Get-FileHash -LiteralPath $file.FullName -Algorithm SHA256).Hash) { throw "Components have incompatible shared file: $relative" }
            } else {
                New-Item -ItemType Directory -Force -Path ([IO.Path]::GetDirectoryName($destination)) | Out-Null
                Copy-Item -LiteralPath $file.FullName -Destination $destination
            }
        }
    }
    New-Item -ItemType Directory -Path $releaseDirectory | Out-Null
    foreach ($name in @('README.md', 'LICENSE')) {
        $source = Join-Path $repositoryRoot $name
        if (Test-Path -LiteralPath $source -PathType Leaf) { Copy-Item -LiteralPath $source -Destination (Join-Path $publishDirectory $name) }
    }
    $docsDirectory = Join-Path $repositoryRoot 'docs'
    if (Test-Path -LiteralPath $docsDirectory -PathType Container) {
        foreach ($document in Get-ChildItem -LiteralPath $docsDirectory -Recurse -File -Filter '*.md') {
            $relative = $document.FullName.Substring($repositoryRoot.Length + 1)
            $destination = Join-Path $publishDirectory $relative
            New-Item -ItemType Directory -Force -Path ([System.IO.Path]::GetDirectoryName($destination)) | Out-Null
            Copy-Item -LiteralPath $document.FullName -Destination $destination
        }
    }
    # Preserve the license and notices from the exact runtime packs used by publish.
    $assetsPath = Join-Path $repositoryRoot 'src\SaruKey.App\obj\project.assets.json'
    $assets = Get-Content -LiteralPath $assetsPath -Raw | ConvertFrom-Json
    foreach ($packName in @('Microsoft.NETCore.App.Runtime.win-x64', 'Microsoft.WindowsDesktop.App.Runtime.win-x64')) {
        $dependency = @($assets.project.frameworks.PSObject.Properties.Value.downloadDependencies | Where-Object { $_.name -eq $packName }) | Select-Object -First 1
        if (!$dependency) { throw "Published runtime pack not found: $packName" }
        $packVersion = $dependency.version.Trim([char[]]'[]').Split(',')[0].Trim()
        $packDirectory = $null
        foreach ($packageRoot in $assets.packageFolders.PSObject.Properties.Name) {
            $candidate = Join-Path $packageRoot ($packName.ToLowerInvariant() + '\' + $packVersion)
            if (Test-Path -LiteralPath $candidate -PathType Container) { $packDirectory = $candidate; break }
        }
        if (!$packDirectory) { throw "Published runtime license source is missing: $packName $packVersion" }
        $noticeDirectory = Join-Path $publishDirectory ('licenses\' + $packName)
        New-Item -ItemType Directory -Force -Path $noticeDirectory | Out-Null
        $notices = @(Get-ChildItem -LiteralPath $packDirectory -File | Where-Object { $_.Name -match '^(LICENSE(\.TXT)?|THIRD-PARTY-NOTICES\.TXT)$' })
        if ($notices.Count -eq 0) { throw "No runtime license found: $packName" }
        foreach ($notice in $notices) { Copy-Item -LiteralPath $notice.FullName -Destination (Join-Path $noticeDirectory $notice.Name) }
    }
    $installerArguments = @{ Version = $Version; PublishDirectory = $publishDirectory; OutputDirectory = $releaseDirectory; SetupHelperDirectory = $setupHelperDirectory }
    if ($NsisPath) { $installerArguments.NsisPath = $NsisPath }
    & (Join-Path $PSScriptRoot 'build-installer.ps1') @installerArguments
    $checksums = @()
    foreach ($artifact in Get-ChildItem -LiteralPath $releaseDirectory -File | Where-Object { $_.Extension -eq '.exe' } | Sort-Object Name) {
        $hash = (Get-FileHash -LiteralPath $artifact.FullName -Algorithm SHA256).Hash.ToLowerInvariant()
        $checksums += $hash + '  ' + $artifact.Name
    }
    [System.IO.File]::WriteAllText((Join-Path $releaseDirectory 'SHA256SUMS'), ($checksums -join "`n") + "`n", [System.Text.UTF8Encoding]::new($false))
    Write-Output $releaseDirectory
} finally { Pop-Location }
