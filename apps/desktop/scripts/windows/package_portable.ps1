param(
    [string]$BuildDirectory,
    [string]$OutputDirectory
)
$ErrorActionPreference='Stop'
Set-StrictMode -Version Latest
$repo=(Resolve-Path (Join-Path $PSScriptRoot '..\..\..\..')).Path
if(!$BuildDirectory){$BuildDirectory=Join-Path $repo 'build\windows\x64\release'}
if(!$OutputDirectory){$OutputDirectory=Join-Path $repo 'dist'}
$BuildDirectory=(Resolve-Path -LiteralPath $BuildDirectory).Path
New-Item -ItemType Directory -Force -Path $OutputDirectory | Out-Null
$OutputDirectory=(Resolve-Path -LiteralPath $OutputDirectory).Path

# Verify actual artifacts, not just the current build configuration.
& (Join-Path $repo 'apps\desktop\tests\windows_branding_test.ps1') -OutputDirectory $BuildDirectory
$info=(Get-Item (Join-Path $BuildDirectory 'cross.exe')).VersionInfo
if($info.FileDescription -cne 'cross Portable'){throw 'A portable build is required (CROSSDESK_PORTABLE=true).'}
$version=$info.FileVersion.Trim()
if($version -notmatch '^[a-zA-Z0-9._-]+$'){throw 'Invalid file version'}
$revision=(& git -C $repo rev-parse HEAD).Trim()
if($LASTEXITCODE -ne 0){throw 'Cannot read source revision'}
$dirty=@(& git -C $repo status --porcelain --untracked-files=normal).Count -gt 0
if($LASTEXITCODE -ne 0){throw 'Cannot read source status'}
$stamp=[DateTime]::UtcNow.ToString('yyyyMMdd-HHmmss')
$name="cross-win-x64-portable-v$version-$($revision.Substring(0,8))-$stamp"
if($dirty){$name+='-dev'}
$zip=Join-Path $OutputDirectory ($name+'.zip')
if(Test-Path $zip){throw "Package already exists: $zip"}
$work=Join-Path $OutputDirectory ('.package-'+[Guid]::NewGuid().ToString('N'))
$stage=Join-Path $work 'cross'
New-Item -ItemType Directory -Path $stage -Force | Out-Null
try {
    # Whitelist runtime files: never copy data/, logs/, credentials, debug files,
    # regression-test programs or obsolete binaries from the build directory.
    $runtime=@('cross.exe','cross_service.exe','cross_session_helper.exe',
        'cross_privacy_cursor_helper.exe','cross_privacy_window.dll',
        'wgc_plugin.dll','slint_cpp.dll')
    foreach($file in $runtime){Copy-Item -LiteralPath (Join-Path $BuildDirectory $file) -Destination $stage}
    $driver=Join-Path $repo 'apps\desktop\resources\windows\usbmmidd_v2'
    foreach($file in @('License.txt','deviceinstaller64.exe','usbmmIdd.inf','usbmmidd.cat')){
        if(!(Test-Path (Join-Path $driver $file))){throw "Missing driver component: $file"}
    }
    Copy-Item -LiteralPath $driver -Destination (Join-Path $stage 'usbmmidd_v2') -Recurse
    Copy-Item -LiteralPath (Join-Path $repo 'LICENSE') -Destination (Join-Path $stage 'LICENSE.txt')
    Copy-Item -LiteralPath (Join-Path $PSScriptRoot 'README-portable.txt') -Destination (Join-Path $stage 'README.txt')
    foreach($file in @('install-service.cmd','uninstall-service.cmd','manage-service.ps1')){
        Copy-Item -LiteralPath (Join-Path $PSScriptRoot $file) -Destination $stage
    }
    $manifest=[ordered]@{
        product='cross'; version=$version; architecture='x64'; portable=$true
        packaged_utc=[DateTime]::UtcNow.ToString('o'); source_revision=$revision
        source_dirty=$dirty; source_url="https://github.com/XieYuXuanGit/crossdesk/tree/$revision"
        files=@(Get-ChildItem $stage -Recurse -File | Sort-Object FullName | ForEach-Object {
            [ordered]@{path=$_.FullName.Substring($stage.Length+1).Replace('\','/');
                bytes=$_.Length; sha256=(Get-FileHash -LiteralPath $_.FullName -Algorithm SHA256).Hash.ToLowerInvariant()}
        })
    }
    $manifest | ConvertTo-Json -Depth 5 | Set-Content (Join-Path $stage 'package-manifest.json') -Encoding UTF8
    # Windows PowerShell Compress-Archive writes backslash paths on some hosts.
    # Explicit ZIP entry names keep the archive portable across extraction tools.
    Add-Type -AssemblyName System.IO.Compression
    Add-Type -AssemblyName System.IO.Compression.FileSystem
    $archive=[IO.Compression.ZipFile]::Open($zip, [IO.Compression.ZipArchiveMode]::Create)
    try {
        foreach($file in (Get-ChildItem $stage -Recurse -File)){
            $entry='cross/'+$file.FullName.Substring($stage.Length+1).Replace('\','/')
            [IO.Compression.ZipFileExtensions]::CreateEntryFromFile(
                $archive, $file.FullName, $entry, [IO.Compression.CompressionLevel]::Optimal) | Out-Null
        }
    } finally {$archive.Dispose()}

    # Verify the archive itself by extracting it and checking every payload hash.
    $check=Join-Path $work 'verify'
    Expand-Archive -LiteralPath $zip -DestinationPath $check
    $extracted=Join-Path $check 'cross'
    $files=@(Get-ChildItem $extracted -Recurse -File)
    if($files.Count -ne $manifest.files.Count+1){throw 'Unexpected archive file count'}
    foreach($file in $manifest.files){
        $path=Join-Path $extracted $file.path
        if((Get-FileHash -LiteralPath $path -Algorithm SHA256).Hash.ToLowerInvariant() -ne $file.sha256){throw "Archive hash mismatch: $($file.path)"}
    }
    foreach($private in @('data','logs','config.ini','.git')){
        if(Test-Path (Join-Path $extracted $private)){throw "Private state included: $private"}
    }
    $sha=(Get-FileHash -LiteralPath $zip -Algorithm SHA256).Hash.ToLowerInvariant()
    "$sha  $([IO.Path]::GetFileName($zip))" | Set-Content ($zip+'.sha256') -Encoding ascii
    [ordered]@{archive=$zip; sha256=$sha; source_revision=$revision; source_dirty=$dirty} |
        ConvertTo-Json | Set-Content (Join-Path $OutputDirectory 'latest-package.json') -Encoding UTF8
    Write-Output "PORTABLE_PACKAGE_VERIFIED=$zip"
    Write-Output "SHA256=$sha"
} catch {
    if(Test-Path $zip){Remove-Item -LiteralPath $zip}
    throw
} finally {
    if(Test-Path $work){Remove-Item -LiteralPath $work -Recurse -Force}
}
