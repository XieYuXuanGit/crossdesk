param([string]$InstallDirectory = '', [switch]$NoLaunch)
. (Join-Path $PSScriptRoot 'agent-install-common.ps1')
Require-Administrator
if (-not [Environment]::Is64BitOperatingSystem) { throw 'Windows x64 is required.' }
$manifest = Get-Content -LiteralPath (Join-Path $PSScriptRoot 'manifest.json') -Raw | ConvertFrom-Json
if ($manifest.kind -ne 'native-role-preview' -or $manifest.role -ne 'agent' -or $manifest.remote_clients_ready -ne $false) { throw 'A managed agent development package is required.' }
$bindingFile = Join-Path $PSScriptRoot 'enrollment.json'
if (Test-Path -LiteralPath $bindingFile) {
$binding = Get-Content -LiteralPath $bindingFile -Raw | ConvertFrom-Json
if ($binding.version -ne 1 -or $binding.device_id -notmatch '^[A-Za-z0-9_-]{1,128}$' -or $binding.generation -lt 1 -or
    $binding.request.operation -ne 'enroll' -or $binding.request.token -notmatch '^[A-Za-z0-9_-]{43}$' -or $binding.request.config.version -ne 1) { throw 'Invalid enrollment package.' }
$origin = [Uri]$binding.request.config.platform_origin
if (-not $origin.IsAbsoluteUri -or $origin.Scheme -ne 'https' -or $origin.UserInfo -or $origin.Query -or $origin.Fragment -or $origin.AbsolutePath -ne '/') { throw 'A trusted HTTPS platform is required.' }
} else {
    if (-not $InstallDirectory) { throw 'First installation requires a device-specific download. For an existing installation update, specify -InstallDirectory.' }
    $existingRoot = [IO.Path]::GetFullPath($InstallDirectory).TrimEnd('\')
    $existing = Get-InstallMarker $existingRoot
    if (-not $existing) { throw 'First installation requires its device-specific enrollment file.' }
    $binding = @{device_id=$existing.device_id;generation=$existing.generation}
    $origin = $null
}
$payload = @($manifest.files)
if ($payload.Count -lt 8 -or $payload.Count -gt 512) { throw 'Invalid package manifest.' }
$seen = @{}
foreach ($file in $payload) {
    if ($file.path -notmatch '^[A-Za-z0-9][A-Za-z0-9._/-]{0,240}$' -or $file.path.Split('/') -contains '..' -or $file.sha256 -notmatch '^[a-f0-9]{64}$' -or $seen.ContainsKey($file.path)) { throw 'Unsafe or duplicate package path.' }
    $seen[$file.path] = $true
    $source = Join-Path $PSScriptRoot $file.path
    Assert-PayloadPath $PSScriptRoot $file.path
    Assert-NoReparse $source
    if ((Get-FileHash -LiteralPath $source -Algorithm SHA256).Hash.ToLowerInvariant() -ne $file.sha256) { throw ('Package hash mismatch: ' + $file.path) }
}
foreach ($required in @('cross.exe','cross_service.exe','cross-agent-identity.exe','cross_session_helper.exe','uninstall-agent.ps1','agent-install-common.ps1')) {
    if (-not $seen.ContainsKey($required)) { throw ('Required file missing: ' + $required) }
}
Write-Host 'cross managed agent DEVELOPMENT BUILD - real TPM/UAC acceptance is still required.'
if ($origin) { Write-Host ('Platform: ' + $origin.GetLeftPart([UriPartial]::Authority)) }
else { Write-Host 'Updating program files; existing TPM identity and platform configuration are retained.' }
Write-Host ('Device: ' + $binding.device_id + ', generation: ' + $binding.generation)
Write-Host 'Installation enables an unattended remote-control service and secure-desktop helpers. Only platform-authorized controllers can connect. No TPM fallback is provided.'
if (-not $InstallDirectory) {
    $drive = Get-CimInstance Win32_LogicalDisk -Filter 'DriveType=3' | Where-Object { $_.DeviceID -ne $env:SystemDrive -and $_.FreeSpace -gt 2GB } | Sort-Object DeviceID | Select-Object -First 1
    $default = if ($drive) { Join-Path ($drive.DeviceID + '\') 'cross-agent' } else { Join-Path $env:ProgramFiles 'cross-agent' }
    $entered = Read-Host ('Install directory [Enter = ' + $default + ']')
    $InstallDirectory = if ($entered) { $entered } else { $default }
}
$root = [IO.Path]::GetFullPath($InstallDirectory).TrimEnd('\')
if ($root.Length -le 3 -or $root.StartsWith('\\') -or $root -eq $PSScriptRoot) { throw 'Choose a dedicated local installation directory.' }
Assert-TrustedParents $root
$previous = if (Test-Path -LiteralPath $root) { Get-InstallMarker $root } else { $null }
if ((Test-Path -LiteralPath $root) -and -not $previous -and @(Get-ChildItem -LiteralPath $root -Force).Count) { throw 'Existing non-installation directory is not empty.' }
if ($previous -and ($previous.device_id -ne $binding.device_id -or $previous.generation -ne $binding.generation)) { throw 'This is a different binding. Uninstall the old agent before installing a reissued link.' }
Assert-ServiceLocation $root
if (Get-Service $script:AgentService -ErrorAction SilentlyContinue) {
    Stop-Service $script:AgentService -ErrorAction Stop
    (Get-Service $script:AgentService).WaitForStatus('Stopped',[TimeSpan]::FromSeconds(30))
}
# Close only this installation's status window before replacing its executable.
Get-CimInstance Win32_Process -Filter "Name='cross.exe'" | Where-Object { $_.ExecutablePath -eq (Join-Path $root 'cross.exe') } | ForEach-Object { Stop-Process -Id $_.ProcessId -Force }
New-ProtectedDirectory $root $true
foreach ($file in $payload) {
    $destination = Join-Path $root $file.path
    Assert-PayloadPath $root $file.path
    $parent = [IO.Path]::GetDirectoryName($destination)
    [void][IO.Directory]::CreateDirectory($parent)
    New-ProtectedDirectory $parent $true
    $temporary = Join-Path $parent ('.cross-new-' + [Guid]::NewGuid().ToString('N'))
    Copy-Item -LiteralPath (Join-Path $PSScriptRoot $file.path) -Destination $temporary
    if ((Get-FileHash -LiteralPath $temporary -Algorithm SHA256).Hash.ToLowerInvariant() -ne $file.sha256) { throw 'Installed copy failed hash verification; service remains stopped.' }
    # New files inherit the protected directory ACL, including on updates.
    # Replacing content in place would preserve a previous unsafe file ACL.
    if (Test-Path -LiteralPath $destination) { Remove-Item -LiteralPath $destination -Force }
    Move-Item -LiteralPath $temporary -Destination $destination
}
$probe = Start-Process -FilePath (Join-Path $root 'cross.exe') -ArgumentList '--managed-build-role' -Wait -PassThru
if ($probe.ExitCode -ne 12) { throw 'The package is not a fixed agent-role build.' }
Assert-TrustedParents $script:AgentRuntime
New-ProtectedDirectory $script:AgentRuntime $false
if ($origin) { Write-Json (Join-Path $script:AgentRuntime 'enrollment.json') $binding.request }
Write-Json (Join-Path $root '.cross-agent-install.json') @{version=1;kind='cross-managed-agent-install';root=$root;device_id=$binding.device_id;generation=$binding.generation;source_revision=$manifest.source_revision}
New-Item -Path $script:AgentRegistry -Force | Out-Null
New-ItemProperty -Path $script:AgentRegistry -Name Enabled -Value 1 -PropertyType DWord -Force | Out-Null
& (Join-Path $root 'cross_service.exe') --install
if ($LASTEXITCODE -ne 0) { throw 'Service registration failed.' }
& (Join-Path $root 'cross_service.exe') --start
if ($LASTEXITCODE -ne 0) { throw 'Service startup failed.' }
$uninstall = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\crossManagedAgent'
New-Item -Path $uninstall -Force | Out-Null
New-ItemProperty -Path $uninstall -Name DisplayName -Value 'cross Managed Agent (Development)' -Force | Out-Null
New-ItemProperty -Path $uninstall -Name InstallLocation -Value $root -Force | Out-Null
New-ItemProperty -Path $uninstall -Name UninstallString -Value ('powershell.exe -NoProfile -ExecutionPolicy Bypass -File "' + (Join-Path $root 'uninstall-agent.ps1') + '"') -Force | Out-Null
Write-Host 'Service installed. Installation is not activation: inspect the agent status for TPM/platform results.'
if (-not $NoLaunch) { Start-Process -FilePath (Join-Path $root 'cross.exe') }
