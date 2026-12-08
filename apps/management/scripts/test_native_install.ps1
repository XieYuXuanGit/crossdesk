# Run only on a disposable Windows CI/test machine, in Windows PowerShell 5.1
# as Administrator. This tests real binaries and SCM, never fakes TPM approval.
param([Parameter(Mandatory=$true)][string]$Distribution)
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
$runtime = Join-Path $env:ProgramData 'crossAgentRuntime'
$identity = Join-Path $env:ProgramData 'cross-managed'
if ((Get-Service crossAgentService -ErrorAction SilentlyContinue) -or (Test-Path $runtime) -or (Test-Path $identity)) { throw 'Use a fresh disposable machine: existing managed installation/state found.' }
$work = Join-Path $env:TEMP ('cross-install-test-' + [Guid]::NewGuid().ToString('N'))
$root = Join-Path $env:ProgramFiles ('cross managed test ' + [Guid]::NewGuid().ToString('N'))
$uninstall = Join-Path $root 'uninstall-agent.ps1'
$ordinaryService = Get-Service crossService -ErrorAction SilentlyContinue
New-Item -ItemType Directory $work | Out-Null
try {
    Expand-Archive -LiteralPath (Join-Path $Distribution 'controller.zip') -DestinationPath (Join-Path $work 'controller')
    $probe = Start-Process (Join-Path $work 'controller\cross.exe') -ArgumentList '--managed-build-role' -Wait -PassThru
    if ($probe.ExitCode -ne 11) { throw 'Controller role probe failed.' }
    $agent = Join-Path $work 'agent'
    Expand-Archive -LiteralPath (Join-Path $Distribution 'agent.zip') -DestinationPath $agent
    $binding = @{version=1;device_id='installer-test-only';generation=1;request=@{operation='enroll';token=('A'*43);config=@{version=1;platform_origin='https://127.0.0.1:9';platform_key=('A'*43);tls_ca_pem=''}}}
    [IO.File]::WriteAllText((Join-Path $agent 'enrollment.json'), ($binding | ConvertTo-Json -Depth 10), [Text.UTF8Encoding]::new($false))
    # Payload corruption must be rejected before creating/installing anything.
    $binary = Join-Path $agent 'cross.exe'
    $original = [IO.File]::ReadAllBytes($binary)
    [IO.File]::AppendAllText($binary, 'tampered')
    $rejected = $false
    try { & (Join-Path $agent 'install-agent.ps1') -InstallDirectory $root -NoLaunch } catch { $rejected = $_.Exception.Message -like '*hash mismatch*' }
    [IO.File]::WriteAllBytes($binary,$original)
    if (-not $rejected -or (Test-Path $root)) { throw 'Tampered payload was not rejected before installation.' }
    & (Join-Path $agent 'install-agent.ps1') -InstallDirectory $root -NoLaunch
    $svc = Get-CimInstance Win32_Service -Filter "Name='crossAgentService'"
    if ($svc.State -ne 'Running' -or $svc.StartMode -ne 'Auto' -or $svc.StartName -ne 'LocalSystem') { throw 'Managed SYSTEM service did not start with automatic startup.' }
    $marker = Get-Content (Join-Path $root '.cross-agent-install.json') -Raw | ConvertFrom-Json
    if ($marker.device_id -ne 'installer-test-only' -or $marker.generation -ne 1) { throw 'Wrong installed binding marker.' }
    $acl = Get-Acl $runtime
    $sids = @($acl.GetAccessRules($true,$true,[Security.Principal.SecurityIdentifier]) | ForEach-Object {$_.IdentityReference.Value})
    if (@($sids | Where-Object {$_ -notin @('S-1-5-18','S-1-5-32-544')}).Count -or -not $acl.AreAccessRulesProtected) { throw 'Enrollment runtime is not private.' }
    $before = (Get-FileHash (Join-Path $runtime 'enrollment.json')).Hash
    Remove-Item (Join-Path $agent 'enrollment.json')
    & (Join-Path $agent 'install-agent.ps1') -InstallDirectory $root -NoLaunch
    if ((Get-FileHash (Join-Path $runtime 'enrollment.json')).Hash -ne $before) { throw 'Program update changed enrollment state.' }
    & (Join-Path $root 'cross_service.exe') --managed-disable
    if ($LASTEXITCODE -ne 0 -or (Get-Service crossAgentService).Status -ne 'Stopped') { throw 'Stop control did not stop the service.' }
    if ((Get-ItemProperty 'HKLM:\SOFTWARE\cross\ManagedAgent').Enabled -ne 0) { throw 'Stop control did not persist disabled state.' }
    & $uninstall
    if ((Get-Service crossAgentService -ErrorAction SilentlyContinue) -or (Test-Path $root) -or (Test-Path $runtime) -or (Test-Path (Join-Path $identity 'identity.json'))) { throw 'Uninstall left active service/runtime/state.' }
    if (@(Get-ScheduledTask | Where-Object {$_.TaskName -like 'cross-agent-cleanup-*'}).Count) { throw 'Temporary SYSTEM cleanup task was retained.' }
    $after = Get-Service crossService -ErrorAction SilentlyContinue
    if (($null -eq $ordinaryService) -ne ($null -eq $after)) { throw 'Standalone service registration changed.' }
    Write-Host 'PASS: role probes, tamper rejection, protected install, SCM startup, binding-preserving update, stop and uninstall. TPM/remote acceptance remains pending.'
} finally {
    if (Test-Path $uninstall) { & $uninstall }
    if (Test-Path $work) { Remove-Item $work -Recurse -Force }
}
