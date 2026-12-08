. (Join-Path $PSScriptRoot 'agent-install-common.ps1')
if (-not ([Security.Principal.WindowsPrincipal]::new([Security.Principal.WindowsIdentity]::GetCurrent())).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    $argsForElevation = '-NoProfile -ExecutionPolicy Bypass -File "' + $PSCommandPath + '"'
    $elevated = Start-Process powershell.exe -Verb RunAs -ArgumentList $argsForElevation -Wait -PassThru
    exit $elevated.ExitCode
}
Require-Administrator
$root = [IO.Path]::GetFullPath($PSScriptRoot).TrimEnd('\')
if ($root.Length -le 3) { throw 'Invalid installation root.' }
Assert-TrustedParents $root
Assert-NoReparse $root
if (-not (Get-InstallMarker $root)) { throw 'Installed agent marker is missing.' }
Assert-ServiceLocation $root
& (Join-Path $root 'cross_service.exe') --uninstall
if ($LASTEXITCODE -ne 0) { throw 'Service removal failed. Files and identity have been retained.' }
# The TPM keys belong to SYSTEM, not the installing Administrator. Run only
# the fixed installed cleanup command in a temporary SYSTEM task, then remove
# the task. No credentials, downloaded paths or arbitrary commands are used.
$task = 'cross-agent-cleanup-' + [Guid]::NewGuid().ToString('N')
$action = New-ScheduledTaskAction -Execute (Join-Path $root 'cross_service.exe') -Argument '--managed-purge-local' -WorkingDirectory $root
$principal = New-ScheduledTaskPrincipal -UserId 'SYSTEM' -LogonType ServiceAccount -RunLevel Highest
$settings = New-ScheduledTaskSettingsSet -ExecutionTimeLimit ([TimeSpan]::FromMinutes(2))
try {
    Register-ScheduledTask -TaskName $task -Action $action -Principal $principal -Settings $settings | Out-Null
    $started = Get-Date
    Start-ScheduledTask -TaskName $task
    $done = $false
    for ($attempt=0; $attempt -lt 100; $attempt++) {
        Start-Sleep -Seconds 1
        $info = Get-ScheduledTaskInfo -TaskName $task
        $state = (Get-ScheduledTask -TaskName $task).State
        if ($info.LastRunTime -ge $started.AddSeconds(-2) -and $state -ne 'Running' -and $state -ne 'Queued') { $done = $true; break }
    }
    if (-not $done -or $info.LastTaskResult -ne 0) { throw 'TPM identity cleanup failed. The stopped installation is retained; retry uninstall before deleting files.' }
} finally {
    Stop-ScheduledTask -TaskName $task -ErrorAction SilentlyContinue
    Unregister-ScheduledTask -TaskName $task -Confirm:$false -ErrorAction SilentlyContinue
}
Get-CimInstance Win32_Process -Filter "Name='cross.exe'" | Where-Object { $_.ExecutablePath -eq (Join-Path $root 'cross.exe') } | ForEach-Object { Stop-Process -Id $_.ProcessId -Force }
# Refuse any introduced links rather than traversing outside this installation.
Assert-TreeNoReparse $root
Remove-Item -LiteralPath $root -Recurse -Force
if (Test-Path -LiteralPath $script:AgentRuntime) {
    Assert-TreeNoReparse $script:AgentRuntime
    Remove-Item -LiteralPath $script:AgentRuntime -Recurse -Force
}
Remove-Item -LiteralPath $script:AgentRegistry -Recurse -Force -ErrorAction SilentlyContinue
Remove-Item -LiteralPath 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\crossManagedAgent' -Recurse -Force -ErrorAction SilentlyContinue
Write-Host 'Managed agent removed. Reinstallation requires a platform administrator to reissue its binding.'
