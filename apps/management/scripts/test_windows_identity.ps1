# Run only on a disposable Windows test host, from an elevated PowerShell.
# This tests protected state I/O; it creates no TPM keys and refuses an existing identity.
param([Parameter(Mandatory=$true)][string]$TestBinary)
$ErrorActionPreference='Stop'
$source=(Resolve-Path $TestBinary).Path
$work=Join-Path ([IO.Path]::GetTempPath()) ('cross-system-test-'+[Guid]::NewGuid().ToString('N'))
New-Item -ItemType Directory $work | Out-Null
& icacls.exe $work /inheritance:r /grant:r '*S-1-5-18:(OI)(CI)F' '*S-1-5-32-544:(OI)(CI)F' | Out-Null
if($LASTEXITCODE -ne 0){throw 'Cannot protect SYSTEM test directory'}
Copy-Item $source (Join-Path $work 'identitystore.test.exe')
$worker=@'
$ErrorActionPreference='Stop'
$env:CROSS_SYSTEM_STORE_TEST='1'
try {
 $p=Start-Process (Join-Path $PSScriptRoot 'identitystore.test.exe') -ArgumentList '-test.v','-test.run','^TestSystemIdentityStorage$' -Wait -PassThru -RedirectStandardOutput (Join-Path $PSScriptRoot 'stdout.txt') -RedirectStandardError (Join-Path $PSScriptRoot 'stderr.txt')
 [IO.File]::WriteAllText((Join-Path $PSScriptRoot 'exit.txt'),[string]$p.ExitCode)
} catch {
 [IO.File]::WriteAllText((Join-Path $PSScriptRoot 'stderr.txt'),[string]$_)
 [IO.File]::WriteAllText((Join-Path $PSScriptRoot 'exit.txt'),'1')
}
'@
[IO.File]::WriteAllText((Join-Path $work 'worker.ps1'),$worker,[Text.UTF8Encoding]::new($false))
$name='cross-identity-test-'+[Guid]::NewGuid().ToString('N')
try {
 $action=New-ScheduledTaskAction -Execute 'powershell.exe' -Argument ('-NoProfile -ExecutionPolicy Bypass -File "'+(Join-Path $work 'worker.ps1')+'"')
 $principal=New-ScheduledTaskPrincipal -UserId 'SYSTEM' -LogonType ServiceAccount -RunLevel Highest
 Register-ScheduledTask -TaskName $name -Action $action -Principal $principal | Out-Null
 Start-ScheduledTask -TaskName $name
 for($i=0;$i -lt 60;$i++){if(Test-Path (Join-Path $work 'exit.txt')){break};Start-Sleep -Seconds 1}
 if(!(Test-Path (Join-Path $work 'exit.txt'))){throw 'SYSTEM test timeout'}
 Get-Content (Join-Path $work 'stdout.txt')
 Get-Content (Join-Path $work 'stderr.txt')
 if([int](Get-Content (Join-Path $work 'exit.txt') -Raw) -ne 0){throw 'SYSTEM identity test failed'}
} finally {
 Stop-ScheduledTask -TaskName $name -ErrorAction SilentlyContinue
 Unregister-ScheduledTask -TaskName $name -Confirm:$false -ErrorAction SilentlyContinue
 Remove-Item $work -Recurse -Force -ErrorAction SilentlyContinue
}
