param([Parameter(Mandatory=$true)][ValidateSet('Install','Uninstall')][string]$Action)
$ErrorActionPreference='Stop'
Set-StrictMode -Version Latest
try {
    $exe=Join-Path $PSScriptRoot 'cross.exe'
    foreach($name in @('cross.exe','cross_service.exe','cross_session_helper.exe')){
        if(!(Test-Path -LiteralPath (Join-Path $PSScriptRoot $name) -PathType Leaf)){
            throw "Missing $name. Extract the complete ZIP before running this script."
        }
    }
    $identity=[Security.Principal.WindowsIdentity]::GetCurrent()
    $principal=[Security.Principal.WindowsPrincipal]::new($identity)
    if(!$principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)){
        # Use the standard Windows consent prompt; never change UAC settings.
        $start=[Diagnostics.ProcessStartInfo]::new()
        $start.FileName=Join-Path $PSHOME 'powershell.exe'
        $start.Arguments='-NoLogo -NoProfile -ExecutionPolicy Bypass -File "'+$PSCommandPath+'" -Action '+$Action
        $start.WorkingDirectory=$PSScriptRoot
        $start.UseShellExecute=$true
        $start.Verb='runas'
        $child=[Diagnostics.Process]::Start($start)
        try {$child.WaitForExit(); $result=$child.ExitCode} finally {$child.Dispose()}
        exit $result
    }
    $service=Get-CimInstance Win32_Service -Filter "Name='crossService'"
    if($Action -eq 'Uninstall'){
        if(!$service){Write-Output 'The cross service is already absent.'; exit 0}
        $expected='"'+(Join-Path $PSScriptRoot 'cross_service.exe')+'" --service'
        if($service.PathName -ine $expected){
            throw 'The service belongs to another folder. Uninstall it from that folder first.'
        }
    }
    $start=[Diagnostics.ProcessStartInfo]::new()
    $start.FileName=$exe
    $start.WorkingDirectory=$PSScriptRoot
    $start.UseShellExecute=$false
    $start.Arguments=if($Action -eq 'Install'){'--service-repair'}else{'--service-uninstall'}
    $child=[Diagnostics.Process]::Start($start)
    try {$child.WaitForExit(); $result=$child.ExitCode} finally {$child.Dispose()}
    if($result -ne 0){throw "Service operation failed (exit $result)."}
    if($Action -eq 'Install'){
        if((Get-Service -Name crossService).Status -ne 'Running'){throw 'The service did not start.'}
        Write-Output 'cross service is running. Reconnect the remote session before testing UAC.'
    }else{
        Write-Output 'cross service removed.'
    }
    exit 0
} catch {
    Write-Host $_.Exception.Message -ForegroundColor Red
    exit 1
}
