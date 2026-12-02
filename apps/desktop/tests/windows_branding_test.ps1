param([Parameter(Mandatory=$true)][string]$OutputDirectory)
$ErrorActionPreference='Stop'
$names=@('cross.exe','cross_service.exe','cross_session_helper.exe','cross_privacy_cursor_helper.exe','cross_privacy_window.dll','wgc_plugin.dll')
foreach($name in $names){
    $file=Get-Item -LiteralPath (Join-Path $OutputDirectory $name)
    $info=$file.VersionInfo
    if($info.ProductName -ne 'cross'){throw "Unexpected product name: $name"}
    if($info.CompanyName -ne 'cross'){throw "Unexpected publisher metadata: $name"}
    if($info.OriginalFilename -cne $name){throw "Unexpected original filename: $name"}
    if($info.InternalName -cne $name){throw "Unexpected internal name: $name"}
    if($info.FileDescription -cnotmatch '^cross(?: |$)'){throw "Unexpected description: $name"}
    if($info.LegalCopyright -notlike '*CrossDesk contributors*'){throw "Upstream copyright missing: $name"}
}
Write-Output 'WINDOWS_BRANDING_TEST_PASSED'
