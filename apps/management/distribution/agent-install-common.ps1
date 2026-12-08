Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
$script:AgentService = 'crossAgentService'
$script:AgentRuntime = Join-Path ([Environment]::GetFolderPath('CommonApplicationData')) 'crossAgentRuntime'
$script:AgentRegistry = 'HKLM:\SOFTWARE\cross\ManagedAgent'

function Require-Administrator {
    $identity = [Security.Principal.WindowsIdentity]::GetCurrent()
    if (-not ([Security.Principal.WindowsPrincipal]::new($identity)).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
        throw 'Administrator elevation is required. Run the installation launcher.'
    }
}
function Get-TrustedOwners {
    $owners = @('S-1-5-18', 'S-1-5-32-544')
    try { $owners += ([Security.Principal.NTAccount]::new('NT SERVICE\TrustedInstaller')).Translate([Security.Principal.SecurityIdentifier]).Value } catch {}
    return $owners
}
function Assert-NoReparse([string]$Path) {
    $item = Get-Item -LiteralPath $Path -Force
    if (($item.Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0) { throw 'Reparse paths are not allowed for the service installation.' }
}
function Assert-TreeNoReparse([string]$Path) {
    Assert-NoReparse $Path
    foreach ($item in Get-ChildItem -LiteralPath $Path -Force) {
        Assert-NoReparse $item.FullName
        if ($item.PSIsContainer) { Assert-TreeNoReparse $item.FullName }
    }
}
function Assert-PayloadPath([string]$Root, [string]$Relative) {
    $current = $Root
    Assert-NoReparse $current
    foreach ($part in $Relative.Split('/')) {
        if (-not $part -or $part -eq '.' -or $part -eq '..' -or $part.EndsWith('.') -or $part -match '^(CON|PRN|AUX|NUL|COM[1-9]|LPT[1-9])(\.|$)') { throw 'Invalid package path component.' }
        $current = Join-Path $current $part
        if (Test-Path -LiteralPath $current) { Assert-NoReparse $current }
    }
}
function Assert-TrustedParents([string]$Path) {
    $trusted = Get-TrustedOwners
    $parent = [IO.DirectoryInfo]::new([IO.Path]::GetDirectoryName($Path))
    while ($null -ne $parent) {
        if (-not $parent.Exists) { throw 'Choose an existing parent directory.' }
        Assert-NoReparse $parent.FullName
        $acl = Get-Acl -LiteralPath $parent.FullName
        if ($trusted -notcontains $acl.GetOwner([Security.Principal.SecurityIdentifier]).Value) { throw 'An installation ancestor is owned by an untrusted user.' }
        foreach ($rule in $acl.GetAccessRules($true, $true, [Security.Principal.SecurityIdentifier])) {
            if ($rule.AccessControlType -ne 'Allow' -or ($rule.PropagationFlags -band [Security.AccessControl.PropagationFlags]::InheritOnly)) { continue }
            # Creating other children is harmless; replacing this protected
            # directory or rewriting an ancestor's ACL is not.
            $unsafe = [Security.AccessControl.FileSystemRights]::DeleteSubdirectoriesAndFiles -bor [Security.AccessControl.FileSystemRights]::ChangePermissions -bor [Security.AccessControl.FileSystemRights]::TakeOwnership
            if (($trusted -notcontains $rule.IdentityReference.Value) -and ($rule.FileSystemRights -band $unsafe)) { throw 'An installation ancestor permits untrusted replacement.' }
        }
        $parent = $parent.Parent
    }
}
function New-ProtectedDirectory([string]$Path, [bool]$PublicRead) {
    $acl = [Security.AccessControl.DirectorySecurity]::new()
    $acl.SetOwner([Security.Principal.SecurityIdentifier]::new('S-1-5-32-544'))
    $acl.SetAccessRuleProtection($true, $false)
    foreach ($sid in @('S-1-5-18','S-1-5-32-544')) {
        $acl.AddAccessRule([Security.AccessControl.FileSystemAccessRule]::new([Security.Principal.SecurityIdentifier]::new($sid), 'FullControl', 'ContainerInherit,ObjectInherit', 'None', 'Allow'))
    }
    if ($PublicRead) { $acl.AddAccessRule([Security.AccessControl.FileSystemAccessRule]::new([Security.Principal.SecurityIdentifier]::new('S-1-5-32-545'), 'ReadAndExecute', 'ContainerInherit,ObjectInherit', 'None', 'Allow')) }
    if (Test-Path -LiteralPath $Path) {
        Assert-NoReparse $Path
        $existing = Get-Acl -LiteralPath $Path
        if ((Get-TrustedOwners) -notcontains $existing.GetOwner([Security.Principal.SecurityIdentifier]).Value) { throw 'Existing directory has an untrusted owner.' }
        Set-Acl -LiteralPath $Path -AclObject $acl
    } else {
        # This overload applies security when creating the directory, rather
        # than leaving a writable interval between creation and Set-Acl.
        [void][IO.Directory]::CreateDirectory($Path, $acl)
    }
}
function Get-InstallMarker([string]$Root) {
    $path = Join-Path $Root '.cross-agent-install.json'
    if (-not (Test-Path -LiteralPath $path)) { return $null }
    Assert-NoReparse $path
    $marker = Get-Content -LiteralPath $path -Raw | ConvertFrom-Json
    if ($marker.kind -ne 'cross-managed-agent-install' -or $marker.version -ne 1 -or $marker.root -ne $Root) { throw 'Installation marker does not match this directory.' }
    return $marker
}
function Assert-ServiceLocation([string]$Root) {
    $service = Get-CimInstance Win32_Service -Filter "Name='$script:AgentService'"
    if ($null -ne $service) {
        $expected = '"' + (Join-Path $Root 'cross_service.exe') + '" --service'
        if ($service.PathName -ne $expected) { throw 'The managed service belongs to another directory. Uninstall it there first.' }
    }
}
function Write-Json([string]$Path, $Value) {
    [IO.File]::WriteAllText($Path, ($Value | ConvertTo-Json -Depth 30), [Text.UTF8Encoding]::new($false))
}
