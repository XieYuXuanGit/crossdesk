try {
    & (Join-Path $PSScriptRoot 'install-agent.ps1')
    if ($LASTEXITCODE -and $LASTEXITCODE -ne 0) { throw 'Installation did not complete.' }
    [void](Read-Host 'Press Enter to close the installer')
} catch {
    Write-Host $_.Exception.Message -ForegroundColor Red
    [void](Read-Host 'Installation failed. Press Enter to close')
    exit 1
}
