#requires -Version 7.0
# Run without an SSH target or network. Keep all fixtures in a private directory.
$ErrorActionPreference = 'Stop'
$installer = Join-Path $PSScriptRoot '../Install-Alpha.ps1'
$directory = [IO.Directory]::CreateTempSubdirectory('alpha-').FullName
$actions = [Collections.Generic.List[string]]::new()

function ssh {
    $global:LASTEXITCODE = 0
    $actions.Add("ssh $args")
    switch -Wildcard ($args[-1]) {
        '*opkg print-architecture*' { $probe }
        'mktemp*' { $temporary }
        '*sha256sum -c*' { 'Installed' }
        default { throw 'Unexpected SSH command' }
    }
}
function scp {
    $global:LASTEXITCODE = $copyResult
    $actions.Add("scp $args")
}
function Invoke-RejectionTest([scriptblock] $Test, [int] $Calls) {
    $actions.Clear()
    $rejected = $false
    try { & $Test | Out-Null } catch { $rejected = $true }
    if (!$rejected -or $actions.Count -ne $Calls) { throw "Expected rejection after $Calls calls" }
}
try {
    $copyResult = 0
    $temporary = '/tmp/alpha.1234abcd'
    foreach ($format in 'apk', 'ipk') {
        $folder = [IO.Directory]::CreateDirectory((Join-Path $directory $format)).FullName
        $arch = if ($format -eq 'apk') { 'aarch64_cortex-a53' } else { 'mipsel_24kc' }
        $probe = if ($format -eq 'apk') { "apk $arch" } else { 'arch all 100', 'arch noarch 1', "arch $arch 10", 'arch generic 5' }
        $file = "alpha-openwrt-0.1.0-r1.$arch.$format.tar.gz"
        $path = Join-Path $folder $file
        Set-Content -LiteralPath $path -Value test
        $digest = (Get-FileHash -LiteralPath $path).Hash.ToLowerInvariant()
        Set-Content -LiteralPath "$path.sha256" -Value "$digest  $file"
        $actions.Clear()
        $local = & $installer -PackageRoot $directory -Architecture $arch -Format $format
        if ($actions.Count -ne 0 -or $local.Path -ne $path) { throw 'Offline selection failed' }
        $params = @{ Router = 'router.lan'; Port = 2222; PackageRoot = $directory }
        $selected = & $installer @params
        if ($actions.Count -ne 1 -or $selected.SHA256 -ne $digest -or $selected.Path -ne $path) {
            throw 'Read-only remote selection failed'
        }
        $actions.Clear()
        & $installer @params -Install | Out-Null
        if ($actions.Count -ne 4 -or $actions[2] -notlike "*-P 2222*root@router.lan:$temporary/*" -or
            $actions[3] -notlike "*$digest*sh ./install.sh*") { throw 'Deployment sequence failed' }
        $copyResult = 1
        Invoke-RejectionTest { & $installer @params -Install } 3
        $copyResult = 0
        $temporary = '/tmp/alpha.1234abcd; exit'
        Invoke-RejectionTest { & $installer @params -Install } 2
        $temporary = '/tmp/alpha.1234abcd'
        Add-Content -LiteralPath $path -Value damaged
        Invoke-RejectionTest { & $installer @params -Install } 1
    }
    $probe = 'apk arm_fa526'
    Invoke-RejectionTest { & $installer @params -Install } 1
    $probe = 'apk ../bad'
    Invoke-RejectionTest { & $installer @params -Install } 1
    Write-Output 'PowerShell installer checks passed'
}
finally {
    [IO.Directory]::Delete($directory, $true)
}
