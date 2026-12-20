#requires -Version 7.0
<#
.SYNOPSIS
Select a matching Protocol Alpha bundle. Only -Install changes the router.
.EXAMPLE
./Install-Alpha.ps1 -Router 192.168.1.1
.EXAMPLE
./Install-Alpha.ps1 -Router router.lan -Port 22 -Install
.EXAMPLE
./Install-Alpha.ps1 -Architecture mipsel_24kc -Format ipk
#>
[CmdletBinding(DefaultParameterSetName = 'Remote')]
param(
    [Parameter(Mandatory, ParameterSetName = 'Remote')]
    [ValidatePattern('^[a-zA-Z0-9:][a-zA-Z0-9.:-]*$')]
    [string] $Router,
    [Parameter(ParameterSetName = 'Remote')]
    [ValidateRange(1, 65535)]
    [int] $Port = 22,
    [Parameter(ParameterSetName = 'Remote')]
    [switch] $Install,
    [Parameter(Mandatory, ParameterSetName = 'Offline')]
    [string] $Architecture,
    [Parameter(Mandatory, ParameterSetName = 'Offline')]
    [ValidateSet('apk', 'ipk')]
    [string] $Format,
    [string] $PackageRoot
)

$ErrorActionPreference = 'Stop'
if (!$PackageRoot) {
    $PackageRoot = $PSScriptRoot
    if (!(Test-Path -LiteralPath "$PackageRoot/apk") -and !(Test-Path -LiteralPath "$PackageRoot/ipk")) {
        $PackageRoot = Join-Path $PSScriptRoot '../target/openwrt'
    }
}

if ($PSCmdlet.ParameterSetName -eq 'Remote') {
    $destination = "root@$Router"
    $detect = @'
set -e
test -f /etc/openwrt_release
if command -v apk >/dev/null; then
    printf 'apk '
    if [ -s /etc/apk/arch ]; then awk 'NF { print $1; exit }' /etc/apk/arch; else apk --print-arch; fi
elif command -v opkg >/dev/null; then
    opkg print-architecture
else
    exit 1
fi
'@
    $lines = @(ssh -T -p $Port $destination ($detect.Replace("`r", '')))
    if ($LASTEXITCODE -ne 0) { throw 'Could not query the OpenWrt package manager via SSH.' }
    if ($lines.Count -eq 1 -and $lines[0] -cmatch '^apk (\S+)$') {
        $Architecture = $Matches[1]
        $Format = 'apk'
    } else {
        $Format = 'ipk'
        $priority = 0
        foreach ($line in $lines) {
            if ($line -cmatch '^arch\s+(\S+)\s+(\d+)$' -and $Matches[1] -notin 'all', 'noarch' -and [int]$Matches[2] -gt $priority) {
                $Architecture = $Matches[1]
                $priority = [int]$Matches[2]
            }
        }
    }
}

if ($Architecture -cnotmatch '^[a-z0-9][a-z0-9_-]*$') { throw 'Unknown OpenWrt package architecture.' }
$Format = $Format.ToLowerInvariant()
$folder = Join-Path $PackageRoot $Format
$packages = @(Get-ChildItem -LiteralPath $folder -File -Filter "alpha-openwrt-*.$Architecture.$Format.tar.gz")
if ($packages.Count -ne 1) { throw "Expected exactly one $Format bundle for $Architecture in $folder." }
$bundle = $packages[0]
$digest = (Get-FileHash -LiteralPath $bundle.FullName -Algorithm SHA256).Hash.ToLowerInvariant()
$sum = (Get-Content -LiteralPath "$($bundle.FullName).sha256" -Raw).Trim()
if ($sum -cne "$digest  $($bundle.Name)") { throw "SHA-256 mismatch for $($bundle.Name)." }
[pscustomobject]@{ Architecture = $Architecture; Format = $Format; Path = $bundle.FullName; SHA256 = $digest }
if (!$Install) { return }

$remote = ssh -T -p $Port $destination 'mktemp -d /tmp/alpha.XXXXXXXX'
if ($LASTEXITCODE -ne 0 -or $remote -isnot [string] -or $remote -cnotmatch '^/tmp/alpha\.[a-zA-Z0-9]{8}$') {
    throw 'Could not create a private directory in /tmp on the router.'
}
$target = if ($Router.Contains(':')) { "root@[$Router]" } else { $destination }
scp -O -P $Port $bundle.FullName ("{0}:{1}/bundle.tar.gz" -f $target, $remote)
if ($LASTEXITCODE -ne 0) { throw 'File transfer failed. No packages were installed.' }
$command = "set -e; cd $remote; echo '$digest  bundle.tar.gz' | sha256sum -c -; tar -xzf bundle.tar.gz; sh ./install.sh"
ssh -T -p $Port $destination $command
if ($LASTEXITCODE -ne 0) { throw 'Package installation failed. Check the router output.' }
