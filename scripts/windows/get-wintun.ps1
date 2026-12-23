<#
Downloads the official build of Wintun and puts `wintun.dll` and its licence,
`wintun-LICENSE.txt`, into $Destination. Checks the SHA-256 of the archive and
the signature of the library.

  scripts\windows\get-wintun.ps1 target\debug
#>
param([Parameter(Mandatory)] [string] $Destination)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$Url = 'https://www.wintun.net/builds/wintun-0.14.1.zip'
$Sha256 = '07c256185d6ee3652e09fa55c0b673e2624b565e02c4b9091c79ca7d2f24ef51'

$work = Join-Path ([IO.Path]::GetTempPath()) "wintun-$PID"
$null = New-Item -ItemType Directory $work
try {
    $zip = Join-Path $work 'wintun.zip'
    Invoke-WebRequest $Url -OutFile $zip -MaximumRetryCount 3 -RetryIntervalSec 5
    $got = (Get-FileHash $zip -Algorithm SHA256).Hash
    if ($got -ne $Sha256) { throw "$Url has the SHA-256 $got" }
    Expand-Archive $zip $work
    $dll = Join-Path $work 'wintun\bin\amd64\wintun.dll'
    $signature = Get-AuthenticodeSignature $dll
    if ($signature.Status -ne 'Valid' -or $signature.SignerCertificate.Subject -notmatch 'O="?WireGuard LLC') {
        throw "bad signature: $($signature.Status), $($signature.SignerCertificate.Subject)"
    }
    $null = New-Item -ItemType Directory -Force $Destination
    Copy-Item $dll $Destination
    # Wintun may be passed on together with a program that uses it as its
    # licence describes; the licence goes with it.
    Copy-Item (Join-Path $work 'wintun\LICENSE.txt') (Join-Path $Destination 'wintun-LICENSE.txt')
} finally {
    Remove-Item -Recurse -Force $work
}
