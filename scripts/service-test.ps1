<#
End-to-end test of the desktop service on Windows with the real Wintun driver
(`alpha service`, `ROADMAP.md` T-24.2), the counterpart of `service-test.sh`.

Installs the service like a user would and drives it over its named pipe
(`docs/desktop-service.md`). Checks:
- a split tunnel to a server on this computer: the state becomes `up`, and
  packets go through both adapters;
- a full tunnel to an address where nobody answers: adapter, addresses,
  routes, DNS servers and the NRPT rule are the ones of the profile, and no
  route is stored for the next start of Windows;
- the tunnel comes back after the service is stopped and after its process
  is killed, without a second route to the server;
- after `down` everything is gone, and a restarted service stays down;
- the connection journal tells all of that and holds no key.

The computer has no network while the full tunnel is up, about a minute.
Requires an elevated PowerShell 7 and `wintun.dll` next to alpha.exe. It
refuses to run where the service is installed. Not part of `cargo test`; CI
runs it in `.github/workflows/e2e.yml`.

  cargo build --bin alpha
  scripts\windows\get-wintun.ps1 target\debug
  scripts\service-test.ps1
#>
param([string] $Alpha = 'target\debug\alpha.exe')

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
. $PSScriptRoot\windows\service-client.ps1

$ServiceName = 'ProtocolAlpha'
$Adapter = 'alpha-gui'
$ServerAdapter = 'alpha-srv'
# TEST-NET-3 (RFC 5737): nobody answers there.
$FarServer = '203.0.113.10'
$NrptRule = 'HKLM:\SYSTEM\CurrentControlSet\Services\Dnscache\Parameters\DnsPolicyConfig\' +
    '{6f1b8a52-8b0e-4f0c-9d57-2f6c1c7a40de}'
$InstallDir = Join-Path $env:ProgramFiles 'Protocol Alpha'
$StoreDir = Join-Path $env:ProgramData 'ProtocolAlpha'
$WorkDir = Join-Path ([IO.Path]::GetTempPath()) "alpha-service-$PID"

# Runs alpha.exe and returns what it prints.
function Invoke-Alpha([string[]] $Arguments, [string] $InputText) {
    $out = if ($InputText) { $InputText | & $script:Exe @Arguments } else { & $script:Exe @Arguments }
    if ($LASTEXITCODE -ne 0) { throw "alpha $Arguments exited with $LASTEXITCODE" }
    $out
}

function Get-TunnelRoute([string] $Prefix, [string] $Alias = $Adapter) {
    Get-NetRoute -DestinationPrefix $Prefix -InterfaceAlias $Alias -ErrorAction SilentlyContinue
}

function Get-FarRoute { @(Get-NetRoute -DestinationPrefix "$FarServer/32" -ErrorAction SilentlyContinue) }

function Test-Adapter([string] $Alias = $Adapter) {
    [bool](Get-NetAdapter -Name $Alias -IncludeHidden -ErrorAction SilentlyContinue)
}

# Match the server's UDP socket: dual-stack when available, IPv4 otherwise.
# Spread candidates below the dynamic range to avoid reserved port blocks.
function Get-TestServerPort {
    for ($port = 20000; $port -lt 36000; $port += 1000) {
        $probe = [Net.Sockets.Socket]::new('Dgram', 'Udp')
        try {
            $address = $probe.AddressFamily -eq 'InterNetworkV6' ? [Net.IPAddress]::IPv6Any : [Net.IPAddress]::Any
            $endpoint = [Net.IPEndPoint]::new($address, $port)
            $probe.ExclusiveAddressUse = $true
            $probe.Bind($endpoint)
            return $port
        } catch [Net.Sockets.SocketException] {
            if ($_.Exception.SocketErrorCode -notin 'AccessDenied', 'AddressAlreadyInUse') { throw }
            Write-Host "Skipping UDP $endpoint ($($_.Exception.SocketErrorCode))"
        } finally {
            $probe.Dispose()
        }
    }
    throw 'No UDP test server port available'
}

# Everything the full tunnel is to set, checked after each start of it.
function Assert-FullTunnel {
    Wait-Until 'the last route of the full tunnel is there' { Get-TunnelRoute '8000::/1' }
    foreach ($prefix in '0.0.0.0/1', '128.0.0.0/1', '::/1') {
        Assert ([bool](Get-TunnelRoute $prefix)) "$prefix leads into the tunnel"
    }
    $far = Get-FarRoute
    Assert ($far.Count -eq 1) 'there is one route to the server'
    Assert ($far[0].NextHop -eq $script:Gateway.NextHop -and
        $far[0].InterfaceIndex -eq $script:Gateway.InterfaceIndex) 'it goes through the own gateway'
    foreach ($address in @{ Ip = '10.77.0.2'; Length = 32 }, @{ Ip = 'fd77::2'; Length = 128 }) {
        $found = Get-NetIPAddress -InterfaceAlias $Adapter -IPAddress $address.Ip
        Assert ($found.PrefixLength -eq $address.Length) "$($address.Ip) has the prefix length $($address.Length)"
    }
    # The rule is written after the routes.
    Wait-Until 'the NRPT rule sends every name to the DNS servers of the profile' {
        $rule = Get-ItemProperty -Path $NrptRule -ErrorAction SilentlyContinue
        $rule -and $rule.PSObject.Properties['Version'] -and
            $rule.GenericDNSServers -eq '10.77.0.1;fd77::1' -and ($rule.Name -join ' ') -eq '.'
    }
    $rule = Get-DnsClientNrptRule | Where-Object { $_.Namespace -contains '.' }
    Assert ((@($rule.NameServers) -join ' ') -eq '10.77.0.1 fd77::1') 'Windows reads the rule'
    $dns = (Get-DnsClientServerAddress -InterfaceAlias $Adapter).ServerAddresses
    Assert (($dns | Sort-Object) -join ' ' -eq '10.77.0.1 fd77::1') 'the adapter has the DNS servers'
    foreach ($prefix in '0.0.0.0/1', '128.0.0.0/1', '::/1', '8000::/1', "$FarServer/32") {
        $stored = Get-NetRoute -PolicyStore PersistentStore -DestinationPrefix $prefix -ErrorAction SilentlyContinue
        Assert (-not $stored) "$prefix is not stored for the next start of Windows"
    }
}

function Assert-NoTunnel {
    Wait-Until 'the adapter is gone' { -not (Test-Adapter) }
    Assert (-not (Get-FarRoute)) 'the route to the server is gone'
    Assert (-not (Test-Path $NrptRule)) 'the NRPT rule is gone'
    foreach ($prefix in '0.0.0.0/1', '128.0.0.0/1', '::/1', '8000::/1') {
        Assert (-not (Get-NetRoute -DestinationPrefix $prefix -ErrorAction SilentlyContinue)) "$prefix is gone"
    }
}

if (Get-Service $ServiceName -ErrorAction SilentlyContinue) { throw "the service $ServiceName is installed: uninstall it first" }
if (Test-Path $StoreDir) { throw "$StoreDir exists: this computer has profiles of the service" }
if (Test-Path $InstallDir) { throw "$InstallDir exists: uninstall the app first" }
$wintun = Join-Path (Split-Path (Resolve-Path $Alpha)) 'wintun.dll'
if (-not (Test-Path $wintun)) { throw "$wintun not found" }

$Gateway = Get-NetRoute -DestinationPrefix '0.0.0.0/0' | Where-Object NextHop -ne '0.0.0.0' |
    Sort-Object { $_.RouteMetric + $_.InterfaceMetric } | Select-Object -First 1
$serverProcess = $null
$passed = $false
try {
    $null = New-Item -ItemType Directory $WorkDir, $InstallDir
    # The service runs only from a folder that needs administrator rights.
    Copy-Item (Resolve-Path $Alpha), $wintun $InstallDir
    $Exe = Join-Path $InstallDir 'alpha.exe'

    foreach ($side in 'srv', 'cli') { $null = Invoke-Alpha 'genkey', '--output', "$WorkDir\$side.key" }
    $serverKey = (Get-Content -Raw "$WorkDir\srv.key").Trim()
    $clientKey = (Get-Content -Raw "$WorkDir\cli.key").Trim()
    $serverPublic = Invoke-Alpha 'pubkey' $serverKey
    $clientPublic = Invoke-Alpha 'pubkey' $clientKey

    $ServerPort = Get-TestServerPort
    Write-Host "Local server port $ServerPort"
    Set-Content "$WorkDir\srv.toml" @"
[interface]
private_key_file = '$WorkDir\srv.key'
listen_port = $ServerPort
address = ["10.78.0.1/24"]

[[peer]]
public_key = "$clientPublic"
allowed_ips = ["10.77.0.2/32"]
"@
    $common = @"
[interface]
private_key = "$clientKey"
address = ["10.77.0.2/32", "fd77::2/128"]
"@
    $split = @"
$common

[[peer]]
public_key = "$serverPublic"
endpoint = "127.0.0.1:$ServerPort"
allowed_ips = ["10.79.0.0/24"]
"@
    $full = @"
$common
dns = ["10.77.0.1", "fd77::1"]

[[peer]]
public_key = "$serverPublic"
endpoint = "${FarServer}:51820"
allowed_ips = ["0.0.0.0/0", "::/0"]
"@

    Write-Host '--- the service'
    Invoke-Alpha 'service', 'install' | Out-Host
    Wait-Until 'the service answers' { try { (Get-State).state -eq 'down' } catch { $false } }

    Write-Host '--- a split tunnel to a server on this computer'
    $serverProcess = Start-Process $Exe -PassThru -NoNewWindow -RedirectStandardError "$WorkDir\srv.log" `
        -ArgumentList 'up', "$WorkDir\srv.toml", '--interface', $ServerAdapter
    Wait-Until 'the server is up' {
        if ($serverProcess.HasExited) { throw "Local server exited with $($serverProcess.ExitCode) on port $ServerPort" }
        (Test-Adapter $ServerAdapter) -and
            [bool](Get-NetUDPEndpoint -OwningProcess $serverProcess.Id -LocalPort $ServerPort -ErrorAction SilentlyContinue)
    }
    Start-Tunnel 'split' $split
    Wait-Until 'the route into the tunnel is there' { Get-TunnelRoute '10.79.0.0/24' }
    # Windows must not hold it back to look for a duplicate.
    $address = Get-NetIPAddress -InterfaceAlias $Adapter -IPAddress '10.77.0.2'
    Assert ($address.AddressState -eq 'Preferred') "the address works at once ($($address.AddressState))"
    $udp = [Net.Sockets.UdpClient]::new()
    Wait-Until 'the tunnel is up over UDP' {
        # Nobody has this address: the packets end in the server's adapter.
        $null = $udp.Send([byte[]]::new(1000), 1000, '10.79.0.9', 9)
        $state = Get-State
        $state.state -eq 'up' -and $state.transport -eq 'udp'
    }
    1..50 | ForEach-Object { $null = $udp.Send([byte[]]::new(1000), 1000, '10.79.0.9', 9) }
    $udp.Dispose()
    Wait-Until 'the tunnel carried the packets' { (Invoke-Service 'status').stats.tx_bytes -ge 50000 }
    Wait-Until 'they reached the adapter of the server' {
        (Get-NetAdapterStatistics -Name $ServerAdapter).ReceivedBytes -ge 50000
    }
    $null = Invoke-Service 'down'
    Wait-Until 'the adapter is gone' { -not (Test-Adapter) }

    Write-Host '--- a full tunnel'
    Start-Tunnel 'full' $full
    Assert-FullTunnel

    Write-Host '--- the service is stopped and started again'
    Stop-Service $ServiceName
    Assert-NoTunnel
    Start-Service $ServiceName
    Assert-FullTunnel

    Write-Host '--- the process of the service is killed'
    $process = (Get-CimInstance Win32_Service -Filter "Name='$ServiceName'").ProcessId
    Stop-Process -Id $process -Force
    Wait-Until 'the adapter went with the process' { -not (Test-Adapter) }
    Assert ((Get-FarRoute).Count -eq 1) 'the route to the server is left behind'
    # Windows starts the service again after 5 s.
    Assert-FullTunnel

    Write-Host '--- the tunnel is switched off'
    $null = Invoke-Service 'down'
    Assert-NoTunnel
    Restart-Service $ServiceName
    Wait-Until 'the service answers' { try { [bool](Get-State) } catch { $false } }
    Start-Sleep -Seconds 1
    Assert ((Get-State).state -eq 'down' -and -not (Test-Adapter)) 'the next service starts without a tunnel'

    Write-Host '--- the connection journal'
    $journal = Invoke-Service 'journal' @{ after = 0 }
    $journal.entries | ForEach-Object { "$($_.level) x$($_.count) $($_.event | ConvertTo-Json -Compress)" } | Out-Host
    $codes = @($journal.entries | Sort-Object seq | ForEach-Object { $_.event.code })
    $starts = @($journal.entries | Where-Object { $_.event.code -eq 'start' } | ForEach-Object { $_.event.restored })
    Assert ("$starts" -eq 'False False True True') "it tells of every start ($starts)"
    Assert ($codes -contains 'connected' -and $codes[-1] -eq 'service_started') 'it tells of the connection'
    Assert (-not ($journal | ConvertTo-Json -Depth 5).Contains($clientKey)) 'it holds no key'
    $null = Invoke-Service 'journal_clear'
    Assert (@((Invoke-Service 'journal' @{ after = 0 }).entries).Count -eq 0) 'it can be cleared'

    Invoke-Alpha 'service', 'uninstall' | Out-Host
    Assert (-not (Get-Service $ServiceName -ErrorAction SilentlyContinue)) 'the service is uninstalled'
    $passed = $true
} finally {
    # Also after a failure: the computer must get its network back.
    if (-not $passed) {
        Get-NetRoute -ErrorAction SilentlyContinue | Format-Table -AutoSize | Out-Host
        Get-Content "$StoreDir\service.log", "$WorkDir\srv.log" -ErrorAction SilentlyContinue | Out-Host
    }
    if ($serverProcess -and -not $serverProcess.HasExited) { $serverProcess.Kill() }
    if (Get-Service $ServiceName -ErrorAction SilentlyContinue) {
        Stop-Service $ServiceName -Force -ErrorAction Continue
        & "$InstallDir\alpha.exe" service uninstall
    }
    if (Get-FarRoute) { route.exe DELETE $FarServer }
    # The checks above made sure that they did not exist before.
    Remove-Item -Recurse -Force $WorkDir, $InstallDir, $StoreDir -ErrorAction Continue
}
Write-Host 'service-test.ps1 OK'
