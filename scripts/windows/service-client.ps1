<#
What the Windows tests of the desktop service share: checks, waiting and a
client of its named pipe (`docs/desktop-service.md`). Dot-source it.
#>

function Assert([bool] $Ok, [string] $What) {
    if (-not $Ok) { throw "failed: $What" }
    Write-Host "ok: $What"
}

function Wait-Until([string] $What, [scriptblock] $Test, [int] $Seconds = 20) {
    $clock = [Diagnostics.Stopwatch]::StartNew()
    while (-not (& $Test)) {
        if ($clock.Elapsed.TotalSeconds -gt $Seconds) { throw "timed out: $What" }
        Start-Sleep -Milliseconds 200
    }
    Write-Host ('ok: {0} ({1:n1} s)' -f $What, $clock.Elapsed.TotalSeconds)
}

# One request to the service.
function Invoke-Service([string] $Method, [hashtable] $Params) {
    $pipe = [IO.Pipes.NamedPipeClientStream]::new('.', 'ProtocolAlpha\control', 'InOut')
    try {
        $pipe.Connect(10000)
        $request = @{ id = 1; method = $Method }
        if ($Params) { $request.params = $Params }
        $line = [Text.Encoding]::UTF8.GetBytes(($request | ConvertTo-Json -Compress) + "`n")
        $pipe.Write($line, 0, $line.Length)
        $pipe.Flush()
        $answer = [IO.StreamReader]::new($pipe).ReadLineAsync()
        if (-not $answer.Wait(30000)) { throw "no answer to $Method" }
        $reply = $answer.Result | ConvertFrom-Json
        if ($reply.PSObject.Properties['error']) { throw "${Method}: $($reply.error)" }
        $reply.result
    } finally {
        $pipe.Dispose()
    }
}

function Start-Tunnel([string] $Name, [string] $ProfileText) {
    $data = [Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes($ProfileText))
    $null = Invoke-Service 'up' @{ name = $Name; profile_b64 = $data }
}

function Get-State { (Invoke-Service 'status').state }
