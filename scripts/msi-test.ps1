<#
Test of the Windows installer of the desktop app (ROADMAP.md T-25.1): the MSI
that `./gradlew :desktop:packageWindowsInstaller` builds, installed like a user
would. Checks:
- it replaces version 0.1.0, whose MSI held only the app, and takes over a
  service installed by hand; the profiles stay;
- the service runs from its own folder in Program Files, which only
  administrators can change, as SYSTEM, for the user who ran the installer,
  comes back after a crash and creates the adapter;
- a repair and an upgrade keep the users whom an administrator added, the
  upgrade also while another program has the service open;
- a repair brings a removed service back;
- it uninstalls, with and without the service, and leaves the profiles;
- it installs on a computer that had nothing, into another folder;
- the service installs new versions itself (ROADMAP.md T-26.2), from a folder
  signed with a key made here: when the app asks for it, and by itself while
  nobody uses it. The app is opened again, a version that fails leaves the old
  one in place and is not tried again.

Requires an elevated PowerShell 7, Git for Windows (for its OpenSSL) and the
network for the files of version 0.1.0. It refuses to run where the app or the service is installed. CI runs it
in `.github/workflows/desktop-packages.yml`.

  scripts\msi-test.ps1 -Msi dist\ProtocolAlpha-0.1.1-windows-x64.msi -Version 0.1.1
#>
param(
    [Parameter(Mandatory)] [string] $Msi,
    [Parameter(Mandatory)] [string] $Version,
    # Where the installer took the service from; only wintun.dll is used.
    [string] $ServiceFiles = 'target\windows-service'
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
. $PSScriptRoot\windows\service-client.ps1

$ServiceName = 'ProtocolAlpha'
$UpgradeCode = '{0F8A61EA-62F3-40F3-85D4-926C66F05D4E}'
$AppDir = Join-Path $env:ProgramFiles 'ProtocolAlpha'
$ServiceDir = Join-Path $AppDir 'service'
$HandDir = Join-Path $env:ProgramFiles 'Protocol Alpha'
# Where a user might put the app instead; the service stays where it is.
$OtherDir = Join-Path $env:ProgramFiles 'Alpha MSI test'
$StoreDir = Join-Path $env:ProgramData 'ProtocolAlpha'
$UpdatesDir = Join-Path $StoreDir 'updates'
$WorkDir = Join-Path ([IO.Path]::GetTempPath()) "alpha-msi-$PID"
# The releases that the service sees in this test.
$ReleaseDir = Join-Path $WorkDir 'releases'
$OpenSsl = Join-Path $env:ProgramFiles 'Git\usr\bin\openssl.exe'
$Me = [Security.Principal.WindowsIdentity]::GetCurrent().User.Value
# The Administrators group, in the place of a second user.
$Added = 'S-1-5-32-544'
# Who may be able to change the files of the service: SYSTEM, administrators
# and the installer of Windows. "Creator owner" is a placeholder of theirs.
$Trusted = 'S-1-5-18', 'S-1-5-32-544', 'S-1-3-0',
    'S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464'

$Release = 'https://github.com/Asofwar/Protocol-alpha/releases/download/v0.1.0'
$OldMsi = @{
    Name = 'ProtocolAlpha-0.1.0-windows-x64.msi'
    Sha256 = '7baf9c6d3c2f4d5b3a6b32ce7b3e72d9b76686b9d836589b06424394e52fa13f'
}
$OldAlpha = @{
    Name = 'alpha-v0.1.0-x86_64-pc-windows-msvc.zip'
    Sha256 = 'ce59358be95197157f9ef5fddf4bb4c9c15e671ff4efb9b9e5305b9cd7037fa8'
}

function Get-ReleaseFile([hashtable] $File) {
    $path = Join-Path $WorkDir $File.Name
    Invoke-WebRequest "$Release/$($File.Name)" -OutFile $path -MaximumRetryCount 3 -RetryIntervalSec 5
    Assert ((Get-FileHash $path -Algorithm SHA256).Hash -eq $File.Sha256) "$($File.Name) has the published SHA-256"
    $path
}

# Runs Windows Installer without a window. 0 and nothing else is a success:
# 3010 would mean that files were in use and Windows must restart.
function Invoke-Msi([string] $What, [string[]] $Arguments) {
    $log = Join-Path $WorkDir "msi-$([Guid]::NewGuid()).log"
    $clock = [Diagnostics.Stopwatch]::StartNew()
    $process = Start-Process msiexec.exe -Wait -PassThru `
        -ArgumentList ($Arguments + '/qn', '/norestart', '/l*v', "`"$log`"")
    if ($process.ExitCode -ne 0) {
        Get-Content $log | Select-String 'Error \d|Return value 3|ServiceConfig|ProtocolAlpha\.|MainEngineThread' |
            Select-Object -Last 60 | Out-Host
        Get-Content $log -Tail 120 | Out-Host
        throw "${What}: msiexec exited with $($process.ExitCode)"
    }
    Write-Host ('ok: {0} ({1:n1} s)' -f $What, $clock.Elapsed.TotalSeconds)
}

# The app in "Installed apps" of Windows. An installation may take away an entry
# between its name and its values.
function Get-Product {
    Get-ItemProperty 'HKLM:\Software\Microsoft\Windows\CurrentVersion\Uninstall\*' -ErrorAction SilentlyContinue |
        Where-Object { $_.PSObject.Properties['DisplayName'] -and $_.DisplayName -eq 'ProtocolAlpha' }
}

# While the installer writes an entry, it can have a name but no version yet. It
# still counts: Assert-Installed wants the app listed once.
function Get-ListedVersion {
    (@(Get-Product) | ForEach-Object {
        $version = $_.PSObject.Properties['DisplayVersion']
        if ($version) { $version.Value } else { 'none yet' }
    }) -join ', '
}

# The installer as the one of version $Next: another number and other codes, by
# which Windows Installer tells a new version. The files stay the same. With
# -Fails it breaks off at the very end, when the new service runs already.
function New-UpgradeMsi([string] $Next, [switch] $Fails) {
    $path = Join-Path $WorkDir "next-$Next.msi"
    Copy-Item $Msi $path
    $com = { param($Object, $Kind, $Name, $Arguments) [__ComObject].InvokeMember($Name, $Kind, $null, $Object, $Arguments) }
    $installer = New-Object -ComObject WindowsInstaller.Installer
    # 1: write, and only when committed. Join-Path wraps its result in an object
    # that COM does not take for a string.
    $database = & $com $installer InvokeMethod OpenDatabase @([string]$path, 1)
    $code = "{$([Guid]::NewGuid().ToString().ToUpperInvariant())}"
    # A program that returns an error, run as SYSTEM in the course of the
    # installation (3106); InstallFinalize has the number 6600.
    $failure = @(
        'INSERT INTO `CustomAction` (`Action`,`Type`,`Source`,`Target`) ' +
            "VALUES ('AlphaTestFails',3106,'TARGETDIR','[System64Folder]cmd.exe /c exit 1')"
        "INSERT INTO ``InstallExecuteSequence`` (``Action``,``Sequence``) VALUES ('AlphaTestFails',6550)"
    )
    foreach ($sql in @(
            if ($Fails) { $failure }
            "UPDATE ``Property`` SET ``Value``='$Next' WHERE ``Property``='ProductVersion'"
            "UPDATE ``Property`` SET ``Value``='$code' WHERE ``Property``='ProductCode'"
            "DELETE FROM ``Upgrade`` WHERE ``ActionProperty``='JP_UPGRADABLE_FOUND'"
            # 257: any version below, with its features.
            'INSERT INTO `Upgrade` (`UpgradeCode`,`VersionMax`,`Attributes`,`ActionProperty`) ' +
                "VALUES ('$UpgradeCode','$Next',257,'JP_UPGRADABLE_FOUND')"
        )) {
        $view = & $com $database InvokeMethod OpenView @($sql)
        $null = & $com $view InvokeMethod Execute $null
        $null = & $com $view InvokeMethod Close $null
        $null = [Runtime.InteropServices.Marshal]::FinalReleaseComObject($view)
    }
    $summary = & $com $database GetProperty SummaryInformation @(1)
    # 9: the package code, which tells apart files, not versions.
    $null = & $com $summary SetProperty Property @(9, "{$([Guid]::NewGuid().ToString().ToUpperInvariant())}")
    $null = & $com $summary InvokeMethod Persist $null
    $null = & $com $database InvokeMethod Commit $null
    foreach ($object in $summary, $database, $installer) {
        $null = [Runtime.InteropServices.Marshal]::FinalReleaseComObject($object)
    }
    $path
}

function Get-ServiceEntry { Get-CimInstance Win32_Service -Filter "Name='$ServiceName'" }

# Windows drops a removed service only once nobody has it open, and the query
# above opens it as well: hence the wait.
function Wait-ServiceGone([string] $What) { Wait-Until $What { -not (Get-ServiceEntry) } }

function Remove-ServiceByHand {
    & "$ServiceDir\alpha.exe" service uninstall | Out-Host
    Assert ($LASTEXITCODE -eq 0) 'an administrator removes the service'
    Wait-ServiceGone 'it is gone'
}

function Test-Answer { try { [bool](Get-State) } catch { $false } }

# Nobody without administrator rights can change $Path, a file or folder of the
# service that runs as SYSTEM.
function Assert-Protected([string] $Path) {
    # Write, append, attributes, delete, permissions, owner; generic write and all.
    $write = 0x500D0156
    $sid = [Security.Principal.SecurityIdentifier]
    $acl = Get-Acl $Path
    $writers = @($acl.GetAccessRules($true, $true, $sid) |
        Where-Object { $_.AccessControlType -eq 'Allow' -and ([int]$_.FileSystemRights -band $write) } |
        ForEach-Object { $_.IdentityReference.Value }) + $acl.GetOwner($sid).Value | Sort-Object -Unique
    $others = @($writers | Where-Object { $_ -notin $Trusted })
    Assert ($others.Count -eq 0) "only administrators can change ${Path}: $writers"
}

# Everything the installer is to set up. $Options: what the command of the
# service has besides its users.
function Assert-Installed(
    [string] $Listed = $Version,
    [string[]] $Users = $Me,
    [string] $App = $AppDir,
    [string] $Options = ''
) {
    Assert ((Get-ListedVersion) -eq $Listed) "Windows lists version $Listed once"
    $folder = (Get-Product).InstallLocation
    Assert ($folder.TrimEnd('\') -eq $App) "Windows knows its folder: $folder"
    Assert (Test-Path "$App\ProtocolAlpha.exe") "the app is in $App"
    Assert (Test-Path "$App\runtime\bin\server\jvm.dll") 'with its runtime'
    Assert ($App -eq $AppDir -or -not (Test-Path "$AppDir\ProtocolAlpha.exe")) 'and nowhere else'
    $menu = Join-Path ([Environment]::GetFolderPath('CommonPrograms')) 'Protocol Alpha\ProtocolAlpha.lnk'
    Assert (Test-Path $menu) 'it is in the Start menu'
    foreach ($file in 'alpha.exe', 'wintun.dll', 'wintun-LICENSE.txt') {
        Assert (Test-Path "$ServiceDir\$file") "service\$file is there"
        Assert-Protected "$ServiceDir\$file"
    }
    Assert-Protected $ServiceDir
    Wait-Until 'the service answers' { Test-Answer }
    $service = Get-ServiceEntry
    $command = "`"$ServiceDir\alpha.exe`" service run" +
        -join ($Users | ForEach-Object { " --allow-sid $_" }) + $Options
    Assert ($service.PathName -eq $command) "its command is $($service.PathName)"
    Assert ($service.StartName -eq 'LocalSystem') "it runs as $($service.StartName)"
    Assert ($service.StartMode -eq 'Auto') 'it starts with Windows'
    Assert ($service.ServiceType -eq 'Own Process') 'it has a process of its own'
    Assert ($service.DisplayName -eq 'Protocol Alpha') 'it has its name'
    Assert ($service.Description -like 'Keeps the Protocol Alpha profiles*') 'it has its description'
    Assert ((Invoke-Service 'hello').version -eq $Version) "it is version $Version"

    $failure = (sc.exe qfailure $ServiceName) -join "`n"
    Assert ([regex]::Matches($failure, 'RESTART -- Delay = 5000 ').Count -eq 3 -and $failure -match ': 86400') `
        "it starts again after a failure:`n$failure"
    $flag = Get-ItemProperty "HKLM:\SYSTEM\CurrentControlSet\Services\$ServiceName"
    Assert ($flag.PSObject.Properties['FailureActionsOnNonCrashFailures'] -and
        $flag.FailureActionsOnNonCrashFailures -eq 1) 'also when it ends with an error'
}

function Assert-Uninstalled {
    Assert (@(Get-Product).Count -eq 0) 'Windows does not list the app'
    Wait-ServiceGone 'the service is gone'
    $dirs = $AppDir, $OtherDir
    # What is left says why, so all of it before the first failure.
    Get-Item $dirs -ErrorAction SilentlyContinue | ForEach-Object {
        $_; Get-ChildItem -Recurse -Force $_
    } | ForEach-Object FullName | Out-Host
    foreach ($dir in $dirs) { Assert (-not (Test-Path $dir)) "$dir is gone" }
}

function Get-StoredProfile {
    [Text.Encoding]::UTF8.GetString([Convert]::FromBase64String((Invoke-Service 'store_get' @{ id = 'msi-test' }).data_b64))
}

function Set-StoredProfile {
    $null = Invoke-Service 'store_put' @{
        id = 'msi-test'
        data_b64 = [Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes($tunnel))
    }
}

function Invoke-OpenSsl([string[]] $Arguments) {
    & $OpenSsl @Arguments
    if ($LASTEXITCODE -ne 0) { throw "openssl $($Arguments[0]) exited with $LASTEXITCODE" }
}

# Makes a key for this test and returns its public half as the service takes it.
function New-UpdateKey {
    Invoke-OpenSsl 'genpkey', '-algorithm', 'ed25519', '-out', "$WorkDir\update.pem"
    Invoke-OpenSsl 'pkey', '-in', "$WorkDir\update.pem", '-pubout', '-outform', 'DER', '-out', "$WorkDir\update.der"
    # The key itself is the end of this format.
    [Convert]::ToBase64String([byte[]]([IO.File]::ReadAllBytes("$WorkDir\update.der")[-32..-1]))
}

# Releases $Package as version $Next, as docs/updates.md describes it.
function Publish-Update([string] $Next, [string] $Package, [bool] $Automatic) {
    $name = "ProtocolAlpha-$Next-windows-x64.msi"
    Copy-Item $Package (Join-Path $ReleaseDir $name)
    $file = @{
        url = "https://example.com/$name"
        size = (Get-Item $Package).Length
        sha256 = (Get-FileHash $Package -Algorithm SHA256).Hash.ToLowerInvariant()
    }
    $json = @{ format = 1; version = $Next; automatic = $Automatic; files = @{ 'windows-x64-msi' = $file } } |
        ConvertTo-Json -Depth 3 -Compress
    [IO.File]::WriteAllText("$WorkDir\signed", "protocol-alpha client update v1`n$json")
    Invoke-OpenSsl 'pkeyutl', '-sign', '-rawin', '-inkey', "$WorkDir\update.pem", '-in', "$WorkDir\signed", '-out', "$WorkDir\signature"
    $signature = [Convert]::ToBase64String([IO.File]::ReadAllBytes("$WorkDir\signature"))
    [IO.File]::WriteAllText("$WorkDir\clients-v1", "$signature`n$json")
    # In one step: the service may read it at any time.
    Move-Item -Force "$WorkDir\clients-v1" "$ReleaseDir\clients-v1"
}

# What the service says about updates; nothing while it is being replaced.
function Get-Update { try { (Invoke-Service 'update_status').update } catch { $null } }

# The note of the service about updates, read without connecting to it: a
# client that is connected keeps it from installing anything by itself.
function Get-FailedUpdate {
    try { (Get-Content -Raw "$UpdatesDir\state.json" | ConvertFrom-Json).failed } catch { $null }
}

# What the app does when its user presses the button: asks for the new version
# and closes as soon as the service says so. With -Stay it does not close, and
# this returns why nothing was installed.
function Invoke-UpdateButton([switch] $Stay) {
    $pipe = Connect-Service
    try {
        $lines = '{"id":1,"method":"subscribe"}' + "`n" + '{"id":2,"method":"update_install"}' + "`n"
        $bytes = [Text.Encoding]::UTF8.GetBytes($lines)
        $pipe.Write($bytes, 0, $bytes.Length)
        $pipe.Flush()
        $reader = [IO.StreamReader]::new($pipe)
        $told = $false
        while ($true) {
            $line = $reader.ReadLineAsync()
            if (-not $line.Wait(60000)) { throw 'the service says nothing about the update' }
            if ($null -eq $line.Result) { throw 'the service has closed the connection' }
            $message = $line.Result | ConvertFrom-Json
            if ($message.PSObject.Properties['error']) { throw "the button: $($message.error)" }
            if (-not $message.PSObject.Properties['event'] -or $message.event -ne 'update') { continue }
            $update = $message.update
            if ($update.phase -eq 'installing') {
                $told = $true
                if (-not $Stay) { return }
            } elseif ($update.phase -eq 'idle' -and $update.problem) {
                if (-not $told) { throw "the button: $($update.problem)" }
                return $update.problem
            }
        }
    } finally {
        $pipe.Dispose()
    }
}

function Get-App([int] $Session) {
    Get-Process ProtocolAlpha -ErrorAction SilentlyContinue | Where-Object SessionId -eq $Session
}

# The service opens the app again for the user who has pressed the button.
function Assert-Reopened {
    $session = (Get-Process -Id $PID).SessionId
    if ($session -eq 0) {
        Write-Host 'skipped: no user is logged on in session 0, so no app is opened there'
        return
    }
    Wait-Until "the app is open again in session $session" { [bool](Get-App $session) }
    Get-App $session | Stop-Process -Force
    Wait-Until 'it is closed' { -not (Get-App $session) }
}

if (Get-ServiceEntry) { throw "the service $ServiceName is installed: uninstall it first" }
if (@(Get-Product).Count) { throw 'the app is installed: uninstall it first' }
foreach ($dir in $AppDir, $OtherDir, $HandDir, $StoreDir) {
    if (Test-Path $dir) { throw "$dir exists" }
}
if (-not (Test-Path $OpenSsl)) { throw "$OpenSsl is missing: install Git for Windows" }
$Msi = (Resolve-Path $Msi).Path
$wintun = (Resolve-Path (Join-Path $ServiceFiles 'wintun.dll')).Path

$passed = $false
try {
    $null = New-Item -ItemType Directory $WorkDir

    Write-Host '--- version 0.1.0 with a service installed by hand'
    $old = Get-ReleaseFile $OldMsi
    $zip = Get-ReleaseFile $OldAlpha
    Invoke-Msi 'version 0.1.0 is installed' '/i', "`"$old`""
    Expand-Archive $zip $WorkDir
    $null = New-Item -ItemType Directory $HandDir
    Copy-Item (Join-Path $WorkDir 'alpha-v0.1.0-x86_64-pc-windows-msvc\alpha.exe'), $wintun $HandDir
    & "$HandDir\alpha.exe" service install | Out-Host
    Assert ($LASTEXITCODE -eq 0) 'its service is installed'
    Wait-Until 'the old service answers' { Test-Answer }
    Assert ((Invoke-Service 'hello').version -eq '0.1.0') 'it is version 0.1.0'
    # Nobody has this address (RFC 5737, RFC 1918): the tunnel starts and waits.
    $keys = Invoke-Service 'key_generate'
    $tunnel = @"
[interface]
private_key = "$($keys.private_key_b64)"
address = ["10.77.0.2/32"]

[[peer]]
public_key = "$((Invoke-Service 'key_generate').public_key)"
endpoint = "203.0.113.10:51820"
allowed_ips = ["10.79.0.0/24"]
"@
    Set-StoredProfile

    Write-Host "--- version $Version over it"
    Invoke-Msi "version $Version is installed" '/i', "`"$Msi`""
    Assert-Installed
    Assert ((Get-StoredProfile) -ceq $tunnel) 'the profile is still there'

    Write-Host '--- the tunnel'
    Start-Tunnel 'msi-test' $tunnel
    Wait-Until 'the service creates the adapter' {
        [bool](Get-NetAdapter -Name 'alpha-gui' -IncludeHidden -ErrorAction SilentlyContinue)
    }
    $null = Invoke-Service 'down'

    Write-Host '--- the process of the service is killed'
    $killed = (Get-ServiceEntry).ProcessId
    Stop-Process -Id $killed -Force
    Wait-Until 'Windows starts the service again' { (Test-Answer) -and (Get-ServiceEntry).ProcessId -ne $killed }

    Write-Host '--- a repair, as the button of the installer does it, after a user was added'
    $repair = 'REINSTALL=ALL', 'REINSTALLMODE=ecmus'
    Remove-ServiceByHand
    & "$ServiceDir\alpha.exe" service install --allow-sid $Me --allow-sid $Added | Out-Host
    Assert ($LASTEXITCODE -eq 0) 'an administrator adds a user'
    Invoke-Msi 'the installation is repaired' (@('/i', "`"$Msi`"") + $repair)
    Assert-Installed -Users $Me, $Added

    Write-Host '--- the next version, while a program such as services.msc has the service open'
    $major, $minor, $patch = $Version -split '\.'
    $next, $broken, $fixed = 1..3 | ForEach-Object { "$major.$minor.$($_ + $patch)" }
    $nextMsi = New-UpgradeMsi $next
    $controller = [ServiceProcess.ServiceController]::new($ServiceName)
    # Every read of this property opens the service anew, and only the garbage
    # collector would close what is not disposed here.
    $open = $controller.ServiceHandle
    try {
        Assert (-not $open.IsInvalid) 'the service is open'
        Invoke-Msi "version $next is installed" '/i', "`"$nextMsi`""
        Assert-Installed -Listed $next -Users $Me, $Added
    } finally {
        $open.Dispose()
        $controller.Dispose()
    }
    Assert ((Get-StoredProfile) -ceq $tunnel) 'the profile is still there'

    Write-Host '--- a repair after the service was removed'
    Remove-ServiceByHand
    Invoke-Msi 'the installation is repaired' (@('/i', "`"$nextMsi`"") + $repair)
    Assert-Installed -Listed $next

    Write-Host '--- the app is uninstalled'
    Invoke-Msi "version $next is uninstalled" '/x', "`"$nextMsi`""
    Assert-Uninstalled
    Assert (Test-Path "$HandDir\alpha.exe") 'the folder made by hand is untouched'
    Assert (Test-Path "$StoreDir\profiles") 'the profiles stay'

    Write-Host '--- a computer that had nothing'
    Remove-Item -Recurse -Force $StoreDir, $HandDir
    Invoke-Msi "version $Version is installed" '/i', "`"$Msi`"", "INSTALLDIR=`"$OtherDir`""
    Assert-Installed -App $OtherDir
    Invoke-Msi 'the installation is repaired' (@('/i', "`"$Msi`"") + $repair)
    Assert-Installed -App $OtherDir
    Set-StoredProfile

    Write-Host '--- the service looks for new versions in a folder of this test'
    $null = New-Item -ItemType Directory $ReleaseDir
    $options = " --update-dir `"$ReleaseDir`" --update-key $(New-UpdateKey)"
    $entry = Get-ServiceEntry
    $change = Invoke-CimMethod $entry -MethodName Change -Arguments @{ PathName = $entry.PathName + $options }
    Assert ($change.ReturnValue -eq 0) 'its command says so'
    Restart-Service $ServiceName
    $here = @{ App = $OtherDir; Options = $options }
    Assert-Installed @here
    Assert-Protected $UpdatesDir

    Write-Host '--- the app asks for a version that is only offered, but stays open'
    Publish-Update $next $nextMsi $false
    Wait-Until "the service finds version $next" { ($u = Get-Update) -and $u.available -eq $next }
    # The service knows the app by the name of its program. This one never closes.
    Copy-Item "$env:SystemRoot\System32\cmd.exe" "$WorkDir\ProtocolAlpha.exe"
    $running = Start-Process "$WorkDir\ProtocolAlpha.exe" '/k' -WindowStyle Hidden -PassThru
    try {
        $problem = Invoke-UpdateButton -Stay
        Assert (-not $running.HasExited) 'the program is still open'
    } finally {
        $running | Stop-Process -Force
        $running.WaitForExit()
    }
    Assert ($problem -eq 'app_open') "nothing is installed: $problem"
    Assert-Installed @here
    Assert-Protected "$UpdatesDir\packages"
    Assert-Protected "$UpdatesDir\packages\ProtocolAlpha-$next-windows-x64.msi"

    Write-Host '--- the app asks for it and closes, with the tunnel on'
    Start-Tunnel 'msi-test' $tunnel
    Invoke-UpdateButton
    Wait-Until "Windows lists version $next" { (Get-ListedVersion) -eq $next } 120
    Wait-Until 'the service has finished' { ($u = Get-Update) -and $u.phase -eq 'idle' } 60
    $update = Get-Update
    Assert ($update.installed -eq $next -and -not $update.available -and -not $update.problem) `
        "it knows how it went: $($update | ConvertTo-Json -Compress)"
    Assert-Installed -Listed $next @here
    Assert ((Get-StoredProfile) -ceq $tunnel) 'the profile is still there'
    $state = Get-State
    Assert ($state.state -ne 'down' -and $state.name -eq 'msi-test') "the tunnel is back: $($state.state)"
    $null = Invoke-Service 'down'
    Assert-Reopened

    Write-Host '--- a version that fails at the very end, while nobody uses the service'
    Publish-Update $broken (New-UpgradeMsi $broken -Fails) $true
    Wait-Until "version $broken has failed" { (Get-FailedUpdate) -eq $broken } 120
    Assert-Installed -Listed $next @here
    Assert ((Get-StoredProfile) -ceq $tunnel) 'the profile is still there'
    Wait-Until 'the app can say so' {
        ($u = Get-Update) -and $u.available -eq $broken -and $u.problem -eq 'install'
    }
    # It would begin after 5 s without a client.
    $log = (Get-Item "$UpdatesDir\install.log").LastWriteTimeUtc
    Start-Sleep 15
    Assert ((Get-Item "$UpdatesDir\install.log").LastWriteTimeUtc -eq $log) 'it is not tried again'

    Write-Host '--- its user tries it all the same, with the tunnel on'
    Start-Tunnel 'msi-test' $tunnel
    Invoke-UpdateButton
    Wait-Until "version $broken has failed again" {
        ($u = Get-Update) -and $u.phase -eq 'idle' -and $u.problem -eq 'install'
    } 120
    Assert-Installed -Listed $next @here
    $state = Get-State
    Assert ($state.state -ne 'down' -and $state.name -eq 'msi-test') "the tunnel is back: $($state.state)"
    $null = Invoke-Service 'down'
    Assert-Reopened

    Write-Host '--- the version that corrects it'
    Publish-Update $fixed (New-UpgradeMsi $fixed) $true
    Wait-Until "Windows lists version $fixed" { (Get-ListedVersion) -eq $fixed } 120
    Wait-Until 'the service has finished' { ($u = Get-Update) -and $u.phase -eq 'idle' } 60
    Assert-Installed -Listed $fixed @here
    Assert (-not (Get-Update).problem -and -not (Get-FailedUpdate)) 'the failure is forgotten'
    Assert (@(Get-ChildItem -Force "$UpdatesDir\packages").Count -eq 0) 'no package is left behind'

    # A user has only the file of the release.
    Remove-Item "$OtherDir\runtime\bin\server\jvm.dll"
    Invoke-Msi 'the installation is repaired' (
        @('/i', "`"$ReleaseDir\ProtocolAlpha-$fixed-windows-x64.msi`"") + $repair)
    Assert-Installed -Listed $fixed @here

    Remove-ServiceByHand
    Invoke-Msi 'it is uninstalled without its service' '/x', (Get-Product).PSChildName
    Assert-Uninstalled
    $passed = $true
} finally {
    if (-not $passed) {
        Get-ServiceEntry | Format-List * | Out-Host
        Get-Content "$StoreDir\service.log" -ErrorAction SilentlyContinue | Out-Host
        Get-Content "$UpdatesDir\state.json" -ErrorAction SilentlyContinue | Out-Host
        Get-Content "$UpdatesDir\install.log" -ErrorAction SilentlyContinue |
            Select-String 'Error \d|Return value 3|ServiceControl|RemoveExistingProducts|ProtocolAlpha\.|MainEngineThread' |
            Select-Object -Last 80 | Out-Host
    }
    # The checks above made sure that nothing of it existed before.
    Get-Process ProtocolAlpha -ErrorAction SilentlyContinue | Stop-Process -Force
    foreach ($product in Get-Product) {
        Start-Process msiexec.exe -Wait -ArgumentList '/x', $product.PSChildName, '/qn', '/norestart'
    }
    if (Get-ServiceEntry) {
        Stop-Service $ServiceName -Force -ErrorAction Continue
        sc.exe delete $ServiceName
    }
    Remove-Item -Recurse -Force $WorkDir, $AppDir, $OtherDir, $HandDir, $StoreDir -ErrorAction SilentlyContinue
}
Write-Host 'msi-test.ps1 OK'
