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
- it installs on a computer that had nothing.

Requires an elevated PowerShell 7 and the network for the files of version
0.1.0. It refuses to run where the app or the service is installed. CI runs it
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
$StoreDir = Join-Path $env:ProgramData 'ProtocolAlpha'
$WorkDir = Join-Path ([IO.Path]::GetTempPath()) "alpha-msi-$PID"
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

# The app in "Installed apps" of Windows.
function Get-Product {
    Get-ItemProperty 'HKLM:\Software\Microsoft\Windows\CurrentVersion\Uninstall\*' |
        Where-Object { $_.PSObject.Properties['DisplayName'] -and $_.DisplayName -eq 'ProtocolAlpha' }
}

# The installer as the one of version $Next: another number and other codes, by
# which Windows Installer tells a new version. The files stay the same.
function New-UpgradeMsi([string] $Next) {
    $path = Join-Path $WorkDir "next-$Next.msi"
    Copy-Item $Msi $path
    $com = { param($Object, $Kind, $Name, $Arguments) [__ComObject].InvokeMember($Name, $Kind, $null, $Object, $Arguments) }
    $installer = New-Object -ComObject WindowsInstaller.Installer
    # 1: write, and only when committed. Join-Path wraps its result in an object
    # that COM does not take for a string.
    $database = & $com $installer InvokeMethod OpenDatabase @([string]$path, 1)
    $code = "{$([Guid]::NewGuid().ToString().ToUpperInvariant())}"
    foreach ($sql in @(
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

# Everything the installer is to set up.
function Assert-Installed([string] $Listed = $Version, [string[]] $Users = $Me) {
    $product = @(Get-Product)
    Assert ($product.Count -eq 1 -and $product[0].DisplayVersion -eq $Listed) "Windows lists version $Listed once"
    Assert (Test-Path "$AppDir\ProtocolAlpha.exe") 'the app is there'
    foreach ($file in 'alpha.exe', 'wintun.dll', 'wintun-LICENSE.txt') {
        Assert (Test-Path "$ServiceDir\$file") "service\$file is there"
        Assert-Protected "$ServiceDir\$file"
    }
    Assert-Protected $ServiceDir
    Wait-Until 'the service answers' { Test-Answer }
    $service = Get-ServiceEntry
    $command = "`"$ServiceDir\alpha.exe`" service run" + -join ($Users | ForEach-Object { " --allow-sid $_" })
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
    Assert (-not (Test-Path $AppDir)) "$AppDir is gone"
}

function Get-StoredProfile {
    [Text.Encoding]::UTF8.GetString([Convert]::FromBase64String((Invoke-Service 'store_get' @{ id = 'msi-test' }).data_b64))
}

if (Get-ServiceEntry) { throw "the service $ServiceName is installed: uninstall it first" }
if (@(Get-Product).Count) { throw 'the app is installed: uninstall it first' }
foreach ($dir in $AppDir, $HandDir, $StoreDir) {
    if (Test-Path $dir) { throw "$dir exists" }
}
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
    $null = Invoke-Service 'store_put' @{
        id = 'msi-test'
        data_b64 = [Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes($tunnel))
    }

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
    $next = "$major.$minor.$(1 + $patch)"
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
    Invoke-Msi "version $Version is installed" '/i', "`"$Msi`""
    Assert-Installed
    Remove-ServiceByHand
    Invoke-Msi 'it is uninstalled without its service' '/x', "`"$Msi`""
    Assert-Uninstalled
    $passed = $true
} finally {
    if (-not $passed) {
        Get-ServiceEntry | Format-List * | Out-Host
        Get-Content "$StoreDir\service.log" -ErrorAction SilentlyContinue | Out-Host
    }
    # The checks above made sure that nothing of it existed before.
    foreach ($product in Get-Product) {
        Start-Process msiexec.exe -Wait -ArgumentList '/x', $product.PSChildName, '/qn', '/norestart'
    }
    if (Get-ServiceEntry) {
        Stop-Service $ServiceName -Force -ErrorAction Continue
        sc.exe delete $ServiceName
    }
    Remove-Item -Recurse -Force $WorkDir, $AppDir, $HandDir, $StoreDir -ErrorAction SilentlyContinue
}
Write-Host 'msi-test.ps1 OK'
