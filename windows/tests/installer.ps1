#Requires -RunAsAdministrator
param(
    [switch]$DisposableRunner,
    [ValidateSet('2.6.23','2.7.10')]
    [string]$VendorVersion = '2.7.10'
)
# Installs real device drivers and a vendor MSI fixture. Only use a fresh VM.
$ErrorActionPreference = 'Stop'
$base = Join-Path $env:ProgramFiles 'RouteLoom'
$standard = 'OpenVPNServiceInteractive'
$privateName = 'OpenVPNServiceInteractive-RouteLoom'
$vendorKey = 'HKLM:\SOFTWARE\OpenVPN'
$ownKey = 'HKLM:\SOFTWARE\OpenVPN-RouteLoom'
if (!$DisposableRunner -or (Test-Path $base) -or (Test-Path $vendorKey) -or
    (Test-Path $ownKey) -or (Get-Service $standard,$privateName -ErrorAction SilentlyContinue)) {
    throw 'Installer tests require a clean disposable Windows x64 runner'
}

function Invoke-Installer([string]$Path, [string]$Options = '/S') {
    $process = Start-Process -FilePath $Path -ArgumentList $Options -Wait -PassThru
    if ($process.ExitCode -ne 0) { throw "$Path exited with code $($process.ExitCode)" }
}

function Test-InstalledEngine {
    Invoke-Installer "$base\RouteLoom.exe" '--smoke-test'
    $env:ROUTELOOM_TEST_INSTALLED = '1'
    try {
        & ./target/windows-build/Release/client_tests.exe installedService | Out-Host
        if ($LASTEXITCODE) { throw 'Interactive service handshake failed' }
    } finally {
        Remove-Item Env:\ROUTELOOM_TEST_INSTALLED
    }
    $adapters = & "$base\engine\bin\tapctl.exe" list
    if ($LASTEXITCODE -or !$adapters) { throw 'No installed VPN adapters' }
    return @($adapters | Sort-Object) -join "`n"
}

function Test-Setup([ValidateSet('clean','stopped','legacy','reuse')][string]$Scenario) {
    $setup = (Resolve-Path ./target/RouteLoom-Windows-x64-Setup.exe).Path
    Write-Host "Testing RouteLoom with $Scenario OpenVPN service"
    if ($Scenario -ne 'clean') {
        $vendor = Get-CimInstance Win32_Service -Filter "Name='$standard'"
        $binary = Get-ItemPropertyValue $vendorKey -Name exe_path
        $digest = (Get-FileHash $binary).Hash
        if (!$vendor -or (($Scenario -eq 'stopped') -ne ($vendor.ProcessId -eq 0))) {
            throw 'Unexpected vendor service state'
        }
        $version = (Get-Item $binary).VersionInfo
        if ("$($version.FileMajorPart).$($version.FileMinorPart).$($version.FileBuildPart)" -ne $VendorVersion) {
            throw "Unexpected vendor engine version $($version.FileVersion)"
        }
    }
    foreach ($pass in 1,2) {
        Invoke-Installer $setup
        $svc = Get-Service $privateName -ErrorAction SilentlyContinue
        if ($Scenario -eq 'reuse') {
            if ($svc -or (Test-Path $ownKey)) { throw 'Expected reuse of running OpenVPN' }
        } elseif ($svc.Status -ne 'Running' -or !(Test-Path $ownKey)) {
            throw 'Private service did not start'
        }
        if ($Scenario -ne 'clean') {
            $during = Get-CimInstance Win32_Service -Filter "Name='$standard'"
            if (!$during -or $during.ProcessId -ne $vendor.ProcessId -or $during.State -ne $vendor.State) {
                throw 'Installer changed the original service state'
            }
        }
        $current = Test-InstalledEngine
        if ($pass -eq 1) {
            python ./windows/tests/loopback.py --engine "$base/engine/bin/openvpn.exe" `
                --tests ./target/windows-build/Release/client_tests.exe
            if ($LASTEXITCODE) { throw 'Loopback VPN connection failed' }
        }
        if ($pass -eq 2 -and $current -ne $first) { throw 'Repair changed the VPN adapters' }
        $first = $current
    }
    Set-Content "$base\unrelated.txt" 'preserve'
    Invoke-Installer "$base\Uninstall.exe"
    if ((Test-Path "$base\RouteLoom.exe") -or (Test-Path $ownKey) -or
        (Get-Service $privateName -ErrorAction SilentlyContinue)) {
        throw 'Uninstall left RouteLoom installed'
    }
    if ((Get-Content "$base\unrelated.txt") -ne 'preserve') { throw 'Uninstall removed an unrelated file' }
    Remove-Item "$base\unrelated.txt"
    Remove-Item $base
    if ($Scenario -ne 'clean') {
        $after = Get-CimInstance Win32_Service -Filter "Name='$standard'"
        if (!$after -or $after.ProcessId -ne $vendor.ProcessId -or $after.PathName -ne $vendor.PathName -or
            $after.StartMode -ne $vendor.StartMode -or $after.State -ne $vendor.State -or
            (Get-ItemPropertyValue $vendorKey -Name exe_path) -ne $binary -or
            (Get-FileHash $binary).Hash -ne $digest) { throw 'Vendor installation changed' }
    }
}

Push-Location (Join-Path $PSScriptRoot '..\..')
try {
    Test-Setup 'clean'
    # Fixtures only. Each version runs on a separate disposable runner.
    # The shipped installer never invokes either MSI or controls this service.
    $msi = (Resolve-Path ./target/engine-win.msi).Path
    if ($VendorVersion -eq '2.6.23') {
        $msi = Join-Path $PWD 'target/test-openvpn-2.6.23.msi'
        Invoke-WebRequest 'https://build.openvpn.net/downloads/releases/OpenVPN-2.6.23-I002-amd64.msi' -OutFile $msi
        if ((Get-FileHash $msi).Hash -ne '31809e97debe44c12be06ed892c2a43e55b67b31cb852827b7ec8f2d6c0b8dc6' -or
            (Get-AuthenticodeSignature $msi).Status -ne 'Valid') { throw 'OpenVPN 2.6 test MSI validation failed' }
    }
    Invoke-Installer "$env:WINDIR\System32\msiexec.exe" "/i `"$msi`" /qn /norestart ADDLOCAL=OpenVPN"
    Stop-Service $standard
    Test-Setup 'stopped'
    Start-Service $standard
    if ($VendorVersion -eq '2.6.23') { Test-Setup 'legacy' }
    else { Test-Setup 'reuse' }
} finally {
    Pop-Location
}
