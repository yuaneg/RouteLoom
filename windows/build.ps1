$ErrorActionPreference = 'Stop'
Push-Location (Join-Path $PSScriptRoot '..')
function Invoke-BuildTool([string]$Tool, [string[]]$Arguments) {
    & $Tool @Arguments
    if ($LASTEXITCODE) { throw "$Tool $($Arguments[0]) failed ($LASTEXITCODE)" }
}
try {
    $version = if ($env:RELEASE_VERSION) { $env:RELEASE_VERSION } else { (Get-Content VERSION -Raw).Trim() }
    if ($version -notmatch '^[0-9]+\.[0-9]+\.[0-9]+$') { throw "Invalid version $version" }
    Invoke-BuildTool cargo @('test','--locked','-p','routeloom-core','-p','routeloom-win')
    Invoke-BuildTool cargo @('build','--release','--locked','-p','routeloom-win')
    Invoke-BuildTool cmake @('-S','windows','-B','target/windows-build','-G','Visual Studio 17 2022','-A','x64',
        "-DCORE_DIR=$PWD/target/release")
    Invoke-BuildTool cmake @('--build','target/windows-build','--config','Release','--parallel')
    Invoke-BuildTool ctest @('--test-dir','target/windows-build','-C','Release','--output-on-failure')
    $dist = "$PWD/target/windows-dist"
    if (Test-Path $dist) { Remove-Item -LiteralPath $dist -Force -Recurse }
    New-Item -ItemType Directory -Path $dist | Out-Null
    $payload = @('target/windows-build/Release/RouteLoom.exe', 'target/windows-build/Release/RouteLoomRoutes.exe',
                 'target/release/routeloom_win.dll',
                 'assets/RouteLoom.png', 'LICENSE', 'windows/README.md')
    Copy-Item -LiteralPath $payload -Destination $dist
    Copy-Item windows/packaging/licenses $dist -Recurse
    Invoke-BuildTool windeployqt @('--release','--no-translations','--no-compiler-runtime',"$dist/RouteLoom.exe")
    if (Get-ChildItem $dist -Filter 'libgcc*.dll') {
        throw 'Unexpected MinGW runtime in MSVC package. Check the Qt kit and PATH.'
    }
    # Include the app-local Visual C++ runtime for PCs without Visual Studio.
    $vswhere = "${env:ProgramFiles(x86)}\Microsoft Visual Studio\Installer\vswhere.exe"
    $vs = & $vswhere -latest -products '*' -requires Microsoft.VisualStudio.Component.VC.Tools.x86.x64 -property installationPath
    $crt = Get-ChildItem "$vs\VC\Redist\MSVC\*\x64\Microsoft.VC*.CRT" -Directory |
        Sort-Object FullName -Descending | Select-Object -First 1
    if (!$crt) { throw 'Visual C++ runtime missing' }
    Copy-Item "$($crt.FullName)\*.dll" $dist
    $process = Start-Process "$dist/RouteLoom.exe" -ArgumentList '--smoke-test' -PassThru
    if (!$process.WaitForExit(20000)) { $process.Kill(); throw 'Launch timed out' }
    if ($process.ExitCode) { throw 'Launch failed' }
    $msi = "$PWD/target/engine-win.msi"
    $url = 'https://build.openvpn.net/downloads/releases/OpenVPN-2.7.10-I001-amd64.msi'
    Invoke-WebRequest $url -OutFile $msi
    if ((Get-FileHash $msi).Hash -ne '77b20c83628280422ca04d8979ff61e5871592283231b258eec63afd1e8f3bc3' -or
        (Get-AuthenticodeSignature $msi).Status -ne 'Valid') { throw 'OpenVPN MSI validation failed' }
    # Only extract signed files at build time. Setup does not invoke msiexec
    # or alter features of another installed OpenVPN version.
    Invoke-BuildTool python @('windows/packaging/stage_engine.py', $msi, "$dist/engine",
        '--removal-script', 'target/windows-uninstall.nsh')
    foreach ($file in 'bin/openvpn.exe','bin/openvpnserv.exe','bin/tapctl.exe',
                         'drivers/dco/ovpn-dco.cat','drivers/tap/tap0901.cat') {
        if ((Get-AuthenticodeSignature "$dist/engine/$file").Status -ne 'Valid') {
            throw "OpenVPN signature check failed for $file"
        }
    }
    Invoke-BuildTool "$dist/engine/bin/openvpn.exe" @('--version')
    Copy-Item target/windows-build/Release/RouteLoomProvision.exe target/
    $nsis = "${env:ProgramFiles(x86)}\NSIS\makensis.exe"
    if (!(Test-Path $nsis)) { $nsis = (Get-Command makensis.exe -ErrorAction Stop).Source }
    Invoke-BuildTool $nsis @('/WX','/INPUTCHARSET','UTF8',"/DRELEASE_VERSION=$version",'windows\packaging\setup.nsi')
    foreach ($exe in "$dist/RouteLoom.exe", 'target/RouteLoom-Windows-x64-Setup.exe') {
        $v = (Get-Item $exe).VersionInfo
        $actual = "$($v.FileMajorPart).$($v.FileMinorPart).$($v.FileBuildPart).$($v.FilePrivatePart)"
        if ($actual -ne "$version.0") { throw "Version mismatch in $exe ($actual)" }
    }
    $hash = (Get-FileHash target/RouteLoom-Windows-x64-Setup.exe).Hash.ToLowerInvariant()
    "$hash  RouteLoom-Windows-x64-Setup.exe" | Set-Content target/RouteLoom-Windows-x64-Setup.sha256 -Encoding ascii
} finally {
    Pop-Location
}
