$ErrorActionPreference = 'Stop'
Push-Location (Join-Path $PSScriptRoot '..')
function Invoke-BuildTool([string]$Tool, [string[]]$Arguments) {
    & $Tool @Arguments
    if ($LASTEXITCODE) { throw "$Tool $($Arguments[0]) failed ($LASTEXITCODE)" }
}
try {
    $version = if ($env:RELEASE_VERSION) { $env:RELEASE_VERSION } else { (Get-Content VERSION -Raw).Trim() }
    if ($version -notmatch '^[0-9]+\.[0-9]+\.[0-9]+$') { throw "Invalid version $version" }
    $vswhere = "${env:ProgramFiles(x86)}\Microsoft Visual Studio\Installer\vswhere.exe"
    $tools = @('-latest','-products','*','-requires','Microsoft.VisualStudio.Component.VC.Tools.x86.x64')
    $vs = & $vswhere @tools -property installationPath
    if (!$vs) { throw 'Visual Studio C++ x64 tools missing' }
    $major = ([version](& $vswhere @tools -property installationVersion)).Major
    $generator = switch ($major) {
        17 { 'Visual Studio 17 2022' }
        18 { 'Visual Studio 18 2026' }
        default { throw "Unsupported Visual Studio version $major" }
    }
    Invoke-BuildTool cmake @('-S','windows','-B','target/windows-build','-G',$generator,'-A','x64',"-DCMAKE_GENERATOR_INSTANCE=$vs")
    cmake --build target/windows-build --config Release --parallel | Tee-Object target/native-build.log
    if ($LASTEXITCODE) {
        Get-Content target/native-build.log | Select-String 'error ' | Select-Object -First 10 | ForEach-Object { Write-Host "::error::$_" }
        throw 'C++ build failed'
    }
    ctest --test-dir target/windows-build -C Release --output-on-failure --timeout 60 | Tee-Object target/native-tests.log
    if ($LASTEXITCODE) {
        $log = (Get-Content target/native-tests.log | Select-Object -First 10) -join ' '
        throw "Native tests failed. $log"
    }
    foreach ($folder in 'target/winui-bin','target/windows-dist') {
        if (Test-Path $folder) { Remove-Item -LiteralPath $folder -Force -Recurse }
    }
    ./windows/desktop/build.ps1
    $dist = "$PWD/target/windows-dist"
    Copy-Item target/winui-bin $dist -Recurse
    Get-ChildItem $dist -Recurse -File -Include '*.pdb','*.ilk' | Remove-Item
    Copy-Item -LiteralPath 'target/windows-build/Release/RouteLoomRoutes.exe','assets/RouteLoom.png','LICENSE','windows/README.md' -Destination $dist
    if (!(Test-Path "$dist/Microsoft.UI.Xaml.dll")) { throw 'Missing self-contained WinUI runtime' }
    if (!(Test-Path "$dist/RouteLoom.pri")) { throw 'Missing merged WinUI resources' }
    if (Get-ChildItem $dist -Recurse -Include 'Qt6*.dll','routeloom_win.dll','qwindows.dll') {
        throw 'Unexpected legacy dependency in Windows payload'
    }
    # Include the app-local Visual C++ runtime for PCs without Visual Studio.
    $crt = Get-ChildItem "$vs\VC\Redist\MSVC\*\x64\Microsoft.VC*.CRT" -Directory |
        Sort-Object FullName -Descending | Select-Object -First 1
    if (!$crt) { throw 'Visual C++ runtime missing' }
    Copy-Item "$($crt.FullName)\*.dll" $dist
    $process = Start-Process "$dist/RouteLoom.exe" -ArgumentList '--smoke-test' -WindowStyle Hidden -PassThru
    if (!$process.WaitForExit(20000)) { $process.Kill(); throw 'Launch timed out' }
    if ($process.ExitCode) { throw "Launch failed $($process.ExitCode)" }
    $msi = "$PWD/target/engine-win.msi"
    $url = 'https://build.openvpn.net/downloads/releases/OpenVPN-2.7.10-I001-amd64.msi'
    $expected = '77b20c83628280422ca04d8979ff61e5871592283231b258eec63afd1e8f3bc3'
    if (!(Test-Path -LiteralPath $msi -PathType Leaf) -or (Get-FileHash -LiteralPath $msi).Hash -ne $expected) {
        Invoke-WebRequest $url -OutFile $msi
    }
    if ((Get-FileHash -LiteralPath $msi).Hash -ne $expected -or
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
