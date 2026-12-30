$ErrorActionPreference = 'Stop'
$vswhere = "${env:ProgramFiles(x86)}\Microsoft Visual Studio\Installer\vswhere.exe"
$vs = & $vswhere -latest -products '*' -requires Microsoft.VisualStudio.Component.VC.Tools.x86.x64 -property installationPath
if (!$vs) { throw 'Visual Studio C++ x64 tools missing' }
nuget restore windows/desktop/packages.config -PackagesDirectory target/winui-packages -NonInteractive -Source https://api.nuget.org/v3/index.json
if ($LASTEXITCODE) { throw 'WinUI package restore failed' }
& "$vs\MSBuild\Current\Bin\MSBuild.exe" windows/desktop/RouteLoom.vcxproj /p:Configuration=Release /p:Platform=x64 "/p:ReleaseNumber=$version" /v:minimal /nologo | Tee-Object target/winui-build.log
if ($LASTEXITCODE) {
    Get-Content target/winui-build.log | Select-String 'error [A-Z]+[0-9]+: [^ ]' | Select-Object -First 8 | ForEach-Object { Write-Host "::error::$_" }
    throw 'WinUI build failed'
}
