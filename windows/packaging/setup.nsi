Unicode true
!include "MUI2.nsh"
!include "x64.nsh"
!include "LogicLib.nsh"
Name "RouteLoom"
VIProductVersion "${RELEASE_VERSION}.0"
VIAddVersionKey "ProductName" "RouteLoom"
VIAddVersionKey "FileDescription" "RouteLoom Windows x64 Setup"
VIAddVersionKey "FileVersion" "${RELEASE_VERSION}.0"
VIAddVersionKey "ProductVersion" "${RELEASE_VERSION}"
VIAddVersionKey "LegalCopyright" "RouteLoom contributors"
OutFile "..\..\target\RouteLoom-Windows-x64-Setup.exe"
InstallDir "$PROGRAMFILES64\RouteLoom"
RequestExecutionLevel admin
SetCompressor /SOLID lzma
!define MUI_ICON "RouteLoom.ico"
!define MUI_UNICON "RouteLoom.ico"
!define MUI_WELCOMEPAGE_TEXT "安装 RouteLoom 和 Windows 11 x64 网络组件。将复用正在运行的兼容 OpenVPN 服务，必要时安装独立的 RouteLoom 服务，补充缺少的 DCO 和 TAP 虚拟网卡。不会卸载或覆盖现有 OpenVPN。$\r$\n$\r$\n请先断开 VPN 连接，并从系统托盘退出 RouteLoom。"
!insertmacro MUI_PAGE_WELCOME
!define MUI_DIRECTORYPAGE_TEXT_TOP "选择客户端安装位置。网络服务和路由助手将安装在受保护的 Program Files 目录中。"
!insertmacro MUI_PAGE_DIRECTORY
!insertmacro MUI_PAGE_INSTFILES
!insertmacro MUI_PAGE_FINISH
!insertmacro MUI_UNPAGE_CONFIRM
!insertmacro MUI_UNPAGE_INSTFILES
!insertmacro MUI_LANGUAGE "SimpChinese"

!define APPKEY "Software\Microsoft\Windows\CurrentVersion\Uninstall\RouteLoom"
Var Previous
Var Report
Var Result
Var Details
Var Stage
Var Reason

Function .onInit
  ${IfNot} ${IsNativeAMD64}
    MessageBox MB_ICONSTOP "此安装包适用于 Intel 或 AMD 的 Windows 11 x64，请查看系统类型。" /SD IDOK
    SetErrorLevel 1633
    Abort
  ${EndIf}
  SetRegView 64
  ReadRegStr $Previous HKLM "${APPKEY}" "InstallLocation"
  ${If} $Previous != ""
    StrCpy $INSTDIR "$Previous"
  ${EndIf}
FunctionEnd

!macro Provision task label
  StrCpy $Stage "${label}"
  DetailPrint "$Stage"
  retry_${task}:
  nsExec::ExecToStack '"$PLUGINSDIR\RouteLoomProvision.exe" ${task} "$INSTDIR"'
  Pop $Result
  Pop $Details
  DetailPrint "$Details"
  FileOpen $0 "$Report" a
  FileSeek $0 0 END
  FileWrite $0 "${task}: $Result $Details$\r$\n"
  FileClose $0
  ${If} $Result != "0"
    StrCpy $Reason "请检查 Windows 服务和设备管理器中的网络适配器。"
    ${If} $Result == "error"
      StrCpy $Reason "无法启动安装组件，请检查 Windows 应用控制记录。"
      StrCpy $Result 1603
    ${ElseIf} $Result == 5
      StrCpy $Reason "Windows 拒绝访问，请确认管理员权限或联系设备管理员。"
    ${ElseIf} $Result == 32
      StrCpy $Reason "请从托盘退出 RouteLoom 后重试。"
    ${ElseIf} $Result == 1058
      StrCpy $Reason "RouteLoom 专用服务被禁用，请在服务管理器中检查。"
    ${ElseIf} $Result == 1072
      StrCpy $Reason "服务正在等待删除，请关闭服务管理器或重启电脑后重试。"
    ${ElseIf} $Result == 183
      StrCpy $Reason "专用服务或注册表名称已被占用。为保护现有安装，未覆盖该项。"
    ${ElseIf} $Result == 1920
      StrCpy $Reason "安装目录包含重定向路径，为保护现有文件已停止安装。"
    ${ElseIf} $Result == 4319
      StrCpy $Reason "未找到可用的 DCO 或 TAP 网卡。请检查设备管理器及 $WINDIR\INF\setupapi.dev.log。"
    ${ElseIf} $Result == 1460
      StrCpy $Reason "等待网络组件超时，请稍后重试。"
    ${EndIf}
    MessageBox MB_RETRYCANCEL|MB_ICONSTOP "$Stage 失败（代码 $Result）$\r$\n$Details$\r$\n$Reason$\r$\n日志：$Report" /SD IDCANCEL IDRETRY retry_${task}
    SetErrorLevel $Result
    Quit
  ${EndIf}
!macroend

!macro SetupTools
  SetShellVarContext all
  InitPluginsDir
  SetOutPath "$PLUGINSDIR"
  File /oname=RouteLoomProvision.exe "..\..\target\RouteLoomProvision.exe"
  StrCpy $Report "$TEMP\RouteLoom-Setup.log"
  FileOpen $0 "$Report" a
  FileSeek $0 0 END
  FileWrite $0 "$\r$\n--- RouteLoom Win11 x64 setup r6 ---$\r$\n"
  FileClose $0
!macroend

Section
  ${If} $Previous != ""
  ${AndIf} $Previous != $INSTDIR
    MessageBox MB_ICONSTOP "更改安装位置前请先卸载旧版本。" /SD IDOK
    SetErrorLevel 1603
    Quit
  ${EndIf}
  !insertmacro SetupTools
  !insertmacro Provision prepare "检查现有 RouteLoom"
  SetOutPath "$INSTDIR"
  ; Remove the incremental linker cache included in earlier WinUI builds.
  Delete "$INSTDIR\RouteLoom.ilk"
  File /r /x engine /x RouteLoomRoutes.exe "..\..\target\windows-dist\*"
  SetOutPath "$PROGRAMFILES64\RouteLoom"
  File "..\..\target\windows-dist\RouteLoomRoutes.exe"
  SetOutPath "$PROGRAMFILES64\RouteLoom\engine"
  File /r "..\..\target\windows-dist\engine\*"
  SetOutPath "$INSTDIR"
  WriteUninstaller "$INSTDIR\Uninstall.exe"
  WriteRegStr HKLM "${APPKEY}" "DisplayName" "RouteLoom"
  WriteRegStr HKLM "${APPKEY}" "DisplayVersion" "${RELEASE_VERSION}"
  WriteRegStr HKLM "${APPKEY}" "DisplayIcon" "$INSTDIR\RouteLoom.exe,0"
  WriteRegStr HKLM "${APPKEY}" "InstallLocation" "$INSTDIR"
  WriteRegStr HKLM "${APPKEY}" "UninstallString" '"$INSTDIR\Uninstall.exe"'
  !insertmacro Provision install "配置 OpenVPN 网络组件"
  CreateShortcut "$DESKTOP\RouteLoom.lnk" "$INSTDIR\RouteLoom.exe"
  CreateShortcut "$SMPROGRAMS\RouteLoom.lnk" "$INSTDIR\RouteLoom.exe"
SectionEnd

Section "Uninstall"
  SetRegView 64
  ReadRegStr $Previous HKLM "${APPKEY}" "InstallLocation"
  StrCmp $INSTDIR "$Previous" +2
  Abort
  !insertmacro SetupTools
  !insertmacro Provision remove "移除 RouteLoom 专用服务"
  Delete "$DESKTOP\RouteLoom.lnk"
  Delete "$SMPROGRAMS\RouteLoom.lnk"
  DeleteRegKey HKLM "${APPKEY}"
  !include "..\..\target\windows-uninstall.nsh"
  Delete "$INSTDIR\Uninstall.exe"
  RMDir "$INSTDIR"
  RMDir "$PROGRAMFILES64\RouteLoom"
SectionEnd
