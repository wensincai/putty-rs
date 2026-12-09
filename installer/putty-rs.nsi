; putty-rs Windows installer (NSIS 3.x, Unicode)
;
; Build from the repository root:
;   "C:\Program Files (x86)\NSIS\makensis.exe" installer\putty-rs.nsi
;
; The release binaries must be built first:
;   cargo build --release
;
; Output: installer\output\putty-rs-0.1.0-x64-setup.exe

Unicode true

!define APP_NAME        "putty-rs"
!define APP_VERSION     "0.1.0"
!define APP_PUBLISHER   "putty-rs contributors"
!define APP_WEBSITE     "https://github.com/wensincai/putty-rs"
!define REG_UNINSTALL   "Software\Microsoft\Windows\CurrentVersion\Uninstall\putty-rs"
!define REG_APP_PATHS   "Software\Microsoft\Windows\CurrentVersion\App Paths\pt-gui.exe"

Name "${APP_NAME} ${APP_VERSION}"
OutFile "output\putty-rs-${APP_VERSION}-x64-setup.exe"
InstallDir "$PROGRAMFILES64\${APP_NAME}"
InstallDirRegKey HKLM "${REG_UNINSTALL}" "InstallLocation"
RequestExecutionLevel admin
ShowInstDetails show
ShowUninstDetails show
SetCompressor /SOLID lzma

; ---- Version info (shown in Explorer / Windows Security) ----
VIProductVersion "0.1.0.0"
VIFileVersion    "0.1.0.0"
VIAddVersionKey /LANG=2052 "ProductName"     "${APP_NAME}"
VIAddVersionKey /LANG=2052 "ProductVersion"  "${APP_VERSION}"
VIAddVersionKey /LANG=2052 "FileDescription" "${APP_NAME} Windows installer"
VIAddVersionKey /LANG=2052 "FileVersion"     "${APP_VERSION}"
VIAddVersionKey /LANG=2052 "CompanyName"     "${APP_PUBLISHER}"
VIAddVersionKey /LANG=2052 "LegalCopyright"  "Copyright (c) 2026 ${APP_PUBLISHER}"
VIAddVersionKey /LANG=2052 "Comments"        "Installer for ${APP_NAME}. See LICENSE and THIRD_PARTY_NOTICES."

; ---- NSIS libraries ----
!include "LogicLib.nsh"
!include "x64.nsh"
!include "WinMessages.nsh"
!include "StrFunc.nsh"
${Using:StrFunc} UnStrRep

; ---- Modern UI ----
!include "MUI2.nsh"
!define MUI_ABORTWARNING
!define MUI_ICON "${NSISDIR}\Contrib\Graphics\Icons\modern-install-colorful.ico"
!define MUI_UNICON "${NSISDIR}\Contrib\Graphics\Icons\modern-uninstall-colorful.ico"
!define MUI_WELCOMEPAGE_TITLE_3LINES
!define MUI_COMPONENTSPAGE_SMALLDESC
!define MUI_FINISHPAGE_TITLE_3LINES
; The installer runs elevated, so a plain `Exec` would hand the app an
; administrator token — and Windows then refuses every drag from a normal
; Explorer window (UIPI), which shows up as a "no entry" cursor with no drop
; callback at all. Letting Explorer launch it keeps the app at normal integrity.
; `MUI_FINISHPAGE_RUN` must exist (even empty) for the checkbox to appear;
; `_FUNCTION` then decides how it starts.
!define MUI_FINISHPAGE_RUN
!define MUI_FINISHPAGE_RUN_TEXT "启动 putty-rs 图形界面"
!define MUI_FINISHPAGE_RUN_FUNCTION LaunchApp

!insertmacro MUI_PAGE_WELCOME
!insertmacro MUI_PAGE_LICENSE "..\LICENSE"
!insertmacro MUI_PAGE_COMPONENTS
!insertmacro MUI_PAGE_DIRECTORY
!insertmacro MUI_PAGE_INSTFILES
!insertmacro MUI_PAGE_FINISH

!insertmacro MUI_UNPAGE_CONFIRM
!insertmacro MUI_UNPAGE_INSTFILES

!insertmacro MUI_LANGUAGE "SimpChinese"
!insertmacro MUI_LANGUAGE "English"

LangString SEC_MAIN ${LANG_SIMPCHINESE} "putty-rs 核心程序（必选）"
LangString SEC_MAIN ${LANG_ENGLISH}     "putty-rs core files (required)"
LangString SEC_DESC_MAIN ${LANG_SIMPCHINESE} "安装 pt.exe（命令行）与 pt-gui.exe（图形界面）"
LangString SEC_DESC_MAIN ${LANG_ENGLISH}     "Installs pt.exe (CLI) and pt-gui.exe (GUI)"
LangString SEC_DESKTOP ${LANG_SIMPCHINESE} "桌面快捷方式"
LangString SEC_DESKTOP ${LANG_ENGLISH}     "Desktop shortcut"
LangString SEC_DESC_DESKTOP ${LANG_SIMPCHINESE} "在当前用户的桌面创建 pt-gui 快捷方式"
LangString SEC_DESC_DESKTOP ${LANG_ENGLISH}     "Create a pt-gui shortcut on the current user's desktop"
LangString SEC_PATH ${LANG_SIMPCHINESE} "将安装目录加入 PATH（推荐）"
LangString SEC_PATH ${LANG_ENGLISH}     "Add install directory to PATH (recommended)"
LangString SEC_DESC_PATH ${LANG_SIMPCHINESE} "允许在任意命令行窗口直接运行 pt 和 pt-gui"
LangString SEC_DESC_PATH ${LANG_ENGLISH}     "Run pt and pt-gui from any command prompt"

; ---------------------------------------------------------------------------
; Main section (required)
; ---------------------------------------------------------------------------
Section "$(SEC_MAIN)" SecMain
  SectionIn RO

  SetOutPath "$INSTDIR"

  ; The File instructions below are resolved at compile time: makensis fails
  ; with "no files found" if release binaries are missing. No runtime check
  ; is needed (and a relative source path would not exist on the target PC).
  File "..\target\release\pt.exe"
  File "..\target\release\pt-gui.exe"
  File "..\LICENSE"
  File "..\LICENSE-PUTTY"
  File "..\README.md"

  ; Third-party licence for the 192 embedded colour schemes.
  SetOutPath "$INSTDIR\schemes"
  File "..\assets\schemes\LICENSE"

  SetOutPath "$INSTDIR"

  ; Start menu shortcuts (all users).
  CreateDirectory "$SMPROGRAMS\${APP_NAME}"
  CreateShortcut "$SMPROGRAMS\${APP_NAME}\putty-rs.lnk"           "$INSTDIR\pt-gui.exe"
  CreateShortcut "$SMPROGRAMS\${APP_NAME}\putty-rs CLI.lnk"       "$INSTDIR\pt.exe" "" "$INSTDIR\pt.exe" 0
  CreateShortcut "$SMPROGRAMS\${APP_NAME}\Uninstall putty-rs.lnk" "$INSTDIR\uninstall.exe"

  ; App Paths registration so Windows can locate the GUI by name.
  WriteRegStr HKLM "${REG_APP_PATHS}" "" "$INSTDIR\pt-gui.exe"
  WriteRegStr HKLM "${REG_APP_PATHS}" "Path" "$INSTDIR"

  ; Uninstall entry.
  WriteUninstaller "$INSTDIR\uninstall.exe"
  WriteRegStr HKLM "${REG_UNINSTALL}" "DisplayName"     "${APP_NAME} ${APP_VERSION}"
  WriteRegStr HKLM "${REG_UNINSTALL}" "DisplayVersion"  "${APP_VERSION}"
  WriteRegStr HKLM "${REG_UNINSTALL}" "Publisher"       "${APP_PUBLISHER}"
  WriteRegStr HKLM "${REG_UNINSTALL}" "URLInfoAbout"    "${APP_WEBSITE}"
  WriteRegStr HKLM "${REG_UNINSTALL}" "InstallLocation" "$INSTDIR"
  WriteRegStr HKLM "${REG_UNINSTALL}" "UninstallString" '"$INSTDIR\uninstall.exe"'
  WriteRegStr HKLM "${REG_UNINSTALL}" "QuietUninstallString" '"$INSTDIR\uninstall.exe" /S'
  WriteRegDWORD HKLM "${REG_UNINSTALL}" "NoModify" 1
  WriteRegDWORD HKLM "${REG_UNINSTALL}" "NoRepair" 1
  ; Estimated size in KB (2 x release exe + docs + uninstaller).
  WriteRegDWORD HKLM "${REG_UNINSTALL}" "EstimatedSize" 6000
SectionEnd

; ---------------------------------------------------------------------------
; Optional desktop shortcut
; ---------------------------------------------------------------------------
Section "$(SEC_DESKTOP)" SecDesktop
  SetOutPath "$INSTDIR"
  CreateShortcut "$DESKTOP\putty-rs.lnk" "$INSTDIR\pt-gui.exe"
SectionEnd

; ---------------------------------------------------------------------------
; Optional PATH registration (machine scope)
; ---------------------------------------------------------------------------
Section "$(SEC_PATH)" SecPath
  ; Read the existing machine PATH, append our directory once.
  ReadRegStr $0 HKLM "SYSTEM\CurrentControlSet\Control\Session Manager\Environment" "Path"
  WriteRegExpandStr HKLM "SYSTEM\CurrentControlSet\Control\Session Manager\Environment" "Path" "$0;$INSTDIR"

  ; Broadcast WM_SETTINGCHANGE so new processes see the updated PATH.
  SendMessage ${HWND_BROADCAST} ${WM_WININICHANGE} 0 "STR:Environment" /TIMEOUT=2000
SectionEnd

; ---------------------------------------------------------------------------
; Section descriptions
; ---------------------------------------------------------------------------
Function .onInit
  ${IfNot} ${RunningX64}
    MessageBox MB_ICONSTOP "putty-rs requires a 64-bit Windows system."
    Abort
  ${EndIf}
  SetRegView 64
FunctionEnd

!insertmacro MUI_FUNCTION_DESCRIPTION_BEGIN
  !insertmacro MUI_DESCRIPTION_TEXT ${SecMain}    "$(SEC_DESC_MAIN)"
  !insertmacro MUI_DESCRIPTION_TEXT ${SecDesktop} "$(SEC_DESC_DESKTOP)"
  !insertmacro MUI_DESCRIPTION_TEXT ${SecPath}    "$(SEC_DESC_PATH)"
!insertmacro MUI_FUNCTION_DESCRIPTION_END

; ---------------------------------------------------------------------------
; Uninstaller
; ---------------------------------------------------------------------------
Section "Uninstall"
  Delete "$INSTDIR\pt.exe"
  Delete "$INSTDIR\pt-gui.exe"
  Delete "$INSTDIR\LICENSE"
  Delete "$INSTDIR\LICENSE-PUTTY"
  Delete "$INSTDIR\README.md"
  Delete "$INSTDIR\schemes\LICENSE"
  RMDir "$INSTDIR\schemes"

  Delete "$SMPROGRAMS\${APP_NAME}\putty-rs.lnk"
  Delete "$SMPROGRAMS\${APP_NAME}\putty-rs CLI.lnk"
  Delete "$SMPROGRAMS\${APP_NAME}\Uninstall putty-rs.lnk"
  RMDir "$SMPROGRAMS\${APP_NAME}"
  Delete "$DESKTOP\putty-rs.lnk"

  Delete "$INSTDIR\uninstall.exe"
  RMDir "$INSTDIR"

  ; Remove our entry from PATH without touching other entries.
  ReadRegStr $0 HKLM "SYSTEM\CurrentControlSet\Control\Session Manager\Environment" "Path"
  StrCmp $0 "" path_done
  StrCpy $0 "$0;"
  ${UnStrRep} $0 "$0" ";$INSTDIR;" ";"
  StrCpy $1 $0 1 -1
  StrCmp $1 ";" 0 path_done
    StrCpy $0 $0 -1
path_done:
  WriteRegExpandStr HKLM "SYSTEM\CurrentControlSet\Control\Session Manager\Environment" "Path" "$0"
  SendMessage ${HWND_BROADCAST} ${WM_WININICHANGE} 0 "STR:Environment" /TIMEOUT=2000

  DeleteRegKey HKLM "${REG_APP_PATHS}"
  DeleteRegKey HKLM "${REG_UNINSTALL}"
SectionEnd

; ---- Finish page: start the app at normal integrity ----
; `explorer.exe <exe>` is a double-click by the shell, so the process gets the
; shell's token instead of the installer's elevated one. Without this, drops
; from Explorer never reach the window (UIPI).
Function LaunchApp
  Exec 'explorer.exe "$INSTDIR\pt-gui.exe"'
FunctionEnd
