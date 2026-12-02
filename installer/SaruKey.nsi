; -*- coding: utf-8 -*-
; Current-user Modern UI installer, following SaruMD's NSIS distribution style.
Unicode true
RequestExecutionLevel user
ManifestDPIAware true
SetCompressor /SOLID lzma
SetCompressorDictSize 32
CRCCheck on

!include "MUI2.nsh"
!include "LogicLib.nsh"
!include "FileFunc.nsh"
!include "WordFunc.nsh"
!include "x64.nsh"
!include "Sections.nsh"

!ifndef APP_VERSION
  !error "Build with scripts/build-installer.ps1"
!endif
!define UNINSTALL_KEY "Software\Microsoft\Windows\CurrentVersion\Uninstall\${APP_ID}"
!define DESKTOP_SECTION_INDEX 1
Name "${SHORTCUT_NAME}"
OutFile "${OUTPUT_FILE}"
InstallDir "$LOCALAPPDATA\Programs\${INSTALL_FOLDER}"
ShowInstDetails show
ShowUninstDetails show
VIProductVersion "${APP_VERSION}.0"
VIAddVersionKey /LANG=1033 "ProductName" "SaruKey"
VIAddVersionKey /LANG=1033 "CompanyName" "SaruLab"
VIAddVersionKey /LANG=1033 "FileDescription" "SaruKey Setup"
VIAddVersionKey /LANG=1033 "FileVersion" "${APP_VERSION}"
VIAddVersionKey /LANG=1033 "ProductVersion" "${APP_VERSION}"
VIAddVersionKey /LANG=1033 "LegalCopyright" "SaruLab"

Var AppMutexHandle

!define MUI_ABORTWARNING
!define MUI_FINISHPAGE_RUN
!define MUI_FINISHPAGE_RUN_FUNCTION LaunchInstalledApp
!define MUI_FINISHPAGE_RUN_NOTCHECKED
!insertmacro MUI_PAGE_WELCOME
!insertmacro MUI_PAGE_COMPONENTS
!insertmacro MUI_PAGE_INSTFILES
!insertmacro MUI_PAGE_FINISH
!insertmacro MUI_UNPAGE_CONFIRM
!insertmacro MUI_UNPAGE_INSTFILES
!insertmacro MUI_UNPAGE_FINISH
!insertmacro MUI_LANGUAGE "Japanese"
!insertmacro MUI_LANGUAGE "English"

LangString AppFiles ${LANG_JAPANESE} "SaruKey 本体（必須）"
LangString AppFiles ${LANG_ENGLISH} "SaruKey application (required)"
LangString DesktopShortcut ${LANG_JAPANESE} "デスクトップにショートカットを作成"
LangString DesktopShortcut ${LANG_ENGLISH} "Create a desktop shortcut"
LangString AppRunning ${LANG_JAPANESE} "SaruKey またはセットアップが起動中です。通知領域の SaruKey メニューから「終了」を選択してから、再試行してください。"
LangString AppRunning ${LANG_ENGLISH} "SaruKey or its setup is running. Choose Exit from the SaruKey tray menu, then retry."
LangString UnsafePath ${LANG_JAPANESE} "インストール先が正しくないか、リンクが含まれています。セットアップを中止しました。"
LangString UnsafePath ${LANG_ENGLISH} "The installation path is unexpected or contains a link. Setup was stopped."
LangString WrongRegistry ${LANG_JAPANESE} "登録されたインストール先が一致しません。削除は行いません。"
LangString WrongRegistry ${LANG_ENGLISH} "The registered installation path does not match. No files will be removed."
LangString Downgrade ${LANG_JAPANESE} "新しいバージョンが既にインストールされています。古いバージョンへの変更は行いません。"
LangString Downgrade ${LANG_ENGLISH} "A newer version is already installed. Downgrading is not allowed."
LangString InstallFailed ${LANG_JAPANESE} "ファイルを書き込めませんでした。空き容量とアクセス権を確認して再実行してください。"
LangString InstallFailed ${LANG_ENGLISH} "A file could not be written. Check free space and permissions, then run setup again."
LangString RemoveFailed ${LANG_JAPANESE} "使用中のファイルを削除できませんでした。アプリを終了し、アンインストールを再実行してください。"
LangString RemoveFailed ${LANG_ENGLISH} "An installed file could not be removed. Close the application and retry uninstalling."
LangString NeedX64 ${LANG_JAPANESE} "このセットアップには 64 ビット版 Windows が必要です。"
LangString NeedX64 ${LANG_ENGLISH} "This setup requires 64-bit Windows."

!macro DEFINE_HELPERS PREFIX
Function ${PREFIX}SelectLanguage
  System::Call 'kernel32::GetUserDefaultUILanguage() i .r0'
  IntOp $0 $0 & 0x3ff
  StrCmp $0 17 japanese
  StrCpy $LANGUAGE ${LANG_ENGLISH}
  Return
  japanese:
  StrCpy $LANGUAGE ${LANG_JAPANESE}
FunctionEnd

Function ${PREFIX}AcquireAppMutex
  retry:
  System::Call 'kernel32::CreateMutexW(p 0, i 0, w "${APP_MUTEX}") p .r0 ?e'
  Pop $1
  StrCmp $0 0 busy
  StrCmp $1 183 existing acquired
  existing:
    System::Call 'kernel32::CloseHandle(p r0)'
  busy:
    IfSilent cancel
    MessageBox MB_RETRYCANCEL|MB_ICONEXCLAMATION "$(AppRunning)" IDRETRY retry
  cancel:
    SetErrorLevel 2
    Quit
  acquired:
    StrCpy $AppMutexHandle $0
FunctionEnd

Function ${PREFIX}ReleaseAppMutex
  StrCmp $AppMutexHandle "" done
  System::Call 'kernel32::CloseHandle(p $AppMutexHandle)'
  StrCpy $AppMutexHandle ""
  done:
FunctionEnd

; Checks the full path and every existing ancestor before file writes/deletes.
; The generated command manifest contains literal relative paths only.
Function ${PREFIX}ValidatePayloadPath
  Pop $2
  ; NSIS GetFullPathName requires an existing parent. The Win32 equivalent
  ; normalizes fresh-install paths before any directory is created.
  System::Call 'kernel32::GetFullPathNameW(w r2, i ${NSIS_MAX_STRLEN}, w .r4, p 0) i .r3'
  StrCmp $3 0 unsafe
  IntCmp $3 ${NSIS_MAX_STRLEN} unsafe normalized unsafe
  normalized:
  StrCpy $2 $4
  StrLen $3 "$INSTDIR\"
  StrCpy $4 $2 $3
  StrCmp $4 "$INSTDIR\" parent_loop unsafe
  parent_loop:
    System::Call 'kernel32::GetFileAttributesW(w r2) i .r3'
    IntCmp $3 -1 next
    IntOp $3 $3 & 0x400
    IntCmp $3 0 next unsafe unsafe
  next:
    ${GetParent} "$2" $2
    StrCmp $2 "" done parent_loop
  unsafe:
    IfSilent +2
    MessageBox MB_OK|MB_ICONSTOP "$(UnsafePath)"
    SetErrorLevel 3
    Quit
  done:
FunctionEnd

Function ${PREFIX}ValidateInstallDirectory
  System::Call 'kernel32::GetFullPathNameW(w "$LOCALAPPDATA\Programs\${INSTALL_FOLDER}", i ${NSIS_MAX_STRLEN}, w .r0, p 0) i .r5'
  StrCmp $5 0 unsafe
  IntCmp $5 ${NSIS_MAX_STRLEN} unsafe expected_normalized unsafe
  expected_normalized:
  System::Call 'kernel32::GetFullPathNameW(w "$INSTDIR", i ${NSIS_MAX_STRLEN}, w .r1, p 0) i .r5'
  StrCmp $5 0 unsafe
  IntCmp $5 ${NSIS_MAX_STRLEN} unsafe destination_normalized unsafe
  destination_normalized:
  StrCpy $INSTDIR $1
  StrCmp $INSTDIR $0 same unsafe
  same:
    Push "$INSTDIR\SaruKey.exe"
    Call ${PREFIX}ValidatePayloadPath
    Return
  unsafe:
    IfSilent +2
    MessageBox MB_OK|MB_ICONSTOP "$(UnsafePath)"
    SetErrorLevel 3
    Quit
FunctionEnd
!macroend

!insertmacro DEFINE_HELPERS ""
!insertmacro DEFINE_HELPERS "un."

Function .onInit
  SetShellVarContext current
  SetRegView 64
  Call SelectLanguage
  ${IfNot} ${RunningX64}
    IfSilent +2
    MessageBox MB_OK|MB_ICONSTOP "$(NeedX64)"
    SetErrorLevel 4
    Quit
  ${EndIf}
  Call ValidateInstallDirectory
  Call AcquireAppMutex
  ReadRegStr $0 HKCU "${UNINSTALL_KEY}" "InstallLocation"
  StrCmp $0 "" version_check
  StrCmp $0 $INSTDIR version_check
    IfSilent +2
    MessageBox MB_OK|MB_ICONSTOP "$(UnsafePath)"
    SetErrorLevel 3
    Quit
  version_check:
  ReadRegStr $0 HKCU "${UNINSTALL_KEY}" "DisplayVersion"
  StrCmp $0 "" executable_check
  ${VersionCompare} $0 "${APP_VERSION}" $1
  StrCmp $1 1 downgrade executable_check
  executable_check:
  IfFileExists "$INSTDIR\SaruKey.exe" 0 version_done
  ${GetFileVersion} "$INSTDIR\SaruKey.exe" $0
  StrCmp $0 "" version_done
  ${VersionCompare} $0 "${APP_VERSION}.0" $1
  StrCmp $1 1 downgrade version_done
  downgrade:
    IfSilent +2
    MessageBox MB_OK|MB_ICONSTOP "$(Downgrade)"
    SetErrorLevel 5
    Quit
  version_done:
  ${GetParameters} $0
  ${GetOptions} $0 "/DESKTOP=" $1
  StrCmp $1 "1" 0 desktop_done
    SectionSetFlags ${DESKTOP_SECTION_INDEX} ${SF_SELECTED}
  desktop_done:
FunctionEnd

Function CheckInstallErrors
  IfErrors failed done
  failed:
    IfSilent +2
    MessageBox MB_OK|MB_ICONSTOP "$(InstallFailed)"
    SetErrorLevel 6
    Abort
  done:
FunctionEnd

Function .onGUIEnd
  Call ReleaseAppMutex
FunctionEnd

Function LaunchInstalledApp
  Call ReleaseAppMutex
  Exec '"$INSTDIR\SaruKey.exe"'
FunctionEnd

Section "$(AppFiles)" CoreSection
  SectionIn RO
  Call ValidateInstallDirectory
  SetOverwrite on
  !include "${GENERATED_DIR}\install-files.nsh"
  Push "$INSTDIR\.sarukey-installed-files.txt"
  Call ValidatePayloadPath
  ClearErrors
  SetOutPath "$INSTDIR"
  Call CheckInstallErrors
  ClearErrors
  File /oname=.sarukey-installed-files.txt "${GENERATED_DIR}\installed-files.txt"
  Call CheckInstallErrors
  Push "$INSTDIR\Uninstall.exe"
  Call ValidatePayloadPath
  ClearErrors
  WriteUninstaller "$INSTDIR\Uninstall.exe"
  Call CheckInstallErrors
  ClearErrors
  CreateDirectory "$SMPROGRAMS\${SHORTCUT_NAME}"
  CreateShortcut "$SMPROGRAMS\${SHORTCUT_NAME}\${SHORTCUT_NAME}.lnk" "$INSTDIR\SaruKey.exe"
  CreateShortcut "$SMPROGRAMS\${SHORTCUT_NAME}\Uninstall.lnk" "$INSTDIR\Uninstall.exe"
  Call CheckInstallErrors
  ClearErrors
  WriteRegStr HKCU "${UNINSTALL_KEY}" "DisplayName" "${SHORTCUT_NAME}"
  WriteRegStr HKCU "${UNINSTALL_KEY}" "DisplayVersion" "${APP_VERSION}"
  WriteRegStr HKCU "${UNINSTALL_KEY}" "Publisher" "SaruLab"
  WriteRegStr HKCU "${UNINSTALL_KEY}" "InstallLocation" "$INSTDIR"
  WriteRegStr HKCU "${UNINSTALL_KEY}" "DisplayIcon" '"$INSTDIR\SaruKey.exe",0'
  WriteRegStr HKCU "${UNINSTALL_KEY}" "UninstallString" '"$INSTDIR\Uninstall.exe"'
  WriteRegStr HKCU "${UNINSTALL_KEY}" "QuietUninstallString" '"$INSTDIR\Uninstall.exe" /S'
  WriteRegStr HKCU "${UNINSTALL_KEY}" "URLInfoAbout" "https://github.com/sarulab-ou/SaruKey"
  WriteRegDWORD HKCU "${UNINSTALL_KEY}" "NoModify" 1
  WriteRegDWORD HKCU "${UNINSTALL_KEY}" "NoRepair" 1
  WriteRegDWORD HKCU "${UNINSTALL_KEY}" "EstimatedSize" ${INSTALL_SIZE_KB}
  Call CheckInstallErrors
SectionEnd

Section /o "$(DesktopShortcut)" DesktopSection
  ClearErrors
  CreateShortcut "$DESKTOP\${SHORTCUT_NAME}.lnk" "$INSTDIR\SaruKey.exe"
  WriteRegDWORD HKCU "${UNINSTALL_KEY}" "DesktopShortcut" 1
  Call CheckInstallErrors
SectionEnd
!if ${DesktopSection} != ${DESKTOP_SECTION_INDEX}
  !error "Desktop shortcut section index changed"
!endif

Function un.onInit
  SetShellVarContext current
  SetRegView 64
  Call un.SelectLanguage
  Call un.ValidateInstallDirectory
  ReadRegStr $0 HKCU "${UNINSTALL_KEY}" "InstallLocation"
  StrCmp $0 $INSTDIR registered
    IfSilent +2
    MessageBox MB_OK|MB_ICONSTOP "$(WrongRegistry)"
    SetErrorLevel 3
    Quit
  registered:
  Call un.AcquireAppMutex
FunctionEnd

Function un.onGUIEnd
  Call un.ReleaseAppMutex
FunctionEnd

Section "Uninstall"
  Call un.ValidateInstallDirectory
  !include "${GENERATED_DIR}\uninstall-files.nsh"
  ReadRegDWORD $0 HKCU "${UNINSTALL_KEY}" "DesktopShortcut"
  IntCmp $0 1 0 no_desktop no_desktop
    Delete "$DESKTOP\${SHORTCUT_NAME}.lnk"
  no_desktop:
  Delete "$SMPROGRAMS\${SHORTCUT_NAME}\${SHORTCUT_NAME}.lnk"
  Delete "$SMPROGRAMS\${SHORTCUT_NAME}\Uninstall.lnk"
  RMDir "$SMPROGRAMS\${SHORTCUT_NAME}"
  ReadRegStr $0 HKCU "Software\Microsoft\Windows\CurrentVersion\Run" "${APP_ID}"
  StrCmp $0 '"$INSTDIR\SaruKey.exe" --minimized' 0 keep_run
    DeleteRegValue HKCU "Software\Microsoft\Windows\CurrentVersion\Run" "${APP_ID}"
  keep_run:
  Push "$INSTDIR\.sarukey-installed-files.txt"
  Call un.ValidatePayloadPath
  Delete "$INSTDIR\.sarukey-installed-files.txt"
  Push "$INSTDIR\Uninstall.exe"
  Call un.ValidatePayloadPath
  Delete "$INSTDIR\Uninstall.exe"
  DeleteRegKey HKCU "${UNINSTALL_KEY}"
  ; Never recursively remove the installation directory or user data.
  RMDir "$INSTDIR"
SectionEnd
