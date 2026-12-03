; -*- coding: utf-8 -*-
Unicode true
RequestExecutionLevel admin
ManifestDPIAware true
SetCompressor /SOLID lzma
SetCompressorDictSize 32
CRCCheck on
!include "MUI2.nsh"
!include "LogicLib.nsh"
!include "x64.nsh"
!include "Sections.nsh"
!ifndef APP_VERSION
  !error "Use scripts/build-installer.ps1"
!endif
Name "SaruKey"
OutFile "${OUTPUT_FILE}"
InstallDir "$PROGRAMFILES64\SaruKey"
ShowInstDetails show
ShowUninstDetails show
VIProductVersion "${APP_VERSION}.0"
VIAddVersionKey /LANG=1033 "ProductName" "SaruKey"
VIAddVersionKey /LANG=1033 "CompanyName" "SaruLab"
VIAddVersionKey /LANG=1033 "FileDescription" "SaruKey Setup"
VIAddVersionKey /LANG=1033 "FileVersion" "${APP_VERSION}"
VIAddVersionKey /LANG=1033 "ProductVersion" "${APP_VERSION}"
VIAddVersionKey /LANG=1033 "LegalCopyright" "SaruLab"
Var SetupArguments
Var BootstrapDir
Var BootstrapOwned
!define MUI_ABORTWARNING
!insertmacro MUI_PAGE_WELCOME
!insertmacro MUI_PAGE_COMPONENTS
!insertmacro MUI_PAGE_INSTFILES
!insertmacro MUI_PAGE_FINISH
!insertmacro MUI_UNPAGE_CONFIRM
!insertmacro MUI_UNPAGE_INSTFILES
!insertmacro MUI_UNPAGE_FINISH
!insertmacro MUI_LANGUAGE "Japanese"
!insertmacro MUI_LANGUAGE "English"
LangString CoreFiles ${LANG_JAPANESE} "SaruKey と受信サービス（必須）"
LangString CoreFiles ${LANG_ENGLISH} "SaruKey and receiver services (required)"
LangString DesktopLink ${LANG_JAPANESE} "全ユーザーのデスクトップにショートカットを作成"
LangString DesktopLink ${LANG_ENGLISH} "Create an all-users desktop shortcut"
LangString SasOption ${LANG_JAPANESE} "サービスから Ctrl+Alt+Del の送信を許可（既存の制限は変更しません）"
LangString SasOption ${LANG_ENGLISH} "Allow service Ctrl+Alt+Del requests (preserve existing restrictions)"
LangString Failed ${LANG_JAPANESE} "セットアップに失敗しました。SaruKey を終了して再試行してください。詳細: C:\ProgramData\SaruKey\Setup\setup.log"
LangString Failed ${LANG_ENGLISH} "Setup failed. Exit SaruKey and retry. Details: C:\ProgramData\SaruKey\Setup\setup.log"
!macro INIT PREFIX HELPER
Function ${PREFIX}.onInit
  SetRegView 64
  SetShellVarContext all
  System::Call 'kernel32::GetUserDefaultUILanguage() i .r0'
  IntOp $0 $0 & 0x3ff
  StrCpy $LANGUAGE ${LANG_ENGLISH}
  StrCmp $0 17 0 +2
  StrCpy $LANGUAGE ${LANG_JAPANESE}
  ${IfNot} ${RunningX64}
    SetErrorLevel 4
    Quit
  ${EndIf}
  ; NSIS uses a 32-bit Unicode stub. Set this elevated process's default owner
  ; to Administrators before extracting files, so the unelevated identity does
  ; not retain implicit owner/WRITE_DAC rights on helper DLLs or Uninstall.exe.
  System::Call 'kernel32::GetCurrentProcess() p .r0'
  System::Call 'advapi32::OpenProcessToken(p r0, i 0x0080, *p .r1) i .r4'
  StrCmp $4 0 owner_failed
  System::Call 'advapi32::ConvertStringSidToSidW(w "S-1-5-32-544", *p .r2) i .r4'
  StrCmp $4 0 owner_close
  System::Call '*(p r2) p .r3'
  System::Call 'advapi32::SetTokenInformation(p r1, i 4, p r3, i ${NSIS_PTR_SIZE}) i .r4'
  System::Free $3
  System::Call 'kernel32::LocalFree(p r2)'
  owner_close:
  System::Call 'kernel32::CloseHandle(p r1)'
  StrCmp $4 0 owner_failed owner_ready
  owner_failed:
    SetErrorLevel 6
    Quit
  owner_ready:
  ; Fixed machine path: /D cannot target an unrelated directory.
  StrCmp $INSTDIR "$PROGRAMFILES64\SaruKey" +3
    SetErrorLevel 3
    Quit
FunctionEnd
Function ${HELPER}CleanupBootstrap
  StrCmp $BootstrapOwned "1" 0 done
  SetOutPath "$TEMP"
  ExecWait `"$WINDIR\Sysnative\WindowsPowerShell\v1.0\powershell.exe" -NoProfile -NonInteractive -WindowStyle Hidden -Command "${BOOTSTRAP_CLEAN}"` $0
  StrCmp $0 0 0 done
  StrCpy $BootstrapOwned ""
  done:
FunctionEnd
Function ${PREFIX}.onGUIEnd
  Call ${HELPER}CleanupBootstrap
FunctionEnd
!macroend
!insertmacro INIT "" ""
!insertmacro INIT "un" "un."
Section "$(CoreFiles)" CoreSection
  SectionIn RO
  StrCpy $BootstrapDir "$PROGRAMFILES64\SaruKey.Setup.${BOOTSTRAP_ID}"
  ClearErrors
  ExecWait `"$WINDIR\Sysnative\WindowsPowerShell\v1.0\powershell.exe" -NoProfile -NonInteractive -WindowStyle Hidden -Command "${BOOTSTRAP_CREATE}"` $0
  IfErrors bootstrap_failed
  StrCmp $0 0 bootstrap_ready
  bootstrap_failed:
    SetErrorLevel 6
    Abort
  bootstrap_ready:
  StrCpy $BootstrapOwned "1"
  !include "${GENERATED_DIR}\extract-payload.nsh"
  ClearErrors
  WriteUninstaller "$BootstrapDir\payload\Uninstall.exe"
  IfErrors 0 +3
    SetErrorLevel 6
    Abort
  StrCpy $SetupArguments ""
  SectionGetFlags 1 $0
  IntOp $0 $0 & ${SF_SELECTED}
  StrCmp $0 0 +2
    StrCpy $SetupArguments "$SetupArguments --desktop"
  SectionGetFlags 2 $0
  IntOp $0 $0 & ${SF_SELECTED}
  StrCmp $0 0 +2
    StrCpy $SetupArguments "$SetupArguments --enable-sas"
  ; RequestExecutionLevel admin has already completed UAC before this helper
  ; can stage files, stop services, replace the installation, or change policy.
  ClearErrors
  ExecWait '"$BootstrapDir\payload\SaruKey.Setup.exe" install --payload "$BootstrapDir\payload" $SetupArguments' $0
  IfErrors failed
  StrCmp $0 0 done
  failed:
    Call CleanupBootstrap
    IfSilent +2
      MessageBox MB_OK|MB_ICONSTOP "$(Failed)"
    SetErrorLevel 6
    Abort
  done:
  Call CleanupBootstrap
SectionEnd
Section /o "$(DesktopLink)" DesktopSection
SectionEnd
Section /o "$(SasOption)" SasSection
SectionEnd
Section "Uninstall"
  StrCpy $BootstrapDir "$PROGRAMFILES64\SaruKey.Setup.${BOOTSTRAP_ID}"
  ClearErrors
  ExecWait `"$WINDIR\Sysnative\WindowsPowerShell\v1.0\powershell.exe" -NoProfile -NonInteractive -WindowStyle Hidden -Command "${BOOTSTRAP_CREATE}"` $0
  IfErrors bootstrap_failed
  StrCmp $0 0 bootstrap_ready
  bootstrap_failed:
    SetErrorLevel 6
    Abort
  bootstrap_ready:
  StrCpy $BootstrapOwned "1"
  !include "${GENERATED_DIR}\extract-helper.nsh"
  ClearErrors
  ExecWait '"$BootstrapDir\helper\SaruKey.Setup.exe" uninstall' $0
  IfErrors failed
  StrCmp $0 0 done
  failed:
    Call un.CleanupBootstrap
    IfSilent +2
      MessageBox MB_OK|MB_ICONSTOP "$(Failed)"
    SetErrorLevel 6
    Abort
  done:
  Call un.CleanupBootstrap
SectionEnd
