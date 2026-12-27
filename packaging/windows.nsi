; SPDX-License-Identifier: AGPL-3.0-only
; Built by packaging/windows.sh.
Unicode true
SetCompressor /SOLID lzma
!include MUI2.nsh
!include LogicLib.nsh
!include x64.nsh
!include WinVer.nsh

!define UNKEY "Software\Microsoft\Windows\CurrentVersion\Uninstall\LurewallClient"
Name "Lurewall Client"
OutFile "${OUT}"
InstallDir "$PROGRAMFILES64\Lurewall Client"
RequestExecutionLevel admin ; the one approval: file watching needs it
ManifestDPIAware true
BrandingText "Created by Paul Charydczak"
VIProductVersion "${NUMBER}"
VIAddVersionKey ProductName "Lurewall Client"
VIAddVersionKey FileDescription "Lurewall Client installer"
VIAddVersionKey FileVersion "${VERSION}"
VIAddVersionKey ProductVersion "${VERSION}"
VIAddVersionKey LegalCopyright "Created by Paul Charydczak. AGPL-3.0-only."

!define MUI_ICON "icon.ico"
!define MUI_UNICON "icon.ico"
!define MUI_WELCOMEPAGE_TEXT "This installs Lurewall Client ${VERSION}, a beta.$\r$\n$\r$\nIt places fake passwords and keys on this computer and tells you which program goes after them. It only alerts. It never stops anything by itself.$\r$\n$\r$\nTo see who reads a decoy, it turns on Windows' own file and process auditing while it runs, and puts that back when it quits."
!define MUI_FINISHPAGE_RUN
!define MUI_FINISHPAGE_RUN_TEXT "Open Lurewall Client"
!define MUI_FINISHPAGE_RUN_FUNCTION OpenClient
!insertmacro MUI_PAGE_WELCOME
!insertmacro MUI_PAGE_INSTFILES
!insertmacro MUI_PAGE_FINISH
!insertmacro MUI_UNPAGE_CONFIRM
!insertmacro MUI_UNPAGE_INSTFILES
!insertmacro MUI_LANGUAGE English

Function .onInit
  ${IfNot} ${RunningX64}
  ${OrIfNot} ${AtLeastWin10}
    MessageBox MB_ICONSTOP "Lurewall Client needs 64-bit Windows 10 or later." /SD IDOK
    Abort
  ${EndIf}
  SetRegView 64
  SetShellVarContext all
FunctionEnd

Function un.onInit
  SetRegView 64
  SetShellVarContext all
FunctionEnd

; Through Explorer, so that the client runs as the person and not as administrator.
Function OpenClient
  Exec '"$WINDIR\explorer.exe" "$INSTDIR\lurewall-client.exe"'
FunctionEnd

Section
  ${If} ${FileExists} "$INSTDIR\lurewall-client.exe" ; an update: stop the old one first
    DetailPrint "Stopping the installed version"
    ExecWait '"$INSTDIR\lurewall-client.exe" cleanup keep'
  ${EndIf}
  SetOutPath "$INSTDIR"
  ClearErrors
  File "/oname=lurewall-client.exe" "${EXE}"
  File "/oname=LICENSE.txt" "..\LICENSE"
  ${If} ${Errors}
    MessageBox MB_ICONSTOP "The files could not be written. Quit Lurewall Client and try again." /SD IDOK
    SetErrorLevel 2
    Abort
  ${EndIf}
  WriteUninstaller "$INSTDIR\uninstall.exe"
  WriteRegStr HKLM "${UNKEY}" DisplayName "Lurewall Client"
  WriteRegStr HKLM "${UNKEY}" DisplayVersion "${VERSION}"
  WriteRegStr HKLM "${UNKEY}" Publisher "Paul Charydczak"
  WriteRegStr HKLM "${UNKEY}" DisplayIcon "$INSTDIR\lurewall-client.exe"
  WriteRegStr HKLM "${UNKEY}" InstallLocation "$INSTDIR"
  WriteRegStr HKLM "${UNKEY}" UninstallString '"$INSTDIR\uninstall.exe"'
  WriteRegStr HKLM "${UNKEY}" QuietUninstallString '"$INSTDIR\uninstall.exe" /S'
  WriteRegDWORD HKLM "${UNKEY}" NoModify 1
  WriteRegDWORD HKLM "${UNKEY}" NoRepair 1
  WriteRegDWORD HKLM "${UNKEY}" EstimatedSize 9000
  CreateShortcut "$SMPROGRAMS\Lurewall Client.lnk" "$INSTDIR\lurewall-client.exe"
  DetailPrint "Setting up file watching"
  ExecWait '"$INSTDIR\lurewall-client.exe" setup' $0
  ${If} $0 != 0
    MessageBox MB_ICONEXCLAMATION "File watching could not be set up. The client will ask for approval when you turn it on." /SD IDOK
    SetErrorLevel 3
  ${EndIf}
SectionEnd

Section Uninstall
  DetailPrint "Removing decoys and settings"
  ExecWait '"$INSTDIR\lurewall-client.exe" cleanup' $0
  ${If} $0 != 0
    MessageBox MB_ICONEXCLAMATION "Something could not be removed. A decoy that was changed is left alone, in case it is yours now." /SD IDOK
  ${EndIf}
  Delete "$SMPROGRAMS\Lurewall Client.lnk"
  Delete "$INSTDIR\lurewall-client.exe"
  Delete "$INSTDIR\LICENSE.txt"
  Delete "$INSTDIR\uninstall.exe"
  RMDir "$INSTDIR"
  DeleteRegKey HKLM "${UNKEY}"
SectionEnd
