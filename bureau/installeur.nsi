; L'installeur Windows : la fenêtre, le petit Linux de son moteur, et le code de la plateforme qu'elle y installera.
; Pour la personne connectée, sans droits d'administrateur. Construit par le Dockerfile.
Unicode true
!include MUI2.nsh
!define CLE "Software\Microsoft\Windows\CurrentVersion\Uninstall\FORENSIC-X"

Name "FORENSIC-X"
OutFile "${SORTIE}"
InstallDir "$LOCALAPPDATA\Programs\FORENSIC-X"
RequestExecutionLevel user
SetCompressor /SOLID lzma
VIProductVersion "${VERSION}.0"
VIAddVersionKey "ProductName" "FORENSIC-X"
VIAddVersionKey "FileDescription" "Installation de FORENSIC-X"
VIAddVersionKey "FileVersion" "${VERSION}"
VIAddVersionKey "LegalCopyright" ""

!define MUI_ICON icone.ico
!define MUI_UNICON icone.ico
!define MUI_FINISHPAGE_RUN "$INSTDIR\FORENSIC-X.exe"
!insertmacro MUI_PAGE_INSTFILES
!insertmacro MUI_PAGE_FINISH
!insertmacro MUI_UNPAGE_CONFIRM
!insertmacro MUI_UNPAGE_INSTFILES
!insertmacro MUI_LANGUAGE "French"

; La fenêtre tient ce verrou tant qu'elle est ouverte (Programme.cs).
!macro Fermee un
Function ${un}.onInit
  essayer:
  System::Call 'kernel32::OpenMutex(i 0x100000, i 0, t "Local\FORENSIC-X") p.r0'
  ${If} $0 P<> 0
    System::Call 'kernel32::CloseHandle(p r0)'
    MessageBox MB_RETRYCANCEL|MB_ICONEXCLAMATION "FORENSIC-X est ouvert. Fermez sa fenêtre, puis réessayez." /SD IDCANCEL IDRETRY essayer
    Abort
  ${EndIf}
FunctionEnd
!macroend
!insertmacro Fermee ""
!insertmacro Fermee "un"

Section
  RMDir /r "$INSTDIR"
  SetOutPath "$INSTDIR"
  File /r "${CONTENU}/*"
  WriteUninstaller "$INSTDIR\desinstaller.exe"
  CreateShortcut "$DESKTOP\FORENSIC-X.lnk" "$INSTDIR\FORENSIC-X.exe"
  CreateShortcut "$SMPROGRAMS\FORENSIC-X.lnk" "$INSTDIR\FORENSIC-X.exe"
  WriteRegStr HKCU "${CLE}" "DisplayName" "FORENSIC-X"
  WriteRegStr HKCU "${CLE}" "DisplayVersion" "${VERSION}"
  WriteRegStr HKCU "${CLE}" "DisplayIcon" "$INSTDIR\FORENSIC-X.exe"
  WriteRegStr HKCU "${CLE}" "InstallLocation" "$INSTDIR"
  WriteRegStr HKCU "${CLE}" "UninstallString" '"$INSTDIR\desinstaller.exe"'
  WriteRegDWORD HKCU "${CLE}" "NoModify" 1
  WriteRegDWORD HKCU "${CLE}" "NoRepair" 1
SectionEnd

; La plateforme, ses affaires et ses preuves restent dans le moteur intégré ou dans Docker, ainsi que la marque d'une installation interrompue.
Section "Uninstall"
  Delete "$DESKTOP\FORENSIC-X.lnk"
  Delete "$SMPROGRAMS\FORENSIC-X.lnk"
  DeleteRegKey HKCU "${CLE}"
  RMDir /r "$LOCALAPPDATA\FORENSIC-X\navigateur"
  Delete "$LOCALAPPDATA\FORENSIC-X\passerelle.crt"
  Delete "$LOCALAPPDATA\FORENSIC-X\fenetre.txt"
  RMDir "$LOCALAPPDATA\FORENSIC-X"
  RMDir /r "$INSTDIR"
  IfFileExists "$LOCALAPPDATA\FORENSIC-X\linux\*.*" 0 +2
    MessageBox MB_OK|MB_ICONINFORMATION "Vos affaires et vos preuves restent sur ce PC. Réinstallez FORENSIC-X pour les retrouver.$\n$\nPour les effacer pour toujours, tapez dans une invite de commandes :$\nwsl --unregister FORENSIC-X" /SD IDOK
SectionEnd
