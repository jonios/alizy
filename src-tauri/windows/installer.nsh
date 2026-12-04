; Alizy NSIS hooks (Tauri bundler). They manage the privileged service and
; the WFP filters around file installation and removal.
;
; Upgrade vs uninstall: installing over an existing Alizy stops the service
; first (its kill-switch filters stay in place while files are replaced) and
; re-registers and starts it afterwards. Only a real uninstall removes the
; service and every filter, route and inbound rule Alizy owns. Tauri's
; installer runs the previous uninstaller with /UPDATE during an upgrade;
; that case is detected and treated as an upgrade.

!include "FileFunc.nsh"
!include "LogicLib.nsh"

!macro NSIS_HOOK_PREINSTALL
  ; An earlier version may be running: stop it so its files can be replaced.
  ${If} ${FileExists} "$INSTDIR\alizyd.exe"
    nsExec::ExecToLog '"$INSTDIR\alizyd.exe" --stop-service'
    Pop $0
  ${EndIf}
!macroend

!macro NSIS_HOOK_POSTINSTALL
  ; The person signed in at the console uses Alizy (not necessarily the
  ; administrator who approved the installer).
  nsExec::ExecToLog '"$INSTDIR\alizyd.exe" --add-console-user'
  Pop $0
  nsExec::ExecToLog '"$INSTDIR\alizyd.exe" --install-service'
  Pop $0
  ${If} $0 != 0
    MessageBox MB_ICONEXCLAMATION|MB_OK "The Alizy VPN service could not be installed (error $0). Run the installer again, or see %ProgramData%\Alizy\alizyd.log." /SD IDOK
  ${EndIf}
!macroend

!macro NSIS_HOOK_PREUNINSTALL
  ${GetParameters} $R0
  ClearErrors
  ${GetOptions} $R0 "/UPDATE" $R1
  ${If} ${Errors}
    ; Real uninstall: the service first (so it cannot re-apply anything),
    ; then every WFP filter, route and Defender rule.
    nsExec::ExecToLog '"$INSTDIR\alizyd.exe" --uninstall-service'
    Pop $0
    nsExec::ExecToLog '"$INSTDIR\alizyd.exe" --remove-firewall'
    Pop $0
  ${Else}
    ; Upgrade: keep the service registration and the kill switch.
    nsExec::ExecToLog '"$INSTDIR\alizyd.exe" --stop-service'
    Pop $0
  ${EndIf}
!macroend
