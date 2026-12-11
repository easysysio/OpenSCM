# =========================================================
# OpenSCM Client Windows Installer
#
# Interactive: asks for the server URL, organization and, for an agent behind
# an scmproxy, the proxy's certificate fingerprint.
# Silent (1.2.1), as Systems -> New System shows it:
#   scmclient-installer.exe /S /SERVER=https://proxy.dmz:8443 /PIN=39:F7:... /TOKEN=...
#   /SERVER=  server or scmproxy URL (required on a first install)
#   /ORG=     organization (default: default)
#   /PIN=     certificate fingerprint of an scmproxy, or first-use
#   /TOKEN=   enrollment token (auto-approves the system)
# A silent upgrade without them keeps the settings already in the registry.
# =========================================================

!include "MUI2.nsh"
!include "FileFunc.nsh"
!include "nsDialogs.nsh"
!include "LogicLib.nsh"

# --- Build Parameters ---
!ifndef VERSION
    !define VERSION "0.0.0"
!endif


# --- Icon Defenition ---  
!define MUI_ICON "scmclient.ico"
!define MUI_UNICON "scmclient.ico"


# --- Metadata ---
!ifdef INSTALLER_NAME
    OutFile "${INSTALLER_NAME}"
!else
    OutFile "scmclient-installer.exe"
!endif

Name "OpenSCM Agent"
Icon "scmclient.ico"
InstallDir "$PROGRAMFILES64\OpenSCM\Client"
RequestExecutionLevel admin

# --- Variables ---
Var ServerURL
Var Organization
Var Dialog
Var Label1
Var Text1
Var Label2
Var Text2
Var ExistingURL
Var ExistingOrg
Var ProgramData
Var Pin
Var Label3
Var Text3
Var ExistingPin
Var ArgServer
Var ArgOrg
Var ArgPin
Var ArgToken

# --- Pages ---
!insertmacro MUI_PAGE_WELCOME
!insertmacro MUI_PAGE_DIRECTORY
Page custom SetCustom GetCustom
!insertmacro MUI_PAGE_INSTFILES
!insertmacro MUI_PAGE_FINISH
!insertmacro MUI_UNPAGE_CONFIRM
!insertmacro MUI_UNPAGE_INSTFILES
!insertmacro MUI_LANGUAGE "English"

# =========================================================
# COMMAND LINE: /SERVER= /ORG= /PIN= /TOKEN=
# =========================================================
Function .onInit
    ${GetParameters} $R0
    ClearErrors
    ${GetOptions} $R0 "/SERVER=" $ArgServer
    ${If} ${Errors}
        StrCpy $ArgServer ""
    ${EndIf}
    ClearErrors
    ${GetOptions} $R0 "/ORG=" $ArgOrg
    ${If} ${Errors}
        StrCpy $ArgOrg ""
    ${EndIf}
    ClearErrors
    ${GetOptions} $R0 "/PIN=" $ArgPin
    ${If} ${Errors}
        StrCpy $ArgPin ""
    ${EndIf}
    ClearErrors
    ${GetOptions} $R0 "/TOKEN=" $ArgToken
    ${If} ${Errors}
        StrCpy $ArgToken ""
    ${EndIf}
FunctionEnd

# =========================================================
# CUSTOM PAGE: Server URL
# =========================================================
Function SetCustom
    SetRegView 64
    ReadRegStr $ExistingURL HKLM "SOFTWARE\OpenSCM\Client" "ServerURL"
    ReadRegStr $ExistingOrg HKLM "SOFTWARE\OpenSCM\Client" "Organization"
    ReadRegStr $ExistingPin HKLM "SOFTWARE\OpenSCM\Client" "PinCertificate"

    # The command line wins over what is installed
    ${If} $ArgServer != ""
        StrCpy $ExistingURL $ArgServer
    ${EndIf}
    ${If} $ArgOrg != ""
        StrCpy $ExistingOrg $ArgOrg
    ${EndIf}
    ${If} $ArgPin != ""
        StrCpy $ExistingPin $ArgPin
    ${EndIf}

    # Defaults if not already set
    StrCmp $ExistingURL "" 0 +2
        StrCpy $ExistingURL "https://your-openscm-server.com"
    StrCmp $ExistingOrg "" 0 +2
        StrCpy $ExistingOrg "default"

    nsDialogs::Create 1018
    Pop $Dialog

    ${NSD_CreateLabel} 0 0u 100% 10u "Server URL (include https:// and port if not 443):"
    Pop $Label1
    ${NSD_CreateText} 0 12u 100% 12u "$ExistingURL"
    Pop $Text1

    ${NSD_CreateLabel} 0 32u 100% 10u "Organization (leave as 'default' for self-hosted; enter your org slug for Cloud):"
    Pop $Label2
    ${NSD_CreateText} 0 44u 100% 12u "$ExistingOrg"
    Pop $Text2

    ${NSD_CreateLabel} 0 64u 100% 20u "Certificate fingerprint (only when the URL is an scmproxy with a self-signed certificate; leave empty otherwise):"
    Pop $Label3
    ${NSD_CreateText} 0 86u 100% 12u "$ExistingPin"
    Pop $Text3

    nsDialogs::Show
FunctionEnd

Function GetCustom
    ${NSD_GetText} $Text1 $ServerURL
    ${NSD_GetText} $Text2 $Organization
    ${NSD_GetText} $Text3 $Pin
FunctionEnd

# =========================================================
# INSTALLATION SECTION
# =========================================================
Section "Install"
    ReadEnvStr $ProgramData "PROGRAMDATA"
    SetShellVarContext all
    SetRegView 64

    # Silent installs skip the page: take the command line, else keep what is
    # installed. Before 1.2.1 a silent install wrote an empty server URL.
    ${If} ${Silent}
        ReadRegStr $ServerURL HKLM "SOFTWARE\OpenSCM\Client" "ServerURL"
        ReadRegStr $Organization HKLM "SOFTWARE\OpenSCM\Client" "Organization"
        ReadRegStr $Pin HKLM "SOFTWARE\OpenSCM\Client" "PinCertificate"
        ${If} $ArgServer != ""
            StrCpy $ServerURL $ArgServer
        ${EndIf}
        ${If} $ArgOrg != ""
            StrCpy $Organization $ArgOrg
        ${EndIf}
        ${If} $ArgPin != ""
            StrCpy $Pin $ArgPin
        ${EndIf}
    ${EndIf}
    ${If} $Organization == ""
        StrCpy $Organization "default"
    ${EndIf}
    ${If} $ServerURL == ""
        MessageBox MB_OK|MB_ICONSTOP "No server URL: pass /SERVER=https://your-openscm-server" /SD IDOK
        Abort
    ${EndIf}

    # --- 1. PRE-INSTALL: STOP SERVICE & RELEASE LOCKS ---
    DetailPrint "Checking for existing client instance..."

    # Graceful stop via Windows service manager first
    DetailPrint "Stopping OpenSCM Agent service..."
    ExecWait 'sc stop OpenSCMClient'
    Sleep 2000

    # Stop via service wrapper if exists
    IfFileExists "$INSTDIR\scmclient-service.exe" 0 +3
       DetailPrint "Stopping service wrapper..."
       ExecWait '"$INSTDIR\scmclient-service.exe" stop'

    # Force kill any remaining process and wait for OS to release file locks
    DetailPrint "Releasing file locks..."
    ExecWait 'taskkill /F /IM scmclient.exe /T'
    Sleep 3000


    # --- 2. DEPLOY BINARIES ---
    SetOutPath "$INSTDIR"

    File "scmclient.exe"
    File "scmclient-service.exe"
    File "scmclient-service.xml"
    File "scmclient.ico" 

    # --- 3. PERSISTENCE (KEYS & CONFIG) ---
    # Use PROGRAMDATA (C:\ProgramData) — accessible by SYSTEM service account
    CreateDirectory "$ProgramData\OpenSCM\Client"
    CreateDirectory "$ProgramData\OpenSCM\Client\keys"

    # --- 4. REGISTRY UPDATE ---
    # Write all keys that match CURRENT_REGISTRY_KEYS in config.rs
    WriteRegStr HKLM "SOFTWARE\OpenSCM\Client" "ServerURL"    "$ServerURL"
    WriteRegStr HKLM "SOFTWARE\OpenSCM\Client" "Organization" "$Organization"
    WriteRegStr HKLM "SOFTWARE\OpenSCM\Client" "Heartbeat"    "300"
    WriteRegStr HKLM "SOFTWARE\OpenSCM\Client" "LogLevel"     "info"
    WriteRegStr HKLM "SOFTWARE\OpenSCM\Client" "CmdEnabled"   "false"
    # Certificate pin for an scmproxy (1.2.1); empty removes it
    ${If} $Pin != ""
        WriteRegStr HKLM "SOFTWARE\OpenSCM\Client" "PinCertificate" "$Pin"
    ${Else}
        DeleteRegValue HKLM "SOFTWARE\OpenSCM\Client" "PinCertificate"
    ${EndIf}
    # Enrollment token from /TOKEN= only; never removed here
    ${If} $ArgToken != ""
        WriteRegStr HKLM "SOFTWARE\OpenSCM\Client" "EnrollmentToken" "$ArgToken"
    ${EndIf}
    # NOTE: KeyPath was removed — key storage path is a hardcoded constant in the binary

    # --- 5. SERVICE RESTART ---
    DetailPrint "Registering and starting OpenSCM Agent service..."
    ExecWait '"$INSTDIR\scmclient-service.exe" install'
    ExecWait '"$INSTDIR\scmclient-service.exe" start'

    # --- 6. UNINSTALLER ---
    WriteUninstaller "$INSTDIR\uninstall.exe"

    WriteRegStr HKLM "Software\Microsoft\Windows\CurrentVersion\Uninstall\OpenSCM-Client" "DisplayName" "OpenSCM Agent"
    WriteRegStr HKLM "Software\Microsoft\Windows\CurrentVersion\Uninstall\OpenSCM-Client" "UninstallString" "$\"$INSTDIR\uninstall.exe$\""
    WriteRegStr HKLM "Software\Microsoft\Windows\CurrentVersion\Uninstall\OpenSCM-Client" "QuietUninstallString" "$\"$INSTDIR\uninstall.exe$\" /S"
    WriteRegStr HKLM "Software\Microsoft\Windows\CurrentVersion\Uninstall\OpenSCM-Client" "InstallLocation" "$INSTDIR"
    WriteRegStr HKLM "Software\Microsoft\Windows\CurrentVersion\Uninstall\OpenSCM-Client" "DisplayVersion" "${VERSION}"
    WriteRegStr HKLM "Software\Microsoft\Windows\CurrentVersion\Uninstall\OpenSCM-Client" "Publisher" "OpenSCM"
    WriteRegStr HKLM "Software\Microsoft\Windows\CurrentVersion\Uninstall\OpenSCM-Client" "URLInfoAbout" "https://openscm.io"
    WriteRegStr HKLM "Software\Microsoft\Windows\CurrentVersion\Uninstall\OpenSCM-Client" "HelpLink" "https://openscm.io/docs"
    WriteRegStr HKLM "Software\Microsoft\Windows\CurrentVersion\Uninstall\OpenSCM-Client" "DisplayName" "OpenSCM Agent"
    WriteRegStr HKLM "Software\Microsoft\Windows\CurrentVersion\Uninstall\OpenSCM-Client" "DisplayIcon" "$INSTDIR\scmclient.ico"
    WriteRegDWORD HKLM "Software\Microsoft\Windows\CurrentVersion\Uninstall\OpenSCM-Client" "NoModify" 1
    WriteRegDWORD HKLM "Software\Microsoft\Windows\CurrentVersion\Uninstall\OpenSCM-Client" "NoRepair" 1

SectionEnd

# =========================================================
# UNINSTALLATION SECTION
# =========================================================
Section "Uninstall"
    SetShellVarContext all
    SetRegView 64

    # 1. Stop and remove service
    DetailPrint "Removing OpenSCM Agent service..."
    ExecWait '"$INSTDIR\scmclient-service.exe" stop'
    ExecWait '"$INSTDIR\scmclient-service.exe" uninstall'

    # 2. Delete binaries
    Delete "$INSTDIR\scmclient.exe"
    Delete "$INSTDIR\scmclient-service.exe"
    Delete "$INSTDIR\scmclient-service.xml"
    Delete "$INSTDIR\scmclient.ico"
    Delete "$INSTDIR\uninstall.exe"

    # 3. Remove registry keys
    DeleteRegKey HKLM "Software\Microsoft\Windows\CurrentVersion\Uninstall\OpenSCM-Client"
    DeleteRegKey HKLM "Software\OpenSCM\Client"

    # 4. Remove install directory
    RMDir "$INSTDIR"

    # NOTE: $COMMONAPPDATA\OpenSCM\Client\keys is intentionally preserved
    # Keys survive uninstall so reinstall doesn't require re-registration

SectionEnd
