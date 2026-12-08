#ifndef MyAppVersion
  #define MyAppVersion "1.0.0"
#endif

#define MyAppName "Safechild"
#define MyAppPublisher "Safechild (WebGuard Security)"

[Setup]
AppId={{9E8B2D41-7C4A-4B53-8B3F-1F5E72A648C1}
AppName={#MyAppName}
AppVersion={#MyAppVersion}
AppVerName={#MyAppName} v{#MyAppVersion} (WebGuard)
AppPublisher={#MyAppPublisher}
DefaultDirName={autopf}\WebGuard
DisableDirPage=yes
DefaultGroupName={#MyAppName}
AllowNoIcons=yes
LicenseFile=..\LICENSE
OutputDir=..\dist
OutputBaseFilename=Safechild-Setup-v{#MyAppVersion}-x64
SetupIconFile=..\assets\brand\safechild.ico
UninstallDisplayIcon={app}\WebGuardManager.exe
UninstallDisplayName=Safechild (WebGuard Child Protection)
WizardStyle=modern
WizardImageFile=..\assets\brand\installer-banner.bmp
WizardSmallImageFile=..\assets\brand\installer-header.bmp
Compression=lzma2/max
SolidCompression=yes
PrivilegesRequired=admin
ArchitecturesAllowed=x64compatible
ArchitecturesInstallIn64BitMode=x64compatible
CloseApplications=force
DisableProgramGroupPage=yes

[Languages]
Name: "english"; MessagesFile: "compiler:Default.isl"

[CustomMessages]
english.InstallingService=Dang dang ky Windows Service bao ve (WebGuardService)...
english.DesktopShortcut=Tao bieu tuong Safechild Manager ngoai Desktop
english.LaunchManager=Mo Safechild Manager ngay sau khi cai dat

[Tasks]
Name: "desktopicon"; Description: "{cm:DesktopShortcut}"; GroupDescription: "{cm:AdditionalIcons}"

[Files]
Source: "..\dist\WebGuard.exe"; DestDir: "{app}"; Flags: ignoreversion
Source: "..\dist\WebGuardManager.exe"; DestDir: "{app}"; Flags: ignoreversion
Source: "..\assets\brand\safechild.ico"; DestDir: "{app}"; Flags: ignoreversion
Source: "..\README.md"; DestDir: "{app}"; Flags: ignoreversion
Source: "..\LICENSE"; DestDir: "{app}"; Flags: ignoreversion

[Icons]
Name: "{group}\Safechild Manager"; Filename: "{app}\WebGuardManager.exe"; IconFilename: "{app}\safechild.ico"
Name: "{group}\Uninstall Safechild"; Filename: "{uninstallexe}"
Name: "{autodesktop}\Safechild"; Filename: "{app}\WebGuardManager.exe"; IconFilename: "{app}\safechild.ico"; Tasks: desktopicon

[Run]
Filename: "{app}\WebGuard.exe"; Parameters: "install"; StatusMsg: "{cm:InstallingService}"; Flags: runhidden waituntilterminated
Filename: "{app}\WebGuardManager.exe"; Description: "{cm:LaunchManager}"; Flags: nowait postinstall skipifsilent shellexec

[UninstallRun]
Filename: "{app}\WebGuard.exe"; Parameters: "uninstall"; Flags: runhidden waituntilterminated; RunOnceId: "SafechildServiceUninstall"

[Code]
function PrepareToInstall(var NeedsRestart: Boolean): String;
var
  ResultCode: Integer;
begin
  Result := '';
  Exec('taskkill.exe', '/F /IM WebGuardManager.exe', '', SW_HIDE, ewWaitUntilTerminated, ResultCode);
  Exec('taskkill.exe', '/F /IM WebGuard.exe', '', SW_HIDE, ewWaitUntilTerminated, ResultCode);
  Exec('sc.exe', 'stop WebGuardService', '', SW_HIDE, ewWaitUntilTerminated, ResultCode);
  Sleep(600);
end;

