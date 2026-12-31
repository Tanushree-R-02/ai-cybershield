; Run build_windows.bat first, then compile this with Inno Setup (free).
[Setup]
AppName=AI CyberShield
AppVersion=1.0
DefaultDirName={autopf}\AI CyberShield
DefaultGroupName=AI CyberShield
PrivilegesRequired=lowest
OutputBaseFilename=CyberShieldSetup

[Files]
Source: "dist\CyberShield\*"; DestDir: "{app}"; Flags: recursesubdirs

[Icons]
Name: "{group}\AI CyberShield"; Filename: "{app}\CyberShield.exe"
Name: "{autodesktop}\AI CyberShield"; Filename: "{app}\CyberShield.exe"
