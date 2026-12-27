[Setup]
AppName=Bee Send
AppVersion=2.0.0
AppPublisher=bilal987921
AppPublisherURL=https://bilal987921.github.io/bee-send
DefaultDirName={autopf}\Bee Send
DefaultGroupName=Bee Send
OutputDir=dist
OutputBaseFilename=Bee_Send_v2.0_Setup
SetupIconFile=bee_logo.ico
Compression=lzma2
SolidCompression=yes
PrivilegesRequired=lowest

[Files]
Source: "dist\Bee Send.exe"; DestDir: "{app}"; Flags: ignoreversion
Source: "bee_logo.ico"; DestDir: "{app}"; Flags: ignoreversion

[Icons]
Name: "{autoprograms}\Bee Send"; Filename: "{app}\Bee Send.exe"; IconFilename: "{app}\bee_logo.ico"
Name: "{autodesktop}\Bee Send"; Filename: "{app}\Bee Send.exe"; IconFilename: "{app}\bee_logo.ico"; Tasks: desktopicon

[Tasks]
Name: "desktopicon"; Description: "Create a desktop shortcut"; GroupDescription: "Additional icons:"

[Run]
Filename: "{app}\Bee Send.exe"; Description: "Launch Bee Send"; Flags: nowait postinstall skipifsilent
