; RekoAV Lite — Windows Kurulum Sihirbazı (Inno Setup 6)
; Derlemek için: ISCC.exe installer\RekoAV.iss

#define MyAppName "RekoAV Lite"
#define MyAppVersion "2.1.0"
#define MyAppPublisher "rektayzim"
#define MyAppURL "https://github.com/rektayzim/RekoAV"
#define MyAppExeName "RekoAV.exe"

[Setup]
AppId={{8D6B2A4E-9C41-4F27-B3A5-2E9F01D7A410}
AppName={#MyAppName}
AppVersion={#MyAppVersion}
AppVerName={#MyAppName} {#MyAppVersion}
AppPublisher={#MyAppPublisher}
AppPublisherURL={#MyAppURL}
AppSupportURL={#MyAppURL}
AppUpdatesURL={#MyAppURL}
DefaultDirName={localappdata}\Programs\RekoAV
DefaultGroupName={#MyAppName}
DisableProgramGroupPage=yes
PrivilegesRequired=lowest
PrivilegesRequiredOverridesAllowed=dialog
OutputDir=..\dist
OutputBaseFilename=RekoAV-Lite-Setup-{#MyAppVersion}-win64
SetupIconFile=..\rust\assets\rekoav.ico
UninstallDisplayIcon={app}\app\{#MyAppExeName}
UninstallDisplayName={#MyAppName}
WizardStyle=modern
Compression=lzma2/normal
SolidCompression=no
ArchitecturesAllowed=x64compatible
ArchitecturesInstallIn64BitMode=x64compatible
ShowLanguageDialog=yes
CloseApplications=yes
CloseApplicationsFilter=RekoAV.exe,clamd.exe,freshclam.exe
RestartApplications=no
LicenseFile=..\LICENSE

[Languages]
Name: "turkish"; MessagesFile: "compiler:Languages\Turkish.isl"
Name: "english"; MessagesFile: "compiler:Default.isl"
Name: "russian"; MessagesFile: "compiler:Languages\Russian.isl"

[CustomMessages]
turkish.TaskAutoStart=Windows açıldığında RekoAV Lite'ı arka planda başlat
english.TaskAutoStart=Start RekoAV Lite in background when Windows starts
russian.TaskAutoStart=Запускать RekoAV Lite в фоне вместе с Windows
turkish.TaskContextMenu=Sağ tık menüsüne 'RekoAV ile Tara' ekle
english.TaskContextMenu=Add 'Scan with RekoAV' to right-click context menu
russian.TaskContextMenu=Добавить «Проверить в RekoAV» в контекстное меню

[Tasks]
Name: "desktopicon"; Description: "{cm:CreateDesktopIcon}"; GroupDescription: "{cm:AdditionalIcons}"
Name: "autostart"; Description: "{cm:TaskAutoStart}"; GroupDescription: "{cm:AdditionalIcons}"
Name: "contextmenu"; Description: "{cm:TaskContextMenu}"; GroupDescription: "{cm:AdditionalIcons}"

[Files]
; Ana native Rust ikilisi
Source: "..\app\{#MyAppExeName}"; DestDir: "{app}\app"; Flags: ignoreversion

; ClamAV motor ikilileri ve DLL'leri
Source: "..\engine\clamav\clamd.exe"; DestDir: "{app}\engine\clamav"; Flags: ignoreversion
Source: "..\engine\clamav\freshclam.exe"; DestDir: "{app}\engine\clamav"; Flags: ignoreversion
Source: "..\engine\clamav\*.dll"; DestDir: "{app}\engine\clamav"; Flags: ignoreversion
Source: "..\engine\clamav\COPYING.txt"; DestDir: "{app}\engine\clamav"; Flags: ignoreversion
Source: "..\engine\clamav\certs\*"; DestDir: "{app}\engine\clamav\certs"; Flags: ignoreversion recursesubdirs createallsubdirs

; Çevrimdışı hazır Cisco Talos imza veritabanı (CVD zaten sıkıştırılmış olduğu için nocompression ile hızlı kurulum)
Source: "..\engine\clamav\db\*.cvd"; DestDir: "{app}\engine\clamav\db"; Flags: ignoreversion nocompression
Source: "..\engine\clamav\db\*.sign"; DestDir: "{app}\engine\clamav\db"; Flags: ignoreversion skipifsourcedoesntexist

; Lisans ve dokümantasyon
Source: "..\LICENSE"; DestDir: "{app}"; Flags: ignoreversion
Source: "..\README.md"; DestDir: "{app}"; Flags: ignoreversion

[Icons]
Name: "{autoprograms}\{#MyAppName}\{#MyAppName}"; Filename: "{app}\app\{#MyAppExeName}"; WorkingDir: "{app}\app"
Name: "{autodesktop}\RekoAV"; Filename: "{app}\app\{#MyAppExeName}"; WorkingDir: "{app}\app"; Tasks: desktopicon
Name: "{autoprograms}\{#MyAppName}\{cm:UninstallProgram,{#MyAppName}}"; Filename: "{uninstallexe}"

[Registry]
; Otomatik başlangıç
Root: HKCU; Subkey: "Software\Microsoft\Windows\CurrentVersion\Run"; ValueType: string; ValueName: "RekoAV"; ValueData: """{app}\app\{#MyAppExeName}"" --minimized"; Flags: uninsdeletevalue; Tasks: autostart
; Dosya sağ tık menüsü
Root: HKCU; Subkey: "Software\Classes\*\shell\RekoAVScan"; ValueType: string; ValueName: ""; ValueData: "RekoAV ile Tara"; Flags: uninsdeletekey; Tasks: contextmenu
Root: HKCU; Subkey: "Software\Classes\*\shell\RekoAVScan"; ValueType: string; ValueName: "Icon"; ValueData: """{app}\app\{#MyAppExeName}"",0"; Tasks: contextmenu
Root: HKCU; Subkey: "Software\Classes\*\shell\RekoAVScan\command"; ValueType: string; ValueName: ""; ValueData: """{app}\app\{#MyAppExeName}"" --scan ""%1"""; Tasks: contextmenu
; Klasör sağ tık menüsü
Root: HKCU; Subkey: "Software\Classes\Directory\shell\RekoAVScan"; ValueType: string; ValueName: ""; ValueData: "RekoAV ile Tara"; Flags: uninsdeletekey; Tasks: contextmenu
Root: HKCU; Subkey: "Software\Classes\Directory\shell\RekoAVScan"; ValueType: string; ValueName: "Icon"; ValueData: """{app}\app\{#MyAppExeName}"",0"; Tasks: contextmenu
Root: HKCU; Subkey: "Software\Classes\Directory\shell\RekoAVScan\command"; ValueType: string; ValueName: ""; ValueData: """{app}\app\{#MyAppExeName}"" --scan ""%V"""; Tasks: contextmenu

[Run]
Filename: "{app}\app\{#MyAppExeName}"; WorkingDir: "{app}\app"; Description: "{cm:LaunchProgram,{#StringChange(MyAppName, '&', '&&')}}"; Flags: nowait postinstall skipifsilent
