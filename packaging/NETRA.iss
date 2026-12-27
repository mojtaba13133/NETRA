; Compile with tools/Publish-NETRA.ps1. Runtime files come only from the isolated publish directory.
#ifndef Payload
  #error Payload is required
#endif
#ifndef Version
  #error Version is required
#endif

[Setup]
AppName=NETRA
AppVersion={#Version}
AppVerName=NETRA {#Version}
VersionInfoVersion={#Version}.0
VersionInfoDescription=NETRA endpoint network monitor
DefaultGroupName=NETRA
SetupIconFile=..\src\NetWatch\Resources\app.ico
UninstallDisplayIcon={app}\NETRA.exe
ArchitecturesAllowed=x64compatible
ArchitecturesInstallIn64BitMode=x64compatible
MinVersion=10.0
DisableProgramGroupPage=yes
WizardStyle=modern
; Independent of the machine UI locale. /LANG=fa and /LANG=ar remain available.
LanguageDetectionMethod=none
UsePreviousLanguage=no
ShowLanguageDialog=no
Compression=lzma2/fast
SolidCompression=yes
RestartApplications=no
LicenseFile=..\LICENSE
#ifdef TestPackage
AppId=NETRAPackageCheck
PrivilegesRequired=lowest
DefaultDirName={localappdata}\NETRAPackageCheck
CreateUninstallRegKey=no
UsePreviousAppDir=no
CloseApplications=no
OutputBaseFilename=NETRA-PackageCheck
#else
AppId={{36C74AD3-DD5F-4791-9CE6-EFC38D946066}
PrivilegesRequired=admin
DefaultDirName={autopf}\NETRA
DisableDirPage=yes
CloseApplications=yes
OutputBaseFilename=NETRA-{#Version}-Setup-x64
#endif

[Languages]
Name: "en"; MessagesFile: "compiler:Default.isl"
Name: "ar"; MessagesFile: "compiler:Languages\Arabic.isl"
Name: "fa"; MessagesFile: "{#Persian}"

[Messages]
fa.WelcomeLabel1=به راه‌اندازی [name] خوش آمدید
fa.ReadyLabel1=برای نصب [name] آماده‌اید.
fa.ReadyLabel2a=برای ادامه، «نصب» را بزنید. برای تغییر گزینه‌ها به مرحلهٔ قبل برگردید.
fa.FinishedLabel=[name] نصب شد. برای انتخاب زبان و تنظیم پایش، برنامه را باز کنید.
fa.ClickFinish=برای خروج از نصب، «پایان» را بزنید.

[CustomMessages]
en.OpenNETRA=Open NETRA to finish setup
fa.OpenNETRA=برای تکمیل راه‌اندازی، NETRA را باز کن
ar.OpenNETRA=افتح NETRA لإكمال الإعداد

[Files]
Source: "{#Payload}\*"; DestDir: "{app}"; Excludes: "portable.flag,*.pdb"; Flags: ignoreversion recursesubdirs createallsubdirs

#ifndef TestPackage
[Tasks]
Name: "desktopicon"; Description: "{cm:CreateDesktopIcon}"; GroupDescription: "{cm:AdditionalIcons}"; Flags: unchecked

[Icons]
Name: "{group}\NETRA"; Filename: "{app}\NETRA.exe"; WorkingDir: "{app}"
Name: "{group}\NETRA Guide"; Filename: "{app}\docs\guide.html"
Name: "{autodesktop}\NETRA"; Filename: "{app}\NETRA.exe"; WorkingDir: "{app}"; Tasks: desktopicon

[Run]
Filename: "{app}\NETRA.exe"; Parameters: "--finish-install"; Description: "{cm:OpenNETRA}"; Flags: postinstall nowait skipifsilent runascurrentuser

[UninstallRun]
Filename: "{app}\NETRA.exe"; Parameters: "--remove-installed-service"; Flags: runhidden waituntilterminated skipifdoesntexist; RunOnceId: "NETRARemoveService"
#endif
