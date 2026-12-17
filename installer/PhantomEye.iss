; PhantomEye Inno Setup installer (unsigned).
; Build with build_installer.bat or:
;   ISCC.exe /DMyAppVersion=2.2.1 installer\PhantomEye.iss

#ifndef MyAppVersion
  #define MyAppVersion "2.2.1"
#endif

#define MyAppName "PhantomEye"
#define MyAppPublisher "Egyan07"
#define MyAppURL "https://github.com/Egyan07/PhantomEye"
#define DataDir "C:\SecurityLogs\PhantomEye"

[Setup]
AppId={{2C5FDA77-E238-4412-8381-AD05ACAA263B}
AppName={#MyAppName}
AppVersion={#MyAppVersion}
AppVerName={#MyAppName} {#MyAppVersion}
AppPublisher={#MyAppPublisher}
AppPublisherURL={#MyAppURL}
AppSupportURL={#MyAppURL}/issues
AppUpdatesURL={#MyAppURL}/releases
VersionInfoVersion={#MyAppVersion}
VersionInfoProductVersion={#MyAppVersion}
VersionInfoProductName={#MyAppName}
VersionInfoDescription={#MyAppName} installer
VersionInfoCompany={#MyAppPublisher}
DefaultDirName={autopf}\PhantomEye
ArchitecturesInstallIn64BitMode=x64compatible
DefaultGroupName={#MyAppName}
DisableProgramGroupPage=yes
PrivilegesRequired=admin
MinVersion=10.0
SourceDir=..
OutputDir=installer\Output
OutputBaseFilename=PhantomEye-Setup-{#MyAppVersion}
SetupIconFile=assets\phantom_eye.ico
UninstallDisplayIcon={app}\phantom_eye.ico
UninstallDisplayName={#MyAppName}
Compression=lzma2
SolidCompression=yes
WizardStyle=modern
SetupLogging=yes

[Languages]
Name: "english"; MessagesFile: "compiler:Default.isl"

[Files]
Source: "main.py"; DestDir: "{app}"; Flags: ignoreversion
Source: "phantomeye\*"; DestDir: "{app}\phantomeye"; Flags: ignoreversion recursesubdirs createallsubdirs
Source: "web\*"; DestDir: "{app}\web"; Flags: ignoreversion recursesubdirs createallsubdirs
Source: "installer\Start_PhantomEye.bat"; DestDir: "{app}"; Flags: ignoreversion
Source: "assets\phantom_eye.ico"; DestDir: "{app}"; Flags: ignoreversion
Source: "phantom_logscan.exe"; DestDir: "{app}"; Flags: ignoreversion skipifsourcedoesntexist
Source: "LICENSE"; DestDir: "{app}"; Flags: ignoreversion

[Icons]
Name: "{autoprograms}\PhantomEye"; Filename: "{app}\Start_PhantomEye.bat"; WorkingDir: "{app}"; IconFilename: "{app}\phantom_eye.ico"; Comment: "Open the PhantomEye threat dashboard"
Name: "{autodesktop}\PhantomEye"; Filename: "{app}\Start_PhantomEye.bat"; WorkingDir: "{app}"; IconFilename: "{app}\phantom_eye.ico"; Comment: "Open the PhantomEye threat dashboard"

[Run]
Filename: "python"; Parameters: """{app}\main.py"" --update-feeds"; StatusMsg: "Downloading threat feeds (1-2 minutes)..."; Flags: runhidden waituntilterminated
Filename: "{app}\Start_PhantomEye.bat"; Description: "Launch PhantomEye dashboard"; Flags: nowait postinstall skipifsilent

[UninstallRun]
Filename: "{sys}\schtasks.exe"; Parameters: "/End /TN ""PhantomEye Monitor"""; Flags: runhidden; RunOnceId: "EndMonitor"
Filename: "{sys}\schtasks.exe"; Parameters: "/Delete /TN ""PhantomEye Feed Update"" /F"; Flags: runhidden; RunOnceId: "DeleteFeedUpdate"
Filename: "{sys}\schtasks.exe"; Parameters: "/Delete /TN ""PhantomEye Morning Scan"" /F"; Flags: runhidden; RunOnceId: "DeleteMorningScan"
Filename: "{sys}\schtasks.exe"; Parameters: "/Delete /TN ""PhantomEye Monitor"" /F"; Flags: runhidden; RunOnceId: "DeleteMonitor"
Filename: "{sys}\schtasks.exe"; Parameters: "/Delete /TN ""PhantomEye Events"" /F"; Flags: runhidden; RunOnceId: "DeleteEvents"
Filename: "{sys}\schtasks.exe"; Parameters: "/Delete /TN ""PhantomEye Report"" /F"; Flags: runhidden; RunOnceId: "DeleteReport"
Filename: "{sys}\schtasks.exe"; Parameters: "/Delete /TN ""PhantomEye Sync"" /F"; Flags: runhidden; RunOnceId: "DeleteSync"

[UninstallDelete]
Type: filesandordirs; Name: "{app}\__pycache__"
Type: filesandordirs; Name: "{app}\phantomeye"

[Code]
function InitializeSetup(): Boolean;
var
  ResultCode: Integer;
begin
  Result := True;
  if not Exec('cmd.exe', '/C python --version >nul 2>&1', '', SW_HIDE, ewWaitUntilTerminated, ResultCode) or (ResultCode <> 0) then
  begin
    MsgBox('Python 3.10 or later is required to run PhantomEye.' + #13#10#13#10 +
      'Install Python from https://www.python.org/downloads/ and tick "Add python.exe to PATH", then run this setup again.',
      mbCriticalError, MB_OK);
    Result := False;
    Exit;
  end;
  if not Exec('cmd.exe', '/C python -c "import sys; raise SystemExit(0 if sys.version_info >= (3, 10) else 1)"', '', SW_HIDE, ewWaitUntilTerminated, ResultCode) or (ResultCode <> 0) then
  begin
    MsgBox('Python 3.10 or later is required to run PhantomEye.' + #13#10#13#10 +
      'Install a newer Python from https://www.python.org/downloads/ and tick "Add python.exe to PATH", then run this setup again.',
      mbCriticalError, MB_OK);
    Result := False;
  end;
end;

procedure CreateTask(const TaskName, Command, Schedule: String);
var
  Params: String;
  ResultCode: Integer;
begin
  Params := '/Create /TN "' + TaskName + '" /TR "' + Command + '" ' + Schedule + ' /RU "' + GetEnv('USERDOMAIN') + '\' + GetEnv('USERNAME') + '" /F';
  if not Exec(ExpandConstant('{sys}\schtasks.exe'), Params, '', SW_HIDE, ewWaitUntilTerminated, ResultCode) or (ResultCode <> 0) then
    MsgBox('Could not create the scheduled task "' + TaskName + '". You can still run PhantomEye manually.',
      mbError, MB_OK);
end;

procedure CurStepChanged(CurStep: TSetupStep);
var
  AppDir, PyCmd, PyW: String;
  ResultCode: Integer;
begin
  if CurStep = ssPostInstall then
  begin
    AppDir := ExpandConstant('{app}');
    PyCmd := 'python';
    if Exec('cmd.exe', '/C where pythonw >nul 2>&1', '', SW_HIDE, ewWaitUntilTerminated, ResultCode) and (ResultCode = 0) then
      PyW := 'pythonw'
    else
      PyW := 'python';

    // Stop an old monitor instance before the task is replaced.
    Exec(ExpandConstant('{sys}\schtasks.exe'), '/End /TN "PhantomEye Monitor"', '', SW_HIDE, ewWaitUntilTerminated, ResultCode);

    CreateTask('PhantomEye Feed Update', PyCmd + ' \"' + AppDir + '\main.py\" --update-feeds', '/SC HOURLY /MO 6');
    CreateTask('PhantomEye Morning Scan', PyCmd + ' \"' + AppDir + '\main.py\" --scan', '/SC DAILY /ST 06:00');
    CreateTask('PhantomEye Monitor', PyW + ' \"' + AppDir + '\main.py\" --monitor', '/SC ONLOGON');
    CreateTask('PhantomEye Events', PyCmd + ' \"' + AppDir + '\main.py\" --collect-events', '/SC MINUTE /MO 15');
    CreateTask('PhantomEye Report', PyCmd + ' \"' + AppDir + '\main.py\" --send-report', '/SC DAILY /ST 07:00');
    CreateTask('PhantomEye Sync', PyCmd + ' \"' + AppDir + '\main.py\" --sync-peers', '/SC MINUTE /MO 15');
  end;
end;

procedure CurUninstallStepChanged(CurUninstallStep: TUninstallStep);
var
  DataDir: String;
begin
  if CurUninstallStep = usPostUninstall then
  begin
    DataDir := '{#DataDir}';
    if DirExists(DataDir) then
      if MsgBox('Keep PhantomEye data in ' + DataDir + '?' + #13#10#13#10 +
        'Choose Yes to keep the database, logs, feeds, and reports (recommended).' + #13#10 +
        'Choose No to delete them.', mbConfirmation, MB_YESNO) = IDNO then
        DelTree(DataDir, True, True, True);
  end;
end;
