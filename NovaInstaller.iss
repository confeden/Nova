#define MyAppName "Nova"
#define MyAppVersion "@@APP_VERSION@@"
#define MyAppVersionInfo "@@APP_VERSION_INFO@@"
#define MyAppPublisher "Brent"
#define MyAppExeName "Nova.exe"
#define MyLicenseUrl "https://github.com/confeden/Nova/blob/main/LICENSE"
#define MySourceDir "@@SOURCE_DIR@@"
#define MyOutputDir "@@OUTPUT_DIR@@"
#define MyRepoDir "@@REPO_DIR@@"

[Setup]
AppId={{6C4A94A4-56E3-4A3A-91AF-7E0D34E3B4C2}
AppName={#MyAppName}
AppVersion={#MyAppVersion}
AppVerName={#MyAppName} {#MyAppVersion}
AppPublisher={#MyAppPublisher}
VersionInfoVersion={#MyAppVersionInfo}
VersionInfoProductVersion={#MyAppVersionInfo}
VersionInfoTextVersion={#MyAppVersion}
VersionInfoProductTextVersion={#MyAppVersion}
VersionInfoDescription={#MyAppName} Setup
VersionInfoCompany={#MyAppPublisher}
DefaultDirName={localappdata}\Nova
DefaultGroupName={#MyAppName}
UsePreviousAppDir=yes
UsePreviousGroup=yes
DisableProgramGroupPage=yes
PrivilegesRequired=lowest
PrivilegesRequiredOverridesAllowed=dialog
WizardStyle=modern
Compression=lzma2/max
SolidCompression=yes
CompressionThreads=7
LZMANumBlockThreads=7
ArchitecturesAllowed=x64compatible
ArchitecturesInstallIn64BitMode=x64compatible
OutputDir={#MyOutputDir}
OutputBaseFilename=NovaSetup-{#MyAppVersion}
SetupIconFile={#MyRepoDir}\icon.ico
UninstallDisplayIcon={app}\{#MyAppExeName}
LicenseFile={#MyRepoDir}\LICENSE
CloseApplications=yes
RestartApplications=no
ChangesAssociations=no
ChangesEnvironment=no
DirExistsWarning=no

[Languages]
Name: "russian"; MessagesFile: "compiler:Languages\Russian.isl"
Name: "english"; MessagesFile: "compiler:Default.isl"

[CustomMessages]
english.CreateDesktopShortcut=Create a desktop shortcut
russian.CreateDesktopShortcut=Добавить ярлык на рабочий стол
english.LicenseLink=Open license on GitHub
russian.LicenseLink=Открыть лицензию на GitHub

[Tasks]
Name: "desktopicon"; Description: "{cm:CreateDesktopShortcut}"; GroupDescription: "{cm:AdditionalIcons}"
; On by default for a first install (owner 2026-11-14). An upgrade never touches the shortcut:
; the Startup entry is Nova's own switch in the settings, and a user who turned it off keeps it off.
Name: "startup"; Description: "Запускать Nova вместе с Windows (свёрнутой)"; GroupDescription: "Запуск:"; Check: IsFirstInstall

[Dirs]
Name: "{app}\temp"
Name: "{app}\resources"
Name: "{app}\resources\docs"
Name: "{app}\resources\legal"
Name: "{app}\resources\NovaWFP"
Name: "{app}\resources\NovaWFP\proxy"
Name: "{app}\resources\NovaDivert"
Name: "{app}\resources\tgrelay"
; User-owned: generated WARP/Proton profiles, MASQUE identities and imports live
; here, so the folders survive uninstall. Inno.py stages only the shared pool,
; proton_nodes.json and the relay key into profiles (PROFILES_SHIP_WHITELIST).
Name: "{app}\profiles"; Flags: uninsneveruninstall
Name: "{app}\profiles\MASQUE"; Flags: uninsneveruninstall
Name: "{app}\profiles\AWG Cloudflare"; Flags: uninsneveruninstall
Name: "{app}\profiles\AWG Proton"; Flags: uninsneveruninstall
Name: "{app}\profiles\VLESS"; Flags: uninsneveruninstall
Name: "{app}\profiles\Custom"; Flags: uninsneveruninstall

[Files]
Source: "{#MySourceDir}\*"; DestDir: "{app}"; Excludes: "list\u_main.txt,list\u_second.txt,list\u_direct.txt,ip\u_main.txt,ip\u_second.txt,bin\sing-box.exe,routing_settings.json,README.md,THIRD_PARTY_NOTICES.md,LICENSE,licenses,licenses\*,NovaWFP,NovaWFP\*,NovaDivert,NovaDivert\*,tgrelay,tgrelay\*"; Flags: ignoreversion recursesubdirs createallsubdirs
Source: "{#MySourceDir}\list\u_main.txt"; DestDir: "{app}\list"; Flags: ignoreversion onlyifdoesntexist uninsneveruninstall
Source: "{#MySourceDir}\list\u_second.txt"; DestDir: "{app}\list"; Flags: ignoreversion onlyifdoesntexist uninsneveruninstall
Source: "{#MySourceDir}\list\u_direct.txt"; DestDir: "{app}\list"; Flags: ignoreversion onlyifdoesntexist uninsneveruninstall
Source: "{#MySourceDir}\ip\u_main.txt"; DestDir: "{app}\ip"; Flags: ignoreversion onlyifdoesntexist uninsneveruninstall
Source: "{#MySourceDir}\ip\u_second.txt"; DestDir: "{app}\ip"; Flags: ignoreversion onlyifdoesntexist uninsneveruninstall
Source: "{#MySourceDir}\routing_settings.json"; DestDir: "{app}\temp"; Flags: ignoreversion onlyifdoesntexist uninsneveruninstall
Source: "{#MyRepoDir}\NovaWFP\proxy\*"; DestDir: "{app}\resources\NovaWFP\proxy"; Excludes: "__pycache__\*"; Flags: ignoreversion recursesubdirs createallsubdirs
Source: "{#MyRepoDir}\NovaDivert\*.py"; DestDir: "{app}\resources\NovaDivert"; Flags: ignoreversion
Source: "{#MyRepoDir}\tgrelay\*"; DestDir: "{app}\resources\tgrelay"; Excludes: "__pycache__\*"; Flags: ignoreversion recursesubdirs createallsubdirs
Source: "{#MyRepoDir}\resources\nova_routing_profiles.py"; DestDir: "{app}\resources"; Flags: ignoreversion
Source: "{#MySourceDir}\README.md"; DestDir: "{app}\resources\docs"; Flags: ignoreversion
Source: "{#MySourceDir}\THIRD_PARTY_NOTICES.md"; DestDir: "{app}\resources\legal"; Flags: ignoreversion
Source: "{#MySourceDir}\LICENSE"; DestDir: "{app}\resources\legal"; Flags: ignoreversion
Source: "{#MySourceDir}\licenses\*"; DestDir: "{app}\resources\legal\licenses"; Flags: ignoreversion recursesubdirs createallsubdirs

[InstallDelete]
Type: files; Name: "{app}\nova_deploy_debug.txt"
Type: files; Name: "{app}\routing_settings.json"
Type: filesandordirs; Name: "{app}\resources\fake"
Type: files; Name: "{app}\list\ru.txt"
Type: files; Name: "{app}\list\eu.txt"
Type: files; Name: "{app}\ip\ru.txt"
Type: files; Name: "{app}\ip\eu.txt"
Type: filesandordirs; Name: "{app}\licenses"
Type: filesandordirs; Name: "{app}\NovaWFP"
Type: filesandordirs; Name: "{app}\NovaDivert"
Type: filesandordirs; Name: "{app}\tgrelay"
; Runs before the new files are extracted. Without this, upgrades keep the old
; helper runtime forever - the pre-1.30 copy carried the whole build machine's
; site-packages and weighed ~122 MB.
Type: filesandordirs; Name: "{app}\resources\pyruntime"
Type: filesandordirs; Name: "{app}\resources\setuptools"
Type: filesandordirs; Name: "{app}\resources\*.dist-info"
Type: filesandordirs; Name: "{app}\resources\__pycache__"
; Profiles moved from {app}\awg to {app}\profiles; Nova itself migrates the rest on
; start. Only what earlier installers put into awg is removed here: the WARPv*.conf
; pool (including names retired by later pools) and the keys, so a stale legacy
; relay key can never win the fallback read. User .conf files in awg are left for
; the in-app migration, which moves them to profiles\Custom and removes the empty dir.
; Inno.py refuses to build while nova.pyw still reads awg (require_profile_sources).
Type: files; Name: "{app}\awg\WARPv*.conf"
Type: files; Name: "{app}\awg\opera_relay.key"
Type: files; Name: "{app}\awg\cf_ws.key"
; The shipped pool is overwritten by name only, so a name dropped from a newer pool
; would stay forever: classified "bundled" by its WARPv name, undeletable in the UI
; and kept in the auto round-robin with a revoked key. WARPv* names belong to Nova;
; the current pool is laid down right after this. Nothing else in profiles is
; touched: generated, imported and MASQUE profiles and the keys are the user's.
Type: files; Name: "{app}\profiles\AWG Cloudflare\WARPv*.conf"
; Rendered wireproxy configs of earlier releases. They carry private keys, and temp
; is the folder attached to problem reports (I19); the runtime now renders into
; profiles\.runtime.
Type: filesandordirs; Name: "{app}\temp\awg-runtime"

[Icons]
Name: "{autoprograms}\Nova"; Filename: "{app}\Nova.exe"
Name: "{autodesktop}\Nova"; Filename: "{app}\Nova.exe"; Tasks: desktopicon
Name: "{userstartup}\Nova"; Filename: "{app}\Nova.exe"; Parameters: "--minimized"; Tasks: startup; Check: IsFirstInstall

[Run]
Filename: "{app}\Nova.exe"; Parameters: "--updated"; Description: "Запустить Nova"; Flags: nowait postinstall skipifsilent

[UninstallDelete]
Type: files; Name: "{autodesktop}\Nova.lnk"
Type: files; Name: "{userstartup}\Nova.lnk"
Type: filesandordirs; Name: "{app}\temp"
; The helpers compile .pyc caches next to their scripts at runtime, so the
; directory is not empty by the time Inno removes what it installed.
Type: filesandordirs; Name: "{app}\resources"

[Code]
var
  LicenseLinkLabel: TNewStaticText;
  NovaWasInstalled: Boolean;

function PsQuote(const S: string): string;
begin
  Result := S;
  StringChangeEx(Result, '''', '''''', True);
end;

function ExecHiddenAndWait(const FileName, Params: string): Integer;
var
  ResultCode: Integer;
begin
  if Exec(FileName, Params, '', SW_HIDE, ewWaitUntilTerminated, ResultCode) then
    Result := ResultCode
  else
    Result := -1;
end;

procedure ForceCloseNovaInstallBlockers;
var
  PsExe, Script, Params, ScriptPath: string;
begin
  PsExe := ExpandConstant('{sys}\WindowsPowerShell\v1.0\powershell.exe');
  if not FileExists(PsExe) then
    PsExe := 'powershell.exe';

  Script :=
    '$ErrorActionPreference=''SilentlyContinue''; ' +
    '$procs = Get-Process -Name Nova, winws, opera-proxy*, warp*, nova-go, nova-xray, nova-tor, nova-lyrebird, nova-engine, nova-proxy, nova-tls-terminator -ErrorAction SilentlyContinue; ' +
    '$svc = Get-CimInstance Win32_SystemDriver -Filter "Name=''WinDivert''" -ErrorAction SilentlyContinue; ' +
    'if ($procs -or ($svc -and $svc.State -eq ''Running'')) { ' +
    '  $isAdmin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator); ' +
    '  if (-not $isAdmin) { ' +
    '    Start-Process taskkill -ArgumentList ''/F /IM Nova.exe /IM winws.exe /IM winws_test.exe /IM opera-proxy* /IM warp.exe /IM wireproxy-awg.exe /IM nova-go.exe /IM nova-xray.exe /IM nova-tor.exe /IM nova-lyrebird.exe /IM nova-engine.exe /IM nova-proxy.exe /IM nova-tls-terminator.exe'' -Verb RunAs -WindowStyle Hidden -Wait; ' +
    '    Start-Process sc.exe -ArgumentList ''stop NovaWARP'' -Verb RunAs -WindowStyle Hidden -Wait; ' +
    '    Start-Process sc.exe -ArgumentList ''stop WinDivert'' -Verb RunAs -WindowStyle Hidden -Wait; ' +
    '  } else { ' +
    '    taskkill /F /IM Nova.exe /IM winws.exe /IM winws_test.exe /IM opera-proxy* /IM warp.exe /IM wireproxy-awg.exe /IM nova-go.exe /IM nova-xray.exe /IM nova-tor.exe /IM nova-lyrebird.exe /IM nova-engine.exe /IM nova-proxy.exe /IM nova-tls-terminator.exe; ' +
    '    sc.exe stop NovaWARP; ' +
    '    sc.exe stop WinDivert; ' +
    '  } ' +
    '}';

  ScriptPath := ExpandConstant('{tmp}\nova_cleanup.ps1');
  SaveStringToFile(ScriptPath, Script, False);
  Params := '-NoLogo -NoProfile -NonInteractive -ExecutionPolicy Bypass -WindowStyle Hidden -File "' + ScriptPath + '"';
  ExecHiddenAndWait(PsExe, Params);
  DeleteFile(ScriptPath);
  Sleep(1500); // Give processes time to fully terminate
end;

{ Shared service names left as found (resources/nova_foreign_services.py does the same on exit):
  our warp-svc/warp-cli by path, never the official client's; the WinDivert registration when it
  points into the install dir (other WinDivert programs install their own); a CloudflareWARP an older Nova
  took over is given back to the official client, or deleted when there is none. NovaWARP, Nova's
  own service, is deleted on uninstall. Elevates only when there is something to release. }
procedure ReleaseNovaServices(Uninstalling: Boolean);
var
  PsExe, Script, Params, ScriptPath, UninstallFlag: string;
begin
  PsExe := ExpandConstant('{sys}\WindowsPowerShell\v1.0\powershell.exe');
  if not FileExists(PsExe) then
    PsExe := 'powershell.exe';
  if Uninstalling then
    UninstallFlag := '$true'
  else
    UninstallFlag := '$false';

  Script :=
    '$ErrorActionPreference=''SilentlyContinue''; ' +
    '$app = (''' + PsQuote(ExpandConstant('{app}')) + ''').TrimEnd(''\'').ToLower() + ''\''; ' +
    '$uninstall = ' + UninstallFlag + '; ' +
    'function Ours($n) { $p = (Get-ItemProperty ("HKLM:\SYSTEM\CurrentControlSet\Services\" + $n)).ImagePath; return ($p -and $p.ToLower().Contains($app)) }; ' +
    '$cf = Ours ''CloudflareWARP''; $wd = Ours ''WinDivert''; ' +
    '$nw = $uninstall -and (Test-Path ''HKLM:\SYSTEM\CurrentControlSet\Services\NovaWARP''); ' +
    '$procs = Get-Process warp-svc, warp-cli | Where-Object { $_.Path -and $_.Path.ToLower().StartsWith($app) }; ' +
    'if (-not ($cf -or $wd -or $nw -or $procs)) { exit 0 }; ' +
    '$isAdmin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator); ' +
    'if (-not $isAdmin) { Start-Process powershell.exe -Verb RunAs -Wait -WindowStyle Hidden -ArgumentList (''-NoProfile -ExecutionPolicy Bypass -WindowStyle Hidden -File "'' + $PSCommandPath + ''"''); exit 0 }; ' +
    'sc.exe stop NovaWARP | Out-Null; ' +
    '$procs | Stop-Process -Force; ' +
    'if ($nw) { sc.exe delete NovaWARP | Out-Null }; ' +
    'if ($wd) { sc.exe stop WinDivert | Out-Null; Start-Sleep -Milliseconds 500; sc.exe delete WinDivert | Out-Null }; ' +
    'if ($cf) { ' +
    '  sc.exe stop CloudflareWARP | Out-Null; Start-Sleep -Milliseconds 800; ' +
    '  $pf = $env:ProgramW6432; if (-not $pf) { $pf = $env:ProgramFiles }; ' +
    '  $off = Join-Path $pf ''Cloudflare\Cloudflare WARP\warp-svc.exe''; ' +
    '  if (Test-Path $off) { ' +
    '    Start-Process sc.exe -Wait -WindowStyle Hidden -ArgumentList (''config CloudflareWARP binPath= "'' + $off + ''" start= auto DisplayName= "Cloudflare WARP"''); ' +
    '    sc.exe start CloudflareWARP | Out-Null ' +
    '  } else { sc.exe delete CloudflareWARP | Out-Null } ' +
    '}';

  ScriptPath := ExpandConstant('{tmp}\nova_services.ps1');
  SaveStringToFile(ScriptPath, Script, False);
  Params := '-NoLogo -NoProfile -NonInteractive -ExecutionPolicy Bypass -WindowStyle Hidden -File "' + ScriptPath + '"';
  ExecHiddenAndWait(PsExe, Params);
  DeleteFile(ScriptPath);
end;

procedure OpenLicenseLink(Sender: TObject);
var
  ErrorCode: Integer;
begin
  ShellExec('', '{#MyLicenseUrl}', '', '', SW_SHOWNORMAL, ewNoWait, ErrorCode);
end;

function IsFirstInstall: Boolean;
begin
  Result := not NovaWasInstalled;
end;

function InitializeSetup: Boolean;
var
  UninstallKey: String;
begin
  { Decided before anything is copied: the uninstall key appears only after the first install. }
  UninstallKey := 'Software\Microsoft\Windows\CurrentVersion\Uninstall\{6C4A94A4-56E3-4A3A-91AF-7E0D34E3B4C2}_is1';
  NovaWasInstalled := RegKeyExists(HKCU, UninstallKey) or RegKeyExists(HKLM, UninstallKey);
  Result := True;
end;

function PrepareToInstall(var NeedsRestart: Boolean): String;
begin
  NeedsRestart := False;
  ForceCloseNovaInstallBlockers;
  ReleaseNovaServices(False);
  Result := '';
end;

procedure CurUninstallStepChanged(CurUninstallStep: TUninstallStep);
begin
  if CurUninstallStep = usUninstall then
  begin
    ForceCloseNovaInstallBlockers;
    ReleaseNovaServices(True);
  end;
end;

procedure InitializeWizard;
begin
  if Assigned(WizardForm.LicenseMemo) then
  begin
    LicenseLinkLabel := TNewStaticText.Create(WizardForm.LicenseMemo.Parent);
    LicenseLinkLabel.Parent := WizardForm.LicenseMemo.Parent;
    LicenseLinkLabel.Caption := ExpandConstant('{cm:LicenseLink}');
    LicenseLinkLabel.Cursor := crHand;
    LicenseLinkLabel.Font.Color := clBlue;
    LicenseLinkLabel.Font.Style := [fsUnderline];
    LicenseLinkLabel.Left := WizardForm.LicenseMemo.Left;
    LicenseLinkLabel.AutoSize := True;
    LicenseLinkLabel.Top := WizardForm.LicenseAcceptedRadio.Top - LicenseLinkLabel.Height - ScaleY(6);
    LicenseLinkLabel.OnClick := @OpenLicenseLink;
  end;
end;
