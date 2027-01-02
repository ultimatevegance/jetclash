; Compile with scripts/package-windows.py using the verified portable payload.
; Keep the same AppId and 64-bit registry view across upgrades.
[Setup]
AppId=app.justus.JetClash
AppName=JetClash
AppVersion={#AppVersion}
AppPublisher=JetClash
AppPublisherURL=https://ultimatevegance.github.io/jetclash/
AppSupportURL=https://github.com/ultimatevegance/jetclash/issues
VersionInfoVersion={#AppVersion}.0
VersionInfoDescription=JetClash Setup
SetupIconFile=JetClash.ico
SetupMutex=Global\JetClash-Setup
MinVersion=10.0
ArchitecturesAllowed=x64os
ArchitecturesInstallIn64BitMode=x64os
PrivilegesRequired=admin
DefaultDirName={autopf}\JetClash
UsePreviousAppDir=no
DisableDirPage=yes
DisableProgramGroupPage=yes
DisableWelcomePage=yes
DisableReadyPage=yes
WizardStyle=modern dynamic
WizardSizePercent=110,100
WizardSmallImageFile=..\site\assets\jetclash.png
WizardSmallImageFileDynamicDark=..\site\assets\jetclash.png
WizardImageFile=..\site\assets\jetclash.png
WizardImageFileDynamicDark=..\site\assets\jetclash.png
ShowLanguageDialog=no
UninstallDisplayIcon={app}\jetclash.exe
UninstallDisplayName=JetClash
CloseApplications=no
RestartApplications=no
AllowNoIcons=no
Compression=lzma2/normal
SolidCompression=yes
OutputBaseFilename=JetClash-v{#AppVersion}-windows-x86_64-setup

[Languages]
Name: "en"; MessagesFile: "compiler:Default.isl"
Name: "zh"; MessagesFile: "{#ChineseMessages}"

[CustomMessages]
en.FolderConflict=Setup found a different installation in Program Files\JetClash. Back up the old folder and move it aside before installing. If you use TUN, remove its service in the old app first.
zh.FolderConflict=Program Files\JetClash 中已有其他文件。请先备份并移走原目录。如果使用了 TUN，请先在原应用中卸载 TUN 服务。
en.WrongPath=JetClash needs its protected folder in Program Files. Run Setup without a custom directory.
zh.WrongPath=JetClash 需要安装到 Program Files 下的受保护目录。请不要指定其他安装路径。
en.InUse=Exit JetClash from the system tray and wait for the core to stop, then try again. Setup will leave your connection alone.
zh.InUse=请从系统托盘退出 JetClash，等待内核停止后重试。安装程序不会强行断开连接。
en.RemoveService=In JetClash, open Settings > Network and uninstall the TUN service. Then exit JetClash and try again.
zh.RemoveService=请在 JetClash 的「设置 → 网络」中卸载 TUN 服务，然后退出 JetClash 并重试。
en.NewerVersion=A newer version of JetClash is installed. Use the latest installer.
zh.NewerVersion=本机已有更高版本的 JetClash。请使用最新版本的安装程序。
en.Runtime=Install the Microsoft Visual C++ v14 x64 runtime first, then try again.%nhttps://aka.ms/vc14/vc_redist.x64.exe
zh.Runtime=请先安装 Microsoft Visual C++ v14 x64 运行库，再重试。%nhttps://aka.ms/vc14/vc_redist.x64.exe

[Messages]
en.WizardSelectTasks=Install JetClash
zh.WizardSelectTasks=安装 JetClash
en.SelectTasksDesc=Version {#AppVersion}   ·   Windows x64
zh.SelectTasksDesc=版本 {#AppVersion}   ·   Windows x64
en.SelectTasksLabel2=JetClash will appear in the Start menu for all users. Your subscriptions and network settings will stay the same.%n%nInstallation folder
zh.SelectTasksLabel2=所有用户都可以从开始菜单打开 JetClash。安装后会保留现有订阅和网络设置。%n%n安装位置
en.FinishedHeadingLabel=JetClash is installed
zh.FinishedHeadingLabel=JetClash 已安装
en.FinishedLabel=Open JetClash from the Start menu. You can enable TUN later in Settings > Network.
zh.FinishedLabel=从开始菜单打开 JetClash 即可使用。需要 TUN 时，可在「设置 → 网络」中启用。

[Tasks]
Name: "desktopicon"; Description: "{cm:CreateDesktopIcon}"; Flags: unchecked

[Files]
#include PayloadList

[Icons]
Name: "{commonprograms}\JetClash"; Filename: "{app}\jetclash.exe"; WorkingDir: "{app}"
Name: "{commondesktop}\JetClash"; Filename: "{app}\jetclash.exe"; WorkingDir: "{app}"; Tasks: desktopicon

[Code]
const
  UninstallKey = 'SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\app.justus.JetClash_is1';
  ServiceKey = 'SYSTEM\CurrentControlSet\Services\JetClashTun';

function Attributes(Path: String): LongWord;
  external 'GetFileAttributesW@kernel32.dll stdcall';
function OpenExclusive(Name: String; Access, Share, Security, Disposition, Flags, Template: LongWord): THandle;
  external 'CreateFileW@kernel32.dll stdcall';
function ReleaseFile(Handle: THandle): Boolean;
  external 'CloseHandle@kernel32.dll stdcall';

procedure InitializeWizard;
var
  Size: Integer;
begin
  { Show the actual known folder, including on systems with a non-default drive.
    Keep room for translated text and a single opt-in desktop shortcut. }
  with WizardForm do begin
    SelectTasksLabel.Caption := SelectTasksLabel.Caption + #13#10 +
      ExpandConstant('{autopf}\JetClash');
    Size := AdjustLabelHeight(SelectTasksLabel) + ScaleY(8);
    TasksList.Top := TasksList.Top + Size;
    TasksList.Height := TasksList.Height - Size;
    Size := TasksList.Height - ScaleY(90);
    if Size > 0 then ClientHeight := ClientHeight - Size;
  end;
  { The app icon is square. Use the wizard's scaled dimensions at any DPI. }
  with WizardForm.WizardSmallBitmapImage do begin
    Size := Height * 2 div 3;
    SetBounds(Left + (Width - Size) div 2, Top + (Height - Size) div 2, Size, Size);
  end;
  with WizardForm.WizardBitmapImage2 do begin
    Size := Width * 2 div 3;
    Anchors := [akTop, akLeft];
    SetBounds(Left + (Width - Size) div 2, Top + ScaleY(26), Size, Size);
  end;
end;

procedure CurPageChanged(PageID: Integer);
begin
  { No review page follows the shortcut choice. Tell the user this click installs. }
  if PageID = wpSelectTasks then
    WizardForm.NextButton.Caption := SetupMessage(msgButtonInstall);
end;

function Redirected(const Name: String): Boolean;
var
  Flags: LongWord;
begin
  Flags := Attributes(Name);
  Result := (Flags <> $FFFFFFFF) and ((Flags and $400) <> 0);
end;

function CanReplace(const Name: String): Boolean;
var
  Handle: THandle;
begin
  Result := True;
  if not FileExists(Name) then Exit;
  { OPEN_EXISTING, write access, no sharing. Never truncate or terminate a process. }
  Handle := OpenExclusive(Name, $40000000, 0, 0, 3, 0, 0);
  Result := Handle <> THandle(-1);
  if Result then ReleaseFile(Handle);
end;

function CheckInstall(Removing: Boolean): String;
var
  Root, Previous, Version: String;
  OldVersion, NewVersion: Int64;
  Managed, Registered: Boolean;
begin
  Root := ExpandConstant('{autopf}\JetClash');
  Result := CustomMessage('WrongPath');
  if CompareText(ExpandConstant('{app}'), Root) <> 0 then Exit;
  Managed := RegQueryStringValue(HKLM64, UninstallKey, 'InstallLocation', Previous);
  Registered := RegKeyExists(HKLM64, ServiceKey);
  Result := CustomMessage('RemoveService');
  if (Removing or not Managed) and (Registered or DirExists(Root + '\service-data')) then Exit;
  Result := CustomMessage('FolderConflict');
  if Managed then begin
    if CompareText(RemoveBackslashUnlessRoot(Previous), Root) <> 0 then Exit;
    if not Removing then begin
      if not RegQueryStringValue(HKLM64, UninstallKey, 'DisplayVersion', Version) then Exit;
      if not StrToVersion(Version, OldVersion) or not StrToVersion('{#AppVersion}', NewVersion) then Exit;
      Result := CustomMessage('NewerVersion');
      if ComparePackedVersion(OldVersion, NewVersion) > 0 then Exit;
    end;
  end else if Removing or DirExists(Root) or FileExists(Root) then Exit;

  Result := CustomMessage('FolderConflict');
  if FileExists(Root + '\.portable') or DirExists(Root + '\JetClashData') then Exit;
  { Only check paths this installer can touch. Never walk a user's other folders. }
#include PathChecks
  Result := CustomMessage('InUse');
  if FileExists(Root + '\.service-maintenance') or
     not CanReplace(Root + '\jetclash.exe') or
     not CanReplace(Root + '\jetclash-service.exe') or
     not CanReplace(Root + '\engines\mihomo.exe') then Exit;
  Result := '';
end;

function PrepareToInstall(var NeedsRestart: Boolean): String;
begin
  Result := CheckInstall(False);
  if (Result = '') and not FileExists(ExpandConstant('{sys}\vcruntime140.dll')) then
    Result := CustomMessage('Runtime');
  if Result <> '' then Log(Result);
end;

function InitializeUninstall(): Boolean;
var
  Reason: String;
begin
  Reason := CheckInstall(True);
  Result := Reason = '';
  if not Result then begin
    Log(Reason);
    SuppressibleMsgBox(Reason, mbError, MB_OK, IDOK);
  end;
end;
