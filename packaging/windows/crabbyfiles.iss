; Inno Setup script for CrabbyFiles + the Crabby suite (Windows).
; Build:  ISCC.exe packaging\windows\crabbyfiles.iss
; Expects EVERY suite binary at target\release\<binary>.exe plus
; target\release\crabby_shell.dll (the Explorer thumbnail COM
; server; it must install beside crabbyfiles.exe):
;   cargo build --release -p crabbyfiles -p crabby-shell-dll -p crabby-archive -p crabby-browser -p crabby-calculator -p crabby-calendar -p crabby-clipboard -p crabby-clock -p crabby-image-viewer -p crabby-mail -p crabby-media -p crabby-notes -p crabby-office -p crabby-paint -p crabby-pdf -p crabby-terminal -p crabby-text-editor -p crabby-backup -p crabby-devmgr -p crabby-diskmgr -p crabby-eventviewer -p crabby-firewall -p crabby-recovery -p crabby-security -p crabby-services -p crabby-store -p crabby-task-manager -p crabby-installer -p crabby-agent -p crabby-agent-host -p crabby-compat -p crabby-shell -p crabby-launcher -p crabby-notifications -p crabby-quicksettings -p crabby-search -p crabby-widgets -p crabby-wm -p crabby-lock -p crabby-login
; (native on Windows, or the windows-gnu cross target with the
; outputs copied to target\release\). ISCC compiles every
; [Files] entry into the installer even if its component is
; deselected at install time, so a missing optional exe fails
; the installer build, and "CrabbyFiles only" saves disk space,
; not download size. For a portable zip instead, see
; package-zip.ps1 / package-zip.sh (core only).
; (-p crabby-agent builds both crabby-agent.exe and the
; headless crabby-agent-mcp.exe; the agent tools are
; tools components with no Start Menu shortcuts.)
; App catalog: packaging/suite-apps.tsv (checked against this
; file by packaging/check-suite-catalog.py). See
; installer-notes.md before shipping.
;
; Silent / scripted installs (winget-ready, see winget/README.md):
;   setup.exe /VERYSILENT /SUPPRESSMSGBOXES /NORESTART
;       full suite apps + tools (shell layer NOT included)
;   setup.exe /VERYSILENT ... /TYPE=compact
;       CrabbyFiles core only
;   setup.exe /VERYSILENT ... /COMPONENTS="core,apps,apps\terminal,tools,tools\task_manager"
;       exactly those components (include parent groups; core is
;       fixed and installs regardless). Add "shell" for the
;       opt-in Crabby Shell layer (crabby-shell plus its launcher/
;       notifications/quicksettings/search/widgets/wm/lock/login
;       surfaces, which get no Start Menu shortcuts).
;   /TASKS="desktopicon,folderassoc,fileassoc"  optional tasks (off)
;   /CURRENTUSER | /ALLUSERS, /DIR="C:\path"  scope / location
; Uninstall: unins000.exe /VERYSILENT /SUPPRESSMSGBOXES /NORESTART

#define AppName "CrabbyFiles"
#define AppVersion "0.2.0"
#define AppPublisher "Roshan Kumar Singh"
#define AppExeName "crabbyfiles.exe"
#define ShellDllName "crabby_shell.dll"
#define RepoRoot "..\.."

; Stub-marker guard: build-installer.ps1 -StubBinaries copies
; where.exe over every catalog exe and leaves this marker. A
; direct ISCC compile over those stubs would produce a
; publishable-looking setup.exe full of stubs, so refuse at
; preprocessor time. Only build-installer.ps1's explicit
; -StubBinaries mode passes /DAllowStubBinaries.
#ifexist RepoRoot + "\target\release\.crabby-stub-binaries"
#ifndef AllowStubBinaries
#error Stub binaries marker present (target\release\.crabby-stub-binaries): rebuild the real suite and delete the marker, or compile via build-installer.ps1 -StubBinaries for a stub smoke build.
#endif
#endif

[Setup]
; AppId is the upgrade/uninstall identity: do not change it for
; the suite, or existing installs stop upgrading in place.
AppId={{8F3A2C41-6D5E-4B7A-9C1D-2E4F6A8B0C12}
AppName={#AppName}
AppVersion={#AppVersion}
AppPublisher={#AppPublisher}
AppPublisherURL=https://crabbyfiles.com
AppSupportURL=https://github.com/crabbyfiles/crabbyfiles/issues
AppUpdatesURL=https://github.com/crabbyfiles/crabbyfiles/releases
VersionInfoVersion={#AppVersion}.0
VersionInfoProductName={#AppName}
VersionInfoProductVersion={#AppVersion}.0
DefaultDirName={autopf}\{#AppName}
; Suite shortcuts live in the existing CrabbyFiles Start Menu
; group so upgrades keep cleaning up the same folder.
DefaultGroupName={#AppName}
DisableProgramGroupPage=yes
LicenseFile={#RepoRoot}\LICENSE
OutputDir={#RepoRoot}\dist
OutputBaseFilename=crabbyfiles-{#AppVersion}-setup
Compression=lzma2
SolidCompression=yes
WizardStyle=modern
ArchitecturesAllowed=x64compatible
ArchitecturesInstallIn64BitMode=x64compatible
; Windows 10 1809 (build 17763) floor: the oldest Windows the
; suite is expected to run on; older builds get Inno's
; version refusal instead of a broken install.
MinVersion=10.0.17763
; Per-user install by default; no admin rights needed.
PrivilegesRequired=lowest
PrivilegesRequiredOverridesAllowed=dialog commandline
UninstallDisplayIcon={app}\{#AppExeName}
UninstallDisplayName={#AppName} {#AppVersion}
CloseApplications=yes
RestartApplications=no
SetupIconFile={#RepoRoot}\assets\icons\crabbyfiles.ico
; NOTE: installer is unsigned until Authenticode signing exists;
; SmartScreen will warn. Never imply otherwise in release notes.

[Languages]
Name: "english"; MessagesFile: "compiler:Default.isl"

[Messages]
; Unsigned-build honesty in the wizard itself (no extra
; InfoBeforeFile to keep in sync): SmartScreen will already
; have warned; say plainly why and what to verify.
WelcomeLabel2=This will install [name/ver] on your computer.%n%nThis build is unsigned: Windows SmartScreen may warn that the publisher is unknown. That is expected until code signing exists, but only continue if you downloaded this installer from the official CrabbyFiles GitHub release and its SHA-256 matches that release's SHA256SUMS.txt.%n%nIt is recommended that you close all other applications before continuing.

[Types]
Name: "full"; Description: "CrabbyFiles + suite apps and tools"
Name: "compact"; Description: "CrabbyFiles only"
Name: "custom"; Description: "Custom selection"; Flags: iscustom

[Components]
Name: "core"; Description: "CrabbyFiles (core file explorer, always installed)"; Types: full compact custom; Flags: fixed
Name: "apps"; Description: "Suite apps"; Types: full
Name: "apps\archive"; Description: "Crabby Archive: Archive manager (ZIP, TAR, gzip, xz, bzip2, zstd, 7z, RAR5)"; Types: full
Name: "apps\browser"; Description: "Crabby Browser: Tabbed browser shell on the Crabby UI engine"; Types: full
Name: "apps\calculator"; Description: "Crabby Calculator: Standard, scientific and programmer calculator with unit conversion"; Types: full
Name: "apps\calendar"; Description: "Crabby Calendar: Calendar with recurrence, reminders and ICS import/export"; Types: full
Name: "apps\clipboard"; Description: "Crabby Clipboard: Clipboard history with search, pins and sensitive-entry masking"; Types: full
Name: "apps\clock"; Description: "Crabby Clock: World clock, stopwatch, timers and alarms"; Types: full
Name: "apps\image_viewer"; Description: "Crabby Image Viewer: Photo viewer with zoom, gallery and EXIF"; Types: full
Name: "apps\mail"; Description: "Crabby Mail: Local-first mail client (sync is still stubbed)"; Types: full
Name: "apps\media"; Description: "Crabby Media: Music and video player and library"; Types: full
Name: "apps\notes"; Description: "Crabby Notes: Notebooks, tags and markdown notes"; Types: full
Name: "apps\office"; Description: "Crabby Office: Writer, Sheets and Slides office suite (early, demo data)"; Types: full
Name: "apps\paint"; Description: "Crabby Paint: Lightweight raster drawing"; Types: full
Name: "apps\pdf"; Description: "Crabby PDF: PDF reader and editor-lite"; Types: full
Name: "apps\terminal"; Description: "Crabby Terminal: Tabbed terminal"; Types: full
Name: "apps\text_editor"; Description: "Crabby Text Editor: Tabbed text editor with syntax highlighting and find/replace"; Types: full
Name: "tools"; Description: "System tools"; Types: full
Name: "tools\backup"; Description: "Crabby Backup: Local snapshot backup with verify and restore"; Types: full
Name: "tools\devmgr"; Description: "Crabby Device Manager: Hardware and device manager"; Types: full
Name: "tools\diskmgr"; Description: "Crabby Disk Management: Disks, partitions and volumes tool"; Types: full
Name: "tools\eventviewer"; Description: "Crabby Event Viewer: System log viewer"; Types: full
Name: "tools\firewall"; Description: "Crabby Firewall: Firewall status and rules manager"; Types: full
Name: "tools\recovery"; Description: "Crabby Recovery: Restore points, backup status and gated recovery options"; Types: full
Name: "tools\security"; Description: "Crabby Security Center: Protection-status overview and privacy toggles (not an antivirus)"; Types: full
Name: "tools\services"; Description: "Crabby Services: Service manager"; Types: full
Name: "tools\store"; Description: "Crabby Store: Crabby suite app catalog and updater"; Types: full
Name: "tools\task_manager"; Description: "Crabby Task Manager: CPU, memory and process manager"; Types: full
Name: "tools\installer"; Description: "Crabby Installer: Calamares-style distro installer prototype and first-boot wizard (dry-run only)"; Types: full
Name: "tools\agent"; Description: "Crabby Agent: Semantic action bus CLI for the Crabby suite (permission-gated, not a GUI app)"; Types: full
Name: "tools\agent_mcp"; Description: "Crabby Agent MCP: MCP stdio adapter for the Crabby action bus (for agent tools, not interactive)"; Types: full
Name: "tools\agent_host"; Description: "Crabby Agent Host: GUI approval window and MCP host for the Crabby semantic action bus (live app state, deny by default)"; Types: full
Name: "tools\compat"; Description: "Crabby Compat: Proton/Wine detection and dry-run launch/VM plans (plan-only CLI, executes nothing)"; Types: full
; The shell layer is opt-in only: in no Type (so unchecked by
; default; "unchecked" is a [Tasks] flag, not a [Components]
; flag), never a shell replacement, and installing it does
; not register autostart or change the Windows shell.
Name: "shell"; Description: "Crabby Shell layer: taskbar/control center plus launcher, notifications, quick settings, search, widgets, window management, lock and login previews (opt-in, not a shell replacement)"

[Tasks]
Name: "desktopicon"; Description: "{cm:CreateDesktopIcon}"; GroupDescription: "{cm:AdditionalIcons}"; Flags: unchecked
Name: "folderassoc"; Description: "Open folders with CrabbyFiles (directory context menu)"; GroupDescription: "Shell integration:"; Flags: unchecked
Name: "fileassoc"; Description: "List Crabby apps in ""Open with"" and Default apps (never changes existing defaults)"; GroupDescription: "Shell integration:"; Flags: unchecked

[Files]
Source: "{#RepoRoot}\target\release\{#AppExeName}"; DestDir: "{app}"; Flags: ignoreversion; Components: core
; Explorer thumbnail provider (in-proc COM server). Must land
; beside the exe; registration itself is opt-in in the app
; (Settings -> System) or via regsvr32, never silent here.
; restartreplace: Explorer may have the DLL loaded on upgrade.
Source: "{#RepoRoot}\target\release\{#ShellDllName}"; DestDir: "{app}"; Flags: ignoreversion restartreplace; Components: core
Source: "{#RepoRoot}\LICENSE"; DestDir: "{app}"; Flags: ignoreversion; Components: core
Source: "{#RepoRoot}\README.md"; DestDir: "{app}"; Flags: ignoreversion; Components: core
Source: "{#RepoRoot}\docs\USER_GUIDE.md"; DestDir: "{app}\docs"; Flags: ignoreversion; Components: core
Source: "{#RepoRoot}\docs\SHELL_INTEGRATION.md"; DestDir: "{app}\docs"; Flags: ignoreversion; Components: core
Source: "{#RepoRoot}\target\release\crabby-archive.exe"; DestDir: "{app}"; Flags: ignoreversion; Components: apps\archive
Source: "{#RepoRoot}\target\release\crabby-browser.exe"; DestDir: "{app}"; Flags: ignoreversion; Components: apps\browser
Source: "{#RepoRoot}\target\release\crabby-calculator.exe"; DestDir: "{app}"; Flags: ignoreversion; Components: apps\calculator
Source: "{#RepoRoot}\target\release\crabby-calendar.exe"; DestDir: "{app}"; Flags: ignoreversion; Components: apps\calendar
Source: "{#RepoRoot}\target\release\crabby-clipboard.exe"; DestDir: "{app}"; Flags: ignoreversion; Components: apps\clipboard
Source: "{#RepoRoot}\target\release\crabby-clock.exe"; DestDir: "{app}"; Flags: ignoreversion; Components: apps\clock
Source: "{#RepoRoot}\target\release\crabby-image-viewer.exe"; DestDir: "{app}"; Flags: ignoreversion; Components: apps\image_viewer
Source: "{#RepoRoot}\target\release\crabby-mail.exe"; DestDir: "{app}"; Flags: ignoreversion; Components: apps\mail
Source: "{#RepoRoot}\target\release\crabby-media.exe"; DestDir: "{app}"; Flags: ignoreversion; Components: apps\media
Source: "{#RepoRoot}\target\release\crabby-notes.exe"; DestDir: "{app}"; Flags: ignoreversion; Components: apps\notes
Source: "{#RepoRoot}\target\release\crabby-office.exe"; DestDir: "{app}"; Flags: ignoreversion; Components: apps\office
Source: "{#RepoRoot}\target\release\crabby-paint.exe"; DestDir: "{app}"; Flags: ignoreversion; Components: apps\paint
Source: "{#RepoRoot}\target\release\crabby-pdf.exe"; DestDir: "{app}"; Flags: ignoreversion; Components: apps\pdf
Source: "{#RepoRoot}\target\release\crabby-terminal.exe"; DestDir: "{app}"; Flags: ignoreversion; Components: apps\terminal
Source: "{#RepoRoot}\target\release\crabby-text-editor.exe"; DestDir: "{app}"; Flags: ignoreversion; Components: apps\text_editor
Source: "{#RepoRoot}\target\release\crabby-backup.exe"; DestDir: "{app}"; Flags: ignoreversion; Components: tools\backup
Source: "{#RepoRoot}\target\release\crabby-devmgr.exe"; DestDir: "{app}"; Flags: ignoreversion; Components: tools\devmgr
Source: "{#RepoRoot}\target\release\crabby-diskmgr.exe"; DestDir: "{app}"; Flags: ignoreversion; Components: tools\diskmgr
Source: "{#RepoRoot}\target\release\crabby-eventviewer.exe"; DestDir: "{app}"; Flags: ignoreversion; Components: tools\eventviewer
Source: "{#RepoRoot}\target\release\crabby-firewall.exe"; DestDir: "{app}"; Flags: ignoreversion; Components: tools\firewall
Source: "{#RepoRoot}\target\release\crabby-recovery.exe"; DestDir: "{app}"; Flags: ignoreversion; Components: tools\recovery
Source: "{#RepoRoot}\target\release\crabby-security.exe"; DestDir: "{app}"; Flags: ignoreversion; Components: tools\security
Source: "{#RepoRoot}\target\release\crabby-services.exe"; DestDir: "{app}"; Flags: ignoreversion; Components: tools\services
Source: "{#RepoRoot}\target\release\crabby-store.exe"; DestDir: "{app}"; Flags: ignoreversion; Components: tools\store
Source: "{#RepoRoot}\target\release\crabby-task-manager.exe"; DestDir: "{app}"; Flags: ignoreversion; Components: tools\task_manager
Source: "{#RepoRoot}\target\release\crabby-installer.exe"; DestDir: "{app}"; Flags: ignoreversion; Components: tools\installer
Source: "{#RepoRoot}\target\release\crabby-agent.exe"; DestDir: "{app}"; Flags: ignoreversion; Components: tools\agent
Source: "{#RepoRoot}\target\release\crabby-agent-mcp.exe"; DestDir: "{app}"; Flags: ignoreversion; Components: tools\agent_mcp
Source: "{#RepoRoot}\target\release\crabby-agent-host.exe"; DestDir: "{app}"; Flags: ignoreversion; Components: tools\agent_host
Source: "{#RepoRoot}\target\release\crabby-compat.exe"; DestDir: "{app}"; Flags: ignoreversion; Components: tools\compat
Source: "{#RepoRoot}\target\release\crabby-shell.exe"; DestDir: "{app}"; Flags: ignoreversion; Components: shell
; Shell surfaces: no [Icons] entries (nodisplay in the catalog);
; they are launched by the shell layer, not from the Start Menu.
Source: "{#RepoRoot}\target\release\crabby-launcher.exe"; DestDir: "{app}"; Flags: ignoreversion; Components: shell
Source: "{#RepoRoot}\target\release\crabby-notifications.exe"; DestDir: "{app}"; Flags: ignoreversion; Components: shell
Source: "{#RepoRoot}\target\release\crabby-quicksettings.exe"; DestDir: "{app}"; Flags: ignoreversion; Components: shell
Source: "{#RepoRoot}\target\release\crabby-search.exe"; DestDir: "{app}"; Flags: ignoreversion; Components: shell
Source: "{#RepoRoot}\target\release\crabby-widgets.exe"; DestDir: "{app}"; Flags: ignoreversion; Components: shell
Source: "{#RepoRoot}\target\release\crabby-wm.exe"; DestDir: "{app}"; Flags: ignoreversion; Components: shell
Source: "{#RepoRoot}\target\release\crabby-lock.exe"; DestDir: "{app}"; Flags: ignoreversion; Components: shell
Source: "{#RepoRoot}\target\release\crabby-login.exe"; DestDir: "{app}"; Flags: ignoreversion; Components: shell

[Icons]
Name: "{group}\{#AppName}"; Filename: "{app}\{#AppExeName}"; WorkingDir: "{app}"; Components: core
Name: "{group}\User Guide"; Filename: "{app}\docs\USER_GUIDE.md"; Components: core
Name: "{autodesktop}\{#AppName}"; Filename: "{app}\{#AppExeName}"; Tasks: desktopicon; Components: core
Name: "{group}\Crabby Archive"; Filename: "{app}\crabby-archive.exe"; WorkingDir: "{app}"; Comment: "Archive manager (ZIP, TAR, gzip, xz, bzip2, zstd, 7z, RAR5)"; Components: apps\archive
Name: "{group}\Crabby Browser"; Filename: "{app}\crabby-browser.exe"; WorkingDir: "{app}"; Comment: "Tabbed browser shell on the Crabby UI engine"; Components: apps\browser
Name: "{group}\Crabby Calculator"; Filename: "{app}\crabby-calculator.exe"; WorkingDir: "{app}"; Comment: "Standard, scientific and programmer calculator with unit conversion"; Components: apps\calculator
Name: "{group}\Crabby Calendar"; Filename: "{app}\crabby-calendar.exe"; WorkingDir: "{app}"; Comment: "Calendar with recurrence, reminders and ICS import/export"; Components: apps\calendar
Name: "{group}\Crabby Clipboard"; Filename: "{app}\crabby-clipboard.exe"; WorkingDir: "{app}"; Comment: "Clipboard history with search, pins and sensitive-entry masking"; Components: apps\clipboard
Name: "{group}\Crabby Clock"; Filename: "{app}\crabby-clock.exe"; WorkingDir: "{app}"; Comment: "World clock, stopwatch, timers and alarms"; Components: apps\clock
Name: "{group}\Crabby Image Viewer"; Filename: "{app}\crabby-image-viewer.exe"; WorkingDir: "{app}"; Comment: "Photo viewer with zoom, gallery and EXIF"; Components: apps\image_viewer
Name: "{group}\Crabby Mail"; Filename: "{app}\crabby-mail.exe"; WorkingDir: "{app}"; Comment: "Local-first mail client (sync is still stubbed)"; Components: apps\mail
Name: "{group}\Crabby Media"; Filename: "{app}\crabby-media.exe"; WorkingDir: "{app}"; Comment: "Music and video player and library"; Components: apps\media
Name: "{group}\Crabby Notes"; Filename: "{app}\crabby-notes.exe"; WorkingDir: "{app}"; Comment: "Notebooks, tags and markdown notes"; Components: apps\notes
Name: "{group}\Crabby Office"; Filename: "{app}\crabby-office.exe"; WorkingDir: "{app}"; Comment: "Writer, Sheets and Slides office suite (early, demo data)"; Components: apps\office
Name: "{group}\Crabby Paint"; Filename: "{app}\crabby-paint.exe"; WorkingDir: "{app}"; Comment: "Lightweight raster drawing"; Components: apps\paint
Name: "{group}\Crabby PDF"; Filename: "{app}\crabby-pdf.exe"; WorkingDir: "{app}"; Comment: "PDF reader and editor-lite"; Components: apps\pdf
Name: "{group}\Crabby Terminal"; Filename: "{app}\crabby-terminal.exe"; WorkingDir: "{app}"; Comment: "Tabbed terminal"; Components: apps\terminal
Name: "{group}\Crabby Text Editor"; Filename: "{app}\crabby-text-editor.exe"; WorkingDir: "{app}"; Comment: "Tabbed text editor with syntax highlighting and find/replace"; Components: apps\text_editor
Name: "{group}\Crabby Backup"; Filename: "{app}\crabby-backup.exe"; WorkingDir: "{app}"; Comment: "Local snapshot backup with verify and restore"; Components: tools\backup
Name: "{group}\Crabby Device Manager"; Filename: "{app}\crabby-devmgr.exe"; WorkingDir: "{app}"; Comment: "Hardware and device manager"; Components: tools\devmgr
Name: "{group}\Crabby Disk Management"; Filename: "{app}\crabby-diskmgr.exe"; WorkingDir: "{app}"; Comment: "Disks, partitions and volumes tool"; Components: tools\diskmgr
Name: "{group}\Crabby Event Viewer"; Filename: "{app}\crabby-eventviewer.exe"; WorkingDir: "{app}"; Comment: "System log viewer"; Components: tools\eventviewer
Name: "{group}\Crabby Firewall"; Filename: "{app}\crabby-firewall.exe"; WorkingDir: "{app}"; Comment: "Firewall status and rules manager"; Components: tools\firewall
Name: "{group}\Crabby Recovery"; Filename: "{app}\crabby-recovery.exe"; WorkingDir: "{app}"; Comment: "Restore points, backup status and gated recovery options"; Components: tools\recovery
Name: "{group}\Crabby Security Center"; Filename: "{app}\crabby-security.exe"; WorkingDir: "{app}"; Comment: "Protection-status overview and privacy toggles (not an antivirus)"; Components: tools\security
Name: "{group}\Crabby Services"; Filename: "{app}\crabby-services.exe"; WorkingDir: "{app}"; Comment: "Service manager"; Components: tools\services
Name: "{group}\Crabby Store"; Filename: "{app}\crabby-store.exe"; WorkingDir: "{app}"; Comment: "Crabby suite app catalog and updater"; Components: tools\store
Name: "{group}\Crabby Task Manager"; Filename: "{app}\crabby-task-manager.exe"; WorkingDir: "{app}"; Comment: "CPU, memory and process manager"; Components: tools\task_manager
Name: "{group}\Crabby Agent Host"; Filename: "{app}\crabby-agent-host.exe"; WorkingDir: "{app}"; Comment: "GUI approval window and MCP host for the Crabby semantic action bus (live app state, deny by default)"; Components: tools\agent_host
Name: "{group}\Crabby Shell"; Filename: "{app}\crabby-shell.exe"; WorkingDir: "{app}"; Comment: "Taskbar, launcher, task manager and control center (shell layer, not a shell replacement)"; Components: shell

[Registry]
; Optional, per-user only: "Open with CrabbyFiles" on folders.
Root: HKCU; Subkey: "Software\Classes\Directory\shell\CrabbyFiles"; \
  ValueType: string; ValueName: ""; ValueData: "Open with CrabbyFiles"; \
  Flags: uninsdeletekey; Tasks: folderassoc
Root: HKCU; Subkey: "Software\Classes\Directory\shell\CrabbyFiles\command"; \
  ValueType: string; ValueName: ""; ValueData: """{app}\{#AppExeName}"" ""%1"""; \
  Flags: uninsdeletekey; Tasks: folderassoc
; File associations (opt-in fileassoc task, unchecked by
; default): OpenWithProgids + Capabilities registration only.
; This lists Crabby apps in Explorer "Open with" and in
; Settings > Default apps; it never changes an existing
; default handler. Derived from suite-apps.tsv MimeType
; rows and pinned by packaging/check-suite-catalog.py;
; per-user HKCU like the folder association above.
; Crabby Archive: .zip, .tar, .gz, .tgz, .xz, .bz2, .zst, .7z, .rar
Root: HKCU; Subkey: "Software\Classes\CrabbyFiles.Archive"; ValueType: string; ValueName: ""; ValueData: "Crabby Archive document"; Flags: uninsdeletekey; Tasks: fileassoc; Components: apps\archive
Root: HKCU; Subkey: "Software\Classes\CrabbyFiles.Archive\DefaultIcon"; ValueType: string; ValueName: ""; ValueData: "{app}\crabby-archive.exe,0"; Flags: uninsdeletekey; Tasks: fileassoc; Components: apps\archive
Root: HKCU; Subkey: "Software\Classes\CrabbyFiles.Archive\shell\open\command"; ValueType: string; ValueName: ""; ValueData: """{app}\crabby-archive.exe"" ""%1"""; Flags: uninsdeletekey; Tasks: fileassoc; Components: apps\archive
Root: HKCU; Subkey: "Software\Classes\.zip\OpenWithProgids"; ValueType: string; ValueName: "CrabbyFiles.Archive"; ValueData: ""; Flags: uninsdeletevalue; Tasks: fileassoc; Components: apps\archive
Root: HKCU; Subkey: "Software\CrabbyFiles\Crabby Archive\Capabilities\FileAssociations"; ValueType: string; ValueName: ".zip"; ValueData: "CrabbyFiles.Archive"; Flags: uninsdeletevalue; Tasks: fileassoc; Components: apps\archive
Root: HKCU; Subkey: "Software\Classes\.tar\OpenWithProgids"; ValueType: string; ValueName: "CrabbyFiles.Archive"; ValueData: ""; Flags: uninsdeletevalue; Tasks: fileassoc; Components: apps\archive
Root: HKCU; Subkey: "Software\CrabbyFiles\Crabby Archive\Capabilities\FileAssociations"; ValueType: string; ValueName: ".tar"; ValueData: "CrabbyFiles.Archive"; Flags: uninsdeletevalue; Tasks: fileassoc; Components: apps\archive
Root: HKCU; Subkey: "Software\Classes\.gz\OpenWithProgids"; ValueType: string; ValueName: "CrabbyFiles.Archive"; ValueData: ""; Flags: uninsdeletevalue; Tasks: fileassoc; Components: apps\archive
Root: HKCU; Subkey: "Software\CrabbyFiles\Crabby Archive\Capabilities\FileAssociations"; ValueType: string; ValueName: ".gz"; ValueData: "CrabbyFiles.Archive"; Flags: uninsdeletevalue; Tasks: fileassoc; Components: apps\archive
Root: HKCU; Subkey: "Software\Classes\.tgz\OpenWithProgids"; ValueType: string; ValueName: "CrabbyFiles.Archive"; ValueData: ""; Flags: uninsdeletevalue; Tasks: fileassoc; Components: apps\archive
Root: HKCU; Subkey: "Software\CrabbyFiles\Crabby Archive\Capabilities\FileAssociations"; ValueType: string; ValueName: ".tgz"; ValueData: "CrabbyFiles.Archive"; Flags: uninsdeletevalue; Tasks: fileassoc; Components: apps\archive
Root: HKCU; Subkey: "Software\Classes\.xz\OpenWithProgids"; ValueType: string; ValueName: "CrabbyFiles.Archive"; ValueData: ""; Flags: uninsdeletevalue; Tasks: fileassoc; Components: apps\archive
Root: HKCU; Subkey: "Software\CrabbyFiles\Crabby Archive\Capabilities\FileAssociations"; ValueType: string; ValueName: ".xz"; ValueData: "CrabbyFiles.Archive"; Flags: uninsdeletevalue; Tasks: fileassoc; Components: apps\archive
Root: HKCU; Subkey: "Software\Classes\.bz2\OpenWithProgids"; ValueType: string; ValueName: "CrabbyFiles.Archive"; ValueData: ""; Flags: uninsdeletevalue; Tasks: fileassoc; Components: apps\archive
Root: HKCU; Subkey: "Software\CrabbyFiles\Crabby Archive\Capabilities\FileAssociations"; ValueType: string; ValueName: ".bz2"; ValueData: "CrabbyFiles.Archive"; Flags: uninsdeletevalue; Tasks: fileassoc; Components: apps\archive
Root: HKCU; Subkey: "Software\Classes\.zst\OpenWithProgids"; ValueType: string; ValueName: "CrabbyFiles.Archive"; ValueData: ""; Flags: uninsdeletevalue; Tasks: fileassoc; Components: apps\archive
Root: HKCU; Subkey: "Software\CrabbyFiles\Crabby Archive\Capabilities\FileAssociations"; ValueType: string; ValueName: ".zst"; ValueData: "CrabbyFiles.Archive"; Flags: uninsdeletevalue; Tasks: fileassoc; Components: apps\archive
Root: HKCU; Subkey: "Software\Classes\.7z\OpenWithProgids"; ValueType: string; ValueName: "CrabbyFiles.Archive"; ValueData: ""; Flags: uninsdeletevalue; Tasks: fileassoc; Components: apps\archive
Root: HKCU; Subkey: "Software\CrabbyFiles\Crabby Archive\Capabilities\FileAssociations"; ValueType: string; ValueName: ".7z"; ValueData: "CrabbyFiles.Archive"; Flags: uninsdeletevalue; Tasks: fileassoc; Components: apps\archive
Root: HKCU; Subkey: "Software\Classes\.rar\OpenWithProgids"; ValueType: string; ValueName: "CrabbyFiles.Archive"; ValueData: ""; Flags: uninsdeletevalue; Tasks: fileassoc; Components: apps\archive
Root: HKCU; Subkey: "Software\CrabbyFiles\Crabby Archive\Capabilities\FileAssociations"; ValueType: string; ValueName: ".rar"; ValueData: "CrabbyFiles.Archive"; Flags: uninsdeletevalue; Tasks: fileassoc; Components: apps\archive
Root: HKCU; Subkey: "Software\CrabbyFiles\Crabby Archive\Capabilities"; ValueType: string; ValueName: "ApplicationName"; ValueData: "Crabby Archive"; Flags: uninsdeletevalue; Tasks: fileassoc; Components: apps\archive
Root: HKCU; Subkey: "Software\RegisteredApplications"; ValueType: string; ValueName: "Crabby Archive"; ValueData: "Software\CrabbyFiles\Crabby Archive\Capabilities"; Flags: uninsdeletevalue; Tasks: fileassoc; Components: apps\archive
; Crabby Browser: .html, .htm; schemes http, https
Root: HKCU; Subkey: "Software\Classes\CrabbyFiles.Browser"; ValueType: string; ValueName: ""; ValueData: "Crabby Browser document"; Flags: uninsdeletekey; Tasks: fileassoc; Components: apps\browser
Root: HKCU; Subkey: "Software\Classes\CrabbyFiles.Browser\DefaultIcon"; ValueType: string; ValueName: ""; ValueData: "{app}\crabby-browser.exe,0"; Flags: uninsdeletekey; Tasks: fileassoc; Components: apps\browser
Root: HKCU; Subkey: "Software\Classes\CrabbyFiles.Browser\shell\open\command"; ValueType: string; ValueName: ""; ValueData: """{app}\crabby-browser.exe"" ""%1"""; Flags: uninsdeletekey; Tasks: fileassoc; Components: apps\browser
Root: HKCU; Subkey: "Software\Classes\.html\OpenWithProgids"; ValueType: string; ValueName: "CrabbyFiles.Browser"; ValueData: ""; Flags: uninsdeletevalue; Tasks: fileassoc; Components: apps\browser
Root: HKCU; Subkey: "Software\CrabbyFiles\Crabby Browser\Capabilities\FileAssociations"; ValueType: string; ValueName: ".html"; ValueData: "CrabbyFiles.Browser"; Flags: uninsdeletevalue; Tasks: fileassoc; Components: apps\browser
Root: HKCU; Subkey: "Software\Classes\.htm\OpenWithProgids"; ValueType: string; ValueName: "CrabbyFiles.Browser"; ValueData: ""; Flags: uninsdeletevalue; Tasks: fileassoc; Components: apps\browser
Root: HKCU; Subkey: "Software\CrabbyFiles\Crabby Browser\Capabilities\FileAssociations"; ValueType: string; ValueName: ".htm"; ValueData: "CrabbyFiles.Browser"; Flags: uninsdeletevalue; Tasks: fileassoc; Components: apps\browser
Root: HKCU; Subkey: "Software\CrabbyFiles\Crabby Browser\Capabilities\URLAssociations"; ValueType: string; ValueName: "http"; ValueData: "CrabbyFiles.Browser"; Flags: uninsdeletevalue; Tasks: fileassoc; Components: apps\browser
Root: HKCU; Subkey: "Software\CrabbyFiles\Crabby Browser\Capabilities\URLAssociations"; ValueType: string; ValueName: "https"; ValueData: "CrabbyFiles.Browser"; Flags: uninsdeletevalue; Tasks: fileassoc; Components: apps\browser
Root: HKCU; Subkey: "Software\CrabbyFiles\Crabby Browser\Capabilities"; ValueType: string; ValueName: "ApplicationName"; ValueData: "Crabby Browser"; Flags: uninsdeletevalue; Tasks: fileassoc; Components: apps\browser
Root: HKCU; Subkey: "Software\RegisteredApplications"; ValueType: string; ValueName: "Crabby Browser"; ValueData: "Software\CrabbyFiles\Crabby Browser\Capabilities"; Flags: uninsdeletevalue; Tasks: fileassoc; Components: apps\browser
; Crabby Calendar: .ics
Root: HKCU; Subkey: "Software\Classes\CrabbyFiles.Calendar"; ValueType: string; ValueName: ""; ValueData: "Crabby Calendar document"; Flags: uninsdeletekey; Tasks: fileassoc; Components: apps\calendar
Root: HKCU; Subkey: "Software\Classes\CrabbyFiles.Calendar\DefaultIcon"; ValueType: string; ValueName: ""; ValueData: "{app}\crabby-calendar.exe,0"; Flags: uninsdeletekey; Tasks: fileassoc; Components: apps\calendar
Root: HKCU; Subkey: "Software\Classes\CrabbyFiles.Calendar\shell\open\command"; ValueType: string; ValueName: ""; ValueData: """{app}\crabby-calendar.exe"" ""%1"""; Flags: uninsdeletekey; Tasks: fileassoc; Components: apps\calendar
Root: HKCU; Subkey: "Software\Classes\.ics\OpenWithProgids"; ValueType: string; ValueName: "CrabbyFiles.Calendar"; ValueData: ""; Flags: uninsdeletevalue; Tasks: fileassoc; Components: apps\calendar
Root: HKCU; Subkey: "Software\CrabbyFiles\Crabby Calendar\Capabilities\FileAssociations"; ValueType: string; ValueName: ".ics"; ValueData: "CrabbyFiles.Calendar"; Flags: uninsdeletevalue; Tasks: fileassoc; Components: apps\calendar
Root: HKCU; Subkey: "Software\CrabbyFiles\Crabby Calendar\Capabilities"; ValueType: string; ValueName: "ApplicationName"; ValueData: "Crabby Calendar"; Flags: uninsdeletevalue; Tasks: fileassoc; Components: apps\calendar
Root: HKCU; Subkey: "Software\RegisteredApplications"; ValueType: string; ValueName: "Crabby Calendar"; ValueData: "Software\CrabbyFiles\Crabby Calendar\Capabilities"; Flags: uninsdeletevalue; Tasks: fileassoc; Components: apps\calendar
; Crabby Image Viewer: .png, .jpg, .jpeg, .gif, .webp, .bmp, .svg
Root: HKCU; Subkey: "Software\Classes\CrabbyFiles.ImageViewer"; ValueType: string; ValueName: ""; ValueData: "Crabby Image Viewer document"; Flags: uninsdeletekey; Tasks: fileassoc; Components: apps\image_viewer
Root: HKCU; Subkey: "Software\Classes\CrabbyFiles.ImageViewer\DefaultIcon"; ValueType: string; ValueName: ""; ValueData: "{app}\crabby-image-viewer.exe,0"; Flags: uninsdeletekey; Tasks: fileassoc; Components: apps\image_viewer
Root: HKCU; Subkey: "Software\Classes\CrabbyFiles.ImageViewer\shell\open\command"; ValueType: string; ValueName: ""; ValueData: """{app}\crabby-image-viewer.exe"" ""%1"""; Flags: uninsdeletekey; Tasks: fileassoc; Components: apps\image_viewer
Root: HKCU; Subkey: "Software\Classes\.png\OpenWithProgids"; ValueType: string; ValueName: "CrabbyFiles.ImageViewer"; ValueData: ""; Flags: uninsdeletevalue; Tasks: fileassoc; Components: apps\image_viewer
Root: HKCU; Subkey: "Software\CrabbyFiles\Crabby Image Viewer\Capabilities\FileAssociations"; ValueType: string; ValueName: ".png"; ValueData: "CrabbyFiles.ImageViewer"; Flags: uninsdeletevalue; Tasks: fileassoc; Components: apps\image_viewer
Root: HKCU; Subkey: "Software\Classes\.jpg\OpenWithProgids"; ValueType: string; ValueName: "CrabbyFiles.ImageViewer"; ValueData: ""; Flags: uninsdeletevalue; Tasks: fileassoc; Components: apps\image_viewer
Root: HKCU; Subkey: "Software\CrabbyFiles\Crabby Image Viewer\Capabilities\FileAssociations"; ValueType: string; ValueName: ".jpg"; ValueData: "CrabbyFiles.ImageViewer"; Flags: uninsdeletevalue; Tasks: fileassoc; Components: apps\image_viewer
Root: HKCU; Subkey: "Software\Classes\.jpeg\OpenWithProgids"; ValueType: string; ValueName: "CrabbyFiles.ImageViewer"; ValueData: ""; Flags: uninsdeletevalue; Tasks: fileassoc; Components: apps\image_viewer
Root: HKCU; Subkey: "Software\CrabbyFiles\Crabby Image Viewer\Capabilities\FileAssociations"; ValueType: string; ValueName: ".jpeg"; ValueData: "CrabbyFiles.ImageViewer"; Flags: uninsdeletevalue; Tasks: fileassoc; Components: apps\image_viewer
Root: HKCU; Subkey: "Software\Classes\.gif\OpenWithProgids"; ValueType: string; ValueName: "CrabbyFiles.ImageViewer"; ValueData: ""; Flags: uninsdeletevalue; Tasks: fileassoc; Components: apps\image_viewer
Root: HKCU; Subkey: "Software\CrabbyFiles\Crabby Image Viewer\Capabilities\FileAssociations"; ValueType: string; ValueName: ".gif"; ValueData: "CrabbyFiles.ImageViewer"; Flags: uninsdeletevalue; Tasks: fileassoc; Components: apps\image_viewer
Root: HKCU; Subkey: "Software\Classes\.webp\OpenWithProgids"; ValueType: string; ValueName: "CrabbyFiles.ImageViewer"; ValueData: ""; Flags: uninsdeletevalue; Tasks: fileassoc; Components: apps\image_viewer
Root: HKCU; Subkey: "Software\CrabbyFiles\Crabby Image Viewer\Capabilities\FileAssociations"; ValueType: string; ValueName: ".webp"; ValueData: "CrabbyFiles.ImageViewer"; Flags: uninsdeletevalue; Tasks: fileassoc; Components: apps\image_viewer
Root: HKCU; Subkey: "Software\Classes\.bmp\OpenWithProgids"; ValueType: string; ValueName: "CrabbyFiles.ImageViewer"; ValueData: ""; Flags: uninsdeletevalue; Tasks: fileassoc; Components: apps\image_viewer
Root: HKCU; Subkey: "Software\CrabbyFiles\Crabby Image Viewer\Capabilities\FileAssociations"; ValueType: string; ValueName: ".bmp"; ValueData: "CrabbyFiles.ImageViewer"; Flags: uninsdeletevalue; Tasks: fileassoc; Components: apps\image_viewer
Root: HKCU; Subkey: "Software\Classes\.svg\OpenWithProgids"; ValueType: string; ValueName: "CrabbyFiles.ImageViewer"; ValueData: ""; Flags: uninsdeletevalue; Tasks: fileassoc; Components: apps\image_viewer
Root: HKCU; Subkey: "Software\CrabbyFiles\Crabby Image Viewer\Capabilities\FileAssociations"; ValueType: string; ValueName: ".svg"; ValueData: "CrabbyFiles.ImageViewer"; Flags: uninsdeletevalue; Tasks: fileassoc; Components: apps\image_viewer
Root: HKCU; Subkey: "Software\CrabbyFiles\Crabby Image Viewer\Capabilities"; ValueType: string; ValueName: "ApplicationName"; ValueData: "Crabby Image Viewer"; Flags: uninsdeletevalue; Tasks: fileassoc; Components: apps\image_viewer
Root: HKCU; Subkey: "Software\RegisteredApplications"; ValueType: string; ValueName: "Crabby Image Viewer"; ValueData: "Software\CrabbyFiles\Crabby Image Viewer\Capabilities"; Flags: uninsdeletevalue; Tasks: fileassoc; Components: apps\image_viewer
; Crabby Mail: no file types; schemes mailto
Root: HKCU; Subkey: "Software\CrabbyFiles\Crabby Mail\Capabilities\URLAssociations"; ValueType: string; ValueName: "mailto"; ValueData: "CrabbyFiles.Mail"; Flags: uninsdeletevalue; Tasks: fileassoc; Components: apps\mail
Root: HKCU; Subkey: "Software\Classes\CrabbyFiles.Mail"; ValueType: string; ValueName: ""; ValueData: "Crabby Mail"; Flags: uninsdeletekey; Tasks: fileassoc; Components: apps\mail
Root: HKCU; Subkey: "Software\Classes\CrabbyFiles.Mail\shell\open\command"; ValueType: string; ValueName: ""; ValueData: """{app}\crabby-mail.exe"" ""%1"""; Flags: uninsdeletekey; Tasks: fileassoc; Components: apps\mail
Root: HKCU; Subkey: "Software\CrabbyFiles\Crabby Mail\Capabilities"; ValueType: string; ValueName: "ApplicationName"; ValueData: "Crabby Mail"; Flags: uninsdeletevalue; Tasks: fileassoc; Components: apps\mail
Root: HKCU; Subkey: "Software\RegisteredApplications"; ValueType: string; ValueName: "Crabby Mail"; ValueData: "Software\CrabbyFiles\Crabby Mail\Capabilities"; Flags: uninsdeletevalue; Tasks: fileassoc; Components: apps\mail
; Crabby Media: .mp3, .flac, .ogg, .oga, .wav, .mp4, .m4v, .webm, .mkv
Root: HKCU; Subkey: "Software\Classes\CrabbyFiles.Media"; ValueType: string; ValueName: ""; ValueData: "Crabby Media document"; Flags: uninsdeletekey; Tasks: fileassoc; Components: apps\media
Root: HKCU; Subkey: "Software\Classes\CrabbyFiles.Media\DefaultIcon"; ValueType: string; ValueName: ""; ValueData: "{app}\crabby-media.exe,0"; Flags: uninsdeletekey; Tasks: fileassoc; Components: apps\media
Root: HKCU; Subkey: "Software\Classes\CrabbyFiles.Media\shell\open\command"; ValueType: string; ValueName: ""; ValueData: """{app}\crabby-media.exe"" ""%1"""; Flags: uninsdeletekey; Tasks: fileassoc; Components: apps\media
Root: HKCU; Subkey: "Software\Classes\.mp3\OpenWithProgids"; ValueType: string; ValueName: "CrabbyFiles.Media"; ValueData: ""; Flags: uninsdeletevalue; Tasks: fileassoc; Components: apps\media
Root: HKCU; Subkey: "Software\CrabbyFiles\Crabby Media\Capabilities\FileAssociations"; ValueType: string; ValueName: ".mp3"; ValueData: "CrabbyFiles.Media"; Flags: uninsdeletevalue; Tasks: fileassoc; Components: apps\media
Root: HKCU; Subkey: "Software\Classes\.flac\OpenWithProgids"; ValueType: string; ValueName: "CrabbyFiles.Media"; ValueData: ""; Flags: uninsdeletevalue; Tasks: fileassoc; Components: apps\media
Root: HKCU; Subkey: "Software\CrabbyFiles\Crabby Media\Capabilities\FileAssociations"; ValueType: string; ValueName: ".flac"; ValueData: "CrabbyFiles.Media"; Flags: uninsdeletevalue; Tasks: fileassoc; Components: apps\media
Root: HKCU; Subkey: "Software\Classes\.ogg\OpenWithProgids"; ValueType: string; ValueName: "CrabbyFiles.Media"; ValueData: ""; Flags: uninsdeletevalue; Tasks: fileassoc; Components: apps\media
Root: HKCU; Subkey: "Software\CrabbyFiles\Crabby Media\Capabilities\FileAssociations"; ValueType: string; ValueName: ".ogg"; ValueData: "CrabbyFiles.Media"; Flags: uninsdeletevalue; Tasks: fileassoc; Components: apps\media
Root: HKCU; Subkey: "Software\Classes\.oga\OpenWithProgids"; ValueType: string; ValueName: "CrabbyFiles.Media"; ValueData: ""; Flags: uninsdeletevalue; Tasks: fileassoc; Components: apps\media
Root: HKCU; Subkey: "Software\CrabbyFiles\Crabby Media\Capabilities\FileAssociations"; ValueType: string; ValueName: ".oga"; ValueData: "CrabbyFiles.Media"; Flags: uninsdeletevalue; Tasks: fileassoc; Components: apps\media
Root: HKCU; Subkey: "Software\Classes\.wav\OpenWithProgids"; ValueType: string; ValueName: "CrabbyFiles.Media"; ValueData: ""; Flags: uninsdeletevalue; Tasks: fileassoc; Components: apps\media
Root: HKCU; Subkey: "Software\CrabbyFiles\Crabby Media\Capabilities\FileAssociations"; ValueType: string; ValueName: ".wav"; ValueData: "CrabbyFiles.Media"; Flags: uninsdeletevalue; Tasks: fileassoc; Components: apps\media
Root: HKCU; Subkey: "Software\Classes\.mp4\OpenWithProgids"; ValueType: string; ValueName: "CrabbyFiles.Media"; ValueData: ""; Flags: uninsdeletevalue; Tasks: fileassoc; Components: apps\media
Root: HKCU; Subkey: "Software\CrabbyFiles\Crabby Media\Capabilities\FileAssociations"; ValueType: string; ValueName: ".mp4"; ValueData: "CrabbyFiles.Media"; Flags: uninsdeletevalue; Tasks: fileassoc; Components: apps\media
Root: HKCU; Subkey: "Software\Classes\.m4v\OpenWithProgids"; ValueType: string; ValueName: "CrabbyFiles.Media"; ValueData: ""; Flags: uninsdeletevalue; Tasks: fileassoc; Components: apps\media
Root: HKCU; Subkey: "Software\CrabbyFiles\Crabby Media\Capabilities\FileAssociations"; ValueType: string; ValueName: ".m4v"; ValueData: "CrabbyFiles.Media"; Flags: uninsdeletevalue; Tasks: fileassoc; Components: apps\media
Root: HKCU; Subkey: "Software\Classes\.webm\OpenWithProgids"; ValueType: string; ValueName: "CrabbyFiles.Media"; ValueData: ""; Flags: uninsdeletevalue; Tasks: fileassoc; Components: apps\media
Root: HKCU; Subkey: "Software\CrabbyFiles\Crabby Media\Capabilities\FileAssociations"; ValueType: string; ValueName: ".webm"; ValueData: "CrabbyFiles.Media"; Flags: uninsdeletevalue; Tasks: fileassoc; Components: apps\media
Root: HKCU; Subkey: "Software\Classes\.mkv\OpenWithProgids"; ValueType: string; ValueName: "CrabbyFiles.Media"; ValueData: ""; Flags: uninsdeletevalue; Tasks: fileassoc; Components: apps\media
Root: HKCU; Subkey: "Software\CrabbyFiles\Crabby Media\Capabilities\FileAssociations"; ValueType: string; ValueName: ".mkv"; ValueData: "CrabbyFiles.Media"; Flags: uninsdeletevalue; Tasks: fileassoc; Components: apps\media
Root: HKCU; Subkey: "Software\CrabbyFiles\Crabby Media\Capabilities"; ValueType: string; ValueName: "ApplicationName"; ValueData: "Crabby Media"; Flags: uninsdeletevalue; Tasks: fileassoc; Components: apps\media
Root: HKCU; Subkey: "Software\RegisteredApplications"; ValueType: string; ValueName: "Crabby Media"; ValueData: "Software\CrabbyFiles\Crabby Media\Capabilities"; Flags: uninsdeletevalue; Tasks: fileassoc; Components: apps\media
; Crabby Paint: .png, .jpg, .jpeg, .gif, .webp, .bmp
Root: HKCU; Subkey: "Software\Classes\CrabbyFiles.Paint"; ValueType: string; ValueName: ""; ValueData: "Crabby Paint document"; Flags: uninsdeletekey; Tasks: fileassoc; Components: apps\paint
Root: HKCU; Subkey: "Software\Classes\CrabbyFiles.Paint\DefaultIcon"; ValueType: string; ValueName: ""; ValueData: "{app}\crabby-paint.exe,0"; Flags: uninsdeletekey; Tasks: fileassoc; Components: apps\paint
Root: HKCU; Subkey: "Software\Classes\CrabbyFiles.Paint\shell\open\command"; ValueType: string; ValueName: ""; ValueData: """{app}\crabby-paint.exe"" ""%1"""; Flags: uninsdeletekey; Tasks: fileassoc; Components: apps\paint
Root: HKCU; Subkey: "Software\Classes\.png\OpenWithProgids"; ValueType: string; ValueName: "CrabbyFiles.Paint"; ValueData: ""; Flags: uninsdeletevalue; Tasks: fileassoc; Components: apps\paint
Root: HKCU; Subkey: "Software\CrabbyFiles\Crabby Paint\Capabilities\FileAssociations"; ValueType: string; ValueName: ".png"; ValueData: "CrabbyFiles.Paint"; Flags: uninsdeletevalue; Tasks: fileassoc; Components: apps\paint
Root: HKCU; Subkey: "Software\Classes\.jpg\OpenWithProgids"; ValueType: string; ValueName: "CrabbyFiles.Paint"; ValueData: ""; Flags: uninsdeletevalue; Tasks: fileassoc; Components: apps\paint
Root: HKCU; Subkey: "Software\CrabbyFiles\Crabby Paint\Capabilities\FileAssociations"; ValueType: string; ValueName: ".jpg"; ValueData: "CrabbyFiles.Paint"; Flags: uninsdeletevalue; Tasks: fileassoc; Components: apps\paint
Root: HKCU; Subkey: "Software\Classes\.jpeg\OpenWithProgids"; ValueType: string; ValueName: "CrabbyFiles.Paint"; ValueData: ""; Flags: uninsdeletevalue; Tasks: fileassoc; Components: apps\paint
Root: HKCU; Subkey: "Software\CrabbyFiles\Crabby Paint\Capabilities\FileAssociations"; ValueType: string; ValueName: ".jpeg"; ValueData: "CrabbyFiles.Paint"; Flags: uninsdeletevalue; Tasks: fileassoc; Components: apps\paint
Root: HKCU; Subkey: "Software\Classes\.gif\OpenWithProgids"; ValueType: string; ValueName: "CrabbyFiles.Paint"; ValueData: ""; Flags: uninsdeletevalue; Tasks: fileassoc; Components: apps\paint
Root: HKCU; Subkey: "Software\CrabbyFiles\Crabby Paint\Capabilities\FileAssociations"; ValueType: string; ValueName: ".gif"; ValueData: "CrabbyFiles.Paint"; Flags: uninsdeletevalue; Tasks: fileassoc; Components: apps\paint
Root: HKCU; Subkey: "Software\Classes\.webp\OpenWithProgids"; ValueType: string; ValueName: "CrabbyFiles.Paint"; ValueData: ""; Flags: uninsdeletevalue; Tasks: fileassoc; Components: apps\paint
Root: HKCU; Subkey: "Software\CrabbyFiles\Crabby Paint\Capabilities\FileAssociations"; ValueType: string; ValueName: ".webp"; ValueData: "CrabbyFiles.Paint"; Flags: uninsdeletevalue; Tasks: fileassoc; Components: apps\paint
Root: HKCU; Subkey: "Software\Classes\.bmp\OpenWithProgids"; ValueType: string; ValueName: "CrabbyFiles.Paint"; ValueData: ""; Flags: uninsdeletevalue; Tasks: fileassoc; Components: apps\paint
Root: HKCU; Subkey: "Software\CrabbyFiles\Crabby Paint\Capabilities\FileAssociations"; ValueType: string; ValueName: ".bmp"; ValueData: "CrabbyFiles.Paint"; Flags: uninsdeletevalue; Tasks: fileassoc; Components: apps\paint
Root: HKCU; Subkey: "Software\CrabbyFiles\Crabby Paint\Capabilities"; ValueType: string; ValueName: "ApplicationName"; ValueData: "Crabby Paint"; Flags: uninsdeletevalue; Tasks: fileassoc; Components: apps\paint
Root: HKCU; Subkey: "Software\RegisteredApplications"; ValueType: string; ValueName: "Crabby Paint"; ValueData: "Software\CrabbyFiles\Crabby Paint\Capabilities"; Flags: uninsdeletevalue; Tasks: fileassoc; Components: apps\paint
; Crabby PDF: .pdf
Root: HKCU; Subkey: "Software\Classes\CrabbyFiles.Pdf"; ValueType: string; ValueName: ""; ValueData: "Crabby PDF document"; Flags: uninsdeletekey; Tasks: fileassoc; Components: apps\pdf
Root: HKCU; Subkey: "Software\Classes\CrabbyFiles.Pdf\DefaultIcon"; ValueType: string; ValueName: ""; ValueData: "{app}\crabby-pdf.exe,0"; Flags: uninsdeletekey; Tasks: fileassoc; Components: apps\pdf
Root: HKCU; Subkey: "Software\Classes\CrabbyFiles.Pdf\shell\open\command"; ValueType: string; ValueName: ""; ValueData: """{app}\crabby-pdf.exe"" ""%1"""; Flags: uninsdeletekey; Tasks: fileassoc; Components: apps\pdf
Root: HKCU; Subkey: "Software\Classes\.pdf\OpenWithProgids"; ValueType: string; ValueName: "CrabbyFiles.Pdf"; ValueData: ""; Flags: uninsdeletevalue; Tasks: fileassoc; Components: apps\pdf
Root: HKCU; Subkey: "Software\CrabbyFiles\Crabby PDF\Capabilities\FileAssociations"; ValueType: string; ValueName: ".pdf"; ValueData: "CrabbyFiles.Pdf"; Flags: uninsdeletevalue; Tasks: fileassoc; Components: apps\pdf
Root: HKCU; Subkey: "Software\CrabbyFiles\Crabby PDF\Capabilities"; ValueType: string; ValueName: "ApplicationName"; ValueData: "Crabby PDF"; Flags: uninsdeletevalue; Tasks: fileassoc; Components: apps\pdf
Root: HKCU; Subkey: "Software\RegisteredApplications"; ValueType: string; ValueName: "Crabby PDF"; ValueData: "Software\CrabbyFiles\Crabby PDF\Capabilities"; Flags: uninsdeletevalue; Tasks: fileassoc; Components: apps\pdf
; Crabby Text Editor: .txt, .text, .log, .md, .markdown, .rs, .py, .c, .h, .sh, .json
Root: HKCU; Subkey: "Software\Classes\CrabbyFiles.TextEditor"; ValueType: string; ValueName: ""; ValueData: "Crabby Text Editor document"; Flags: uninsdeletekey; Tasks: fileassoc; Components: apps\text_editor
Root: HKCU; Subkey: "Software\Classes\CrabbyFiles.TextEditor\DefaultIcon"; ValueType: string; ValueName: ""; ValueData: "{app}\crabby-text-editor.exe,0"; Flags: uninsdeletekey; Tasks: fileassoc; Components: apps\text_editor
Root: HKCU; Subkey: "Software\Classes\CrabbyFiles.TextEditor\shell\open\command"; ValueType: string; ValueName: ""; ValueData: """{app}\crabby-text-editor.exe"" ""%1"""; Flags: uninsdeletekey; Tasks: fileassoc; Components: apps\text_editor
Root: HKCU; Subkey: "Software\Classes\.txt\OpenWithProgids"; ValueType: string; ValueName: "CrabbyFiles.TextEditor"; ValueData: ""; Flags: uninsdeletevalue; Tasks: fileassoc; Components: apps\text_editor
Root: HKCU; Subkey: "Software\CrabbyFiles\Crabby Text Editor\Capabilities\FileAssociations"; ValueType: string; ValueName: ".txt"; ValueData: "CrabbyFiles.TextEditor"; Flags: uninsdeletevalue; Tasks: fileassoc; Components: apps\text_editor
Root: HKCU; Subkey: "Software\Classes\.text\OpenWithProgids"; ValueType: string; ValueName: "CrabbyFiles.TextEditor"; ValueData: ""; Flags: uninsdeletevalue; Tasks: fileassoc; Components: apps\text_editor
Root: HKCU; Subkey: "Software\CrabbyFiles\Crabby Text Editor\Capabilities\FileAssociations"; ValueType: string; ValueName: ".text"; ValueData: "CrabbyFiles.TextEditor"; Flags: uninsdeletevalue; Tasks: fileassoc; Components: apps\text_editor
Root: HKCU; Subkey: "Software\Classes\.log\OpenWithProgids"; ValueType: string; ValueName: "CrabbyFiles.TextEditor"; ValueData: ""; Flags: uninsdeletevalue; Tasks: fileassoc; Components: apps\text_editor
Root: HKCU; Subkey: "Software\CrabbyFiles\Crabby Text Editor\Capabilities\FileAssociations"; ValueType: string; ValueName: ".log"; ValueData: "CrabbyFiles.TextEditor"; Flags: uninsdeletevalue; Tasks: fileassoc; Components: apps\text_editor
Root: HKCU; Subkey: "Software\Classes\.md\OpenWithProgids"; ValueType: string; ValueName: "CrabbyFiles.TextEditor"; ValueData: ""; Flags: uninsdeletevalue; Tasks: fileassoc; Components: apps\text_editor
Root: HKCU; Subkey: "Software\CrabbyFiles\Crabby Text Editor\Capabilities\FileAssociations"; ValueType: string; ValueName: ".md"; ValueData: "CrabbyFiles.TextEditor"; Flags: uninsdeletevalue; Tasks: fileassoc; Components: apps\text_editor
Root: HKCU; Subkey: "Software\Classes\.markdown\OpenWithProgids"; ValueType: string; ValueName: "CrabbyFiles.TextEditor"; ValueData: ""; Flags: uninsdeletevalue; Tasks: fileassoc; Components: apps\text_editor
Root: HKCU; Subkey: "Software\CrabbyFiles\Crabby Text Editor\Capabilities\FileAssociations"; ValueType: string; ValueName: ".markdown"; ValueData: "CrabbyFiles.TextEditor"; Flags: uninsdeletevalue; Tasks: fileassoc; Components: apps\text_editor
Root: HKCU; Subkey: "Software\Classes\.rs\OpenWithProgids"; ValueType: string; ValueName: "CrabbyFiles.TextEditor"; ValueData: ""; Flags: uninsdeletevalue; Tasks: fileassoc; Components: apps\text_editor
Root: HKCU; Subkey: "Software\CrabbyFiles\Crabby Text Editor\Capabilities\FileAssociations"; ValueType: string; ValueName: ".rs"; ValueData: "CrabbyFiles.TextEditor"; Flags: uninsdeletevalue; Tasks: fileassoc; Components: apps\text_editor
Root: HKCU; Subkey: "Software\Classes\.py\OpenWithProgids"; ValueType: string; ValueName: "CrabbyFiles.TextEditor"; ValueData: ""; Flags: uninsdeletevalue; Tasks: fileassoc; Components: apps\text_editor
Root: HKCU; Subkey: "Software\CrabbyFiles\Crabby Text Editor\Capabilities\FileAssociations"; ValueType: string; ValueName: ".py"; ValueData: "CrabbyFiles.TextEditor"; Flags: uninsdeletevalue; Tasks: fileassoc; Components: apps\text_editor
Root: HKCU; Subkey: "Software\Classes\.c\OpenWithProgids"; ValueType: string; ValueName: "CrabbyFiles.TextEditor"; ValueData: ""; Flags: uninsdeletevalue; Tasks: fileassoc; Components: apps\text_editor
Root: HKCU; Subkey: "Software\CrabbyFiles\Crabby Text Editor\Capabilities\FileAssociations"; ValueType: string; ValueName: ".c"; ValueData: "CrabbyFiles.TextEditor"; Flags: uninsdeletevalue; Tasks: fileassoc; Components: apps\text_editor
Root: HKCU; Subkey: "Software\Classes\.h\OpenWithProgids"; ValueType: string; ValueName: "CrabbyFiles.TextEditor"; ValueData: ""; Flags: uninsdeletevalue; Tasks: fileassoc; Components: apps\text_editor
Root: HKCU; Subkey: "Software\CrabbyFiles\Crabby Text Editor\Capabilities\FileAssociations"; ValueType: string; ValueName: ".h"; ValueData: "CrabbyFiles.TextEditor"; Flags: uninsdeletevalue; Tasks: fileassoc; Components: apps\text_editor
Root: HKCU; Subkey: "Software\Classes\.sh\OpenWithProgids"; ValueType: string; ValueName: "CrabbyFiles.TextEditor"; ValueData: ""; Flags: uninsdeletevalue; Tasks: fileassoc; Components: apps\text_editor
Root: HKCU; Subkey: "Software\CrabbyFiles\Crabby Text Editor\Capabilities\FileAssociations"; ValueType: string; ValueName: ".sh"; ValueData: "CrabbyFiles.TextEditor"; Flags: uninsdeletevalue; Tasks: fileassoc; Components: apps\text_editor
Root: HKCU; Subkey: "Software\Classes\.json\OpenWithProgids"; ValueType: string; ValueName: "CrabbyFiles.TextEditor"; ValueData: ""; Flags: uninsdeletevalue; Tasks: fileassoc; Components: apps\text_editor
Root: HKCU; Subkey: "Software\CrabbyFiles\Crabby Text Editor\Capabilities\FileAssociations"; ValueType: string; ValueName: ".json"; ValueData: "CrabbyFiles.TextEditor"; Flags: uninsdeletevalue; Tasks: fileassoc; Components: apps\text_editor
Root: HKCU; Subkey: "Software\CrabbyFiles\Crabby Text Editor\Capabilities"; ValueType: string; ValueName: "ApplicationName"; ValueData: "Crabby Text Editor"; Flags: uninsdeletevalue; Tasks: fileassoc; Components: apps\text_editor
Root: HKCU; Subkey: "Software\RegisteredApplications"; ValueType: string; ValueName: "Crabby Text Editor"; ValueData: "Software\CrabbyFiles\Crabby Text Editor\Capabilities"; Flags: uninsdeletevalue; Tasks: fileassoc; Components: apps\text_editor

[UninstallRun]
; Remove shell registration the app may have written opt-in
; (default folder handler, context menus, thumbnail COM CLSID)
; so uninstall does not leave registry entries pointing at a
; deleted exe/DLL. Headless CLI; per-user (HKCU) like the
; registration itself. skipifdoesntexist: never block uninstall.
Filename: "{app}\{#AppExeName}"; Parameters: "--unregister-shell"; \
  Flags: runhidden skipifdoesntexist; RunOnceId: "UnregisterShell"

[UninstallDelete]
; Inno already removes every file/shortcut/registry entry it
; installed (all selected components). These only sweep the
; now-empty directories. User settings under %AppData% and any
; files the user added to {app} are deliberately left alone.
Type: dirifempty; Name: "{app}\docs"
Type: dirifempty; Name: "{app}"

[Run]
Filename: "{app}\{#AppExeName}"; Description: "{cm:LaunchProgram,{#AppName}}"; \
  Flags: nowait postinstall skipifsilent; Components: core

[Code]
// Inno does not delete files of a component that was installed
// by a previous version but deselected on upgrade. Sweep those
// suite exes and their Start Menu shortcuts after install so
// "Custom selection" can also shrink an existing install.
// Only our own known filenames inside {app} / {group} are touched.
procedure RemoveIfDeselected(const Component, ExeName, ShortcutName: String);
begin
  if not IsComponentSelected(Component) then
  begin
    DeleteFile(ExpandConstant('{app}\' + ExeName));
    DeleteFile(ExpandConstant('{group}\' + ShortcutName + '.lnk'));
  end;
end;

procedure CurStepChanged(CurStep: TSetupStep);
begin
  if CurStep = ssPostInstall then
  begin
    RemoveIfDeselected('apps\archive', 'crabby-archive.exe', 'Crabby Archive');
    RemoveIfDeselected('apps\browser', 'crabby-browser.exe', 'Crabby Browser');
    RemoveIfDeselected('apps\calculator', 'crabby-calculator.exe', 'Crabby Calculator');
    RemoveIfDeselected('apps\calendar', 'crabby-calendar.exe', 'Crabby Calendar');
    RemoveIfDeselected('apps\clipboard', 'crabby-clipboard.exe', 'Crabby Clipboard');
    RemoveIfDeselected('apps\clock', 'crabby-clock.exe', 'Crabby Clock');
    RemoveIfDeselected('apps\image_viewer', 'crabby-image-viewer.exe', 'Crabby Image Viewer');
    RemoveIfDeselected('apps\mail', 'crabby-mail.exe', 'Crabby Mail');
    RemoveIfDeselected('apps\media', 'crabby-media.exe', 'Crabby Media');
    RemoveIfDeselected('apps\notes', 'crabby-notes.exe', 'Crabby Notes');
    RemoveIfDeselected('apps\office', 'crabby-office.exe', 'Crabby Office');
    RemoveIfDeselected('apps\paint', 'crabby-paint.exe', 'Crabby Paint');
    RemoveIfDeselected('apps\pdf', 'crabby-pdf.exe', 'Crabby PDF');
    RemoveIfDeselected('apps\terminal', 'crabby-terminal.exe', 'Crabby Terminal');
    RemoveIfDeselected('apps\text_editor', 'crabby-text-editor.exe', 'Crabby Text Editor');
    RemoveIfDeselected('tools\backup', 'crabby-backup.exe', 'Crabby Backup');
    RemoveIfDeselected('tools\devmgr', 'crabby-devmgr.exe', 'Crabby Device Manager');
    RemoveIfDeselected('tools\diskmgr', 'crabby-diskmgr.exe', 'Crabby Disk Management');
    RemoveIfDeselected('tools\eventviewer', 'crabby-eventviewer.exe', 'Crabby Event Viewer');
    RemoveIfDeselected('tools\firewall', 'crabby-firewall.exe', 'Crabby Firewall');
    RemoveIfDeselected('tools\recovery', 'crabby-recovery.exe', 'Crabby Recovery');
    RemoveIfDeselected('tools\security', 'crabby-security.exe', 'Crabby Security Center');
    RemoveIfDeselected('tools\services', 'crabby-services.exe', 'Crabby Services');
    RemoveIfDeselected('tools\store', 'crabby-store.exe', 'Crabby Store');
    RemoveIfDeselected('tools\task_manager', 'crabby-task-manager.exe', 'Crabby Task Manager');
    RemoveIfDeselected('tools\installer', 'crabby-installer.exe', 'Crabby Installer');
    RemoveIfDeselected('tools\agent', 'crabby-agent.exe', 'Crabby Agent');
    RemoveIfDeselected('tools\agent_mcp', 'crabby-agent-mcp.exe', 'Crabby Agent MCP');
    RemoveIfDeselected('tools\agent_host', 'crabby-agent-host.exe', 'Crabby Agent Host');
    RemoveIfDeselected('tools\compat', 'crabby-compat.exe', 'Crabby Compat');
    RemoveIfDeselected('shell', 'crabby-shell.exe', 'Crabby Shell');
    RemoveIfDeselected('shell', 'crabby-launcher.exe', 'Crabby Launcher');
    RemoveIfDeselected('shell', 'crabby-notifications.exe', 'Crabby Notifications');
    RemoveIfDeselected('shell', 'crabby-quicksettings.exe', 'Crabby Quick Settings');
    RemoveIfDeselected('shell', 'crabby-search.exe', 'Crabby Search');
    RemoveIfDeselected('shell', 'crabby-widgets.exe', 'Crabby Widgets');
    RemoveIfDeselected('shell', 'crabby-wm.exe', 'Crabby Window Management');
    RemoveIfDeselected('shell', 'crabby-lock.exe', 'Crabby Lock (Preview)');
    RemoveIfDeselected('shell', 'crabby-login.exe', 'Crabby Login (Preview)');
  end;
end;
