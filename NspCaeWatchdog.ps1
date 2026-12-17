<#
.SYNOPSIS
NSP CAE Watchdog (all-in-one): detects the restart loop of the NoSpamProxy Core Antispam Engine
(amserver.exe, Bitdefender), resets the CAE folder in a controlled way and reports problems by mail.

.DESCRIPTION
Version 1.0.0. Unofficial community workaround for NoSpamProxy 15.6.x until the upgrade to 15.7.
Not affiliated with or supported by the vendor. Use at your own risk. One file for everything:

  no switch       Install (as administrator): copies itself to the working folder (default
                  C:\ProgramData\NspCaeWatchdog), restricts the folder ACL (SYSTEM and Administrators
                  only, inheritance off), registers the event source "NspCaeWatchdog" and the scheduled
                  task "NSP CAE Watchdog" (SYSTEM, every 5 minutes, calls the same file with -Run).
                  If mail.config.txt is missing (or still contains a placeholder) and the session is
                  interactive, it offers to set up mail notification (SMTP server, port, STARTTLS,
                  user, password, from, to) and to send a test mail. Mail is optional. An existing
                  config file is never touched. Running it again updates script and task; a disabled
                  task stays disabled (with a hint).
  -ObserveOnly    like no switch, but the task runs in dry-run mode (never changes anything).
  -Run            one watchdog run (this is how the scheduled task calls the script).
  -DryRun         one watchdog run that only detects and logs and never changes anything.
  -Status         task, last run, NSP version and intervention lock, state, mail config (without
                  password), backups, last log lines and events.
  -Acknowledge    re-enables automatic resets after the limit (2 resets in 24 hours) was reached.
                  Run it only after checking the server manually (as administrator).
  -MailTest       sends a test mail with the stored configuration.
  -MailReset      asks for the mail settings again and recreates mail.config.txt.
  -Uninstall      removes only the scheduled task and waits up to 10 minutes until a run in
                  progress has finished; folder, log, backups and mail.config.txt are kept.
  Started without a switch as SYSTEM from the working folder counts as -Run.

Sequence per run:
  1. Within the first 5 minutes after system start: log only, end.
  2. Intervention lock: if msiexec or a NoSpamProxy setup is running, or the NoSpamProxy version is
     not 15.6.x (registry, fallback file version of the NSP services; unknown or inconsistent
     counts as not 15.6): log only, counter to 0, exit 0.
  3. The "Core Antispam Engine" service must be unique. Disabled: intentionally off, counter 0,
     end. Stopped: check again after 45 s; only if it is still stopped it counts as intentional
     (otherwise a restart by the service recovery, continue normally).
  4. Measurement of about 60 s (6 samples, 10 s apart): PIDs of amserver.exe (only processes below
     the folder of the service binary or the NoSpamProxy install folder) and TCP listener on
     port 8093 (IPGlobalProperties, no WMI).
       Healthy  = one PID and 8093 listens, or several PIDs of which one is present in all
                  samples, and 8093 listens in all samples.
       Loop     = 8093 never listens, the service is running and the PIDs change: within the window
                  (a PID is missing in at least one sample) or since the previous run (different
                  PID or start time, previous run at most 12 minutes ago and 8093 never open there).
       Starting = one PID, 8093 not listening yet, process younger than 10 minutes - no action.
       Hung     = one PID older than 10 minutes, 8093 never listens, no PID change - no reset,
                  event 3001 (check manually).
       Unclear  = everything else, including any error of the port query - no action.
  5. Reset only if the loop was detected in TWO consecutive runs (at most 12 minutes apart), the
     last reset is at least 60 minutes ago, there was at most 1 reset in the last 24 hours and no
     acknowledgement is pending. After the 2nd reset within 24 hours only 3001 is reported until
     someone runs -Acknowledge. The intervention lock (step 2) is checked again right before the
     reset.
  6. Reset: service unique, bdamserver.conf present, at least 5 GB free on the drive of the working
     folder, remember running dependent services, service really stopped, only our own
     amserver.exe processes killed, contents except bdamserver.conf MOVED to
     <working folder>\Backup-<yyyyMMdd-HHmm> (if that fails, entries already moved are moved
     back), start the service and the remembered dependent services, check success for up to
     5 minutes (one stable PID, 8093 listens, all remembered dependent services running).
  7. Backups: the oldest one (state before the first intervention) is never deleted
     automatically. Others only if they are older than 7 days and not among the 3 newest.
  Fail closed: any uncertainty means nothing is changed and an error is logged.

Logging:
  Text log  <working folder>\watchdog.log (rotated to watchdog.log.1 at 5 MB)
  Event log Application, source "NspCaeWatchdog":
    1000 Information  healthy (at most once per hour)
    2001 Warning      loop detected
    2002 Warning      reset done, with result
    2003 Warning      dry run: would reset now
    3001 Error        reset failed or aborted, hung engine, limit reached (acknowledge needed),
                      lock file blocked, watchdog error
    3002 Warning      sending mail failed (never mailed itself)

Mail notification (optional):
  For 2002, 2003 and 3001 a mail is sent, at most one per event ID per 60 minutes (timestamps in
  mail-state.json). Settings in <working folder>\mail.config.txt (key=value, # comment; password in
  plain text, NTFS SYSTEM and Administrators only, inheritance off). If the file is missing or
  unusable: log line only, nothing is sent. Send errors: log line and 3002, the watchdog continues
  normally. The password is never logged or printed. Sent via System.Net.Mail with TLS 1.2 when
  STARTTLS is on; System.Net.Mail cannot do implicit SSL (port 465), use 587 with STARTTLS.

Exit codes of a watchdog run: 0 nothing to do, healthy or intervention lock, 1 loop detected (no
reset yet) or dry run would reset, 2 reset succeeded, 3 error, hung engine, reset failed or aborted,
acknowledge needed. Other modes: 0 ok, 1 error.

.PARAMETER Run
One watchdog run (used by the scheduled task).

.PARAMETER DryRun
Detects and logs like a real run but never changes the service or the CAE folder.
The state is kept in state-dryrun.json, separate from the real state.

.PARAMETER ObserveOnly
Install; the task runs in dry-run mode.

.PARAMETER Status
Shows task, version lock, state, mail configuration, backups, log and events.

.PARAMETER Acknowledge
Re-enables automatic resets after the limit (2 in 24 hours) was reached.

.PARAMETER MailTest
Sends a test mail with the stored configuration.

.PARAMETER MailReset
Asks for the mail settings again and recreates mail.config.txt (interactive only).

.PARAMETER Uninstall
Removes the scheduled task and waits until a run in progress has finished.

.PARAMETER BasePath
Working folder for script, log, state, mail configuration and backups.
Default C:\ProgramData\NspCaeWatchdog. Passed on to the scheduled task at install time.

.PARAMETER CaePath
Folder of the Core Antispam Engine data.
Default C:\ProgramData\Net at Work Mail Gateway\Core Antispam Engine.

.PARAMETER Samples
Number of samples per measurement (3 to 20, default 6).

.PARAMETER SampleInterval
Seconds between two samples (1 to 60, default 10).

.EXAMPLE
powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\NspCaeWatchdog.ps1 -ObserveOnly

.EXAMPLE
powershell.exe -NoProfile -ExecutionPolicy Bypass -File C:\ProgramData\NspCaeWatchdog\NspCaeWatchdog.ps1 -Status

.EXAMPLE
powershell.exe -NoProfile -ExecutionPolicy Bypass -File C:\ProgramData\NspCaeWatchdog\NspCaeWatchdog.ps1 -Uninstall
#>
[CmdletBinding(DefaultParameterSetName = 'Install')]
param(
    [Parameter(ParameterSetName = 'Install')][switch]$ObserveOnly,
    [Parameter(Mandatory = $true, ParameterSetName = 'Run')][switch]$Run,
    [Parameter(ParameterSetName = 'Run')]
    [Parameter(Mandatory = $true, ParameterSetName = 'DryRun')][switch]$DryRun,
    [Parameter(Mandatory = $true, ParameterSetName = 'Status')][switch]$Status,
    [Parameter(Mandatory = $true, ParameterSetName = 'Acknowledge')][switch]$Acknowledge,
    [Parameter(Mandatory = $true, ParameterSetName = 'MailTest')][switch]$MailTest,
    [Parameter(Mandatory = $true, ParameterSetName = 'MailReset')][switch]$MailReset,
    [Parameter(Mandatory = $true, ParameterSetName = 'Uninstall')][switch]$Uninstall,
    [string]$BasePath = 'C:\ProgramData\NspCaeWatchdog',
    [string]$CaePath = 'C:\ProgramData\Net at Work Mail Gateway\Core Antispam Engine',
    [ValidateRange(3, 20)][int]$Samples = 6,
    [ValidateRange(1, 60)][int]$SampleInterval = 10
)

$script:Version           = '1.0.0'
$script:EventSource       = 'NspCaeWatchdog'
$script:DefaultBasePath   = 'C:\ProgramData\NspCaeWatchdog'
$script:LogMaxBytes       = 5MB
$script:BootGraceMin      = 5
$script:CoolDownMin       = 60
$script:HealthyEventMin   = 60
$script:StartupMin        = 10
$script:FollowRunMaxMin   = 12
$script:StopCheckSec      = 45
$script:MaxResets24h      = 2
$script:LockFileMaxMin    = 20
$script:UninstallWaitSec  = 600
$script:MinFreeGB         = 5
$script:BackupsKeep       = 3
$script:BackupMinAgeDays  = 7
$script:BackupPattern     = '^Backup-\d{8}-\d{4}$'
$script:NspVersionAllowed = '15.6'
$script:NspNamePattern    = 'NoSpamProxy|Net at Work Mail Gateway'
$script:TimeFormat        = 'yyyy-MM-dd HH:mm:ss'
$script:MailIds           = @(2002, 2003, 3001)
$script:MailThrottleMin   = 60
$script:MailLogLines      = 20
$script:MailTimeoutMs     = 30000
$script:MailFileName      = 'mail.config.txt'
$script:MailDefaultPort   = 587
$script:Placeholder       = 'REPLACE_'
$script:TaskName          = 'NSP CAE Watchdog'
$script:ScriptName        = 'NspCaeWatchdog.ps1'
$script:LogName           = 'watchdog.log'

# ---------------------------------------------------------------- small helpers (mocked in tests)

function Get-Now { Get-Date }

function Get-BootTime {
    (Get-CimInstance -ClassName Win32_OperatingSystem -ErrorAction Stop).LastBootUpTime
}

function Get-CaeService {
    @(Get-CimInstance -ClassName Win32_Service -ErrorAction Stop |
        Where-Object { $_.DisplayName -match 'Core Antispam Engine' })
}

function Get-FreeGB {
    # Free space on the drive that holds $Path (the backup target).
    param([Parameter(Mandatory = $true)][string]$Path)
    $root = [IO.Path]::GetPathRoot([IO.Path]::GetFullPath($Path))
    $drive = New-Object System.IO.DriveInfo($root)
    [math]::Round($drive.AvailableFreeSpace / 1GB, 1)
}

function Test-Port8093 {
    # No WMI/CIM. An error is NOT caught here: the caller treats it as "Unclear".
    $l = @([Net.NetworkInformation.IPGlobalProperties]::GetIPGlobalProperties().GetActiveTcpListeners())
    return (@($l | Where-Object { $_.Port -eq 8093 }).Count -gt 0)
}

function Get-PathFromPathName {
    # Win32_Service.PathName -> path of the binary (with or without quotes, with arguments).
    param([string]$PathName)
    $t = ([string]$PathName).Trim()
    if (-not $t) { return '' }
    if ($t.StartsWith('"')) {
        $e = $t.IndexOf('"', 1)
        if ($e -gt 1) { return $t.Substring(1, $e - 1) }
        return ''
    }
    $m = [regex]::Match($t, '^(.+?\.exe)(\s|$)', 'IgnoreCase')
    if ($m.Success) { return $m.Groups[1].Value }
    return ($t -split '\s+')[0]
}

function Get-NspInstallFolders {
    # Install folders from the registry (only paths containing NoSpamProxy/Net at Work) and the default folder.
    $o = @()
    foreach ($k in 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\*', 'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall\*') {
        foreach ($e in @(Get-ItemProperty -Path $k -ErrorAction SilentlyContinue)) {
            $il = [string]$e.InstallLocation
            if ([string]$e.DisplayName -match $script:NspNamePattern -and $il -match 'NoSpamProxy|Net at Work') { $o += $il }
        }
    }
    $std = Join-Path $env:ProgramFiles 'Net at Work Mail Gateway'
    if (Test-Path -LiteralPath $std -PathType Container) { $o += $std }
    return $o
}

function Get-NspRoots {
    # Allowed roots for amserver.exe: folder of the service binary and the NSP install folders.
    param($Service)
    $candidates = @()
    $exe = Get-PathFromPathName -PathName ([string]$Service.PathName)
    if ($exe) { $candidates += (Split-Path -Parent $exe) }
    $candidates += @(Get-NspInstallFolders)
    $win = ([string]$env:SystemRoot).TrimEnd('\') + '\'
    $result = @()
    foreach ($k in $candidates) {
        if (-not $k) { continue }
        try { $v = [IO.Path]::GetFullPath([string]$k).TrimEnd('\') + '\' } catch { continue }
        # A drive root or the Windows folder would be far too broad.
        if ($v.Length -le 3 -or ($win.Length -gt 1 -and $v.StartsWith($win, [StringComparison]::OrdinalIgnoreCase))) { continue }
        if (-not ($result -contains $v)) { $result += $v }
    }
    return $result
}

function Select-OwnAmserver {
    # Only processes whose path is readable and lies below one of the roots. No root = none.
    param($Processes, [string[]]$Roots)
    $result = @()
    if (@($Roots).Count -eq 0) { return $result }
    foreach ($p in @($Processes)) {
        if ($null -eq $p) { continue }
        $path = ''
        try { $path = [string]$p.Path } catch { $path = '' }
        if (-not $path) { continue }
        foreach ($w in $Roots) {
            if ($w -and $path.StartsWith($w, [StringComparison]::OrdinalIgnoreCase)) { $result += $p; break }
        }
    }
    return $result
}

function Get-Amserver {
    param([string[]]$Roots)
    @(Select-OwnAmserver -Processes @(Get-Process -Name amserver -ErrorAction SilentlyContinue) -Roots $Roots)
}

function Get-NspVersionFindings {
    # Raw data for the version lock: registry, fallback file version of the NSP services.
    $f = @()
    foreach ($k in 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\*', 'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall\*') {
        foreach ($e in @(Get-ItemProperty -Path $k -ErrorAction SilentlyContinue)) {
            if ([string]$e.DisplayName -match $script:NspNamePattern -and [string]$e.DisplayVersion) {
                $f += [pscustomobject]@{ Name = [string]$e.DisplayName; Version = [string]$e.DisplayVersion; Source = 'Registry' }
            }
        }
    }
    if ($f.Count -gt 0) { return $f }
    foreach ($s in @(Get-CimInstance -ClassName Win32_Service -ErrorAction Stop | Where-Object { [string]$_.DisplayName -match $script:NspNamePattern })) {
        $exe = Get-PathFromPathName -PathName ([string]$s.PathName)
        if (-not $exe -or -not (Test-Path -LiteralPath $exe -PathType Leaf)) { continue }
        $v = [string](Get-Item -LiteralPath $exe -ErrorAction Stop).VersionInfo.ProductVersion
        if ($v) { $f += [pscustomobject]@{ Name = [string]$s.DisplayName; Version = $v; Source = 'File' } }
    }
    return $f
}

function Get-NspVersion {
    # Evaluates the findings. Version $null = unknown or inconsistent (e.g. in the middle of an upgrade).
    param($Findings)
    $rel = @(@($Findings) | Where-Object {
            $null -ne $_ -and [string]$_.Name -notmatch 'Antispam Engine|Bitdefender' -and [string]$_.Version -match '^\s*\d+\.\d+'
        })
    if ($rel.Count -eq 0) {
        return [pscustomobject]@{ Version = $null; MajorVersion = ''; Text = 'NoSpamProxy version unknown (neither registry nor file version of the NSP services)' }
    }
    $major = @($rel | ForEach-Object { ([regex]::Match([string]$_.Version, '^\s*(\d+\.\d+)')).Groups[1].Value } | Sort-Object -Unique)
    $list = (@($rel | ForEach-Object { '{0} {1}' -f $_.Name, ([string]$_.Version).Trim() }) -join '; ')
    if ($major.Count -gt 1) {
        return [pscustomobject]@{ Version = $null; MajorVersion = ''; Text = ('NoSpamProxy versions inconsistent ({0}) - upgrade in progress?' -f $list) }
    }
    return [pscustomobject]@{
        Version      = ([string]$rel[0].Version).Trim()
        MajorVersion = $major[0]
        Text         = ('NoSpamProxy {0} ({1}: {2})' -f ([string]$rel[0].Version).Trim(), $rel[0].Source, $list)
    }
}

function Get-WSetupProcesses {
    # Running installers: always msiexec, otherwise setup/install processes of NoSpamProxy or Net at Work.
    $result = @()
    foreach ($p in @(Get-Process -ErrorAction Stop)) {
        $n = [string]$p.Name
        if ($n -eq 'msiexec') { $result += $n; continue }
        if ($n -notmatch 'setup|install') { continue }
        $info = ''
        try { $info = '{0} {1} {2}' -f $p.Path, $p.Product, $p.Company } catch { $info = '' }
        if ($n -match 'NoSpamProxy|NetAtWork' -or $info -match 'NoSpamProxy|Net at Work') { $result += $n }
    }
    return $result
}

function Get-WInterventionLock {
    # Allowed only with NSP 15.6.x and no setup running. Every error locks (fail closed).
    $setup = @()
    try { $setup = @(Get-WSetupProcesses) } catch {
        return [pscustomobject]@{ Allowed = $false; Action = 'SetupUnknown'; Text = ('Running installers cannot be checked ({0}) - no intervention.' -f $_.Exception.Message) }
    }
    if ($setup.Count -gt 0) {
        return [pscustomobject]@{ Allowed = $false; Action = 'SetupRunning'; Text = ('Installation running ({0}) - no intervention.' -f ((@($setup | Sort-Object -Unique)) -join ', ')) }
    }
    try { $v = Get-NspVersion -Findings @(Get-NspVersionFindings) } catch {
        return [pscustomobject]@{ Allowed = $false; Action = 'VersionUnknown'; Text = ('NoSpamProxy version unknown ({0}) - no intervention.' -f $_.Exception.Message) }
    }
    if (-not $v.Version) {
        return [pscustomobject]@{ Allowed = $false; Action = 'VersionUnknown'; Text = ('{0} - no intervention.' -f $v.Text) }
    }
    if ($v.MajorVersion -ne $script:NspVersionAllowed) {
        return [pscustomobject]@{ Allowed = $false; Action = 'VersionNotSupported'; Text = ('{0} is not {1}.x - the watchdog does not intervene. Please remove it with -Uninstall after the upgrade.' -f $v.Text, $script:NspVersionAllowed) }
    }
    return [pscustomobject]@{ Allowed = $true; Action = 'Allowed'; Text = $v.Text }
}

function ConvertTo-WTime {
    param($Value)
    if ($null -eq $Value -or "$Value" -eq '') { return $null }
    if ($Value -is [datetime]) { return $Value }
    return [datetime]::ParseExact([string]$Value, $script:TimeFormat, [Globalization.CultureInfo]::InvariantCulture)
}

function Format-WTime {
    param($Time)
    if ($null -eq $Time) { return '' }
    return ([datetime]$Time).ToString($script:TimeFormat, [Globalization.CultureInfo]::InvariantCulture)
}

# ---------------------------------------------------------------- logging

function Write-WLog {
    param(
        [Parameter(Mandatory = $true)][string]$LogFile,
        [Parameter(Mandatory = $true)][string]$Text,
        [string]$Level = 'INFO'
    )
    try {
        if (Test-Path -LiteralPath $LogFile) {
            $len = (Get-Item -LiteralPath $LogFile).Length
            if ($len -ge $script:LogMaxBytes) {
                Move-Item -LiteralPath $LogFile -Destination ($LogFile + '.1') -Force -ErrorAction Stop
            }
        }
        $line = '{0}  {1,-5}  {2}' -f (Format-WTime (Get-Now)), $Level, $Text
        Add-Content -LiteralPath $LogFile -Value $line -Encoding UTF8 -ErrorAction Stop
    } catch {
        # Logging must never abort a run.
        Write-Warning ("Log not writable: {0}" -f $_.Exception.Message)
    }
}

function Write-WEvent {
    param(
        [Parameter(Mandatory = $true)][int]$Id,
        [Parameter(Mandatory = $true)][ValidateSet('Information', 'Warning', 'Error')][string]$Type,
        [Parameter(Mandatory = $true)][string]$Text,
        [string]$LogFile
    )
    try {
        Write-EventLog -LogName Application -Source $script:EventSource -EventId $Id -EntryType $Type `
            -Message $Text -ErrorAction Stop
    } catch {
        if ($LogFile) {
            Write-WLog -LogFile $LogFile -Level 'ERROR' -Text ("Event {0} not written (source registered? run the installer): {1}" -f $Id, $_.Exception.Message)
        }
    }
    # Mail only for 2002/2003/3001; 3002 (mail error) never triggers a mail itself.
    if ($LogFile -and ($script:MailIds -contains $Id)) {
        [void](Send-WMailNotification -Id $Id -Type $Type -Text $Text -LogFile $LogFile)
    }
}

# ---------------------------------------------------------------- mail notification

function Read-WMailConfig {
    # mail.config.txt: key=value, one line per value, # comment. Error texts never contain values.
    param([Parameter(Mandatory = $true)][string]$Path)
    $result = @{ Ok = $false; Missing = $false; Placeholder = $false; Error = ''; Config = $null }
    if (-not (Test-Path -LiteralPath $Path -PathType Leaf)) {
        $result.Missing = $true
        $result.Error = ('Mail not configured ({0} missing; set up with NspCaeWatchdog.ps1 -MailReset)' -f $script:MailFileName)
        return $result
    }
    try {
        $w = @{}
        $nr = 0
        foreach ($line in [IO.File]::ReadAllLines($Path, [Text.Encoding]::UTF8)) {
            $nr++
            $t = $line.TrimStart()
            if (-not $t.Trim() -or $t.StartsWith('#')) { continue }
            $i = $t.IndexOf('=')
            if ($i -lt 1) { throw ('Line {0} is not key=value' -f $nr) }
            $k = $t.Substring(0, $i).Trim()
            $v = $t.Substring($i + 1)
            if ($k -ne 'Password') { $v = $v.Trim() }
            $w[$k] = $v
        }
        foreach ($k in @($w.Keys)) {
            if ([string]$w[$k] -match [regex]::Escape($script:Placeholder)) {
                $result.Placeholder = $true
                throw ('Placeholder for {0} not replaced yet' -f $k)
            }
        }
        $server = [string]$w['SmtpServer']
        if (-not $server) { throw 'SmtpServer missing' }
        $port = 0
        if (-not [int]::TryParse([string]$w['Port'], [ref]$port) -or $port -lt 1 -or $port -gt 65535) { throw 'Port invalid' }
        $startTls = $true
        $st = ([string]$w['StartTls']).ToLower()
        if ($st -eq 'no' -or $st -eq 'false' -or $st -eq '0') { $startTls = $false }
        elseif ($st -and $st -ne 'yes' -and $st -ne 'true' -and $st -ne '1') { throw 'StartTls invalid (yes/no)' }
        $from = [string]$w['From']
        if (-not $from) { throw 'From missing' }
        $to = [string]$w['To']
        if (-not $to) { throw 'To missing' }
        $user = [string]$w['User']
        $password = [string]$w['Password']
        if ($user -and -not $password) { throw 'Password missing (User is set)' }
        if (-not $user) { $password = '' }
        $result.Config = [pscustomobject]@{
            SmtpServer = $server; Port = $port; StartTls = $startTls
            From = $from; To = $to; User = $user; Password = $password
        }
        $result.Ok = $true
    } catch {
        $result.Error = ('{0} unusable: {1}' -f $script:MailFileName, $_.Exception.Message)
    }
    return $result
}

function Read-WMailThrottle {
    param([Parameter(Mandatory = $true)][string]$Path)
    $d = @{}
    if (-not (Test-Path -LiteralPath $Path)) { return $d }
    try {
        $raw = Get-Content -LiteralPath $Path -Raw -ErrorAction Stop | ConvertFrom-Json -ErrorAction Stop
        if ($null -ne $raw) {
            foreach ($p in $raw.PSObject.Properties) {
                $w = [string]$p.Value
                if ($w) { [void](ConvertTo-WTime $w); $d[[string]$p.Name] = $w }
            }
        }
    } catch {
        $d = @{}
    }
    return $d
}

function Save-WMailThrottle {
    param([Parameter(Mandatory = $true)][string]$Path, [Parameter(Mandatory = $true)][hashtable]$Data)
    $tmp = $Path + '.tmp'
    ([pscustomobject]$Data | ConvertTo-Json) | Set-Content -LiteralPath $tmp -Encoding UTF8 -ErrorAction Stop
    Move-Item -LiteralPath $tmp -Destination $Path -Force -ErrorAction Stop
}

function Get-WErrorText {
    param($Exception)
    $parts = @()
    $e = $Exception
    while ($null -ne $e -and $parts.Count -lt 5) {
        if ($parts -notcontains $e.Message) { $parts += $e.Message }
        $e = $e.InnerException
    }
    return ($parts -join ' | ')
}

function New-WMailContent {
    param(
        [int]$Id, [string]$Type, [string]$Text, [string]$LogFile,
        [Parameter(Mandatory = $true)][datetime]$Time, [string]$Computer
    )
    switch ($Id) {
        2002 {
            if ($Text -match 'Reset succeeded') { $short = 'CAE reset succeeded' }
            else { $short = 'CAE reset done, engine not healthy' }
        }
        2003 { $short = 'Would reset CAE now' }
        3001 { $short = 'Error, please check manually' }
        default { $short = "Event $Id" }
    }
    if ($Text -match '\[DryRun\]') { $short += ' (dry run)' }
    $subject = '[NSP CAE Watchdog] {0}: {1}' -f $Computer, $short
    $lines = @()
    if ($LogFile -and (Test-Path -LiteralPath $LogFile)) {
        $lines = @(Get-Content -LiteralPath $LogFile -Tail $script:MailLogLines -ErrorAction SilentlyContinue)
    }
    $b = New-Object System.Text.StringBuilder
    [void]$b.AppendLine(('Time:     {0}' -f (Format-WTime $Time)))
    [void]$b.AppendLine(('Server:   {0}' -f $Computer))
    [void]$b.AppendLine(('Event:    {0} ({1}), Application log, source {2}' -f $Id, $Type, $script:EventSource))
    [void]$b.AppendLine('')
    [void]$b.AppendLine($Text)
    [void]$b.AppendLine('')
    [void]$b.AppendLine(('Last {0} log lines ({1}):' -f $script:MailLogLines, $LogFile))
    foreach ($z in $lines) { [void]$b.AppendLine([string]$z) }
    [void]$b.AppendLine('')
    [void]$b.AppendLine(('-- NSP CAE Watchdog: at most one mail per event ID per {0} minutes. Status: NspCaeWatchdog.ps1 -Status' -f $script:MailThrottleMin))
    return [pscustomobject]@{ Subject = $subject; Body = $b.ToString() }
}

function Send-WSmtpMail {
    param(
        [Parameter(Mandatory = $true)]$Config,
        [Parameter(Mandatory = $true)][string]$Subject,
        [Parameter(Mandatory = $true)][string]$Body
    )
    [Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12
    $message = New-Object System.Net.Mail.MailMessage
    $client = $null
    try {
        $message.From = New-Object System.Net.Mail.MailAddress($Config.From)
        foreach ($e in ([string]$Config.To -split '[,;]')) {
            if ($e.Trim()) { $message.To.Add($e.Trim()) }
        }
        $message.Subject = $Subject
        $message.SubjectEncoding = [Text.Encoding]::UTF8
        $message.Body = $Body
        $message.BodyEncoding = [Text.Encoding]::UTF8
        $message.IsBodyHtml = $false
        $client = New-Object System.Net.Mail.SmtpClient($Config.SmtpServer, [int]$Config.Port)
        $client.DeliveryMethod = [System.Net.Mail.SmtpDeliveryMethod]::Network
        $client.EnableSsl = [bool]$Config.StartTls
        $client.Timeout = $script:MailTimeoutMs
        $client.UseDefaultCredentials = $false
        if ($Config.User) {
            $client.Credentials = New-Object System.Net.NetworkCredential([string]$Config.User, [string]$Config.Password)
        }
        $client.Send($message)
    } finally {
        $message.Dispose()
        if ($client) { $client.Dispose() }
    }
}

function Send-WMailNotification {
    # Must never abort the watchdog: everything is caught; the return value is only for tests.
    param(
        [Parameter(Mandatory = $true)][int]$Id,
        [string]$Type,
        [Parameter(Mandatory = $true)][string]$Text,
        [Parameter(Mandatory = $true)][string]$LogFile
    )
    $password = ''
    try {
        $base = Split-Path -Parent $LogFile
        $k = Read-WMailConfig -Path (Join-Path $base $script:MailFileName)
        if (-not $k.Ok) {
            $level = 'WARN'
            if ($k.Missing) { $level = 'INFO' }
            Write-WLog -LogFile $LogFile -Level $level -Text ("No mail for event {0}: {1}" -f $Id, $k.Error)
            return 'NotConfigured'
        }
        $password = [string]$k.Config.Password
        $now = Get-Now
        $throttlePath = Join-Path $base 'mail-state.json'
        $throttle = Read-WMailThrottle -Path $throttlePath
        $last = ConvertTo-WTime $throttle[[string]$Id]
        if ($null -ne $last -and ($now - $last).TotalMinutes -lt $script:MailThrottleMin) {
            Write-WLog -LogFile $LogFile -Text ("Mail for event {0} throttled (last mail {1}, at most one per {2} minutes)." -f $Id, (Format-WTime $last), $script:MailThrottleMin)
            return 'Throttled'
        }
        # Set the timestamp BEFORE sending: failed attempts count too (no flood of 3002).
        $throttle[[string]$Id] = Format-WTime $now
        try {
            Save-WMailThrottle -Path $throttlePath -Data $throttle
        } catch {
            Write-WLog -LogFile $LogFile -Level 'ERROR' -Text ("No mail for event {0}: throttle file {1} not writable ({2})." -f $Id, $throttlePath, $_.Exception.Message)
            return 'ThrottleError'
        }
        $content = New-WMailContent -Id $Id -Type $Type -Text $Text -LogFile $LogFile -Time $now -Computer $env:COMPUTERNAME
        try {
            Send-WSmtpMail -Config $k.Config -Subject $content.Subject -Body $content.Body
            Write-WLog -LogFile $LogFile -Text ("Mail for event {0} sent to {1} via {2}:{3}." -f $Id, $k.Config.To, $k.Config.SmtpServer, $k.Config.Port)
            return 'Sent'
        } catch {
            $f = Get-WErrorText $_.Exception
            if ($password) { $f = $f.Replace($password, '***') }
            Write-WLog -LogFile $LogFile -Level 'ERROR' -Text ("Sending mail for event {0} failed: {1}" -f $Id, $f)
            Write-WEvent -Id 3002 -Type Warning -Text ("NSP CAE Watchdog {0}: sending mail failed (event {1}, {2}:{3}): {4}" -f $env:COMPUTERNAME, $Id, $k.Config.SmtpServer, $k.Config.Port, $f) -LogFile $LogFile
            return 'Failed'
        }
    } catch {
        $f = [string]$_.Exception.Message
        if ($password) { $f = $f.Replace($password, '***') }
        Write-WLog -LogFile $LogFile -Level 'ERROR' -Text ("Mail notification for event {0} aborted: {1}" -f $Id, $f)
        return 'Error'
    }
}

# ---------------------------------------------------------------- state

function New-WState {
    @{
        Counter = 0; LastReset = ''; LastHealthyEvent = ''; LastFinding = ''; LastRun = ''
        LastPid = ''; LastProcessStart = ''; LastPortNeverOpen = $false
        Resets = @(); AckRequired = $false; LastAck = ''
    }
}

function Read-WState {
    # Missing fields get default values.
    param([Parameter(Mandatory = $true)][string]$Path)
    $z = New-WState
    if (-not (Test-Path -LiteralPath $Path)) { return @{ Corrupt = $false; Data = $z } }
    try {
        $raw = Get-Content -LiteralPath $Path -Raw -ErrorAction Stop | ConvertFrom-Json -ErrorAction Stop
        if ($null -eq $raw) { throw 'empty' }
        $z.Counter = [int]$raw.Counter
        foreach ($f in 'LastReset', 'LastHealthyEvent', 'LastRun', 'LastProcessStart', 'LastAck') {
            $w = [string]$raw.$f
            if ($w) { [void](ConvertTo-WTime $w) }   # throws on a broken date
            $z[$f] = $w
        }
        $z.LastFinding = [string]$raw.LastFinding
        $z.LastPid = [string]$raw.LastPid
        $z.LastPortNeverOpen = ($raw.LastPortNeverOpen -eq $true)
        $z.AckRequired = ($raw.AckRequired -eq $true)
        $r = @()
        foreach ($w in @($raw.Resets)) {
            if ($null -eq $w -or "$w" -eq '') { continue }
            [void](ConvertTo-WTime ([string]$w))
            $r += [string]$w
        }
        $z.Resets = $r
        if ($z.Counter -lt 0) { throw 'Counter negative' }
        return @{ Corrupt = $false; Data = $z }
    } catch {
        return @{ Corrupt = $true; Data = $z; Error = $_.Exception.Message }
    }
}

function Clear-WStatePrevRun {
    # Discard the PID data of the previous run (after reset, service off, intervention lock).
    param([Parameter(Mandatory = $true)][hashtable]$State)
    $State.LastPid = ''; $State.LastProcessStart = ''; $State.LastPortNeverOpen = $false
}

function Get-ResetsIn24h {
    param([Parameter(Mandatory = $true)][hashtable]$State, [Parameter(Mandatory = $true)][datetime]$Now)
    $result = @()
    foreach ($w in @($State.Resets)) {
        if (-not $w) { continue }
        $t = ConvertTo-WTime $w
        if (($Now - $t).TotalHours -lt 24) { $result += [string]$w }
    }
    return $result
}

# ---------------------------------------------------------------- lock file (one run at a time)

function Open-WLock {
    # Free = file opened exclusively; Busy = only on a sharing/lock violation; anything else = Error.
    param([Parameter(Mandatory = $true)][string]$BasePath)
    $path = Join-Path $BasePath 'running.lock'
    $sincePath = Join-Path $BasePath 'running.since'
    try {
        $s = [IO.File]::Open($path, [IO.FileMode]::OpenOrCreate, [IO.FileAccess]::ReadWrite, [IO.FileShare]::None)
    } catch {
        $e = $_.Exception
        while ($e -is [System.Management.Automation.MethodInvocationException] -and $null -ne $e.InnerException) { $e = $e.InnerException }
        $hr = $e.HResult -band 0xFFFF
        if ($e -is [IO.IOException] -and ($hr -eq 32 -or $hr -eq 33)) {
            $since = $null
            try { $since = ConvertTo-WTime (([string](Get-Content -LiteralPath $sincePath -Raw -ErrorAction Stop)).Trim()) } catch { $since = $null }
            if ($null -eq $since) {
                try { $since = (Get-Item -LiteralPath $path -Force -ErrorAction Stop).LastWriteTime } catch { $since = $null }
            }
            return [pscustomobject]@{ Status = 'Busy'; File = $null; Since = $since; Error = $e.Message }
        }
        return [pscustomobject]@{ Status = 'Error'; File = $null; Since = $null; Error = $e.Message }
    }
    try { [IO.File]::WriteAllText($sincePath, (Format-WTime (Get-Now))) } catch { }
    return [pscustomobject]@{ Status = 'Free'; File = $s; Since = $null; Error = '' }
}

function Save-WState {
    param([Parameter(Mandatory = $true)][string]$Path, [Parameter(Mandatory = $true)][hashtable]$Data)
    $tmp = $Path + '.tmp'
    ([pscustomobject]$Data | ConvertTo-Json) | Set-Content -LiteralPath $tmp -Encoding UTF8 -ErrorAction Stop
    Move-Item -LiteralPath $tmp -Destination $Path -Force -ErrorAction Stop
}

# ---------------------------------------------------------------- measurement and evaluation

function Invoke-Measurement {
    param([int]$Samples = 6, [int]$Interval = 10, [string[]]$Roots)
    $all = @{}
    $count = @{}
    $portEver = $false
    $portAlways = $true
    $portLast = $false
    $portError = $false
    $portErrorText = ''
    $start = $null
    $lastPid = ''
    $history = @()
    for ($i = 1; $i -le $Samples; $i++) {
        $p = @(Get-Amserver -Roots $Roots)
        $ids = @($p | ForEach-Object { [string]$_.Id } | Sort-Object -Unique)
        foreach ($x in $ids) {
            $all[$x] = $true
            if ($count.ContainsKey($x)) { $count[$x]++ } else { $count[$x] = 1 }
        }
        $portText = ''
        try {
            $port = [bool](Test-Port8093)
            $portText = [string]$port
        } catch {
            # An error of the port query is never "port closed".
            $port = $false
            $portError = $true
            $portErrorText = $_.Exception.Message
            $portText = 'Error'
        }
        if ($port) { $portEver = $true } else { $portAlways = $false }
        $portLast = $port
        $start = $null
        if ($p.Count -eq 1) {
            try { $start = $p[0].StartTime } catch { $start = $null }
        }
        if ($ids.Count -gt 0) { $lastPid = $ids[$ids.Count - 1] }
        $history += ('{0}/{1}' -f ($ids -join ','), $portText)
        if ($i -lt $Samples) { Start-Sleep -Seconds $Interval }
    }
    $stable = @($count.Keys | Where-Object { $count[$_] -ge $Samples })
    [pscustomobject]@{
        Pids          = @($all.Keys)
        StablePids    = $stable
        PortEver      = $portEver
        PortAlways    = ($portAlways -and $Samples -gt 0)
        PortLast      = $portLast
        PortError     = $portError
        PortErrorText = $portErrorText
        ProcessStart  = $start
        LastPid       = $lastPid
        History       = ($history -join ' ')
    }
}

function Get-Finding {
    # PrevRun: PID data of the previous run (only if it was at most 12 minutes ago), otherwise $null.
    param(
        [Parameter(Mandatory = $true)]$Measurement,
        [string]$ServiceStatus,
        [Parameter(Mandatory = $true)][datetime]$Now,
        $PrevRun
    )
    $pids = @(@($Measurement.Pids) | Where-Object { "$_" -ne "" })
    $stable = @(@($Measurement.StablePids) | Where-Object { "$_" -ne "" })
    $n = $pids.Count
    if ($Measurement.PortError) { return 'Unclear' }
    if ($Measurement.PortEver) {
        if ($n -eq 1) { return 'Healthy' }
        # Additional short-lived PID next to a stable one, port open all the time = healthy.
        if ($n -gt 1 -and $Measurement.PortAlways -and $stable.Count -ge 1) { return 'Healthy' }
        return 'Unclear'
    }
    # Port 8093 did not listen in any sample.
    if ($ServiceStatus -ne 'Running') { return 'Unclear' }
    if ($n -eq 0) { return 'Unclear' }
    if ($n -gt 1) {
        # Only changing PIDs are a loop; several PIDs present all the time are not.
        if ($stable.Count -lt $n) { return 'Loop' }
        return 'Unclear'
    }
    # Exactly one PID in the window. PID change since the previous run (port never open there either) = slow loop.
    $pid1 = [string]$pids[0]
    if ($null -ne $PrevRun -and $PrevRun.PortNeverOpen -and [string]$PrevRun.Pid) {
        $changed = ([string]$PrevRun.Pid -ne $pid1)
        if (-not $changed -and [string]$PrevRun.Start -and $null -ne $Measurement.ProcessStart -and
            (Format-WTime $Measurement.ProcessStart) -ne [string]$PrevRun.Start) { $changed = $true }
        if ($changed) { return 'Loop' }
    }
    if ($null -eq $Measurement.ProcessStart) { return 'Unclear' }
    if (($Now - [datetime]$Measurement.ProcessStart).TotalMinutes -lt $script:StartupMin) { return 'Starting' }
    return 'Hung'
}

# ---------------------------------------------------------------- reset

function Wait-ServiceStatus {
    param([string]$Name, [string]$Status, [int]$Seconds = 30)
    $left = $Seconds
    while ($true) {
        $s = Get-Service -Name $Name -ErrorAction SilentlyContinue
        if ($s -and [string]$s.Status -eq $Status) { return $true }
        if ($left -le 0) { return $false }
        Start-Sleep -Seconds 5
        $left -= 5
    }
}

function Test-WContainsReparse {
    # Junctions/symlinks anywhere in the tree? Never descends into reparse points.
    param([Parameter(Mandatory = $true)][string]$Path)
    foreach ($e in @(Get-ChildItem -LiteralPath $Path -Force -ErrorAction Stop)) {
        if ($e.Attributes -band [IO.FileAttributes]::ReparsePoint) { return $true }
        if ($e.PSIsContainer -and (Test-WContainsReparse -Path $e.FullName)) { return $true }
    }
    return $false
}

function Remove-OldBackups {
    # The oldest backup (state before the first intervention) is always kept. Others are only deleted
    # if they are older than $MinAgeDays and not among the $Keep newest.
    param(
        [Parameter(Mandatory = $true)][string]$BasePath,
        [int]$Keep = 3,
        [int]$MinAgeDays = 7,
        [Parameter(Mandatory = $true)][datetime]$Now,
        [string]$LogFile
    )
    $removed = @()
    $folders = @(Get-ChildItem -LiteralPath $BasePath -Force -ErrorAction Stop |
        Where-Object {
            $_.PSIsContainer -and $_.Name -match $script:BackupPattern -and
            -not ($_.Attributes -band [IO.FileAttributes]::ReparsePoint)
        } | Sort-Object Name)
    if ($folders.Count -le 1) { return $removed }
    $newest = @($folders | Select-Object -Last $Keep | ForEach-Object { $_.Name })
    foreach ($o in ($folders | Select-Object -Skip 1)) {
        if ($newest -contains $o.Name) { continue }
        $date = [datetime]::ParseExact($o.Name.Substring(7), 'yyyyMMdd-HHmm', [Globalization.CultureInfo]::InvariantCulture)
        if (($Now - $date).TotalDays -le $MinAgeDays) { continue }
        try {
            if (Test-WContainsReparse -Path $o.FullName) { throw 'contains a junction/symlink - please check manually' }
            Remove-Item -LiteralPath $o.FullName -Recurse -Force -ErrorAction Stop
            $removed += $o.Name
            if ($LogFile) { Write-WLog -LogFile $LogFile -Text ("Old backup deleted: {0}" -f $o.FullName) }
        } catch {
            if ($LogFile) { Write-WLog -LogFile $LogFile -Level 'ERROR' -Text ("Old backup not deleted: {0}: {1}" -f $o.FullName, $_.Exception.Message) }
        }
    }
    return $removed
}

function Get-WDependentServices {
    # Running services that depend on the CAE (Stop-Service -Force stops them as well).
    param([Parameter(Mandatory = $true)][string]$Name)
    $s = Get-Service -Name $Name -ErrorAction Stop
    return @(@($s.DependentServices) | Where-Object { $null -ne $_ -and [string]$_.Status -eq 'Running' } | ForEach-Object { [string]$_.Name })
}

function Start-WServices {
    # Starts the CAE and then the remembered dependent services. Returns the names that are not running.
    param([Parameter(Mandatory = $true)][string]$Name, [string[]]$Dependents, [Parameter(Mandatory = $true)][string]$LogFile, [switch]$SkipCae)
    $missing = @()
    if (-not $SkipCae) {
        try { Start-Service -Name $Name -ErrorAction Stop } catch {
            Write-WLog -LogFile $LogFile -Level 'ERROR' -Text ("Start-Service {0} failed: {1}" -f $Name, $_.Exception.Message)
        }
    }
    # DependentServices returns the stop order; start in reverse order.
    $list = @($Dependents | Where-Object { $_ })
    [array]::Reverse($list)
    foreach ($a in $list) {
        try { Start-Service -Name $a -ErrorAction Stop } catch {
            Write-WLog -LogFile $LogFile -Level 'ERROR' -Text ("Start-Service {0} (dependent) failed: {1}" -f $a, $_.Exception.Message)
        }
    }
    foreach ($a in $list) {
        if (-not (Wait-ServiceStatus -Name $a -Status 'Running' -Seconds 30)) { $missing += $a }
    }
    if ($list.Count -gt 0) {
        if ($missing.Count -eq 0) { Write-WLog -LogFile $LogFile -Text ("Dependent services running again: {0}" -f ($list -join ', ')) }
        else { Write-WLog -LogFile $LogFile -Level 'ERROR' -Text ("Dependent services NOT running: {0}" -f ($missing -join ', ')) }
    }
    return $missing
}

function Get-WDepText {
    param([string[]]$Dependents, [string[]]$Missing)
    $a = @($Dependents | Where-Object { $_ })
    $f = @($Missing | Where-Object { $_ })
    if ($a.Count -eq 0) { return '' }
    if ($f.Count -eq 0) { return (' Dependent services running again: {0}.' -f ($a -join ', ')) }
    return (' Dependent services NOT running: {0} - start them manually.' -f ($f -join ', '))
}

function Invoke-CaeReset {
    param(
        [Parameter(Mandatory = $true)]$Service,
        [Parameter(Mandatory = $true)][string]$CaePath,
        [Parameter(Mandatory = $true)][string]$BasePath,
        [Parameter(Mandatory = $true)][datetime]$Now,
        [Parameter(Mandatory = $true)][string]$LogFile,
        [string[]]$Roots
    )
    $result = [pscustomobject]@{ Executed = $false; Success = $false; Text = ''; Target = ''; History = '' }
    $name = [string]$Service.Name

    # Pre-checks - nothing is changed yet.
    if (-not (Test-Path -LiteralPath $CaePath -PathType Container)) { $result.Text = "CAE folder missing ($CaePath) - aborted, nothing changed."; return $result }
    if (-not (Test-Path -LiteralPath (Join-Path $CaePath 'bdamserver.conf') -PathType Leaf)) { $result.Text = 'bdamserver.conf missing - aborted, nothing changed.'; return $result }
    if (@($Roots).Count -eq 0) { $result.Text = 'Folder of amserver.exe cannot be determined - aborted, nothing changed.'; return $result }
    $free = Get-FreeGB -Path $BasePath
    Write-WLog -LogFile $LogFile -Text ("Free space on the backup drive: {0} GB" -f $free)
    if ($free -lt $script:MinFreeGB) { $result.Text = ("Only {0} GB free on the backup drive (at least {1} GB needed) - aborted, nothing changed." -f $free, $script:MinFreeGB); return $result }
    $target = Join-Path $BasePath ('Backup-' + $Now.ToString('yyyyMMdd-HHmm'))
    $result.Target = $target
    if (Test-Path -LiteralPath $target) { $result.Text = "Backup target already exists ($target) - aborted, nothing changed."; return $result }
    $deps = @()
    try { $deps = @(Get-WDependentServices -Name $name) } catch {
        $result.Text = ("Dependent services cannot be determined ({0}) - aborted, nothing changed." -f $_.Exception.Message)
        return $result
    }
    $depsText = 'none'
    if ($deps.Count -gt 0) { $depsText = $deps -join ', ' }
    Write-WLog -LogFile $LogFile -Text ("Running dependent services (will be started again afterwards): {0}" -f $depsText)

    # Stop the service
    Write-WLog -LogFile $LogFile -Text ("Stopping service {0} ..." -f $name)
    try { Stop-Service -Name $name -Force -ErrorAction Stop } catch {
        Write-WLog -LogFile $LogFile -Level 'ERROR' -Text ("Stop-Service reports: {0}" -f $_.Exception.Message)
    }
    Start-Sleep -Seconds 8
    if (-not (Wait-ServiceStatus -Name $name -Status 'Stopped' -Seconds 30)) {
        $missing = @(Start-WServices -Name $name -Dependents $deps -LogFile $LogFile -SkipCae)
        $result.Text = ('Service did not stop - aborted, nothing moved. Please check the service manually.' + (Get-WDepText -Dependents $deps -Missing $missing))
        return $result
    }
    # Only kill our own amserver.exe (path below the NSP/service folder).
    $own = @(Get-Amserver -Roots $Roots)
    if ($own.Count -gt 0) {
        foreach ($p in $own) { Stop-Process -Id $p.Id -Force -ErrorAction SilentlyContinue }
        Start-Sleep -Seconds 3
    }
    if (@(Get-Amserver -Roots $Roots).Count -gt 0) {
        $missing = @(Start-WServices -Name $name -Dependents $deps -LogFile $LogFile)
        $result.Text = ('amserver.exe still running - aborted, nothing moved, service start attempted (see log).' + (Get-WDepText -Dependents $deps -Missing $missing))
        return $result
    }

    # Move (nothing is deleted); roll back on failure
    $result.Executed = $true
    $moved = @()
    try {
        New-Item -Path $target -ItemType Directory -ErrorAction Stop | Out-Null
        foreach ($e in @(Get-ChildItem -LiteralPath $CaePath -Force -ErrorAction Stop | Where-Object { $_.Name -ne 'bdamserver.conf' })) {
            Move-Item -LiteralPath $e.FullName -Destination $target -ErrorAction Stop
            $moved += $e.Name
        }
        $rest = @(Get-ChildItem -LiteralPath $CaePath -Force | ForEach-Object { $_.Name }) -join ', '
        Write-WLog -LogFile $LogFile -Text ("Moved to {0}; left in the CAE folder: {1}" -f $target, $rest)
    } catch {
        $reason = $_.Exception.Message
        Write-WLog -LogFile $LogFile -Level 'ERROR' -Text ("Moving failed after {0} entries: {1} - rolling back." -f $moved.Count, $reason)
        $notBack = @()
        foreach ($n in $moved) {
            try { Move-Item -LiteralPath (Join-Path $target $n) -Destination $CaePath -ErrorAction Stop } catch {
                $notBack += $n
                Write-WLog -LogFile $LogFile -Level 'ERROR' -Text ("Moving back failed: {0}: {1}" -f $n, $_.Exception.Message)
            }
        }
        if ($notBack.Count -eq 0) {
            # Everything is back in the CAE folder: only remove our own, now empty backup folder.
            try {
                if ((Test-Path -LiteralPath $target) -and @(Get-ChildItem -LiteralPath $target -Force -ErrorAction Stop).Count -eq 0) {
                    Remove-Item -LiteralPath $target -Force -ErrorAction Stop
                }
            } catch {
                Write-WLog -LogFile $LogFile -Level 'WARN' -Text ("Empty backup folder {0} not removed: {1}" -f $target, $_.Exception.Message)
            }
            $result.Executed = $false
            $roll = ("rolled back ({0} moved entries are back in the CAE folder)" -f $moved.Count)
        } else {
            $roll = ("NOT rolled back: {0} entries are still in {1} ({2}); to undo, move them back into the CAE folder manually" -f $notBack.Count, $target, ($notBack -join ', '))
        }
        $missing = @(Start-WServices -Name $name -Dependents $deps -LogFile $LogFile)
        $result.Text = ("Moving failed ({0}) - {1}. Service start attempted (see log).{2}" -f $reason, $roll, (Get-WDepText -Dependents $deps -Missing $missing))
        return $result
    }

    # Start and watch for up to 5 minutes
    try { Start-Service -Name $name -ErrorAction Stop } catch {
        $missing = @(Start-WServices -Name $name -Dependents $deps -LogFile $LogFile -SkipCae)
        $result.Text = ("Start-Service failed: {0}. Backup in {1}.{2}" -f $_.Exception.Message, $target, (Get-WDepText -Dependents $deps -Missing $missing))
        return $result
    }
    $before = ''
    $healthy = $false
    $history = @()
    for ($i = 1; $i -le 20; $i++) {
        Start-Sleep -Seconds 15
        $p = @(Get-Amserver -Roots $Roots)
        $pids = (@($p | ForEach-Object { $_.Id })) -join ','
        try { $port = [bool](Test-Port8093) } catch { $port = $false }
        $history += ('{0}/{1}' -f $pids, $port)
        if ($port -and $p.Count -eq 1 -and $pids -eq $before) {
            $healthy = $true
            break
        }
        $before = $pids
    }
    $result.History = $history -join ' '
    # Always start the dependent services again, even if the engine did not become healthy.
    $missing = @(Start-WServices -Name $name -Dependents $deps -LogFile $LogFile -SkipCae)
    $result.Success = ($healthy -and $missing.Count -eq 0)
    $depInfo = Get-WDepText -Dependents $deps -Missing $missing
    if ($result.Success) {
        $result.Text = ("Reset succeeded: PID {0} stable, port 8093 listening.{1} Backup in {2}." -f $before, $depInfo, $target)
    } elseif ($healthy) {
        $result.Text = ("Reset done, engine healthy (PID {0}), but dependent services are not running.{1} Backup in {2}." -f $before, $depInfo, $target)
    } else {
        $result.Text = ("Reset done, but not healthy after 5 minutes (history PID/port8093: {0}).{1} Backup in {2}." -f $result.History, $depInfo, $target)
    }
    return $result
}

# ---------------------------------------------------------------- main run

function Get-WServiceStatus {
    param([Parameter(Mandatory = $true)][string]$Name)
    $svc = Get-Service -Name $Name -ErrorAction SilentlyContinue
    if ($svc) { return [string]$svc.Status }
    return ''
}

function Invoke-NspCaeWatchdog {
    [CmdletBinding()]
    param(
        [switch]$DryRun,
        [string]$BasePath = $script:DefaultBasePath,
        [string]$CaePath = 'C:\ProgramData\Net at Work Mail Gateway\Core Antispam Engine',
        [int]$Samples = 6,
        [int]$SampleInterval = 10
    )
    $log = Join-Path $BasePath $script:LogName
    $statePath = Join-Path $BasePath 'state.json'
    $pre = ''
    if ($DryRun) { $statePath = Join-Path $BasePath 'state-dryrun.json'; $pre = '[DryRun] ' }
    $computer = $env:COMPUTERNAME

    # Working folder (an error here ends with 3001 without a log, because the folder is missing)
    try {
        if (-not (Test-Path -LiteralPath $BasePath)) { New-Item -Path $BasePath -ItemType Directory -Force -ErrorAction Stop | Out-Null }
        # New-Item -Force does not report every error under PS 5.1 (e.g. a file instead of a folder in the path).
        if (-not (Test-Path -LiteralPath $BasePath -PathType Container)) { throw 'folder missing after creation' }
    } catch {
        $t = ("{0}Working folder {1} cannot be created ({2}) - no intervention." -f $pre, $BasePath, $_.Exception.Message)
        Write-Warning $t
        Write-WEvent -Id 3001 -Type Error -Text ("NSP CAE Watchdog {0}: {1}" -f $computer, $t)
        return [pscustomobject]@{ Action = 'Error'; ExitCode = 3 }
    }

    # Only one run at a time (only a sharing violation means "already running")
    $sp = Open-WLock -BasePath $BasePath
    if ($sp.Status -eq 'Busy') {
        $age = $null
        if ($null -ne $sp.Since) { $age = ((Get-Now) - [datetime]$sp.Since).TotalMinutes }
        if ($null -eq $age -or $age -le $script:LockFileMaxMin) {
            Write-WLog -LogFile $log -Level 'WARN' -Text ($pre + 'Another watchdog run is active - ending without action.')
            return [pscustomobject]@{ Action = 'AlreadyRunning'; ExitCode = 0 }
        }
        $t = ("{0}Lock file running.lock is held since {1} (more than {2} minutes) - the watchdog cannot run like this. Please check which process keeps the file open." -f $pre, (Format-WTime $sp.Since), $script:LockFileMaxMin)
        Write-WLog -LogFile $log -Level 'ERROR' -Text $t
        Write-WEvent -Id 3001 -Type Error -Text ("NSP CAE Watchdog {0}: {1}" -f $computer, $t) -LogFile $log
        return [pscustomobject]@{ Action = 'LockBlocked'; ExitCode = 3 }
    }
    if ($sp.Status -ne 'Free') {
        $t = ("{0}Lock file running.lock not usable ({1}) - no intervention, please check." -f $pre, $sp.Error)
        Write-WLog -LogFile $log -Level 'ERROR' -Text $t
        Write-WEvent -Id 3001 -Type Error -Text ("NSP CAE Watchdog {0}: {1}" -f $computer, $t) -LogFile $log
        return [pscustomobject]@{ Action = 'LockError'; ExitCode = 3 }
    }
    $lockFile = $sp.File

    try {
        $now = Get-Now
        $read = Read-WState -Path $statePath
        $z = $read.Data
        if ($read.Corrupt) {
            $t = ("{0}State file {1} unreadable ({2}). Recreated to be safe with a reset cool-down of {3} minutes, no intervention." -f $pre, $statePath, $read.Error, $script:CoolDownMin)
            Write-WLog -LogFile $log -Level 'ERROR' -Text $t
            Write-WEvent -Id 3001 -Type Error -Text ("NSP CAE Watchdog {0}: {1}" -f $computer, $t) -LogFile $log
            $new = New-WState
            $new.LastReset = Format-WTime $now
            $new.LastRun = Format-WTime $now
            $new.LastFinding = 'StateCorrupt'
            Save-WState -Path $statePath -Data $new
            return [pscustomobject]@{ Action = 'StateCorrupt'; ExitCode = 3 }
        }
        # Does the previous run count as the direct predecessor (at most 12 minutes ago)?
        $prevRunTime = ConvertTo-WTime $z.LastRun
        $followRun = $false
        if ($null -ne $prevRunTime) {
            $gap = ($now - $prevRunTime).TotalMinutes
            $followRun = ($gap -ge 0 -and $gap -le $script:FollowRunMaxMin)
        }

        $boot = Get-BootTime
        if (($now - $boot).TotalMinutes -lt $script:BootGraceMin) {
            Write-WLog -LogFile $log -Text ("{0}System started less than {1} minutes ago ({2}) - no check." -f $pre, $script:BootGraceMin, (Format-WTime $boot))
            return [pscustomobject]@{ Action = 'BootGrace'; ExitCode = 0 }
        }

        # Version and setup lock
        $lock = Get-WInterventionLock
        if (-not $lock.Allowed) {
            Write-WLog -LogFile $log -Level 'WARN' -Text ("{0}Intervention lock: {1}" -f $pre, $lock.Text)
            $z.Counter = 0; $z.LastFinding = $lock.Action; $z.LastRun = Format-WTime $now
            Clear-WStatePrevRun -State $z
            Save-WState -Path $statePath -Data $z
            return [pscustomobject]@{ Action = $lock.Action; ExitCode = 0 }
        }

        $services = @(Get-CaeService)
        if ($services.Count -ne 1) {
            $t = ("{0}Service 'Core Antispam Engine' not found uniquely ({1} matches) - no intervention." -f $pre, $services.Count)
            Write-WLog -LogFile $log -Level 'ERROR' -Text $t
            Write-WEvent -Id 3001 -Type Error -Text ("NSP CAE Watchdog {0}: {1}" -f $computer, $t) -LogFile $log
            return [pscustomobject]@{ Action = 'ServiceUnclear'; ExitCode = 3 }
        }
        $d = $services[0]
        $z.LastRun = Format-WTime $now

        # Disabled = intentional. Stopped only if it still is after 45 s.
        if ([string]$d.State -eq 'Stopped' -and [string]$d.StartMode -ne 'Disabled') {
            Write-WLog -LogFile $log -Text ("{0}Service {1} is stopped - checking again in {2} s (restart by the service recovery?)." -f $pre, $d.Name, $script:StopCheckSec)
            Start-Sleep -Seconds $script:StopCheckSec
            $d2 = @(Get-CaeService)
            if ($d2.Count -eq 1) { $d = $d2[0] }
        }
        if ([string]$d.StartMode -eq 'Disabled' -or [string]$d.State -eq 'Stopped') {
            Write-WLog -LogFile $log -Text ("{0}Service {1} is {2}/{3} - intentionally off, no intervention." -f $pre, $d.Name, $d.State, $d.StartMode)
            $z.Counter = 0; $z.LastFinding = 'ServiceOff'
            Clear-WStatePrevRun -State $z
            Save-WState -Path $statePath -Data $z
            return [pscustomobject]@{ Action = 'ServiceOff'; ExitCode = 0 }
        }
        if ([string]$d.State -ne 'Running' -and [string]$d.State -ne 'Start Pending') {
            Write-WLog -LogFile $log -Level 'WARN' -Text ("{0}Service {1} in state '{2}' - no intervention, the next run checks again." -f $pre, $d.Name, $d.State)
            $z.LastFinding = 'ServiceTransition'
            Save-WState -Path $statePath -Data $z
            return [pscustomobject]@{ Action = 'ServiceTransition'; ExitCode = 0 }
        }

        # Only amserver.exe below the service or NSP folder counts.
        $roots = @(Get-NspRoots -Service $d)
        if ($roots.Count -eq 0) {
            Write-WLog -LogFile $log -Level 'WARN' -Text ("{0}Folder of amserver.exe cannot be determined (service PathName/NSP install folder) - no intervention." -f $pre)
            $z.Counter = 0; $z.LastFinding = 'PathUnclear'
            Clear-WStatePrevRun -State $z
            Save-WState -Path $statePath -Data $z
            return [pscustomobject]@{ Action = 'PathUnclear'; ExitCode = 0 }
        }

        $m = Invoke-Measurement -Samples $Samples -Interval $SampleInterval -Roots $roots
        $status = Get-WServiceStatus -Name $d.Name
        if ($status -eq 'Stopped') {
            Write-WLog -LogFile $log -Text ("{0}Service stopped after the measurement - checking again in {1} s." -f $pre, $script:StopCheckSec)
            Start-Sleep -Seconds $script:StopCheckSec
            $status = Get-WServiceStatus -Name $d.Name
            if ($status -eq 'Stopped') {
                Write-WLog -LogFile $log -Text ("{0}Service stays stopped - intentional, no intervention." -f $pre)
                $z.Counter = 0; $z.LastFinding = 'ServiceOff'
                Clear-WStatePrevRun -State $z
                Save-WState -Path $statePath -Data $z
                return [pscustomobject]@{ Action = 'ServiceOff'; ExitCode = 0 }
            }
        }
        $prev = $null
        if ($followRun -and $z.LastPortNeverOpen -and [string]$z.LastPid) {
            $prev = [pscustomobject]@{ Pid = [string]$z.LastPid; Start = [string]$z.LastProcessStart; PortNeverOpen = $true }
        }
        $finding = Get-Finding -Measurement $m -ServiceStatus $status -Now (Get-Now) -PrevRun $prev
        $info = ("PIDs in window: {0}; port 8093 ever: {1}; service: {2}; samples PID/port: {3}" -f (@($m.Pids) -join ','), $m.PortEver, $status, $m.History)
        if ($m.PortError) { $info += ('; port query failed: {0}' -f $m.PortErrorText) }
        if ($null -ne $prev) { $info += ('; previous run: PID {0}, port never open' -f $prev.Pid) }
        $z.LastPid = [string]$m.LastPid
        $z.LastProcessStart = Format-WTime $m.ProcessStart
        $z.LastPortNeverOpen = ((-not $m.PortEver) -and (-not $m.PortError))
        $z.LastFinding = $finding

        if ($finding -ne 'Loop') {
            $z.Counter = 0
            if ($finding -eq 'Healthy') {
                Write-WLog -LogFile $log -Text ($pre + 'Healthy. ' + $info)
                $last = ConvertTo-WTime $z.LastHealthyEvent
                if ($null -eq $last -or ($now - $last).TotalMinutes -ge $script:HealthyEventMin) {
                    Write-WEvent -Id 1000 -Type Information -Text ("{0}NSP CAE Watchdog {1}: Core Antispam Engine healthy. {2}" -f $pre, $computer, $info) -LogFile $log
                    $z.LastHealthyEvent = Format-WTime $now
                }
            } elseif ($finding -eq 'Hung') {
                $t = ("{0}Engine hung: one PID since {1}, port 8093 never listens, no PID change. Not a restart loop, therefore no automatic reset - please check manually. {2}" -f $pre, (Format-WTime $m.ProcessStart), $info)
                Write-WLog -LogFile $log -Level 'ERROR' -Text $t
                Write-WEvent -Id 3001 -Type Error -Text ("NSP CAE Watchdog {0}: {1}" -f $computer, $t) -LogFile $log
                Save-WState -Path $statePath -Data $z
                return [pscustomobject]@{ Action = 'Hung'; ExitCode = 3 }
            } else {
                $level = 'INFO'
                if ($finding -eq 'Unclear') { $level = 'WARN' }
                Write-WLog -LogFile $log -Level $level -Text ("{0}Finding {1} - no intervention. {2}" -f $pre, $finding, $info)
            }
            Save-WState -Path $statePath -Data $z
            return [pscustomobject]@{ Action = $finding; ExitCode = 0 }
        }

        # Loop. Continue the counter only if the previous run was at most 12 minutes ago.
        if ([int]$z.Counter -gt 0 -and -not $followRun) {
            Write-WLog -LogFile $log -Text ("{0}Previous run ({1}) is more than {2} minutes ago - counter starts again." -f $pre, (Format-WTime $prevRunTime), $script:FollowRunMaxMin)
            $z.Counter = 0
        }
        $z.Counter = [int]$z.Counter + 1
        $t = ("{0}Restart loop detected (run {1} in a row). {2}" -f $pre, $z.Counter, $info)
        Write-WLog -LogFile $log -Level 'WARN' -Text $t
        Write-WEvent -Id 2001 -Type Warning -Text ("NSP CAE Watchdog {0}: {1}" -f $computer, $t) -LogFile $log
        if ($z.Counter -lt 2) {
            Save-WState -Path $statePath -Data $z
            return [pscustomobject]@{ Action = 'LoopFirst'; ExitCode = 1 }
        }
        # Limit reached -> only 3001 until acknowledged.
        if ($z.AckRequired) {
            $t = ("{0}Loop persists. Automatic resets are suspended (limit of {1} in 24 hours was reached). Please check manually and then re-enable with 'NspCaeWatchdog.ps1 -Acknowledge'." -f $pre, $script:MaxResets24h)
            Write-WLog -LogFile $log -Level 'ERROR' -Text $t
            Write-WEvent -Id 3001 -Type Error -Text ("NSP CAE Watchdog {0}: {1}" -f $computer, $t) -LogFile $log
            Save-WState -Path $statePath -Data $z
            return [pscustomobject]@{ Action = 'AckRequired'; ExitCode = 3 }
        }
        $lastReset = ConvertTo-WTime $z.LastReset
        if ($null -ne $lastReset -and ($now - $lastReset).TotalMinutes -lt $script:CoolDownMin) {
            $t = ("{0}Loop persists, last reset {1}. Cool-down until {2} - no further reset. Please check manually (vendor, update to 15.7)." -f $pre, (Format-WTime $lastReset), (Format-WTime $lastReset.AddMinutes($script:CoolDownMin)))
            Write-WLog -LogFile $log -Level 'ERROR' -Text $t
            Write-WEvent -Id 3001 -Type Error -Text ("NSP CAE Watchdog {0}: {1}" -f $computer, $t) -LogFile $log
            Save-WState -Path $statePath -Data $z
            return [pscustomobject]@{ Action = 'CoolDown'; ExitCode = 3 }
        }
        $r24 = @(Get-ResetsIn24h -State $z -Now $now)
        if ($r24.Count -ge $script:MaxResets24h) {
            $z.AckRequired = $true
            $z.Resets = $r24
            $t = ("{0}Loop persists, already {1} resets in 24 hours ({2}). Automatic resets are suspended until someone re-enables them with 'NspCaeWatchdog.ps1 -Acknowledge' after checking." -f $pre, $r24.Count, ($r24 -join ', '))
            Write-WLog -LogFile $log -Level 'ERROR' -Text $t
            Write-WEvent -Id 3001 -Type Error -Text ("NSP CAE Watchdog {0}: {1}" -f $computer, $t) -LogFile $log
            Save-WState -Path $statePath -Data $z
            return [pscustomobject]@{ Action = 'AckRequired'; ExitCode = 3 }
        }
        # Check again right before the intervention (a setup could have started during the measurement).
        $lock = Get-WInterventionLock
        if (-not $lock.Allowed) {
            Write-WLog -LogFile $log -Level 'WARN' -Text ("{0}Intervention lock right before the reset: {1}" -f $pre, $lock.Text)
            $z.Counter = 0; $z.LastFinding = $lock.Action
            Clear-WStatePrevRun -State $z
            Save-WState -Path $statePath -Data $z
            return [pscustomobject]@{ Action = $lock.Action; ExitCode = 0 }
        }
        if ($DryRun) {
            $t = ($pre + 'Would reset the CAE folder now - dry run, nothing changed. ' + $info)
            Write-WLog -LogFile $log -Level 'WARN' -Text $t
            Write-WEvent -Id 2003 -Type Warning -Text ("NSP CAE Watchdog {0}: {1}" -f $computer, $t) -LogFile $log
            $z.Counter = 0
            $z.LastReset = Format-WTime $now
            $z.Resets = @($r24) + @(Format-WTime $now)
            $z.LastFinding = 'WouldReset'
            Clear-WStatePrevRun -State $z
            Save-WState -Path $statePath -Data $z
            return [pscustomobject]@{ Action = 'WouldReset'; ExitCode = 1 }
        }

        # Set the cool-down BEFORE intervening (if the run is aborted, it still applies)
        $z.Counter = 0
        $z.LastReset = Format-WTime $now
        $z.Resets = @($r24) + @(Format-WTime $now)
        $z.LastFinding = 'Reset'
        Clear-WStatePrevRun -State $z
        Save-WState -Path $statePath -Data $z

        $r = Invoke-CaeReset -Service $d -CaePath $CaePath -BasePath $BasePath -Now $now -LogFile $log -Roots $roots
        if ($r.Executed) {
            Remove-OldBackups -BasePath $BasePath -Keep $script:BackupsKeep -MinAgeDays $script:BackupMinAgeDays -Now $now -LogFile $log | Out-Null
        }
        if ($r.Executed -and $r.Success) {
            Write-WLog -LogFile $log -Level 'WARN' -Text $r.Text
            Write-WEvent -Id 2002 -Type Warning -Text ("NSP CAE Watchdog {0}: CAE folder reset. Result: {1}" -f $computer, $r.Text) -LogFile $log
            $z.LastFinding = 'ResetSucceeded'
            Save-WState -Path $statePath -Data $z
            return [pscustomobject]@{ Action = 'ResetSucceeded'; ExitCode = 2 }
        }
        if ($r.Executed) {
            Write-WEvent -Id 2002 -Type Warning -Text ("NSP CAE Watchdog {0}: CAE folder reset. Result: {1}" -f $computer, $r.Text) -LogFile $log
            $action = 'ResetFailed'
            $word = 'failed'
        } else {
            $action = 'ResetAborted'
            $word = 'aborted'
        }
        Write-WLog -LogFile $log -Level 'ERROR' -Text $r.Text
        Write-WEvent -Id 3001 -Type Error -Text ("NSP CAE Watchdog {0}: reset {1}. {2}" -f $computer, $word, $r.Text) -LogFile $log
        $z.LastFinding = $action
        Save-WState -Path $statePath -Data $z
        return [pscustomobject]@{ Action = $action; ExitCode = 3 }
    } catch {
        $t = ("{0}Watchdog error, nothing further changed: {1}" -f $pre, $_.Exception.Message)
        Write-WLog -LogFile $log -Level 'ERROR' -Text $t
        Write-WEvent -Id 3001 -Type Error -Text ("NSP CAE Watchdog {0}: {1}" -f $computer, $t) -LogFile $log
        return [pscustomobject]@{ Action = 'Error'; ExitCode = 3 }
    } finally {
        if ($lockFile) { $lockFile.Dispose() }
    }
}

function Invoke-WAcknowledge {
    # Re-enables automatic resets after the limit was reached (real and dry-run state).
    param([Parameter(Mandatory = $true)][string]$BasePath)
    if (-not (Test-Path -LiteralPath $BasePath -PathType Container)) { throw ("Working folder {0} missing - nothing to acknowledge." -f $BasePath) }
    $sp = Open-WLock -BasePath $BasePath
    if ($sp.Status -eq 'Busy') { throw 'A watchdog run is currently active. Try again in a few minutes.' }
    if ($sp.Status -ne 'Free') { throw ("Lock file running.lock not usable: {0}" -f $sp.Error) }
    $log = Join-Path $BasePath $script:LogName
    $result = @()
    try {
        $now = Get-Now
        foreach ($file in 'state.json', 'state-dryrun.json') {
            $p = Join-Path $BasePath $file
            if (-not (Test-Path -LiteralPath $p)) { continue }
            $g = Read-WState -Path $p
            $z = $g.Data
            if ($g.Corrupt) { $z = New-WState }
            $was = [bool]$z.AckRequired
            $z.AckRequired = $false
            $z.Resets = @()
            $z.Counter = 0
            $z.LastAck = Format-WTime $now
            Save-WState -Path $p -Data $z
            $result += [pscustomobject]@{ File = $file; WasBlocked = $was }
            Write-WLog -LogFile $log -Level 'WARN' -Text ("Acknowledged by {0}\{1}: {2} (limit was reached: {3}). Automatic resets enabled again; the 60-minute cool-down after the last reset still applies." -f $env:USERDOMAIN, $env:USERNAME, $file, $was)
        }
    } finally {
        $sp.File.Dispose()
    }
    return $result
}

# ---------------------------------------------------------------- environment (mocked in tests)

function Test-IsAdmin {
    $id = [Security.Principal.WindowsIdentity]::GetCurrent()
    return ([Security.Principal.WindowsPrincipal]$id).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
}

function Test-IsSystem {
    return ([Security.Principal.WindowsIdentity]::GetCurrent().User.Value -eq 'S-1-5-18')
}

function Test-Interactive {
    if (-not [Environment]::UserInteractive) { return $false }
    if (@([Environment]::GetCommandLineArgs() | Where-Object { $_ -match '^-noni' }).Count -gt 0) { return $false }
    if ($Host.Name -eq 'ConsoleHost') {
        try { if ([Console]::IsInputRedirected) { return $false } } catch { return $false }
    }
    return $true
}

function Resolve-WMode {
    # No switch, running as SYSTEM from the working folder = a task without -Run -> watchdog run.
    # Started as SYSTEM from anywhere else (RMM, PsExec) installs.
    param([string]$Set, [switch]$ObserveOnly, [bool]$IsSystem, [bool]$FromBase = $true)
    if ($Set -eq 'Install' -and -not $ObserveOnly -and $IsSystem -and $FromBase) { return 'Run' }
    return $Set
}

function Test-SameFolder {
    param([string]$File, [string]$Folder)
    try {
        $a = [IO.Path]::GetFullPath((Split-Path -Parent $File)).TrimEnd('\')
        $b = [IO.Path]::GetFullPath($Folder).TrimEnd('\')
        return ($a -ieq $b)
    } catch { return $false }
}

function Test-ScriptParser {
    param([string]$Path)
    $tok = $null; $err = $null
    [void][System.Management.Automation.Language.Parser]::ParseFile($Path, [ref]$tok, [ref]$err)
    return @($err).Count
}

# ---------------------------------------------------------------- create and test the mail configuration

function Read-Answer {
    param([Parameter(Mandatory = $true)][string]$Question, [string]$Default = '')
    $p = $Question
    if ($Default) { $p = '{0} [{1}]' -f $Question, $Default }
    $w = ([string](Read-Host -Prompt $p)).Trim()
    if (-not $w) { return $Default }
    return $w
}

function Test-MailAddress {
    param([string]$Text)
    if (-not $Text -or $Text -match '[,;\s]') { return $false }
    try { [void](New-Object System.Net.Mail.MailAddress($Text)); return $true } catch { return $false }
}

function Test-MailAddressList {
    # One or more addresses separated by , or ;
    param([string]$Text)
    $parts = @(([string]$Text -split '[,;]') | ForEach-Object { $_.Trim() } | Where-Object { $_ })
    if ($parts.Count -eq 0) { return $false }
    foreach ($a in $parts) { if (-not (Test-MailAddress -Text $a)) { return $false } }
    return $true
}

function ConvertFrom-SecurePlain {
    param([Parameter(Mandatory = $true)][Security.SecureString]$Value)
    $bstr = [Runtime.InteropServices.Marshal]::SecureStringToBSTR($Value)
    try { return [Runtime.InteropServices.Marshal]::PtrToStringBSTR($bstr) } finally { [Runtime.InteropServices.Marshal]::ZeroFreeBSTR($bstr) }
}

function Test-YesAnswer {
    param([string]$Text)
    $a = ([string]$Text).Trim().ToUpper()
    return ($a -eq 'Y' -or $a -eq 'YES')
}

function New-WMailConfigAcl {
    # SYSTEM and Administrators only, full control, inheritance off.
    $acl = New-Object System.Security.AccessControl.FileSecurity
    $acl.SetAccessRuleProtection($true, $false)
    foreach ($sid in 'S-1-5-18', 'S-1-5-32-544') {
        $id = New-Object System.Security.Principal.SecurityIdentifier($sid)
        $rule = New-Object System.Security.AccessControl.FileSystemAccessRule($id,
            [System.Security.AccessControl.FileSystemRights]::FullControl, [System.Security.AccessControl.AccessControlType]::Allow)
        $acl.AddAccessRule($rule)
    }
    return $acl
}

function Test-WMailConfigAcl {
    param([Parameter(Mandatory = $true)][string]$Path)
    try {
        $is = [IO.File]::GetAccessControl($Path, [System.Security.AccessControl.AccessControlSections]::Access)
        $sids = @($is.GetAccessRules($true, $true, [System.Security.Principal.SecurityIdentifier]) |
            ForEach-Object { $_.IdentityReference.Value } | Sort-Object -Unique)
        return ($is.AreAccessRulesProtected -and ($sids -join ',') -eq 'S-1-5-18,S-1-5-32-544')
    } catch { return $false }
}

function Set-WMailConfigAcl {
    param([Parameter(Mandatory = $true)][string]$Path)
    [IO.File]::SetAccessControl($Path, (New-WMailConfigAcl))
    if (-not (Test-WMailConfigAcl -Path $Path)) { throw ("NTFS permissions on {0} not as expected - please check." -f $Path) }
}

function New-WFolderAcl {
    # Working folder for SYSTEM and Administrators only (full control, inherited by subfolders and
    # files), inheritance from above off, owner Administrators (unless -NoOwner).
    param([switch]$NoOwner)
    $acl = New-Object System.Security.AccessControl.DirectorySecurity
    $acl.SetAccessRuleProtection($true, $false)
    $inherit = [System.Security.AccessControl.InheritanceFlags]'ContainerInherit, ObjectInherit'
    foreach ($sid in 'S-1-5-18', 'S-1-5-32-544') {
        $id = New-Object System.Security.Principal.SecurityIdentifier($sid)
        $rule = New-Object System.Security.AccessControl.FileSystemAccessRule($id,
            [System.Security.AccessControl.FileSystemRights]::FullControl, $inherit,
            [System.Security.AccessControl.PropagationFlags]::None, [System.Security.AccessControl.AccessControlType]::Allow)
        $acl.AddAccessRule($rule)
    }
    if (-not $NoOwner) { $acl.SetOwner((New-Object System.Security.Principal.SecurityIdentifier('S-1-5-32-544'))) }
    return $acl
}

function Test-WTrustedOwner {
    # SYSTEM, Administrators, TrustedInstaller or the executing (admin) user.
    param([string]$Sid)
    $me = [string][Security.Principal.WindowsIdentity]::GetCurrent().User.Value
    return ($Sid -eq 'S-1-5-32-544' -or $Sid -eq 'S-1-5-18' -or $Sid -eq $me -or
        $Sid -eq 'S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464')
}

function Test-WFolderAcl {
    param([Parameter(Mandatory = $true)][string]$Path)
    try {
        $is = [IO.Directory]::GetAccessControl($Path, [System.Security.AccessControl.AccessControlSections]'Access, Owner')
        $sids = @($is.GetAccessRules($true, $true, [System.Security.Principal.SecurityIdentifier]) |
            ForEach-Object { $_.IdentityReference.Value } | Sort-Object -Unique)
        $owner = [string]$is.GetOwner([System.Security.Principal.SecurityIdentifier]).Value
        return ($is.AreAccessRulesProtected -and ($sids -join ',') -eq 'S-1-5-18,S-1-5-32-544' -and (Test-WTrustedOwner -Sid $owner))
    } catch { return $false }
}

function Set-WFolderAcl {
    # Sets the ACL on the folder (owner Administrators; if that fails, a trusted owner stays).
    # Files directly inside with a foreign owner (e.g. a pre-created running.lock) get owner
    # Administrators and the protected file ACL. Returns the number of corrected files.
    param([Parameter(Mandatory = $true)][string]$Path)
    try { [IO.Directory]::SetAccessControl($Path, (New-WFolderAcl)) } catch {
        [IO.Directory]::SetAccessControl($Path, (New-WFolderAcl -NoOwner))
    }
    if (-not (Test-WFolderAcl -Path $Path)) { throw ("NTFS permissions on {0} not as expected (SYSTEM and Administrators only, inheritance off, trusted owner) - please check with icacls." -f $Path) }
    $fixed = 0
    $admins = New-Object System.Security.Principal.SecurityIdentifier('S-1-5-32-544')
    foreach ($f in @(Get-ChildItem -LiteralPath $Path -Force -ErrorAction Stop | Where-Object { -not $_.PSIsContainer })) {
        $b = [string]([IO.File]::GetAccessControl($f.FullName, [System.Security.AccessControl.AccessControlSections]::Owner)).GetOwner([System.Security.Principal.SecurityIdentifier]).Value
        if (Test-WTrustedOwner -Sid $b) { continue }
        $acl = New-WMailConfigAcl
        $acl.SetOwner($admins)
        [IO.File]::SetAccessControl($f.FullName, $acl)
        $fixed++
    }
    return $fixed
}

function Save-WMailConfig {
    param([Parameter(Mandatory = $true)][string]$Path, [Parameter(Mandatory = $true)]$Values)
    $tls = 'yes'
    if (-not $Values.StartTls) { $tls = 'no' }
    $lines = @(
        '# NSP CAE Watchdog - mail settings for notifications on events 2002, 2003 and 3001.'
        '# WARNING: contains the password in plain text. Keep it on this server only, never upload or share it.'
        '# Permissions: SYSTEM and Administrators only (inheritance off). Recreate with: NspCaeWatchdog.ps1 -MailReset'
        '# System.Net.Mail cannot do implicit SSL (port 465); use port 587 with STARTTLS.'
        '# User empty = anonymous relay (no authentication). To = one or more addresses separated by , or ;'
        ('# Created {0} by {1}\{2}' -f (Get-Date).ToString('yyyy-MM-dd HH:mm'), $env:USERDOMAIN, $env:USERNAME)
        ('SmtpServer={0}' -f $Values.SmtpServer)
        ('Port={0}' -f $Values.Port)
        ('StartTls={0}' -f $tls)
        ('From={0}' -f $Values.From)
        ('To={0}' -f $Values.To)
        ('User={0}' -f $Values.User)
        ('Password={0}' -f $Values.Password)
    )
    $folder = Split-Path -Parent $Path
    if (-not (Test-Path -LiteralPath $folder)) { New-Item -Path $folder -ItemType Directory -Force | Out-Null }
    # Create an empty file with restricted permissions first, then write the content.
    [IO.File]::WriteAllText($Path, '')
    Set-WMailConfigAcl -Path $Path
    [IO.File]::WriteAllLines($Path, [string[]]$lines, (New-Object Text.UTF8Encoding($false)))
}

function Invoke-WMailTest {
    param([Parameter(Mandatory = $true)][string]$BasePath)
    $k = Read-WMailConfig -Path (Join-Path $BasePath $script:MailFileName)
    if (-not $k.Ok) { throw $k.Error }
    $pw = [string]$k.Config.Password
    $log = Join-Path $BasePath $script:LogName
    $subject = '[NSP CAE Watchdog] {0}: test mail' -f $env:COMPUTERNAME
    $body = ("Test mail of the NSP CAE Watchdog.`r`nTime:   {0}`r`nServer: {1}`r`nStarted by: {2}\{3}`r`n`r`nIf this mail arrives, the mail notification (events 2002, 2003 and 3001) is ready." -f (Get-Date).ToString('yyyy-MM-dd HH:mm:ss'), $env:COMPUTERNAME, $env:USERDOMAIN, $env:USERNAME)
    Write-Host ("Sending test mail via {0}:{1} (STARTTLS {2}) to {3} ..." -f $k.Config.SmtpServer, $k.Config.Port, $k.Config.StartTls, $k.Config.To)
    try {
        Send-WSmtpMail -Config $k.Config -Subject $subject -Body $body
    } catch {
        $f = Get-WErrorText $_.Exception
        if ($pw) { $f = $f.Replace($pw, '***') }
        Write-WLog -LogFile $log -Level 'ERROR' -Text ("Test mail failed: {0}" -f $f)
        throw ("Test mail failed: {0}" -f $f)
    }
    Write-WLog -LogFile $log -Text ("Test mail sent to {0}." -f $k.Config.To)
    Write-Host ("Test mail sent to {0}. Please check the inbox." -f $k.Config.To) -ForegroundColor Green
}

function New-WMailConfigInteractive {
    # Asks for SMTP server, port, STARTTLS, user, password, from and to. Only port 587 and STARTTLS
    # are suggested; values of an existing usable config are offered as defaults.
    param([Parameter(Mandatory = $true)][string]$BasePath)
    $path = Join-Path $BasePath $script:MailFileName
    $old = Read-WMailConfig -Path $path
    $def = @{ SmtpServer = ''; Port = [string]$script:MailDefaultPort; StartTls = 'Y'; User = ''; From = ''; To = '' }
    if ($old.Ok) {
        $def.SmtpServer = [string]$old.Config.SmtpServer
        $def.Port = [string]$old.Config.Port
        if (-not $old.Config.StartTls) { $def.StartTls = 'N' }
        $def.User = [string]$old.Config.User
        $def.From = [string]$old.Config.From
        $def.To = [string]$old.Config.To
    }
    Write-Host 'Mail settings for notifications (events 2002, 2003 and 3001).' -ForegroundColor Cyan
    while ($true) {
        $server = Read-Answer -Question 'SMTP server' -Default $def.SmtpServer
        if ($server -and $server -notmatch '\s' -and $server -notmatch [regex]::Escape($script:Placeholder)) { break }
        Write-Host 'Please enter the SMTP server name.' -ForegroundColor Yellow
    }
    while ($true) {
        $portText = Read-Answer -Question 'Port' -Default $def.Port
        $port = 0
        if ([int]::TryParse($portText, [ref]$port) -and $port -ge 1 -and $port -le 65535 -and $port -ne 465) { break }
        if ($port -eq 465) { Write-Host 'Port 465 (implicit SSL) is not supported by System.Net.Mail. Use 587 with STARTTLS.' -ForegroundColor Yellow }
        else { Write-Host 'Please enter a port between 1 and 65535.' -ForegroundColor Yellow }
    }
    while ($true) {
        $a = (Read-Answer -Question 'Use STARTTLS? (Y/N)' -Default $def.StartTls).ToUpper()
        if ($a -eq 'Y' -or $a -eq 'YES') { $startTls = $true; break }
        if ($a -eq 'N' -or $a -eq 'NO') { $startTls = $false; break }
        Write-Host 'Please answer Y or N.' -ForegroundColor Yellow
    }
    if (-not $startTls) { Write-Host 'Warning: without STARTTLS user name, password and mail content are sent unencrypted.' -ForegroundColor Yellow }
    while ($true) {
        $user = Read-Answer -Question 'User (SMTP login, empty = anonymous relay)' -Default $def.User
        if ($user -notmatch [regex]::Escape($script:Placeholder)) { break }
        Write-Host ("The user name must not contain '{0}' (placeholder marker)." -f $script:Placeholder) -ForegroundColor Yellow
    }
    $secure = $null
    if ($user) {
        while ($true) {
            $secure = Read-Host -Prompt 'Password' -AsSecureString
            if ($secure.Length -eq 0) { Write-Host 'The password must not be empty.' -ForegroundColor Yellow; continue }
            # A password containing the placeholder text would later be rejected as a placeholder.
            $plain = ConvertFrom-SecurePlain -Value $secure
            $ok = ($plain -notmatch [regex]::Escape($script:Placeholder))
            $plain = $null
            if ($ok) { break }
            Write-Host ("The password must not contain '{0}' (placeholder marker)." -f $script:Placeholder) -ForegroundColor Yellow
        }
    }
    $defFrom = $def.From
    if (-not $defFrom -and (Test-MailAddress -Text $user)) { $defFrom = $user }
    while ($true) {
        $from = Read-Answer -Question 'From (sender address)' -Default $defFrom
        if (Test-MailAddress -Text $from) { break }
        Write-Host 'Please enter exactly one valid mail address.' -ForegroundColor Yellow
    }
    while ($true) {
        $to = Read-Answer -Question 'To (recipients, separated by , or ;)' -Default $def.To
        if (Test-MailAddressList -Text $to) { break }
        Write-Host 'Please enter one or more valid mail addresses.' -ForegroundColor Yellow
    }
    $pw = ''
    if ($user) { $pw = ConvertFrom-SecurePlain -Value $secure }
    $values = @{
        SmtpServer = $server; Port = $port; StartTls = $startTls
        From = $from; To = $to; User = $user; Password = $pw
    }
    Save-WMailConfig -Path $path -Values $values
    $values.Password = $null
    $pw = $null
    Write-Host ("Saved to {0} (SYSTEM and Administrators only). The file contains the password in plain text: never upload or share it." -f $path) -ForegroundColor Green
    $a = Read-Answer -Question ("Send a test mail to {0} now? (Y/N)" -f $to) -Default 'Y'
    if (Test-YesAnswer -Text $a) {
        try { Invoke-WMailTest -BasePath $BasePath } catch {
            Write-Host ("ERROR: {0}" -f $_.Exception.Message) -ForegroundColor Red
            Write-Host 'Correct the settings with -MailReset, test again with -MailTest.' -ForegroundColor Yellow
            return 'TestError'
        }
        return 'Tested'
    }
    Write-Host 'Test later with -MailTest.'
    return 'Created'
}

function Initialize-WMailConfig {
    # Install step: never touch an existing usable file. Mail is optional.
    param([Parameter(Mandatory = $true)][string]$BasePath, [switch]$Interactive)
    $path = Join-Path $BasePath $script:MailFileName
    $k = Read-WMailConfig -Path $path
    if ($k.Ok) {
        $auth = 'anonymous'
        if ($k.Config.User) { $auth = 'user ' + $k.Config.User }
        Write-Host ("Mail configuration present ({0}): {1}:{2}, from {3} to {4}, {5} - not changed. Recreate: -MailReset, test: -MailTest" -f $path, $k.Config.SmtpServer, $k.Config.Port, $k.Config.From, $k.Config.To, $auth) -ForegroundColor Cyan
        if (-not (Test-WMailConfigAcl -Path $path)) {
            Write-Host ("WARNING: permissions on {0} are not restricted to SYSTEM and Administrators. Recreate it with -MailReset." -f $path) -ForegroundColor Yellow
        }
        return 'Present'
    }
    if (-not $k.Missing -and -not $k.Placeholder) {
        Write-Host ("{0} - not changed. Correct it with -MailReset." -f $k.Error) -ForegroundColor Yellow
        return 'Unusable'
    }
    if (-not $Interactive) {
        Write-Host ("Mail not set up ({0}). The watchdog runs without mail. Set up interactively with -MailReset." -f $k.Error) -ForegroundColor Yellow
        return 'Missing'
    }
    $a = Read-Answer -Question 'Set up mail notification now? (Y/N)' -Default 'Y'
    if (-not (Test-YesAnswer -Text $a)) {
        Write-Host 'Mail notification skipped. The watchdog runs without mail (events and log only). Set up later with -MailReset.' -ForegroundColor Yellow
        return 'Skipped'
    }
    return (New-WMailConfigInteractive -BasePath $BasePath)
}

# ---------------------------------------------------------------- install, uninstall, status

function Get-TaskArguments {
    # -BasePath is always passed (a custom -BasePath at install time also applies to the task).
    param([string]$Target, [switch]$ObserveOnly, [string]$BasePath = $script:DefaultBasePath)
    $a = '-NoProfile -NonInteractive -ExecutionPolicy Bypass -File "{0}" -BasePath "{1}" -Run' -f $Target, $BasePath.TrimEnd('\')
    if ($ObserveOnly) { $a += ' -DryRun' }
    return $a
}

function Register-WEventSource {
    $exists = $false
    try { $exists = [System.Diagnostics.EventLog]::SourceExists($script:EventSource) } catch { $exists = $false }
    if ($exists) { Write-Host "Event source $script:EventSource was already registered."; return }
    New-EventLog -LogName Application -Source $script:EventSource -ErrorAction Stop
    Write-Host "Event source $script:EventSource registered."
}

function Get-WTaskState {
    # '' = not registered, otherwise State (Ready, Running, Disabled, ...).
    $t = Get-ScheduledTask -TaskName $script:TaskName -ErrorAction SilentlyContinue
    if (-not $t) { return '' }
    return [string]$t.State
}

function Register-WTask {
    param([Parameter(Mandatory = $true)][string]$Target, [switch]$ObserveOnly, [string]$BasePath = $script:DefaultBasePath, [switch]$Disabled)
    $action = New-ScheduledTaskAction -Execute 'powershell.exe' -Argument (Get-TaskArguments -Target $Target -ObserveOnly:$ObserveOnly -BasePath $BasePath)
    $trigger = New-ScheduledTaskTrigger -Once -At ((Get-Date).AddMinutes(1)) -RepetitionInterval (New-TimeSpan -Minutes 5) -RepetitionDuration (New-TimeSpan -Days 3650)
    $principal = New-ScheduledTaskPrincipal -UserId 'NT AUTHORITY\SYSTEM' -LogonType ServiceAccount -RunLevel Highest
    # A previously disabled task stays disabled (-Disable directly at registration).
    $settings = New-ScheduledTaskSettingsSet -MultipleInstances IgnoreNew -ExecutionTimeLimit (New-TimeSpan -Minutes 15) -StartWhenAvailable -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries -Disable:$Disabled
    Register-ScheduledTask -TaskName $script:TaskName -Action $action -Trigger $trigger -Principal $principal -Settings $settings `
        -Description ("Detects the restart loop of the NoSpamProxy Core Antispam Engine, resets the CAE folder, reports by mail. Version {0}. Log: {1}\{2}" -f $script:Version, $BasePath, $script:LogName) -Force -ErrorAction Stop | Out-Null
}

function Install-Watchdog {
    param([Parameter(Mandatory = $true)][string]$Source, [switch]$ObserveOnly, [Parameter(Mandatory = $true)][string]$BasePath, [switch]$Interactive)
    if (-not (Test-IsAdmin)) { throw 'Please run as administrator.' }
    if ((Test-ScriptParser -Path $Source) -ne 0) { throw "$script:ScriptName has syntax errors - nothing installed." }
    $services = @(Get-CaeService)
    if ($services.Count -ne 1) { throw ("Service 'Core Antispam Engine' not found uniquely ({0} matches) - nothing installed. Is this a NoSpamProxy server?" -f $services.Count) }
    Write-Host ("NSP CAE Watchdog {0}. Service found: {1} ({2}), state {3}, start mode {4}" -f $script:Version, $services[0].DisplayName, $services[0].Name, $services[0].State, $services[0].StartMode)
    $lock = Get-WInterventionLock
    if ($lock.Allowed) {
        Write-Host ("Intervention allowed: {0}" -f $lock.Text)
    } else {
        Write-Host ("WARNING: {0} The watchdog is installed but will not intervene in this state." -f $lock.Text) -ForegroundColor Yellow
    }

    # Restrict the working folder to SYSTEM and Administrators before anything is copied into it.
    if (-not (Test-Path -LiteralPath $BasePath)) { New-Item -Path $BasePath -ItemType Directory -Force -ErrorAction Stop | Out-Null }
    $fixed = Set-WFolderAcl -Path $BasePath
    Write-Host ("Permissions on {0}: SYSTEM and Administrators only, inheritance off." -f $BasePath)
    if ($fixed -gt 0) { Write-Host ("Note: {0} file(s) in {1} had a foreign owner and were changed to Administrators." -f $fixed, $BasePath) -ForegroundColor Yellow }

    # Create the script as a new file (never reuse an existing file), then check the hash.
    # If the script already runs from $BasePath this is fine too: copy first, then replace.
    $target = Join-Path $BasePath $script:ScriptName
    $new = $target + '.new'
    if (Test-Path -LiteralPath $new) { Remove-Item -LiteralPath $new -Force -ErrorAction Stop }
    Copy-Item -LiteralPath $Source -Destination $new -ErrorAction Stop
    Move-Item -LiteralPath $new -Destination $target -Force -ErrorAction Stop
    if ((Get-FileHash -LiteralPath $target).Hash -ne (Get-FileHash -LiteralPath $Source).Hash) {
        throw ("{0} differs from the source after copying - task NOT registered, please check." -f $target)
    }
    Write-Host "Script stored in $target (hash verified)"
    Register-WEventSource

    $before = Get-WTaskState
    $disabled = ($before -eq 'Disabled')
    Register-WTask -Target $target -ObserveOnly:$ObserveOnly -BasePath $BasePath -Disabled:$disabled

    $mode = 'active (resets when needed)'
    if ($ObserveOnly) { $mode = 'observe only (dry run)' }
    try {
        Write-EventLog -LogName Application -Source $script:EventSource -EventId 1000 -EntryType Information -Message ("NSP CAE Watchdog {0} installed on {1}, mode: {2}, task disabled: {3}." -f $script:Version, $env:COMPUTERNAME, $mode, $disabled) -ErrorAction Stop
    } catch { Write-Warning ("Test event not written: {0}" -f $_.Exception.Message) }
    if ($disabled) {
        Write-Host ("Task '{0}' updated, mode: {1}. It was DISABLED and stays disabled. Enable it again with: Enable-ScheduledTask -TaskName '{0}'" -f $script:TaskName, $mode) -ForegroundColor Yellow
    } else {
        Write-Host ("Task '{0}' registered, mode: {1}. First run in about 1 minute, then every 5 minutes." -f $script:TaskName, $mode) -ForegroundColor Green
    }

    $mail = Initialize-WMailConfig -BasePath $BasePath -Interactive:$Interactive
    Write-Host ("Status: powershell.exe -NoProfile -ExecutionPolicy Bypass -File `"{0}`" -Status" -f $target)
    return $mail
}

function Wait-WRunEnd {
    # Waits until no watchdog run holds the lock file any more. Free, Busy (time is up), Error, NoFolder.
    param([Parameter(Mandatory = $true)][string]$BasePath, [int]$Seconds = 600)
    if (-not (Test-Path -LiteralPath $BasePath -PathType Container)) { return 'NoFolder' }
    $waited = 0
    while ($true) {
        $sp = Open-WLock -BasePath $BasePath
        if ($sp.Status -eq 'Free') { $sp.File.Dispose(); return 'Free' }
        if ($sp.Status -ne 'Busy') { return 'Error' }
        if ($waited -ge $Seconds) { return 'Busy' }
        if ($waited -eq 0) { Write-Host ("A watchdog run is currently active (possibly in the middle of a reset) - waiting up to {0} minutes ..." -f [int]($Seconds / 60)) -ForegroundColor Yellow }
        Start-Sleep -Seconds 10
        $waited += 10
    }
}

function Uninstall-Watchdog {
    param([Parameter(Mandatory = $true)][string]$BasePath)
    if (-not (Test-IsAdmin)) { throw 'Please run as administrator.' }
    $t = Get-ScheduledTask -TaskName $script:TaskName -ErrorAction SilentlyContinue
    if (-not $t) {
        Write-Host "Task '$script:TaskName' is not registered - nothing to do."
    } else {
        Unregister-ScheduledTask -TaskName $script:TaskName -Confirm:$false -ErrorAction Stop
        Write-Host ("Task '{0}' removed. Folder {1} (log, state, backups) is kept." -f $script:TaskName, $BasePath) -ForegroundColor Green
    }
    $run = Wait-WRunEnd -BasePath $BasePath -Seconds $script:UninstallWaitSec
    switch ($run) {
        'Free'  { Write-Host 'No watchdog run active any more - you can work on NoSpamProxy now.' -ForegroundColor Green }
        'Busy'  { Write-Host 'WARNING: After 10 minutes a watchdog run is still active. Check with -Status (result 267009 = running) and only then work on NoSpamProxy.' -ForegroundColor Red }
        'Error' { Write-Host 'Note: whether a run is still active could not be checked (lock file). Check with -Status.' -ForegroundColor Yellow }
    }
    $mp = Join-Path $BasePath $script:MailFileName
    if (Test-Path -LiteralPath $mp) {
        Write-Host ("Note: {0} is kept and contains the SMTP password in plain text. If the watchdog is no longer needed, delete the file manually." -f $mp) -ForegroundColor Yellow
    }
    return $run
}

function Show-WMailStatus {
    param([Parameter(Mandatory = $true)][string]$BasePath)
    $mp = Join-Path $BasePath $script:MailFileName
    if (-not (Test-Path -LiteralPath $mp)) {
        Write-Host 'Mail: NOT configured, no mails are sent (set up with -MailReset).' -ForegroundColor Yellow
        return
    }
    $k = Read-WMailConfig -Path $mp
    if (-not $k.Ok) {
        Write-Host ("Mail: {0} (started as administrator?)" -f $k.Error) -ForegroundColor Yellow
        return
    }
    $auth = 'anonymous (relay)'
    if ($k.Config.User) { $auth = 'user {0}, password set' -f $k.Config.User }
    $perm = 'SYSTEM and Administrators only'
    if (-not (Test-WMailConfigAcl -Path $mp)) { $perm = 'DIFFERENT - recreate with -MailReset' }
    Write-Host ("Mail: configured, {0}:{1}, STARTTLS {2}, from {3} to {4}, {5}; permissions {6}" -f $k.Config.SmtpServer, $k.Config.Port, $k.Config.StartTls, $k.Config.From, $k.Config.To, $auth, $perm) -ForegroundColor Cyan
    $dp = Join-Path $BasePath 'mail-state.json'
    if (Test-Path -LiteralPath $dp) { Write-Host ('Last mails per event: ' + ((Get-Content -LiteralPath $dp -Raw) -replace '\s+', ' ')) }
}

function Show-WatchdogStatus {
    param([Parameter(Mandatory = $true)][string]$Source, [Parameter(Mandatory = $true)][string]$BasePath)
    $t = Get-ScheduledTask -TaskName $script:TaskName -ErrorAction SilentlyContinue
    if ($t) {
        $i = Get-ScheduledTaskInfo -TaskName $script:TaskName -ErrorAction SilentlyContinue
        $arg = ($t.Actions | Select-Object -First 1).Arguments
        $mode = 'active'
        if ($arg -match '-DryRun') { $mode = 'observe only (dry run)' }
        Write-Host ("Task: {0}, state {1}, mode {2}" -f $script:TaskName, $t.State, $mode) -ForegroundColor Cyan
        if ($i) { Write-Host ("Last run {0}, result {1} (0 ok, 1 loop detected, 2 reset ok, 3 error; 267009 = running right now), next run {2}" -f $i.LastRunTime, $i.LastTaskResult, $i.NextRunTime) }
        if ($arg -notmatch '-Run') { Write-Host 'Note: unexpected task arguments - start the script again without a switch (updates the task).' -ForegroundColor Yellow }
    } else {
        Write-Host "Task '$script:TaskName' is NOT registered." -ForegroundColor Yellow
    }
    $target = Join-Path $BasePath $script:ScriptName
    if ((Test-Path -LiteralPath $target) -and ([IO.Path]::GetFullPath($Source) -ine [IO.Path]::GetFullPath($target))) {
        if ((Get-FileHash -LiteralPath $target).Hash -ne (Get-FileHash -LiteralPath $Source).Hash) {
            Write-Host 'Note: the installed script differs from this file (starting without a switch updates it).' -ForegroundColor Yellow
        }
    }
    Write-Host ("Script version of this file: {0}" -f $script:Version)
    try {
        $lock = Get-WInterventionLock
        if ($lock.Allowed) { Write-Host ("Intervention allowed: {0}" -f $lock.Text) -ForegroundColor Cyan }
        else { Write-Host ("Intervention lock ({0}): {1}" -f $lock.Action, $lock.Text) -ForegroundColor Yellow }
    } catch { Write-Host ("Intervention lock cannot be checked: {0}" -f $_.Exception.Message) -ForegroundColor Yellow }
    try {
        $dl = @(Get-CaeService)
        if ($dl.Count -eq 1) {
            $w = @(Get-NspRoots -Service $dl[0])
            Write-Host ("Service {0}: {1}/{2}; amserver.exe only counts below: {3}" -f $dl[0].Name, $dl[0].State, $dl[0].StartMode, ($w -join '; '))
            foreach ($p in @(Get-Process -Name amserver -ErrorAction SilentlyContinue)) {
                $path = ''
                try { $path = [string]$p.Path } catch { $path = '' }
                $counts = (@(Select-OwnAmserver -Processes @($p) -Roots $w).Count -gt 0)
                Write-Host ("  amserver PID {0}: {1} - {2}" -f $p.Id, $path, $(if ($counts) { 'counts' } else { 'IGNORED' }))
            }
        } else { Write-Host ("Service 'Core Antispam Engine': {0} matches (expected 1)" -f $dl.Count) -ForegroundColor Yellow }
    } catch { Write-Host ("Service/processes cannot be checked: {0}" -f $_.Exception.Message) -ForegroundColor Yellow }
    if (-not (Test-IsAdmin)) { Write-Host 'Note: the working folder is readable for administrators only - run -Status as administrator.' -ForegroundColor Yellow }
    foreach ($file in 'state.json', 'state-dryrun.json') {
        $zp = Join-Path $BasePath $file
        if (-not (Test-Path -LiteralPath $zp)) { continue }
        Write-Host ('State ({0}): {1}' -f $file, ((Get-Content -LiteralPath $zp -Raw) -replace '\s+', ' '))
        $g = Read-WState -Path $zp
        if (-not $g.Corrupt -and $g.Data.AckRequired) {
            Write-Host ("WARNING ({0}): limit of {1} resets in 24 hours reached, automatic resets suspended. Re-enable after checking with -Acknowledge." -f $file, $script:MaxResets24h) -ForegroundColor Red
        }
    }
    Show-WMailStatus -BasePath $BasePath
    $bk = @(Get-ChildItem -LiteralPath $BasePath -Directory -ErrorAction SilentlyContinue | Where-Object { $_.Name -match $script:BackupPattern } | Sort-Object Name)
    Write-Host ('Backups: ' + (@($bk | ForEach-Object { $_.Name }) -join ', '))
    $log = Join-Path $BasePath $script:LogName
    if (Test-Path -LiteralPath $log) {
        Write-Host '--- last 10 log lines' -ForegroundColor Cyan
        Get-Content -LiteralPath $log -Tail 10
    }
    Write-Host ('--- last events (Application, {0})' -f $script:EventSource) -ForegroundColor Cyan
    try {
        Get-EventLog -LogName Application -Source $script:EventSource -Newest 5 -ErrorAction Stop |
            Format-Table TimeGenerated, EntryType, EventID, @{ n = 'Text'; e = { $_.Message.Substring(0, [math]::Min(120, $_.Message.Length)) } } -AutoSize -Wrap
    } catch { Write-Host 'No events found.' }
}

# ---------------------------------------------------------------- entry point
# When dot-sourced (Pester) only the functions are loaded.
if ($MyInvocation.InvocationName -ne '.') {
    $mode = Resolve-WMode -Set $PSCmdlet.ParameterSetName -ObserveOnly:$ObserveOnly -IsSystem (Test-IsSystem) -FromBase (Test-SameFolder -File $PSCommandPath -Folder $BasePath)
    if ($mode -eq 'Run' -or $mode -eq 'DryRun') {
        $outcome = Invoke-NspCaeWatchdog -DryRun:$DryRun -BasePath $BasePath -CaePath $CaePath -Samples $Samples -SampleInterval $SampleInterval
        Write-Output ("Result: {0}" -f $outcome.Action)
        exit $outcome.ExitCode
    }
    try {
        switch ($mode) {
            'Install'     { [void](Install-Watchdog -Source $PSCommandPath -ObserveOnly:$ObserveOnly -BasePath $BasePath -Interactive:(Test-Interactive)) }
            'Status'      { Show-WatchdogStatus -Source $PSCommandPath -BasePath $BasePath }
            'MailTest'    {
                if (-not (Test-IsAdmin)) { throw "Please run as administrator ($script:MailFileName is readable for administrators only)." }
                Invoke-WMailTest -BasePath $BasePath
            }
            'MailReset'   {
                if (-not (Test-IsAdmin)) { throw 'Please run as administrator.' }
                if (-not (Test-Interactive)) { throw '-MailReset asks for the mail settings and works interactively only.' }
                [void](New-WMailConfigInteractive -BasePath $BasePath)
            }
            'Acknowledge' {
                if (-not (Test-IsAdmin)) { throw 'Please run as administrator.' }
                $q = @(Invoke-WAcknowledge -BasePath $BasePath)
                if ($q.Count -eq 0) { Write-Host 'No state present - nothing to acknowledge.' }
                foreach ($e in $q) {
                    Write-Host ("Acknowledged: {0} (limit was reached: {1}). Automatic resets are enabled again; the 60-minute cool-down after the last reset still applies." -f $e.File, $e.WasBlocked) -ForegroundColor Green
                }
            }
            'Uninstall'   { [void](Uninstall-Watchdog -BasePath $BasePath) }
        }
    } catch {
        Write-Host ("ERROR: {0}" -f $_.Exception.Message) -ForegroundColor Red
        exit 1
    }
    exit 0
}
