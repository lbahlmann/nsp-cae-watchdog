# Pester 5 tests for the NSP CAE Watchdog (all-in-one script including install and mail).
# Run (Windows PowerShell 5.1):
#   powershell.exe -NoProfile -Command "Invoke-Pester -Path .\tests -Output Detailed"
# Writes only to TestDrive. Event log, SMTP, task scheduler, services, processes, registry and the
# measurement are mocked; nothing is installed, registered, killed or sent.

BeforeAll {
    $script:Folder = Split-Path -Parent $PSScriptRoot
    $script:WatchdogPath = Join-Path $script:Folder 'NspCaeWatchdog.ps1'
    . $script:WatchdogPath

    $script:Secret = 'S3cr3t!Pw#2026=x'

    function New-TestBase {
        $p = Join-Path $TestDrive ([guid]::NewGuid().ToString('N'))
        New-Item -Path $p -ItemType Directory | Out-Null
        return $p
    }

    function Set-TestMail {
        param([string]$Base, [switch]$Anonymous)
        $w = @{
            SmtpServer = 'smtp.example.invalid'; Port = 587; StartTls = $true
            From = 'watchdog@example.invalid'; To = 'ops@example.invalid'
            User = 'watchdog@example.invalid'; Password = $script:Secret
        }
        if ($Anonymous) { $w.User = ''; $w.Password = '' }
        Save-WMailConfig -Path (Join-Path $Base 'mail.config.txt') -Values $w
    }

    function Set-TestMailText {
        param([string]$Base, [string[]]$Lines)
        Set-Content -LiteralPath (Join-Path $Base 'mail.config.txt') -Value $Lines -Encoding UTF8
    }

    function Invoke-TestRun {
        param([string]$Base, [switch]$DryRun)
        Invoke-NspCaeWatchdog -BasePath $Base -CaePath (Join-Path $Base 'cae') -Samples 1 -SampleInterval 0 -DryRun:$DryRun
    }

    function Get-Log { param([string]$Base) Get-Content -LiteralPath (Join-Path $Base 'watchdog.log') -Raw }

    # State as after a run $AgoMin minutes ago (default 5 = direct predecessor).
    function Set-TestState {
        param([string]$Base, [int]$Counter = 1, [int]$AgoMin = 5, $LastResetAgoMin = $null, [string[]]$ResetsAgoHours = @(),
            [switch]$AckRequired, [string]$File = 'state.json')
        $z = New-WState
        $z.Counter = $Counter
        $z.LastRun = Format-WTime ($script:TestNow.AddMinutes(-$AgoMin))
        if ($null -ne $LastResetAgoMin) { $z.LastReset = Format-WTime ($script:TestNow.AddMinutes(-[int]$LastResetAgoMin)) }
        $z.Resets = @($ResetsAgoHours | ForEach-Object { Format-WTime ($script:TestNow.AddHours(-[double]$_)) })
        $z.AckRequired = [bool]$AckRequired
        Save-WState -Path (Join-Path $Base $File) -Data $z
    }

    function Get-TestState { param([string]$Base, [string]$File = 'state.json') (Read-WState -Path (Join-Path $Base $File)).Data }

    # Measurement with one PID: AgeMin = process age in minutes relative to TestNow.
    function New-TestMeasurement {
        param([string]$ProcessId = '100', [int]$AgeMin = 120, [switch]$Port)
        [pscustomobject]@{
            Pids = @($ProcessId); StablePids = @($ProcessId); PortEver = [bool]$Port; PortAlways = [bool]$Port; PortLast = [bool]$Port
            PortError = $false; PortErrorText = ''; ProcessStart = $script:TestNow.AddMinutes(-$AgeMin); LastPid = $ProcessId
            History = ('{0}/{1}' -f $ProcessId, [bool]$Port)
        }
    }

    $script:LockAllowed = [pscustomobject]@{ Allowed = $true; Action = 'Allowed'; Text = 'NoSpamProxy 15.6.0.1 (Registry: NoSpamProxy Gateway Role 15.6.0.1)' }
    $script:MeasurementHealthy = [pscustomobject]@{ Pids = @('100'); StablePids = @('100'); PortEver = $true; PortAlways = $true; PortLast = $true; PortError = $false; PortErrorText = ''; ProcessStart = (Get-Date).AddHours(-2); LastPid = '100'; History = '100/True' }
    $script:MeasurementLoop = [pscustomobject]@{ Pids = @('100', '200'); StablePids = @(); PortEver = $false; PortAlways = $false; PortLast = $false; PortError = $false; PortErrorText = ''; ProcessStart = $null; LastPid = '200'; History = '100/False 200/False' }
}

Describe 'Parser and structure' {
    It 'NspCaeWatchdog.ps1 has 0 parser errors' {
        Test-ScriptParser -Path $script:WatchdogPath | Should -Be 0
    }

    It 'version 1.0.0 in the header and in $script:Version' {
        $script:Version | Should -Be '1.0.0'
        (Get-Content -LiteralPath $script:WatchdogPath -TotalCount 12) -join "`n" | Should -Match 'Version 1\.0\.0'
    }

    It 'comment-based help is recognized (including -Acknowledge)' {
        $h = Get-Help $script:WatchdogPath -Full
        $h.Synopsis | Should -Match 'NSP CAE Watchdog'
        @($h.Parameters.Parameter | ForEach-Object { $_.Name }) | Should -Contain 'Acknowledge'
    }

    It 'no PS 7 syntax and nothing the PS 2 engine cannot parse' {
        $t = Get-Content -LiteralPath $script:WatchdogPath -Raw
        $t | Should -Not -Match '\?\?|\?\.\w|::new\(|\s-notin\s|\s-in\s|&&'
    }

    It 'source files are ASCII only and carry no signature block' {
        foreach ($f in @($script:WatchdogPath, (Join-Path $PSScriptRoot 'NspCaeWatchdog.Tests.ps1'))) {
            $bytes = [IO.File]::ReadAllBytes($f)
            @($bytes | Where-Object { $_ -gt 127 }).Count | Should -Be 0
        }
        Get-Content -LiteralPath $script:WatchdogPath -Raw | Should -Not -Match 'SIG # Begin signature block'
    }

    It 'task calls the same file with -BasePath and -Run (-DryRun with -ObserveOnly)' {
        $a = Get-TaskArguments -Target 'C:\x\NspCaeWatchdog.ps1'
        $a | Should -Match '-File "C:\\x\\NspCaeWatchdog.ps1" -BasePath "C:\\ProgramData\\NspCaeWatchdog" -Run$'
        $a | Should -Match '-NonInteractive'
        Get-TaskArguments -Target 'C:\x\NspCaeWatchdog.ps1' -ObserveOnly | Should -Match '-Run -DryRun$'
        Get-TaskArguments -Target 'D:\w\NspCaeWatchdog.ps1' -BasePath 'D:\w\' | Should -Match '-BasePath "D:\\w" -Run$'
    }

    It 'mode: no switch = Install, as SYSTEM from the working folder = Run, otherwise Install' {
        Resolve-WMode -Set 'Install' -IsSystem $false | Should -Be 'Install'
        Resolve-WMode -Set 'Install' -IsSystem $true | Should -Be 'Run'
        Resolve-WMode -Set 'Install' -IsSystem $true -FromBase $false | Should -Be 'Install'
        Resolve-WMode -Set 'Install' -ObserveOnly -IsSystem $true | Should -Be 'Install'
        Resolve-WMode -Set 'Status' -IsSystem $true | Should -Be 'Status'
        Test-SameFolder -File 'C:\ProgramData\NspCaeWatchdog\NspCaeWatchdog.ps1' -Folder 'C:\ProgramData\NSPCAEWATCHDOG\' | Should -BeTrue
        Test-SameFolder -File 'C:\Setup\NspCaeWatchdog.ps1' -Folder 'C:\ProgramData\NspCaeWatchdog' | Should -BeFalse
    }

    It 'parameter sets: <Call> -> <Set>' -TestCases @(
        @{ Call = ''; Set = 'Install' }
        @{ Call = '-ObserveOnly'; Set = 'Install' }
        @{ Call = '-Run'; Set = 'Run' }
        @{ Call = '-Run -DryRun'; Set = 'Run' }
        @{ Call = '-DryRun'; Set = 'DryRun' }
        @{ Call = '-Status'; Set = 'Status' }
        @{ Call = '-Acknowledge'; Set = 'Acknowledge' }
        @{ Call = '-MailTest'; Set = 'MailTest' }
        @{ Call = '-MailReset'; Set = 'MailReset' }
        @{ Call = '-Uninstall'; Set = 'Uninstall' }
    ) {
        param($Call, $Set)
        # Check parameter binding without running the script: copy that prints the set instead of the entry point.
        $src = Get-Content -LiteralPath $script:WatchdogPath -Raw
        $head = $src.Substring(0, $src.IndexOf('$script:Version'))
        $p = Join-Path $TestDrive 'set.ps1'
        Set-Content -LiteralPath $p -Value ($head + "`r`n" + '$PSCmdlet.ParameterSetName') -Encoding UTF8
        $res = & ([scriptblock]::Create(". '$p' $Call"))
        $res | Should -Be $Set
    }

    It '-Samples 0 and -SampleInterval 0 are rejected' {
        $src = Get-Content -LiteralPath $script:WatchdogPath -Raw
        $head = $src.Substring(0, $src.IndexOf('$script:Version'))
        $p = Join-Path $TestDrive 'set.ps1'
        Set-Content -LiteralPath $p -Value ($head + "`r`n" + '$PSCmdlet.ParameterSetName') -Encoding UTF8
        { & ([scriptblock]::Create(". '$p' -Run -Samples 0")) } | Should -Throw
        { & ([scriptblock]::Create(". '$p' -Run -SampleInterval 0")) } | Should -Throw
        & ([scriptblock]::Create(". '$p' -Run -Samples 3 -SampleInterval 1")) | Should -Be 'Run'
    }
}

Describe 'Watchdog run' {
    BeforeEach {
        $script:TestNow = [datetime]'2026-12-17 12:00:00'
        $script:Measurement = $script:MeasurementHealthy
        $script:Lock = $script:LockAllowed
        $script:Service = [pscustomobject]@{ Name = 'NspCae'; DisplayName = 'NoSpamProxy Core Antispam Engine'; State = 'Running'; StartMode = 'Auto'; PathName = '"C:\NSP\amserver.exe"' }
        $script:ResetResult = [pscustomobject]@{ Executed = $true; Success = $true; Text = 'Reset succeeded: PID 300 stable, port 8093 listening. Backup in X.'; Target = 'X'; History = '' }
        Mock Get-Now { $script:TestNow }
        Mock Get-BootTime { $script:TestNow.AddHours(-5) }
        Mock Get-CaeService { $script:Service }
        Mock Get-WInterventionLock { $script:Lock }
        Mock Get-NspRoots { @('C:\NSP\') }
        Mock Get-Service { [pscustomobject]@{ Status = 'Running' } }
        Mock Invoke-Measurement { $script:Measurement }
        Mock Write-EventLog { }
        Mock Start-Sleep { }
        Mock Stop-Service { }
        Mock Start-Service { }
        Mock Set-WMailConfigAcl { }
        Mock Send-WSmtpMail { }
        $script:B = New-TestBase
    }

    Context 'basic cases' {
        BeforeEach { Mock Invoke-CaeReset { $script:ResetResult } }

        It 'healthy: exit 0, event 1000, no mail' {
            Set-TestMail -Base $script:B
            $r = Invoke-TestRun -Base $script:B
            $r.Action | Should -Be 'Healthy'
            $r.ExitCode | Should -Be 0
            Should -Invoke Write-EventLog -Times 1 -Exactly -ParameterFilter { $EventId -eq 1000 -and $Source -eq 'NspCaeWatchdog' }
            Should -Invoke Send-WSmtpMail -Times 0 -Exactly
        }

        It 'loop once: no reset, event 2001, no mail' {
            Set-TestMail -Base $script:B
            $script:Measurement = $script:MeasurementLoop
            $r = Invoke-TestRun -Base $script:B
            $r.Action | Should -Be 'LoopFirst'
            $r.ExitCode | Should -Be 1
            Should -Invoke Invoke-CaeReset -Times 0 -Exactly
            Should -Invoke Write-EventLog -Times 1 -Exactly -ParameterFilter { $EventId -eq 2001 }
            Should -Invoke Send-WSmtpMail -Times 0 -Exactly
        }

        It 'loop twice: reset, event 2002, one mail, roots passed to the reset' {
            Set-TestMail -Base $script:B
            $script:Measurement = $script:MeasurementLoop
            (Invoke-TestRun -Base $script:B).Action | Should -Be 'LoopFirst'
            $script:TestNow = $script:TestNow.AddMinutes(5)
            $r = Invoke-TestRun -Base $script:B
            $r.Action | Should -Be 'ResetSucceeded'
            $r.ExitCode | Should -Be 2
            Should -Invoke Invoke-CaeReset -Times 1 -Exactly -ParameterFilter { @($Roots) -contains 'C:\NSP\' }
            Should -Invoke Write-EventLog -Times 1 -Exactly -ParameterFilter { $EventId -eq 2002 }
            Should -Invoke Send-WSmtpMail -Times 1 -Exactly
            $z = Get-TestState -Base $script:B
            @($z.Resets) | Should -Be @('2026-12-17 12:05:00')
            $z.LastPid | Should -Be ''
        }

        It 'cool-down: loop within 60 min after a reset -> no reset, 3001' {
            Set-TestState -Base $script:B -LastResetAgoMin 10 -ResetsAgoHours @('0.17')
            $script:Measurement = $script:MeasurementLoop
            $r = Invoke-TestRun -Base $script:B
            $r.Action | Should -Be 'CoolDown'
            $r.ExitCode | Should -Be 3
            Should -Invoke Invoke-CaeReset -Times 0 -Exactly
            Should -Invoke Write-EventLog -Times 1 -Exactly -ParameterFilter { $EventId -eq 3001 }
        }

        It 'service disabled: no intervention, counter 0, no second query' {
            $script:Service.StartMode = 'Disabled'
            $script:Service.State = 'Stopped'
            $r = Invoke-TestRun -Base $script:B
            $r.Action | Should -Be 'ServiceOff'
            $r.ExitCode | Should -Be 0
            Should -Invoke Invoke-Measurement -Times 0 -Exactly
            Should -Invoke Start-Sleep -Times 0 -Exactly
            (Get-TestState -Base $script:B).Counter | Should -Be 0
        }

        It 'state file with only the basic fields is read (missing fields = defaults)' {
            Set-Content -LiteralPath (Join-Path $script:B 'state.json') -Value '{ "Counter": 1, "LastReset": "", "LastHealthyEvent": "", "LastFinding": "Loop", "LastRun": "2026-12-17 11:55:00" }' -Encoding UTF8
            $g = Read-WState -Path (Join-Path $script:B 'state.json')
            $g.Corrupt | Should -BeFalse
            @($g.Data.Resets).Count | Should -Be 0
            $g.Data.AckRequired | Should -BeFalse
            $script:Measurement = $script:MeasurementLoop
            (Invoke-TestRun -Base $script:B).Action | Should -Be 'ResetSucceeded'
        }

        It 'corrupt state file: recreated with cool-down, 3001, exit 3' {
            Set-Content -LiteralPath (Join-Path $script:B 'state.json') -Value '{ "Counter": 1, "LastRun": "not a date" }' -Encoding UTF8
            $r = Invoke-TestRun -Base $script:B
            $r.Action | Should -Be 'StateCorrupt'
            $r.ExitCode | Should -Be 3
            Should -Invoke Write-EventLog -Times 1 -Exactly -ParameterFilter { $EventId -eq 3001 }
            (Get-TestState -Base $script:B).LastReset | Should -Be '2026-12-17 12:00:00'
        }

        It 'boot grace: less than 5 minutes after start -> no check' {
            Mock Get-BootTime { $script:TestNow.AddMinutes(-2) }
            (Invoke-TestRun -Base $script:B).Action | Should -Be 'BootGrace'
            Should -Invoke Invoke-Measurement -Times 0 -Exactly
        }

        It 'service not unique: 3001, exit 3' {
            Mock Get-CaeService { @() }
            $r = Invoke-TestRun -Base $script:B
            $r.Action | Should -Be 'ServiceUnclear'
            $r.ExitCode | Should -Be 3
        }
    }

    Context 'reset for real (without reset mock)' {
        It 'low disk space: reset aborted before stopping the service, 3001 and mail' {
            Set-TestMail -Base $script:B
            $cae = Join-Path $script:B 'cae'
            New-Item -Path $cae -ItemType Directory | Out-Null
            Set-Content -LiteralPath (Join-Path $cae 'bdamserver.conf') -Value 'x'
            Set-Content -LiteralPath (Join-Path $cae 'signatures.dat') -Value 'x'
            Mock Get-FreeGB { 2 }
            Set-TestState -Base $script:B
            $script:Measurement = $script:MeasurementLoop
            $r = Invoke-TestRun -Base $script:B
            $r.Action | Should -Be 'ResetAborted'
            $r.ExitCode | Should -Be 3
            Should -Invoke Stop-Service -Times 0 -Exactly
            Test-Path -LiteralPath (Join-Path $cae 'signatures.dat') | Should -BeTrue
            Should -Invoke Write-EventLog -Times 1 -Exactly -ParameterFilter { $EventId -eq 3001 -and $Message -match 'GB free' -and $Message -match 'reset aborted' }
            Should -Invoke Send-WSmtpMail -Times 1 -Exactly -ParameterFilter { $Subject -match 'Error' }
        }
    }

    Context 'version and setup lock during a run' {
        BeforeEach { Mock Invoke-CaeReset { $script:ResetResult } }

        It 'NSP not 15.6: log only, exit 0, no measurement, counter 0' {
            Set-TestState -Base $script:B
            $script:Lock = [pscustomobject]@{ Allowed = $false; Action = 'VersionNotSupported'; Text = 'NoSpamProxy 16.3.0.439 (Registry: x) is not 15.6.x - the watchdog does not intervene.' }
            $r = Invoke-TestRun -Base $script:B
            $r.Action | Should -Be 'VersionNotSupported'
            $r.ExitCode | Should -Be 0
            Should -Invoke Invoke-Measurement -Times 0 -Exactly
            Should -Invoke Write-EventLog -Times 0 -Exactly
            $z = Get-TestState -Base $script:B
            $z.Counter | Should -Be 0
            $z.LastFinding | Should -Be 'VersionNotSupported'
            Get-Log -Base $script:B | Should -Match 'Intervention lock: NoSpamProxy 16\.3'
        }

        It 'version unknown: do not intervene, log only' {
            $script:Lock = [pscustomobject]@{ Allowed = $false; Action = 'VersionUnknown'; Text = 'NoSpamProxy version unknown - no intervention.' }
            $r = Invoke-TestRun -Base $script:B
            $r.Action | Should -Be 'VersionUnknown'
            $r.ExitCode | Should -Be 0
            Should -Invoke Invoke-Measurement -Times 0 -Exactly
        }

        It 'msiexec/setup running: no intervention, exit 0' {
            $script:Lock = [pscustomobject]@{ Allowed = $false; Action = 'SetupRunning'; Text = 'Installation running (msiexec) - no intervention.' }
            (Invoke-TestRun -Base $script:B).Action | Should -Be 'SetupRunning'
            Should -Invoke Invoke-Measurement -Times 0 -Exactly
        }

        It 'setup starts during the measurement: second check right before the reset prevents it' {
            Set-TestState -Base $script:B
            $script:Measurement = $script:MeasurementLoop
            $script:LockCalls = 0
            Mock Get-WInterventionLock {
                $script:LockCalls++
                if ($script:LockCalls -le 1) { return $script:LockAllowed }
                [pscustomobject]@{ Allowed = $false; Action = 'SetupRunning'; Text = 'Installation running (msiexec) - no intervention.' }
            }
            $r = Invoke-TestRun -Base $script:B
            $r.Action | Should -Be 'SetupRunning'
            $r.ExitCode | Should -Be 0
            Should -Invoke Invoke-CaeReset -Times 0 -Exactly
            Should -Invoke Get-WInterventionLock -Times 2 -Exactly
            (Get-TestState -Base $script:B).Counter | Should -Be 0
            Get-Log -Base $script:B | Should -Match 'Intervention lock right before the reset'
        }
    }

    Context 'port query' {
        It 'port query error with changing PIDs = Unclear, no loop' {
            Set-TestState -Base $script:B
            $script:Measurement = [pscustomobject]@{ Pids = @('100', '200'); StablePids = @(); PortEver = $false; PortAlways = $false; PortLast = $false; PortError = $true; PortErrorText = 'network error'; ProcessStart = $null; LastPid = '200'; History = '100/Error 200/Error' }
            $r = Invoke-TestRun -Base $script:B
            $r.Action | Should -Be 'Unclear'
            $r.ExitCode | Should -Be 0
            Should -Invoke Write-EventLog -Times 0 -Exactly -ParameterFilter { $EventId -eq 2001 }
            (Get-TestState -Base $script:B).Counter | Should -Be 0
            Get-Log -Base $script:B | Should -Match 'port query failed: network error'
        }
    }

    Context 'counter only for directly consecutive runs' {
        BeforeEach { Mock Invoke-CaeReset { $script:ResetResult } }

        It 'counter 1 from 30 minutes ago: starts again at 1, no reset' {
            Set-TestState -Base $script:B -AgoMin 30
            $script:Measurement = $script:MeasurementLoop
            $r = Invoke-TestRun -Base $script:B
            $r.Action | Should -Be 'LoopFirst'
            Should -Invoke Invoke-CaeReset -Times 0 -Exactly
            (Get-TestState -Base $script:B).Counter | Should -Be 1
            Get-Log -Base $script:B | Should -Match 'counter starts again'
        }

        It 'counter 1 from 12 minutes ago: keeps counting, reset' {
            Set-TestState -Base $script:B -AgoMin 12
            $script:Measurement = $script:MeasurementLoop
            (Invoke-TestRun -Base $script:B).Action | Should -Be 'ResetSucceeded'
        }

        It 'boot phase in between: counter expires after 12 minutes' {
            $script:Measurement = $script:MeasurementLoop
            (Invoke-TestRun -Base $script:B).Action | Should -Be 'LoopFirst'
            $script:TestNow = $script:TestNow.AddMinutes(20)
            Mock Get-BootTime { $script:TestNow.AddMinutes(-2) }
            (Invoke-TestRun -Base $script:B).Action | Should -Be 'BootGrace'
            $script:TestNow = $script:TestNow.AddMinutes(5)
            Mock Get-BootTime { $script:TestNow.AddMinutes(-7) }
            (Invoke-TestRun -Base $script:B).Action | Should -Be 'LoopFirst'
            Should -Invoke Invoke-CaeReset -Times 0 -Exactly
        }
    }

    Context 'at most 2 resets in 24 hours, then acknowledge' {
        BeforeEach { Mock Invoke-CaeReset { $script:ResetResult } }

        It 'two resets in 24 h: third is not executed, 3001 with hint -Acknowledge, mail' {
            Set-TestMail -Base $script:B
            Set-TestState -Base $script:B -LastResetAgoMin 180 -ResetsAgoHours @('5', '3')
            $script:Measurement = $script:MeasurementLoop
            $r = Invoke-TestRun -Base $script:B
            $r.Action | Should -Be 'AckRequired'
            $r.ExitCode | Should -Be 3
            Should -Invoke Invoke-CaeReset -Times 0 -Exactly
            Should -Invoke Write-EventLog -Times 1 -Exactly -ParameterFilter { $EventId -eq 3001 -and $Message -match '-Acknowledge' }
            Should -Invoke Send-WSmtpMail -Times 1 -Exactly -ParameterFilter { $Subject -match 'Error' }
            (Get-TestState -Base $script:B).AckRequired | Should -BeTrue
        }

        It 'one reset in 24 h (another one older): second reset allowed, old entry dropped' {
            Set-TestState -Base $script:B -LastResetAgoMin 180 -ResetsAgoHours @('30', '3')
            $script:Measurement = $script:MeasurementLoop
            (Invoke-TestRun -Base $script:B).Action | Should -Be 'ResetSucceeded'
            @((Get-TestState -Base $script:B).Resets) | Should -Be @('2026-12-17 09:00:00', '2026-12-17 12:00:00')
        }

        It 'acknowledge pending: no reset even after more than 24 h; reset again after -Acknowledge' {
            Set-TestState -Base $script:B -LastResetAgoMin 1800 -AckRequired
            $script:Measurement = $script:MeasurementLoop
            (Invoke-TestRun -Base $script:B).Action | Should -Be 'AckRequired'
            Should -Invoke Invoke-CaeReset -Times 0 -Exactly
            $q = @(Invoke-WAcknowledge -BasePath $script:B)
            $q.Count | Should -Be 1
            $q[0].WasBlocked | Should -BeTrue
            $z = Get-TestState -Base $script:B
            $z.AckRequired | Should -BeFalse
            @($z.Resets).Count | Should -Be 0
            $z.LastAck | Should -Be '2026-12-17 12:00:00'
            Get-Log -Base $script:B | Should -Match 'Acknowledged by'
            $script:TestNow = $script:TestNow.AddMinutes(5)
            (Invoke-TestRun -Base $script:B).Action | Should -Be 'LoopFirst'
            $script:TestNow = $script:TestNow.AddMinutes(5)
            (Invoke-TestRun -Base $script:B).Action | Should -Be 'ResetSucceeded'
        }

        It '-Acknowledge during a run: aborts with a hint, state unchanged' {
            Set-TestState -Base $script:B -AckRequired
            $h = [IO.File]::Open((Join-Path $script:B 'running.lock'), 'OpenOrCreate', 'ReadWrite', 'None')
            try {
                { Invoke-WAcknowledge -BasePath $script:B } | Should -Throw '*currently active*'
            } finally { $h.Dispose() }
            (Get-TestState -Base $script:B).AckRequired | Should -BeTrue
        }

        It '-Acknowledge also resets the dry-run state' {
            Set-TestState -Base $script:B -AckRequired -File 'state-dryrun.json'
            @(Invoke-WAcknowledge -BasePath $script:B).Count | Should -Be 1
            (Get-TestState -Base $script:B -File 'state-dryrun.json').AckRequired | Should -BeFalse
        }
    }

    Context 'service flapping and slow loop' {
        BeforeEach { Mock Invoke-CaeReset { $script:ResetResult } }

        It 'stopped, running again after 45 s: continue with the measurement (not "intentional")' {
            Set-TestState -Base $script:B
            $script:ServiceSeq = @(
                [pscustomobject]@{ Name = 'NspCae'; DisplayName = 'NoSpamProxy Core Antispam Engine'; State = 'Stopped'; StartMode = 'Auto'; PathName = '' }
                [pscustomobject]@{ Name = 'NspCae'; DisplayName = 'NoSpamProxy Core Antispam Engine'; State = 'Running'; StartMode = 'Auto'; PathName = '' })
            $script:ServiceIdx = 0
            Mock Get-CaeService { $o = $script:ServiceSeq[[math]::Min($script:ServiceIdx, 1)]; $script:ServiceIdx++; $o }
            $script:Measurement = $script:MeasurementLoop
            $r = Invoke-TestRun -Base $script:B
            $r.Action | Should -Be 'ResetSucceeded'
            Should -Invoke Start-Sleep -Times 1 -Exactly -ParameterFilter { $Seconds -eq 45 }
            Should -Invoke Invoke-Measurement -Times 1 -Exactly
        }

        It 'stopped in two queries 45 s apart: intentional, counter 0' {
            Set-TestState -Base $script:B
            $script:Service.State = 'Stopped'
            $r = Invoke-TestRun -Base $script:B
            $r.Action | Should -Be 'ServiceOff'
            Should -Invoke Start-Sleep -Times 1 -Exactly -ParameterFilter { $Seconds -eq 45 }
            Should -Invoke Invoke-Measurement -Times 0 -Exactly
            (Get-TestState -Base $script:B).Counter | Should -Be 0
        }

        It 'stopped after the measurement and still stopped after 45 s: intentional' {
            Mock Get-Service { [pscustomobject]@{ Status = 'Stopped' } }
            $script:Measurement = $script:MeasurementLoop
            (Invoke-TestRun -Base $script:B).Action | Should -Be 'ServiceOff'
            Should -Invoke Start-Sleep -Times 1 -Exactly -ParameterFilter { $Seconds -eq 45 }
        }

        It 'slow loop: one young PID per run, but changing and port never open -> loop, then reset' {
            $script:Measurement = New-TestMeasurement -ProcessId '100' -AgeMin 2
            (Invoke-TestRun -Base $script:B).Action | Should -Be 'Starting'
            $z = Get-TestState -Base $script:B
            $z.LastPid | Should -Be '100'
            $z.LastPortNeverOpen | Should -BeTrue
            $script:TestNow = $script:TestNow.AddMinutes(5)
            $script:Measurement = New-TestMeasurement -ProcessId '200' -AgeMin 1
            (Invoke-TestRun -Base $script:B).Action | Should -Be 'LoopFirst'
            $script:TestNow = $script:TestNow.AddMinutes(5)
            $script:Measurement = New-TestMeasurement -ProcessId '300' -AgeMin 3
            (Invoke-TestRun -Base $script:B).Action | Should -Be 'ResetSucceeded'
            (Get-TestState -Base $script:B).LastPid | Should -Be ''
        }

        It 'same PID in both runs (signatures still loading): Starting, no loop' {
            $script:Measurement = New-TestMeasurement -ProcessId '100' -AgeMin 1
            (Invoke-TestRun -Base $script:B).Action | Should -Be 'Starting'
            $script:TestNow = $script:TestNow.AddMinutes(5)
            $script:Measurement = New-TestMeasurement -ProcessId '100' -AgeMin 6
            (Invoke-TestRun -Base $script:B).Action | Should -Be 'Starting'
        }

        It 'PID change, but previous run more than 12 minutes ago: no loop' {
            $script:Measurement = New-TestMeasurement -ProcessId '100' -AgeMin 1
            (Invoke-TestRun -Base $script:B).Action | Should -Be 'Starting'
            $script:TestNow = $script:TestNow.AddMinutes(20)
            $script:Measurement = New-TestMeasurement -ProcessId '200' -AgeMin 1
            (Invoke-TestRun -Base $script:B).Action | Should -Be 'Starting'
        }

        It 'PID change after a healthy run (service restarted manually): Starting' {
            $script:Measurement = New-TestMeasurement -ProcessId '100' -AgeMin 120 -Port
            (Invoke-TestRun -Base $script:B).Action | Should -Be 'Healthy'
            $script:TestNow = $script:TestNow.AddMinutes(5)
            $script:Measurement = New-TestMeasurement -ProcessId '200' -AgeMin 1
            (Invoke-TestRun -Base $script:B).Action | Should -Be 'Starting'
        }

        It 'hung: one old PID, port never open, no change -> 3001, no reset' {
            Set-TestMail -Base $script:B
            $script:Measurement = New-TestMeasurement -ProcessId '100' -AgeMin 120
            $r = Invoke-TestRun -Base $script:B
            $r.Action | Should -Be 'Hung'
            $r.ExitCode | Should -Be 3
            Should -Invoke Invoke-CaeReset -Times 0 -Exactly
            Should -Invoke Write-EventLog -Times 1 -Exactly -ParameterFilter { $EventId -eq 3001 -and $Message -match 'no automatic reset' }
            (Get-TestState -Base $script:B).Counter | Should -Be 0
        }
    }

    Context 'lock file' {
        It 'held for 5 minutes: already running, exit 0, no event' {
            Set-Content -LiteralPath (Join-Path $script:B 'running.since') -Value (Format-WTime $script:TestNow.AddMinutes(-5))
            $h = [IO.File]::Open((Join-Path $script:B 'running.lock'), 'OpenOrCreate', 'ReadWrite', 'None')
            try { $r = Invoke-TestRun -Base $script:B } finally { $h.Dispose() }
            $r.Action | Should -Be 'AlreadyRunning'
            $r.ExitCode | Should -Be 0
            Should -Invoke Write-EventLog -Times 0 -Exactly
        }

        It 'held for more than 20 minutes: 3001, exit 3' {
            Set-TestMail -Base $script:B
            Set-Content -LiteralPath (Join-Path $script:B 'running.since') -Value (Format-WTime $script:TestNow.AddMinutes(-25))
            $h = [IO.File]::Open((Join-Path $script:B 'running.lock'), 'OpenOrCreate', 'ReadWrite', 'None')
            try { $r = Invoke-TestRun -Base $script:B } finally { $h.Dispose() }
            $r.Action | Should -Be 'LockBlocked'
            $r.ExitCode | Should -Be 3
            Should -Invoke Write-EventLog -Times 1 -Exactly -ParameterFilter { $EventId -eq 3001 -and $Message -match 'running.lock is held since' }
            Should -Invoke Send-WSmtpMail -Times 1 -Exactly
        }

        It 'other error (running.lock is a folder): 3001, not "already running"' {
            New-Item -Path (Join-Path $script:B 'running.lock') -ItemType Directory | Out-Null
            $r = Invoke-TestRun -Base $script:B
            $r.Action | Should -Be 'LockError'
            $r.ExitCode | Should -Be 3
            Should -Invoke Write-EventLog -Times 1 -Exactly -ParameterFilter { $EventId -eq 3001 }
        }

        It 'free lock: running.since is written, file free again afterwards' {
            (Invoke-TestRun -Base $script:B).Action | Should -Be 'Healthy'
            (Get-Content -LiteralPath (Join-Path $script:B 'running.since') -Raw).Trim() | Should -Be '2026-12-17 12:00:00'
            $sp = Open-WLock -BasePath $script:B
            $sp.Status | Should -Be 'Free'
            $sp.File.Dispose()
        }

        It 'working folder cannot be created: 3001, exit 3, no exception' {
            $file = Join-Path $script:B 'notafolder'
            Set-Content -LiteralPath $file -Value 'x'
            $r = Invoke-NspCaeWatchdog -BasePath (Join-Path $file 'sub') -CaePath 'C:\doesnotexist' -Samples 1 -SampleInterval 0 -WarningAction SilentlyContinue
            $r.Action | Should -Be 'Error'
            $r.ExitCode | Should -Be 3
            Should -Invoke Write-EventLog -Times 1 -Exactly -ParameterFilter { $EventId -eq 3001 -and $Message -match 'cannot be created' }
        }
    }

    Context 'dry run reports "would reset"' {
        BeforeEach { Mock Invoke-CaeReset { $script:ResetResult } }

        It 'event 2003 with mail (dry run in the subject), no reset' {
            Set-TestMail -Base $script:B
            Set-TestState -Base $script:B -File 'state-dryrun.json'
            $script:Measurement = $script:MeasurementLoop
            $r = Invoke-TestRun -Base $script:B -DryRun
            $r.Action | Should -Be 'WouldReset'
            $r.ExitCode | Should -Be 1
            Should -Invoke Invoke-CaeReset -Times 0 -Exactly
            Should -Invoke Write-EventLog -Times 1 -Exactly -ParameterFilter { $EventId -eq 2003 -and $EntryType -eq 'Warning' }
            Should -Invoke Send-WSmtpMail -Times 1 -Exactly -ParameterFilter { $Subject -match 'Would reset CAE now \(dry run\)$' }
            Test-Path -LiteralPath (Join-Path $script:B 'state.json') | Should -BeFalse
        }
    }

    Context 'mail notification' {
        BeforeEach { Mock Invoke-CaeReset { $script:ResetResult } }

        It 'mail on 2002: subject, event text, log lines, time, settings from mail.config.txt' {
            Set-TestMail -Base $script:B
            Set-TestState -Base $script:B
            $script:Measurement = $script:MeasurementLoop
            $r = Invoke-TestRun -Base $script:B
            $r.Action | Should -Be 'ResetSucceeded'
            Should -Invoke Send-WSmtpMail -Times 1 -Exactly -ParameterFilter {
                $Subject -eq ('[NSP CAE Watchdog] {0}: CAE reset succeeded' -f $env:COMPUTERNAME) -and
                $Body -match 'Event:    2002' -and
                $Body -match 'CAE folder reset' -and
                $Body -match 'Last 20 log lines' -and
                $Body -match 'Restart loop detected' -and
                $Body -match '2026-12-17 12:00:00' -and
                $Config.SmtpServer -eq 'smtp.example.invalid' -and $Config.Port -eq 587 -and $Config.StartTls -and
                $Config.To -eq 'ops@example.invalid' -and
                $Config.Password -eq $script:Secret
            }
            Get-Log -Base $script:B | Should -Match 'Mail for event 2002 sent'
        }

        It 'mail on 3001 (watchdog error)' {
            Set-TestMail -Base $script:B
            Mock Invoke-Measurement { throw 'measurement broken' }
            $r = Invoke-TestRun -Base $script:B
            $r.Action | Should -Be 'Error'
            $r.ExitCode | Should -Be 3
            Should -Invoke Send-WSmtpMail -Times 1 -Exactly -ParameterFilter { $Body -match 'Event:    3001' -and $Body -match 'measurement broken' }
        }

        It 'reset failed: one mail each for 2002 and 3001' {
            Set-TestMail -Base $script:B
            $script:ResetResult = [pscustomobject]@{ Executed = $true; Success = $false; Text = 'Reset done, but not healthy after 5 minutes.'; Target = 'X'; History = '' }
            Set-TestState -Base $script:B
            $script:Measurement = $script:MeasurementLoop
            (Invoke-TestRun -Base $script:B).Action | Should -Be 'ResetFailed'
            Should -Invoke Send-WSmtpMail -Times 2 -Exactly
            Should -Invoke Send-WSmtpMail -Times 1 -Exactly -ParameterFilter { $Subject -match 'not healthy' }
            Should -Invoke Write-EventLog -Times 1 -Exactly -ParameterFilter { $EventId -eq 3001 -and $Message -match 'reset failed' }
        }

        It 'no mail on 1000 and 2001' {
            Set-TestMail -Base $script:B
            Write-WEvent -Id 1000 -Type Information -Text 'healthy' -LogFile (Join-Path $script:B 'watchdog.log')
            Write-WEvent -Id 2001 -Type Warning -Text 'loop' -LogFile (Join-Path $script:B 'watchdog.log')
            Should -Invoke Send-WSmtpMail -Times 0 -Exactly
            Test-Path -LiteralPath (Join-Path $script:B 'mail-state.json') | Should -BeFalse
        }

        It 'throttling: at most 1 mail per event ID per 60 minutes' {
            Set-TestMail -Base $script:B
            $log = Join-Path $script:B 'watchdog.log'
            Write-WEvent -Id 3001 -Type Error -Text 'one' -LogFile $log
            $script:TestNow = $script:TestNow.AddMinutes(30)
            Write-WEvent -Id 3001 -Type Error -Text 'two' -LogFile $log
            Write-WEvent -Id 2002 -Type Warning -Text 'other ID' -LogFile $log
            $script:TestNow = $script:TestNow.AddMinutes(29)
            Write-WEvent -Id 3001 -Type Error -Text 'three' -LogFile $log
            Should -Invoke Send-WSmtpMail -Times 2 -Exactly
            Get-Log -Base $script:B | Should -Match 'Mail for event 3001 throttled'
            $script:TestNow = $script:TestNow.AddMinutes(1)   # exactly 60 min after the first
            Write-WEvent -Id 3001 -Type Error -Text 'four' -LogFile $log
            Should -Invoke Send-WSmtpMail -Times 3 -Exactly
            Should -Invoke Send-WSmtpMail -Times 1 -Exactly -ParameterFilter { $Body -match 'four' }
        }

        It 'throttling applies across runs (mail-state.json)' {
            Set-TestMail -Base $script:B
            Mock Invoke-Measurement { throw 'measurement broken' }
            Invoke-TestRun -Base $script:B | Out-Null
            $script:TestNow = $script:TestNow.AddMinutes(5)
            Invoke-TestRun -Base $script:B | Out-Null
            Should -Invoke Send-WSmtpMail -Times 1 -Exactly
            (Get-Content -LiteralPath (Join-Path $script:B 'mail-state.json') -Raw | ConvertFrom-Json).'3001' | Should -Be '2026-12-17 12:00:00'
        }

        It 'send error does not abort the watchdog, creates 3002 and no further mail' {
            Set-TestMail -Base $script:B
            Mock Send-WSmtpMail { throw ("5.7.57 Authentication failed for user with password {0}" -f $script:Secret) }
            Set-TestState -Base $script:B
            $script:Measurement = $script:MeasurementLoop
            $r = Invoke-TestRun -Base $script:B
            $r.Action | Should -Be 'ResetSucceeded'
            $r.ExitCode | Should -Be 2
            Should -Invoke Send-WSmtpMail -Times 1 -Exactly
            Should -Invoke Write-EventLog -Times 1 -Exactly -ParameterFilter { $EventId -eq 3002 -and $EntryType -eq 'Warning' -and $Message -match 'sending mail failed' }
            $log = Get-Log -Base $script:B
            $log | Should -Match 'Sending mail for event 2002 failed'
            $log | Should -Not -Match ([regex]::Escape($script:Secret))
            Should -Invoke Write-EventLog -Times 0 -Exactly -ParameterFilter { $Message -match [regex]::Escape($script:Secret) }
            (Get-TestState -Base $script:B).LastFinding | Should -Be 'ResetSucceeded'
        }

        It 'send error: next attempt only after 60 minutes (no flood of 3002)' {
            Set-TestMail -Base $script:B
            Mock Send-WSmtpMail { throw 'connection refused' }
            $log = Join-Path $script:B 'watchdog.log'
            Write-WEvent -Id 3001 -Type Error -Text 'one' -LogFile $log
            $script:TestNow = $script:TestNow.AddMinutes(5)
            Write-WEvent -Id 3001 -Type Error -Text 'two' -LogFile $log
            Should -Invoke Send-WSmtpMail -Times 1 -Exactly
            Should -Invoke Write-EventLog -Times 1 -Exactly -ParameterFilter { $EventId -eq 3002 }
        }

        It 'missing mail.config.txt: nothing sent, log line only, watchdog normal' {
            Mock Invoke-Measurement { throw 'measurement broken' }
            $r = Invoke-TestRun -Base $script:B
            $r.ExitCode | Should -Be 3
            Should -Invoke Send-WSmtpMail -Times 0 -Exactly
            Should -Invoke Write-EventLog -Times 0 -Exactly -ParameterFilter { $EventId -eq 3002 }
            Get-Log -Base $script:B | Should -Match 'No mail for event 3001: Mail not configured'
        }

        It 'broken mail.config.txt (line without =): nothing sent, log line without the content of the line' {
            Set-TestMailText -Base $script:B -Lines @('SmtpServer=x', 'SecretLineWithoutEquals')
            Write-WEvent -Id 3001 -Type Error -Text 'x' -LogFile (Join-Path $script:B 'watchdog.log')
            Should -Invoke Send-WSmtpMail -Times 0 -Exactly
            Should -Invoke Write-EventLog -Times 0 -Exactly -ParameterFilter { $EventId -eq 3002 }
            $l = Get-Log -Base $script:B
            $l | Should -Match 'No mail for event 3001: mail.config.txt unusable: Line 2'
            $l | Should -Not -Match 'SecretLineWithoutEquals'
        }

        It 'placeholder still present: nothing sent, log line' {
            Set-TestMailText -Base $script:B -Lines @('SmtpServer=smtp.example.invalid', 'Port=587', 'StartTls=yes', 'From=a@example.invalid', 'To=ops@example.invalid', 'User=REPLACE_USER', 'Password=REPLACE_PASSWORD')
            Write-WEvent -Id 2002 -Type Warning -Text 'x' -LogFile (Join-Path $script:B 'watchdog.log')
            Should -Invoke Send-WSmtpMail -Times 0 -Exactly
            Get-Log -Base $script:B | Should -Match 'Placeholder for'
        }

        It 'required field missing (To): nothing sent' {
            Set-TestMailText -Base $script:B -Lines @('SmtpServer=s', 'Port=587', 'From=a@example.invalid', 'User=u', 'Password=k')
            Write-WEvent -Id 2002 -Type Warning -Text 'x' -LogFile (Join-Path $script:B 'watchdog.log')
            Should -Invoke Send-WSmtpMail -Times 0 -Exactly
            Get-Log -Base $script:B | Should -Match 'To missing'
        }

        It 'anonymous relay: sent without user' {
            Set-TestMail -Base $script:B -Anonymous
            Write-WEvent -Id 3001 -Type Error -Text 'x' -LogFile (Join-Path $script:B 'watchdog.log')
            Should -Invoke Send-WSmtpMail -Times 1 -Exactly -ParameterFilter { $Config.User -eq '' -and $Config.Password -eq '' }
        }

        It 'password appears neither in the log nor in mail-state.json nor in the mail' {
            Set-TestMail -Base $script:B
            $log = Join-Path $script:B 'watchdog.log'
            Write-WEvent -Id 3001 -Type Error -Text 'x' -LogFile $log
            Write-WEvent -Id 2002 -Type Warning -Text 'Reset succeeded' -LogFile $log
            $esc = [regex]::Escape($script:Secret)
            Get-Log -Base $script:B | Should -Not -Match $esc
            Get-Content -LiteralPath (Join-Path $script:B 'mail-state.json') -Raw | Should -Not -Match $esc
            Should -Invoke Send-WSmtpMail -Times 2 -Exactly
            Should -Invoke Send-WSmtpMail -Times 0 -Exactly -ParameterFilter { $Body -match $esc -or $Subject -match $esc }
        }

        It 'dry run: subject carries the marker' {
            Set-TestMail -Base $script:B
            Set-TestState -Base $script:B -LastResetAgoMin 10 -File 'state-dryrun.json'
            $script:Measurement = $script:MeasurementLoop
            (Invoke-TestRun -Base $script:B -DryRun).Action | Should -Be 'CoolDown'
            Should -Invoke Send-WSmtpMail -Times 1 -Exactly -ParameterFilter { $Subject -match '\(dry run\)$' }
        }
    }
}

Describe 'Measurement and finding' {
    BeforeEach {
        $script:TestNow = [datetime]'2026-12-17 12:00:00'
        Mock Start-Sleep { }
    }

    It 'Test-Port8093 uses no WMI (GetActiveTcpListeners) and returns bool' {
        $def = (Get-Command Test-Port8093).Definition
        $def | Should -Not -Match 'Get-NetTCPConnection'
        $def | Should -Match 'GetActiveTcpListeners'
        Test-Port8093 | Should -BeOfType [bool]
    }

    It 'port query error during the measurement -> PortError, history "Error", finding Unclear' {
        $script:Sample = 0
        Mock Get-Amserver { $script:Sample++; [pscustomobject]@{ Id = (100 * $script:Sample); StartTime = $script:TestNow } }
        Mock Test-Port8093 { throw 'IPGlobalProperties broken' }
        $m = Invoke-Measurement -Samples 3 -Interval 0 -Roots @('C:\NSP\')
        $m.PortError | Should -BeTrue
        $m.PortErrorText | Should -Be 'IPGlobalProperties broken'
        $m.History | Should -Be '100/Error 200/Error 300/Error'
        Get-Finding -Measurement $m -ServiceStatus 'Running' -Now $script:TestNow | Should -Be 'Unclear'
    }

    It 'measurement with an extra PID next to a stable PID, port always open -> StablePids, Healthy' {
        $script:Seq = @(@(100), @(100, 200), @(100))
        $script:Sample = 0
        Mock Get-Amserver { $ids = $script:Seq[$script:Sample]; $script:Sample++; foreach ($i in $ids) { [pscustomobject]@{ Id = $i; StartTime = $script:TestNow.AddHours(-1) } } }
        Mock Test-Port8093 { $true }
        $m = Invoke-Measurement -Samples 3 -Interval 0 -Roots @('C:\NSP\')
        @($m.StablePids) | Should -Be @('100')
        $m.PortAlways | Should -BeTrue
        Get-Finding -Measurement $m -ServiceStatus 'Running' -Now $script:TestNow | Should -Be 'Healthy'
        Should -Invoke Get-Amserver -Times 3 -Exactly -ParameterFilter { @($Roots) -contains 'C:\NSP\' }
    }

    It 'finding <Case>' -TestCases @(
        @{ Case = '2 PIDs changing, port never -> Loop'; Pids = @('1', '2'); Stable = @('1'); Ever = $false; Always = $false; Err = $false; Age = $null; Status = 'Running'; Expected = 'Loop' }
        @{ Case = '2 PIDs both stable, port never -> Unclear'; Pids = @('1', '2'); Stable = @('1', '2'); Ever = $false; Always = $false; Err = $false; Age = $null; Status = 'Running'; Expected = 'Unclear' }
        @{ Case = '2 PIDs, one stable, port always -> Healthy'; Pids = @('1', '2'); Stable = @('1'); Ever = $true; Always = $true; Err = $false; Age = 60; Status = 'Running'; Expected = 'Healthy' }
        @{ Case = '2 PIDs changing, port only sometimes -> Unclear'; Pids = @('1', '2'); Stable = @(); Ever = $true; Always = $false; Err = $false; Age = $null; Status = 'Running'; Expected = 'Unclear' }
        @{ Case = '1 PID, port open -> Healthy'; Pids = @('1'); Stable = @('1'); Ever = $true; Always = $true; Err = $false; Age = 60; Status = 'Running'; Expected = 'Healthy' }
        @{ Case = '1 young PID, port never -> Starting'; Pids = @('1'); Stable = @('1'); Ever = $false; Always = $false; Err = $false; Age = 3; Status = 'Running'; Expected = 'Starting' }
        @{ Case = '1 old PID, port never -> Hung'; Pids = @('1'); Stable = @('1'); Ever = $false; Always = $false; Err = $false; Age = 60; Status = 'Running'; Expected = 'Hung' }
        @{ Case = 'no PID, port never -> Unclear'; Pids = @(); Stable = @(); Ever = $false; Always = $false; Err = $false; Age = $null; Status = 'Running'; Expected = 'Unclear' }
        @{ Case = '2 PIDs changing, service not Running -> Unclear'; Pids = @('1', '2'); Stable = @(); Ever = $false; Always = $false; Err = $false; Age = $null; Status = 'StartPending'; Expected = 'Unclear' }
        @{ Case = 'port error -> Unclear'; Pids = @('1', '2'); Stable = @(); Ever = $false; Always = $false; Err = $true; Age = $null; Status = 'Running'; Expected = 'Unclear' }
    ) {
        param($Case, $Pids, $Stable, $Ever, $Always, $Err, $Age, $Status, $Expected)
        $start = $null
        if ($null -ne $Age) { $start = $script:TestNow.AddMinutes(-$Age) }
        $m = [pscustomobject]@{ Pids = $Pids; StablePids = $Stable; PortEver = $Ever; PortAlways = $Always; PortError = $Err; ProcessStart = $start }
        Get-Finding -Measurement $m -ServiceStatus $Status -Now $script:TestNow | Should -Be $Expected
    }

    It 'previous run with a different PID or start time = Loop, same PID and start time not' {
        $m = [pscustomobject]@{ Pids = @('5'); StablePids = @('5'); PortEver = $false; PortAlways = $false; PortError = $false; ProcessStart = $script:TestNow.AddMinutes(-2) }
        $start = Format-WTime $m.ProcessStart
        Get-Finding -Measurement $m -ServiceStatus 'Running' -Now $script:TestNow -PrevRun ([pscustomobject]@{ Pid = '4'; Start = ''; PortNeverOpen = $true }) | Should -Be 'Loop'
        Get-Finding -Measurement $m -ServiceStatus 'Running' -Now $script:TestNow -PrevRun ([pscustomobject]@{ Pid = '5'; Start = '2026-12-17 11:00:00'; PortNeverOpen = $true }) | Should -Be 'Loop'
        Get-Finding -Measurement $m -ServiceStatus 'Running' -Now $script:TestNow -PrevRun ([pscustomobject]@{ Pid = '5'; Start = $start; PortNeverOpen = $true }) | Should -Be 'Starting'
        Get-Finding -Measurement $m -ServiceStatus 'Running' -Now $script:TestNow -PrevRun ([pscustomobject]@{ Pid = '4'; Start = ''; PortNeverOpen = $false }) | Should -Be 'Starting'
    }

    It 'Select-OwnAmserver only takes processes below the roots (without path: never)' {
        $p = @(
            [pscustomobject]@{ Id = 1; Path = 'C:\Program Files\Net at Work Mail Gateway\Core Antispam Engine\amserver.exe' }
            [pscustomobject]@{ Id = 2; Path = 'D:\Other\Bitdefender\amserver.exe' }
            [pscustomobject]@{ Id = 3; Path = $null }
            [pscustomobject]@{ Id = 4; Path = 'C:\Program Files\Net at Work Mail Gateway2\amserver.exe' })
        $e = @(Select-OwnAmserver -Processes $p -Roots @('C:\Program Files\Net at Work Mail Gateway\'))
        @($e | ForEach-Object { $_.Id }) | Should -Be @(1)
        @(Select-OwnAmserver -Processes $p -Roots @()).Count | Should -Be 0
    }

    It 'Get-Amserver filters Get-Process by the roots' {
        Mock Get-Process { @([pscustomobject]@{ Id = 11; Path = 'C:\NSP\amserver.exe' }, [pscustomobject]@{ Id = 22; Path = 'C:\Other\amserver.exe' }) } -ParameterFilter { $Name -eq 'amserver' }
        @(Get-Amserver -Roots @('C:\NSP\') | ForEach-Object { $_.Id }) | Should -Be @(11)
    }

    It 'Get-PathFromPathName <PathName>' -TestCases @(
        @{ PathName = '"C:\Program Files\Net at Work Mail Gateway\CAE\amserver.exe" -service'; Path = 'C:\Program Files\Net at Work Mail Gateway\CAE\amserver.exe' }
        @{ PathName = 'C:\NSP\Service.exe /x'; Path = 'C:\NSP\Service.exe' }
        @{ PathName = 'C:\Program Files\NSP Dir\Service.exe'; Path = 'C:\Program Files\NSP Dir\Service.exe' }
        @{ PathName = ''; Path = '' }
    ) {
        param($PathName, $Path)
        Get-PathFromPathName -PathName $PathName | Should -Be $Path
    }

    It 'Get-NspRoots: service folder and install folder, without Windows folder and drive root, without duplicates' {
        Mock Get-NspInstallFolders { @('C:\Program Files\Net at Work Mail Gateway\', 'C:\Program Files\Net at Work Mail Gateway', 'C:\') }
        $d = [pscustomobject]@{ PathName = '"C:\Program Files\Net at Work Mail Gateway\Core Antispam Engine\amserver.exe" -s' }
        @(Get-NspRoots -Service $d) | Should -Be @('C:\Program Files\Net at Work Mail Gateway\Core Antispam Engine\', 'C:\Program Files\Net at Work Mail Gateway\')
        Mock Get-NspInstallFolders { @() }
        $win = [pscustomobject]@{ PathName = (Join-Path $env:SystemRoot 'System32\svchost.exe') + ' -k netsvcs' }
        @(Get-NspRoots -Service $win).Count | Should -Be 0
    }
}

Describe 'Version lock and setup detection' {
    It 'Get-NspVersion: consistently 15.6 (engine entry with its own version is ignored)' {
        $f = @(
            [pscustomobject]@{ Name = 'NoSpamProxy Gateway Role'; Version = '15.6.0.4711'; Source = 'Registry' }
            [pscustomobject]@{ Name = 'NoSpamProxy Management Console'; Version = '15.6.0.4711'; Source = 'Registry' }
            [pscustomobject]@{ Name = 'NoSpamProxy Core Antispam Engine'; Version = '3.2.1'; Source = 'Registry' })
        $v = Get-NspVersion -Findings $f
        $v.Version | Should -Be '15.6.0.4711'
        $v.MajorVersion | Should -Be '15.6'
        $v.Text | Should -Match 'Registry'
    }

    It 'Get-NspVersion: inconsistent (in the middle of an upgrade) or nothing found = unknown' {
        $f = @(
            [pscustomobject]@{ Name = 'NoSpamProxy Gateway Role'; Version = '15.7.0.5194'; Source = 'Registry' }
            [pscustomobject]@{ Name = 'NoSpamProxy Web Portal'; Version = '15.6.0.4711'; Source = 'Registry' })
        $v = Get-NspVersion -Findings $f
        $v.Version | Should -BeNullOrEmpty
        $v.Text | Should -Match 'inconsistent'
        (Get-NspVersion -Findings @()).Version | Should -BeNullOrEmpty
        (Get-NspVersion -Findings @([pscustomobject]@{ Name = 'NoSpamProxy'; Version = 'unknown'; Source = 'File' })).Version | Should -BeNullOrEmpty
    }

    It 'Get-WInterventionLock: <Case>' -TestCases @(
        @{ Case = '15.6 without setup -> allowed'; Setup = @(); Version = '15.6.0.1'; Throws = ''; Allowed = $true; Action = 'Allowed' }
        @{ Case = '15.7 -> locked'; Setup = @(); Version = '15.7.0.5194'; Throws = ''; Allowed = $false; Action = 'VersionNotSupported' }
        @{ Case = '16.3 -> locked'; Setup = @(); Version = '16.3.0.439'; Throws = ''; Allowed = $false; Action = 'VersionNotSupported' }
        @{ Case = 'no version -> locked'; Setup = @(); Version = ''; Throws = ''; Allowed = $false; Action = 'VersionUnknown' }
        @{ Case = 'msiexec running -> locked'; Setup = @('msiexec'); Version = '15.6.0.1'; Throws = ''; Allowed = $false; Action = 'SetupRunning' }
        @{ Case = 'process list not readable -> locked'; Setup = @(); Version = '15.6.0.1'; Throws = 'Setup'; Allowed = $false; Action = 'SetupUnknown' }
        @{ Case = 'version query throws -> locked'; Setup = @(); Version = '15.6.0.1'; Throws = 'Version'; Allowed = $false; Action = 'VersionUnknown' }
    ) {
        param($Case, $Setup, $Version, $Throws, $Allowed, $Action)
        $script:TSetup = $Setup; $script:TVersion = $Version; $script:TThrows = $Throws
        Mock Get-WSetupProcesses { if ($script:TThrows -eq 'Setup') { throw 'access denied' }; $script:TSetup }
        Mock Get-NspVersionFindings {
            if ($script:TThrows -eq 'Version') { throw 'WMI broken' }
            if ($script:TVersion) { [pscustomobject]@{ Name = 'NoSpamProxy Gateway Role'; Version = $script:TVersion; Source = 'Registry' } }
        }
        $s = Get-WInterventionLock
        $s.Allowed | Should -Be $Allowed
        $s.Action | Should -Be $Action
    }

    It 'Get-WSetupProcesses: msiexec and NSP setup yes, foreign setup and updater no' {
        Mock Get-Process { @(
                [pscustomobject]@{ Name = 'msiexec'; Path = 'C:\Windows\System32\msiexec.exe'; Product = 'Windows Installer'; Company = 'Microsoft' }
                [pscustomobject]@{ Name = 'NoSpamProxySetup'; Path = 'C:\Temp\NoSpamProxySetup.exe'; Product = 'NoSpamProxy'; Company = 'Net at Work GmbH' }
                [pscustomobject]@{ Name = 'setup'; Path = 'C:\Temp\x\setup.exe'; Product = 'NoSpamProxy Server'; Company = 'Net at Work GmbH' }
                [pscustomobject]@{ Name = 'setup'; Path = 'C:\Temp\y\setup.exe'; Product = 'Something'; Company = 'Other' }
                [pscustomobject]@{ Name = 'bdupdate'; Path = 'C:\Program Files\Net at Work Mail Gateway\bdupdate.exe'; Product = 'NoSpamProxy'; Company = 'Net at Work GmbH' }
                [pscustomobject]@{ Name = 'amserver'; Path = 'C:\NSP\amserver.exe'; Product = ''; Company = '' }) }
        @(Get-WSetupProcesses) | Should -Be @('msiexec', 'NoSpamProxySetup', 'setup')
    }

    It 'Get-NspVersionFindings does not throw on a machine without NSP' {
        { Get-NspVersionFindings } | Should -Not -Throw
    }
}

Describe 'Reset (Invoke-CaeReset)' {
    BeforeEach {
        $script:TestNow = [datetime]'2026-12-17 12:00:00'
        $script:B = New-TestBase
        $script:Cae = Join-Path $script:B 'cae'
        New-Item -Path $script:Cae -ItemType Directory | Out-Null
        foreach ($n in 'bdamserver.conf', 'a.dat', 'b.dat', 'c.dat') { Set-Content -LiteralPath (Join-Path $script:Cae $n) -Value $n }
        New-Item -Path (Join-Path $script:Cae 'sub') -ItemType Directory | Out-Null
        Set-Content -LiteralPath (Join-Path $script:Cae 'sub\s.dat') -Value 's'
        $script:Log = Join-Path $script:B 'watchdog.log'
        $script:Service = [pscustomobject]@{ Name = 'NspCae' }
        $script:Deps = @()
        $script:Svc = @{ NspCae = 'Running' }
        $script:StartErrors = @()
        Mock Start-Sleep { }
        Mock Write-EventLog { }
        Mock Get-FreeGB { 100 }
        Mock Get-Service {
            $n = [string]@($Name)[0]
            $deps = @()
            if ($n -eq 'NspCae') { foreach ($a in $script:Deps) { $deps += [pscustomobject]@{ Name = $a; Status = $script:Svc[$a] } } }
            [pscustomobject]@{ Name = $n; Status = $script:Svc[$n]; DependentServices = $deps }
        }
        Mock Stop-Service {
            foreach ($n in @($Name)) {
                $script:Svc[[string]$n] = 'Stopped'
                if ($n -eq 'NspCae') { foreach ($a in $script:Deps) { $script:Svc[$a] = 'Stopped' } }
            }
        }
        Mock Start-Service {
            $n = [string]@($Name)[0]
            if ($script:StartErrors -contains $n) { throw "Start $n failed" }
            $script:Svc[$n] = 'Running'
        }
        Mock Get-Amserver { if ($script:Svc['NspCae'] -eq 'Running') { [pscustomobject]@{ Id = 300; StartTime = $script:TestNow } } }
        Mock Test-Port8093 { $script:Svc['NspCae'] -eq 'Running' }
        Mock Stop-Process { }
    }

    BeforeAll {
        function Invoke-TestReset { Invoke-CaeReset -Service $script:Service -CaePath $script:Cae -BasePath $script:B -Now $script:TestNow -LogFile $script:Log -Roots @('C:\NSP\') }
    }

    It 'success: everything except bdamserver.conf moved, service running' {
        $r = Invoke-TestReset
        $r.Executed | Should -BeTrue
        $r.Success | Should -BeTrue
        $r.Text | Should -Match 'Reset succeeded'
        @(Get-ChildItem -LiteralPath $script:Cae -Force | ForEach-Object { $_.Name }) | Should -Be @('bdamserver.conf')
        Test-Path -LiteralPath (Join-Path $script:B 'Backup-20261217-1200\sub\s.dat') | Should -BeTrue
        Should -Invoke Get-FreeGB -Times 1 -Exactly -ParameterFilter { $Path -eq $script:B }
    }

    It 'bdamserver.conf missing: aborted before anything is stopped' {
        Remove-Item -LiteralPath (Join-Path $script:Cae 'bdamserver.conf')
        $r = Invoke-TestReset
        $r.Executed | Should -BeFalse
        $r.Text | Should -Match 'bdamserver.conf missing'
        Should -Invoke Stop-Service -Times 0 -Exactly
    }

    It 'running dependent services are remembered and started again afterwards' {
        $script:Deps = @('NspGateway', 'NspWeb')
        $script:Svc['NspGateway'] = 'Running'; $script:Svc['NspWeb'] = 'Stopped'   # NspWeb was not running before
        $r = Invoke-TestReset
        $r.Success | Should -BeTrue
        $r.Text | Should -Match 'Dependent services running again: NspGateway'
        Should -Invoke Start-Service -Times 1 -Exactly -ParameterFilter { $Name -eq 'NspGateway' }
        Should -Invoke Start-Service -Times 0 -Exactly -ParameterFilter { $Name -eq 'NspWeb' }
        $script:Svc['NspGateway'] | Should -Be 'Running'
    }

    It 'dependent service does not start -> no success, text names it' {
        $script:Deps = @('NspGateway')
        $script:Svc['NspGateway'] = 'Running'
        $script:StartErrors = @('NspGateway')
        $r = Invoke-TestReset
        $r.Executed | Should -BeTrue
        $r.Success | Should -BeFalse
        $r.Text | Should -Match 'engine healthy'
        $r.Text | Should -Match 'NOT running: NspGateway'
    }

    It 'dependent services cannot be determined -> abort before stopping' {
        Mock Get-Service { throw 'service control manager not reachable' } -ParameterFilter { $Name -eq 'NspCae' }
        $r = Invoke-TestReset
        $r.Executed | Should -BeFalse
        $r.Text | Should -Match 'Dependent services cannot be determined'
        Should -Invoke Stop-Service -Times 0 -Exactly
    }

    It 'kills only our own amserver.exe (path below the roots)' {
        # Get-Amserver as in the script, but via a mocked Get-Process (own and foreign amserver.exe).
        Mock Get-Process { @([pscustomobject]@{ Id = 111; Path = 'C:\NSP\amserver.exe' }, [pscustomobject]@{ Id = 222; Path = 'D:\Other\amserver.exe' }) } -ParameterFilter { $Name -eq 'amserver' }
        Mock Get-Amserver { Select-OwnAmserver -Processes @(Get-Process -Name amserver) -Roots $Roots }
        $r = Invoke-TestReset
        Should -Invoke Stop-Process -Times 1 -Exactly -ParameterFilter { $Id -eq 111 }
        Should -Invoke Stop-Process -Times 0 -Exactly -ParameterFilter { $Id -eq 222 }
        $r.Text | Should -Match 'amserver.exe still running'
        $r.Executed | Should -BeFalse
        Test-Path -LiteralPath (Join-Path $script:Cae 'a.dat') | Should -BeTrue
    }

    It 'moving fails midway -> everything rolled back, empty backup folder removed, service running' {
        Mock Move-Item { throw 'file locked' } -ParameterFilter { $LiteralPath -like '*\cae\b.dat' }
        $r = Invoke-TestReset
        $r.Executed | Should -BeFalse
        $r.Success | Should -BeFalse
        $r.Text | Should -Match 'Moving failed \(file locked\) - rolled back'
        foreach ($n in 'a.dat', 'b.dat', 'c.dat', 'bdamserver.conf', 'sub\s.dat') { Test-Path -LiteralPath (Join-Path $script:Cae $n) | Should -BeTrue }
        Test-Path -LiteralPath (Join-Path $script:B 'Backup-20261217-1200') | Should -BeFalse
        $script:Svc['NspCae'] | Should -Be 'Running'
    }

    It 'rollback fails -> "NOT rolled back" with list, Executed stays true' {
        Mock Move-Item { throw 'file locked' } -ParameterFilter { $LiteralPath -like '*\cae\b.dat' }
        Mock Move-Item { throw 'access denied' } -ParameterFilter { $LiteralPath -like '*Backup-*\a.dat' }
        $r = Invoke-TestReset
        $r.Executed | Should -BeTrue
        $r.Text | Should -Match 'NOT rolled back: 1 entries are still in .*Backup-20261217-1200 \(a\.dat\)'
        Test-Path -LiteralPath (Join-Path $script:B 'Backup-20261217-1200\a.dat') | Should -BeTrue
    }
}

Describe 'Rollback during a run' {
    BeforeEach {
        $script:TestNow = [datetime]'2026-12-17 12:00:00'
        $script:Lock = $script:LockAllowed
        $script:Service = [pscustomobject]@{ Name = 'NspCae'; DisplayName = 'NoSpamProxy Core Antispam Engine'; State = 'Running'; StartMode = 'Auto'; PathName = '' }
        Mock Get-Now { $script:TestNow }
        Mock Get-BootTime { $script:TestNow.AddHours(-5) }
        Mock Get-CaeService { $script:Service }
        Mock Get-WInterventionLock { $script:Lock }
        Mock Get-NspRoots { @('C:\NSP\') }
        Mock Invoke-Measurement { $script:MeasurementLoop }
        Mock Get-Service { [pscustomobject]@{ Status = 'Running' } }
        Mock Start-Sleep { }
        Mock Write-EventLog { }
        Mock Send-WSmtpMail { }
        $script:B = New-TestBase
    }

    It 'rolled back: ResetAborted, only 3001 (no 2002), text "rolled back"' {
        Mock Invoke-CaeReset { [pscustomobject]@{ Executed = $false; Success = $false; Text = 'Moving failed (x) - rolled back (1 moved entries are back in the CAE folder).'; Target = 'X'; History = '' } }
        Set-TestState -Base $script:B
        $r = Invoke-TestRun -Base $script:B
        $r.Action | Should -Be 'ResetAborted'
        Should -Invoke Write-EventLog -Times 0 -Exactly -ParameterFilter { $EventId -eq 2002 }
        Should -Invoke Write-EventLog -Times 1 -Exactly -ParameterFilter { $EventId -eq 3001 -and $Message -match 'rolled back' }
    }

    It 'NOT rolled back: ResetFailed, 2002 and 3001 with "NOT rolled back"' {
        Mock Invoke-CaeReset { [pscustomobject]@{ Executed = $true; Success = $false; Text = 'Moving failed (x) - NOT rolled back: 1 entries are still in Y (a.dat).'; Target = 'Y'; History = '' } }
        Mock Remove-OldBackups { @() }
        Set-TestState -Base $script:B
        $r = Invoke-TestRun -Base $script:B
        $r.Action | Should -Be 'ResetFailed'
        Should -Invoke Write-EventLog -Times 1 -Exactly -ParameterFilter { $EventId -eq 2002 }
        Should -Invoke Write-EventLog -Times 1 -Exactly -ParameterFilter { $EventId -eq 3001 -and $Message -match 'NOT rolled back' }
    }
}

Describe 'Backup cleanup' {
    BeforeAll {
        function New-TestBackup { param([string]$Name) $p = Join-Path $script:B $Name; New-Item -Path $p -ItemType Directory | Out-Null; Set-Content -LiteralPath (Join-Path $p 'x.dat') -Value 'x' }
        function Get-TestBackups { @(Get-ChildItem -LiteralPath $script:B -Directory | ForEach-Object { $_.Name } | Sort-Object) }
    }
    BeforeEach {
        $script:B = New-TestBase
        $script:Now = [datetime]'2026-12-17 12:00:00'
    }

    It 'oldest is always kept; deleted only if older than 7 days and not among the 3 newest' {
        foreach ($n in '20261201-1000', '20261205-1000', '20261206-1000', '20261212-1000', '20261214-1000', '20261215-1000', '20261216-1000') { New-TestBackup -Name ('Backup-' + $n) }
        $gone = @(Remove-OldBackups -BasePath $script:B -Keep 3 -MinAgeDays 7 -Now $script:Now -LogFile (Join-Path $script:B 'watchdog.log'))
        $gone | Should -Be @('Backup-20261205-1000', 'Backup-20261206-1000')
        Get-TestBackups | Should -Be @('Backup-20261201-1000', 'Backup-20261212-1000', 'Backup-20261214-1000', 'Backup-20261215-1000', 'Backup-20261216-1000')
    }

    It 'many resets in one week: nothing deleted (all younger than 7 days)' {
        foreach ($n in '20261211-1000', '20261212-1000', '20261213-1000', '20261214-1000', '20261215-1000', '20261216-1000') { New-TestBackup -Name ('Backup-' + $n) }
        @(Remove-OldBackups -BasePath $script:B -Now $script:Now).Count | Should -Be 0
        (Get-TestBackups).Count | Should -Be 6
    }

    It 'only two backups, both old: the first stays, the second is among the 3 newest' {
        foreach ($n in '20261101-1000', '20261102-1000') { New-TestBackup -Name ('Backup-' + $n) }
        @(Remove-OldBackups -BasePath $script:B -Now $script:Now).Count | Should -Be 0
    }

    It 'foreign folders (CAE-Backup-*, other pattern) are never touched' {
        foreach ($n in 'Backup-20261101-1000', 'Backup-20261102-1000', 'Backup-20261103-1000', 'Backup-20261104-1000', 'Backup-20261105-1000') { New-TestBackup -Name $n }
        New-TestBackup -Name 'CAE-Backup-20261001-1000'
        New-TestBackup -Name 'Backup-old'
        $gone = @(Remove-OldBackups -BasePath $script:B -Now $script:Now)
        $gone | Should -Be @('Backup-20261102-1000')
        Get-TestBackups | Should -Contain 'CAE-Backup-20261001-1000'
        Get-TestBackups | Should -Contain 'Backup-old'
    }

    It 'backup with a junction in its tree is not deleted, log line' {
        foreach ($n in '20261101-1000', '20261102-1000', '20261210-1000', '20261211-1000', '20261212-1000') { New-TestBackup -Name ('Backup-' + $n) }
        $target = Join-Path $script:B 'junction-target'
        New-Item -Path $target -ItemType Directory | Out-Null
        Set-Content -LiteralPath (Join-Path $target 'important.dat') -Value 'stays'
        $j = Join-Path $script:B 'Backup-20261102-1000\deep\link'
        New-Item -Path (Split-Path -Parent $j) -ItemType Directory | Out-Null
        New-Item -ItemType Junction -Path $j -Target $target | Out-Null
        try {
            $log = Join-Path $script:B 'watchdog.log'
            @(Remove-OldBackups -BasePath $script:B -Now $script:Now -LogFile $log).Count | Should -Be 0
            Test-Path -LiteralPath (Join-Path $target 'important.dat') | Should -BeTrue
            Test-Path -LiteralPath (Join-Path $script:B 'Backup-20261102-1000') | Should -BeTrue
            Get-Content -LiteralPath $log -Raw | Should -Match 'junction'
        } finally {
            [IO.Directory]::Delete($j)
        }
    }
}

Describe 'mail.config.txt' {
    BeforeEach {
        Mock Set-WMailConfigAcl { }
        $script:B = New-TestBase
    }

    It 'Save-WMailConfig writes key=value with notes, permissions before content; reader reads it back' {
        Set-TestMail -Base $script:B
        $p = Join-Path $script:B 'mail.config.txt'
        Should -Invoke Set-WMailConfigAcl -Times 1 -Exactly -ParameterFilter { $Path -eq $p }
        $t = Get-Content -LiteralPath $p
        $t | Should -Contain 'SmtpServer=smtp.example.invalid'
        $t | Should -Contain 'Port=587'
        $t | Should -Contain 'StartTls=yes'
        $t | Should -Contain 'To=ops@example.invalid'
        ($t -join "`n") | Should -Match 'plain text'
        ($t -join "`n") | Should -Match 'port 465'
        $k = Read-WMailConfig -Path $p
        $k.Ok | Should -BeTrue
        $k.Config.Password | Should -Be $script:Secret
        $k.Config.StartTls | Should -BeTrue
    }

    It 'reader: comments, empty lines, case, StartTls=no, password with = and # stays exact' {
        Set-TestMailText -Base $script:B -Lines @('# comment', '', '  smtpserver = s.example.invalid ', 'PORT=25', 'StartTls=no', 'From=a@example.invalid', 'To=ops@example.invalid', 'User=u', 'Password=a=b#c ')
        $k = Read-WMailConfig -Path (Join-Path $script:B 'mail.config.txt')
        $k.Ok | Should -BeTrue
        $k.Config.SmtpServer | Should -Be 's.example.invalid'
        $k.Config.Port | Should -Be 25
        $k.Config.StartTls | Should -BeFalse
        $k.Config.Password | Should -Be 'a=b#c '
    }

    It 'reader: StartTls invalid -> unusable' {
        Set-TestMailText -Base $script:B -Lines @('SmtpServer=s', 'Port=587', 'StartTls=maybe', 'From=a@example.invalid', 'To=e@example.invalid')
        $k = Read-WMailConfig -Path (Join-Path $script:B 'mail.config.txt')
        $k.Ok | Should -BeFalse
        $k.Error | Should -Match 'StartTls invalid'
    }

    It 'error text for a placeholder names only the key, never the value' {
        Set-TestMailText -Base $script:B -Lines @('SmtpServer=s', 'Password=REPLACE_PASSWORD_HERE')
        $k = Read-WMailConfig -Path (Join-Path $script:B 'mail.config.txt')
        $k.Placeholder | Should -BeTrue
        $k.Error | Should -Match 'Placeholder for Password'
        $k.Error | Should -Not -Match 'REPLACE_PASSWORD'
    }

    It 'NTFS permissions of mail.config.txt: SYSTEM and Administrators only, full control, inheritance off' {
        $acl = New-WMailConfigAcl
        $acl.AreAccessRulesProtected | Should -BeTrue
        $rules = @($acl.GetAccessRules($true, $true, [System.Security.Principal.SecurityIdentifier]))
        @($rules | ForEach-Object { $_.IdentityReference.Value } | Sort-Object) -join ',' | Should -Be 'S-1-5-18,S-1-5-32-544'
        @($rules | Where-Object { $_.AccessControlType -ne 'Allow' -or $_.FileSystemRights -ne 'FullControl' }).Count | Should -Be 0
    }

    It 'NTFS permissions of the working folder: SYSTEM and Administrators only, inherited by content, inheritance from above off, owner Administrators' {
        $acl = New-WFolderAcl
        $acl.AreAccessRulesProtected | Should -BeTrue
        $rules = @($acl.GetAccessRules($true, $true, [System.Security.Principal.SecurityIdentifier]))
        @($rules | ForEach-Object { $_.IdentityReference.Value } | Sort-Object) -join ',' | Should -Be 'S-1-5-18,S-1-5-32-544'
        @($rules | Where-Object { $_.AccessControlType -ne 'Allow' -or $_.FileSystemRights -ne 'FullControl' }).Count | Should -Be 0
        @($rules | Where-Object { [string]$_.InheritanceFlags -ne 'ContainerInherit, ObjectInherit' -or [string]$_.PropagationFlags -ne 'None' }).Count | Should -Be 0
        $acl.GetOwner([System.Security.Principal.SecurityIdentifier]).Value | Should -Be 'S-1-5-32-544'
        (New-WFolderAcl -NoOwner).GetOwner([System.Security.Principal.SecurityIdentifier]) | Should -BeNullOrEmpty
    }

    It 'trusted owners' {
        Test-WTrustedOwner -Sid 'S-1-5-32-544' | Should -BeTrue
        Test-WTrustedOwner -Sid 'S-1-5-18' | Should -BeTrue
        Test-WTrustedOwner -Sid ([Security.Principal.WindowsIdentity]::GetCurrent().User.Value) | Should -BeTrue
        Test-WTrustedOwner -Sid 'S-1-5-32-545' | Should -BeFalse
        Test-WTrustedOwner -Sid 'S-1-5-21-1-2-3-1001' | Should -BeFalse
    }

    It 'Test-WFolderAcl recognizes a normally inherited folder as wrong' {
        Test-WFolderAcl -Path $script:B | Should -BeFalse
    }

    It 'Test-MailAddressList accepts one or more addresses and rejects garbage' {
        Test-MailAddressList -Text 'a@example.invalid' | Should -BeTrue
        Test-MailAddressList -Text 'a@example.invalid; b@example.invalid,c@example.invalid' | Should -BeTrue
        Test-MailAddressList -Text '' | Should -BeFalse
        Test-MailAddressList -Text 'a@example.invalid; not an address' | Should -BeFalse
    }
}

Describe 'Install, uninstall and mail prompts' {
    BeforeEach {
        Mock Set-WMailConfigAcl { }
        Mock Test-WMailConfigAcl { $true }
        Mock Send-WSmtpMail { }
        Mock Write-Host { $script:Output += [string]$Object }
        $script:Output = @()
        $script:B = New-TestBase
    }

    It 'missing file, interactive: asks all settings (port 587 and STARTTLS as defaults, From = user), creates the file, test mail on Y' {
        # set up?, server, port, STARTTLS, user, from, to, test mail?
        $script:Answers = New-Object System.Collections.Queue (, [object[]]@('', 'smtp.example.invalid', '', '', 'relay@example.invalid', '', 'ops@example.invalid; second@example.invalid', 'Y'))
        Mock Read-Host { $script:Answers.Dequeue() } -ParameterFilter { -not $AsSecureString }
        Mock Read-Host { ConvertTo-SecureString -String $script:Secret -AsPlainText -Force } -ParameterFilter { $AsSecureString }
        Initialize-WMailConfig -BasePath $script:B -Interactive | Should -Be 'Tested'
        $k = Read-WMailConfig -Path (Join-Path $script:B 'mail.config.txt')
        $k.Ok | Should -BeTrue
        $k.Config.SmtpServer | Should -Be 'smtp.example.invalid'
        $k.Config.Port | Should -Be 587
        $k.Config.StartTls | Should -BeTrue
        $k.Config.To | Should -Be 'ops@example.invalid; second@example.invalid'
        $k.Config.User | Should -Be 'relay@example.invalid'
        $k.Config.From | Should -Be 'relay@example.invalid'
        $k.Config.Password | Should -Be $script:Secret
        Should -Invoke Set-WMailConfigAcl -Times 1 -Exactly
        Should -Invoke Read-Host -Times 1 -Exactly -ParameterFilter { $AsSecureString }
        Should -Invoke Read-Host -Times 1 -Exactly -ParameterFilter { $Prompt -eq 'Port [587]' }
        Should -Invoke Read-Host -Times 1 -Exactly -ParameterFilter { $Prompt -eq 'Use STARTTLS? (Y/N) [Y]' }
        Should -Invoke Read-Host -Times 1 -Exactly -ParameterFilter { $Prompt -eq 'SMTP server' }
        Should -Invoke Send-WSmtpMail -Times 1 -Exactly -ParameterFilter { $Subject -match 'test mail' }
        ($script:Output -join "`n") | Should -Not -Match ([regex]::Escape($script:Secret))
        Get-Log -Base $script:B | Should -Match 'Test mail sent'
    }

    It 'mail can be skipped completely: no file, no further prompts' {
        $script:Answers = New-Object System.Collections.Queue (, [object[]]@('N'))
        Mock Read-Host { $script:Answers.Dequeue() } -ParameterFilter { -not $AsSecureString }
        Mock Read-Host { throw 'must not ask' } -ParameterFilter { $AsSecureString }
        Initialize-WMailConfig -BasePath $script:B -Interactive | Should -Be 'Skipped'
        Should -Invoke Read-Host -Times 1 -Exactly
        Test-Path -LiteralPath (Join-Path $script:B 'mail.config.txt') | Should -BeFalse
        ($script:Output -join "`n") | Should -Match 'skipped'
    }

    It 'anonymous relay without STARTTLS on port 25: no password prompt' {
        $script:Answers = New-Object System.Collections.Queue (, [object[]]@('Y', 'relay.example.invalid', '25', 'N', '', 'watchdog@example.invalid', 'ops@example.invalid', 'N'))
        Mock Read-Host { $script:Answers.Dequeue() } -ParameterFilter { -not $AsSecureString }
        Mock Read-Host { throw 'must not ask' } -ParameterFilter { $AsSecureString }
        Initialize-WMailConfig -BasePath $script:B -Interactive | Should -Be 'Created'
        $k = Read-WMailConfig -Path (Join-Path $script:B 'mail.config.txt')
        $k.Ok | Should -BeTrue
        $k.Config.Port | Should -Be 25
        $k.Config.StartTls | Should -BeFalse
        $k.Config.User | Should -Be ''
        Should -Invoke Read-Host -Times 0 -Exactly -ParameterFilter { $AsSecureString }
        Should -Invoke Send-WSmtpMail -Times 0 -Exactly
        ($script:Output -join "`n") | Should -Match 'unencrypted'
    }

    It 'invalid answers are asked again: empty server, port 465, invalid From and To' {
        $script:Answers = New-Object System.Collections.Queue (, [object[]]@('Y', '', 'smtp.example.invalid', '465', 'abc', '587', 'maybe', 'Y', 'u1', 'not-an-address', 'from@example.invalid', 'x', 'ops@example.invalid', 'N'))
        Mock Read-Host { $script:Answers.Dequeue() } -ParameterFilter { -not $AsSecureString }
        Mock Read-Host { ConvertTo-SecureString -String 'pw1' -AsPlainText -Force } -ParameterFilter { $AsSecureString }
        Initialize-WMailConfig -BasePath $script:B -Interactive | Should -Be 'Created'
        $k = Read-WMailConfig -Path (Join-Path $script:B 'mail.config.txt')
        $k.Config.Port | Should -Be 587
        $k.Config.From | Should -Be 'from@example.invalid'
        $k.Config.To | Should -Be 'ops@example.invalid'
        $script:Answers.Count | Should -Be 0
        ($script:Output -join "`n") | Should -Match 'Port 465'
    }

    It 'password containing the placeholder marker is rejected and asked again' {
        $script:Answers = New-Object System.Collections.Queue (, [object[]]@('Y', 'smtp.example.invalid', '', '', 'relay@example.invalid', '', 'ops@example.invalid', 'n'))
        $script:Passwords = New-Object System.Collections.Queue (, [object[]]@('abcREPLACE_xyz', 'good123'))
        Mock Read-Host { $script:Answers.Dequeue() } -ParameterFilter { -not $AsSecureString }
        Mock Read-Host { ConvertTo-SecureString -String $script:Passwords.Dequeue() -AsPlainText -Force } -ParameterFilter { $AsSecureString }
        Initialize-WMailConfig -BasePath $script:B -Interactive | Should -Be 'Created'
        Should -Invoke Read-Host -Times 2 -Exactly -ParameterFilter { $AsSecureString }
        (Read-WMailConfig -Path (Join-Path $script:B 'mail.config.txt')).Config.Password | Should -Be 'good123'
        ($script:Output -join "`n") | Should -Match 'REPLACE_'
        ($script:Output -join "`n") | Should -Not -Match 'abcREPLACE_xyz'
    }

    It 'missing file, test mail declined (N): no mail' {
        $script:Answers = New-Object System.Collections.Queue (, [object[]]@('Y', 'smtp.example.invalid', '', '', 'relay@example.invalid', 'sender@example.invalid', 'ops@example.invalid', 'n'))
        Mock Read-Host { $script:Answers.Dequeue() } -ParameterFilter { -not $AsSecureString }
        Mock Read-Host { ConvertTo-SecureString -String 'x1' -AsPlainText -Force } -ParameterFilter { $AsSecureString }
        Initialize-WMailConfig -BasePath $script:B -Interactive | Should -Be 'Created'
        (Read-WMailConfig -Path (Join-Path $script:B 'mail.config.txt')).Config.From | Should -Be 'sender@example.invalid'
        Should -Invoke Send-WSmtpMail -Times 0 -Exactly
    }

    It 'test mail fails: error shown without password, hint -MailReset' {
        $script:Answers = New-Object System.Collections.Queue (, [object[]]@('Y', 'smtp.example.invalid', '', '', 'relay@example.invalid', '', 'ops@example.invalid', 'Y'))
        Mock Read-Host { $script:Answers.Dequeue() } -ParameterFilter { -not $AsSecureString }
        Mock Read-Host { ConvertTo-SecureString -String $script:Secret -AsPlainText -Force } -ParameterFilter { $AsSecureString }
        Mock Send-WSmtpMail { throw ("535 auth failed {0}" -f $script:Secret) }
        Initialize-WMailConfig -BasePath $script:B -Interactive | Should -Be 'TestError'
        $out = $script:Output -join "`n"
        $out | Should -Match '535 auth failed \*\*\*'
        $out | Should -Match '-MailReset'
        $out | Should -Not -Match ([regex]::Escape($script:Secret))
        Get-Log -Base $script:B | Should -Not -Match ([regex]::Escape($script:Secret))
    }

    It 'placeholder in the file: asks again' {
        Set-TestMailText -Base $script:B -Lines @('SmtpServer=smtp.example.invalid', 'Port=587', 'From=REPLACE_FROM', 'To=ops@example.invalid', 'User=REPLACE_USER', 'Password=REPLACE_PASSWORD')
        $script:Answers = New-Object System.Collections.Queue (, [object[]]@('Y', 'smtp.example.invalid', '', '', 'relay@example.invalid', '', 'ops@example.invalid', 'n'))
        Mock Read-Host { $script:Answers.Dequeue() } -ParameterFilter { -not $AsSecureString }
        Mock Read-Host { ConvertTo-SecureString -String 'x1' -AsPlainText -Force } -ParameterFilter { $AsSecureString }
        Initialize-WMailConfig -BasePath $script:B -Interactive | Should -Be 'Created'
        (Read-WMailConfig -Path (Join-Path $script:B 'mail.config.txt')).Ok | Should -BeTrue
    }

    It '-MailReset offers the values of an existing config as defaults' {
        Set-TestMail -Base $script:B
        $script:Answers = New-Object System.Collections.Queue (, [object[]]@('', '', '', '', '', '', 'n'))
        Mock Read-Host { $script:Answers.Dequeue() } -ParameterFilter { -not $AsSecureString }
        Mock Read-Host { ConvertTo-SecureString -String 'newpw' -AsPlainText -Force } -ParameterFilter { $AsSecureString }
        New-WMailConfigInteractive -BasePath $script:B | Should -Be 'Created'
        $k = Read-WMailConfig -Path (Join-Path $script:B 'mail.config.txt')
        $k.Config.SmtpServer | Should -Be 'smtp.example.invalid'
        $k.Config.User | Should -Be 'watchdog@example.invalid'
        $k.Config.To | Should -Be 'ops@example.invalid'
        $k.Config.Password | Should -Be 'newpw'
    }

    It 'existing file: no prompt, no change, only reported (without password)' {
        Set-TestMail -Base $script:B
        $p = Join-Path $script:B 'mail.config.txt'
        $before = (Get-FileHash -LiteralPath $p).Hash
        Mock Read-Host { throw 'must not ask' }
        Initialize-WMailConfig -BasePath $script:B -Interactive | Should -Be 'Present'
        (Get-FileHash -LiteralPath $p).Hash | Should -Be $before
        Should -Invoke Read-Host -Times 0 -Exactly
        ($script:Output -join "`n") | Should -Match 'Mail configuration present'
        ($script:Output -join "`n") | Should -Not -Match ([regex]::Escape($script:Secret))
    }

    It 'unusable file (no placeholder): not touched, hint -MailReset' {
        Set-TestMailText -Base $script:B -Lines @('SmtpServer=s', 'Port=abc')
        Mock Read-Host { throw 'must not ask' }
        Initialize-WMailConfig -BasePath $script:B -Interactive | Should -Be 'Unusable'
        ($script:Output -join "`n") | Should -Match '-MailReset'
    }

    It 'not interactive: no prompt, watchdog without mail' {
        Mock Read-Host { throw 'must not ask' }
        Initialize-WMailConfig -BasePath $script:B | Should -Be 'Missing'
        Test-Path -LiteralPath (Join-Path $script:B 'mail.config.txt') | Should -BeFalse
    }

    Context 'Install-Watchdog' {
        BeforeEach {
            Mock Test-IsAdmin { $true }
            Mock Get-CaeService { [pscustomobject]@{ Name = 'NspCae'; DisplayName = 'NoSpamProxy Core Antispam Engine'; State = 'Running'; StartMode = 'Auto' } }
            Mock Get-WInterventionLock { $script:LockAllowed }
            Mock Set-WFolderAcl { 0 }
            Mock Get-WTaskState { '' }
            Mock Register-WEventSource { }
            Mock Register-WTask { }
            Mock Write-EventLog { }
            Mock Read-Host { throw 'must not ask' }
            $script:Target = Join-Path $script:B 'target'
        }

        It 'copies itself, sets folder permissions, registers source and task with -Run and -BasePath, mail file untouched' {
            New-Item -Path $script:Target -ItemType Directory | Out-Null
            Set-TestMail -Base $script:Target
            $mp = Join-Path $script:Target 'mail.config.txt'
            $before = (Get-FileHash -LiteralPath $mp).Hash
            Install-Watchdog -Source $script:WatchdogPath -BasePath $script:Target -Interactive | Should -Be 'Present'
            Install-Watchdog -Source $script:WatchdogPath -BasePath $script:Target -Interactive -ObserveOnly | Should -Be 'Present'
            (Get-FileHash -LiteralPath (Join-Path $script:Target 'NspCaeWatchdog.ps1')).Hash | Should -Be (Get-FileHash -LiteralPath $script:WatchdogPath).Hash
            (Get-FileHash -LiteralPath $mp).Hash | Should -Be $before
            Should -Invoke Set-WFolderAcl -Times 2 -Exactly -ParameterFilter { $Path -eq $script:Target }
            Should -Invoke Register-WEventSource -Times 2 -Exactly
            Should -Invoke Register-WTask -Times 1 -Exactly -ParameterFilter { $Target -eq (Join-Path $script:Target 'NspCaeWatchdog.ps1') -and $BasePath -eq $script:Target -and -not $ObserveOnly -and -not $Disabled }
            Should -Invoke Register-WTask -Times 1 -Exactly -ParameterFilter { $ObserveOnly }
            ($script:Output -join "`n") | Should -Match 'Intervention allowed: NoSpamProxy 15\.6'
        }

        It 'a disabled task stays disabled, with a hint' {
            Mock Get-WTaskState { 'Disabled' }
            Install-Watchdog -Source $script:WatchdogPath -BasePath $script:Target | Out-Null
            Should -Invoke Register-WTask -Times 1 -Exactly -ParameterFilter { $Disabled }
            ($script:Output -join "`n") | Should -Match 'DISABLED and stays disabled'
            ($script:Output -join "`n") | Should -Match 'Enable-ScheduledTask'
        }

        It 'existing (foreign) script file and .new are replaced by a fresh copy' {
            New-Item -Path $script:Target -ItemType Directory | Out-Null
            Set-Content -LiteralPath (Join-Path $script:Target 'NspCaeWatchdog.ps1') -Value 'evil'
            Set-Content -LiteralPath (Join-Path $script:Target 'NspCaeWatchdog.ps1.new') -Value 'evil'
            Install-Watchdog -Source $script:WatchdogPath -BasePath $script:Target | Out-Null
            (Get-FileHash -LiteralPath (Join-Path $script:Target 'NspCaeWatchdog.ps1')).Hash | Should -Be (Get-FileHash -LiteralPath $script:WatchdogPath).Hash
            Test-Path -LiteralPath (Join-Path $script:Target 'NspCaeWatchdog.ps1.new') | Should -BeFalse
        }

        It 'install from the working folder itself works (copy onto itself)' {
            New-Item -Path $script:Target -ItemType Directory | Out-Null
            $self = Join-Path $script:Target 'NspCaeWatchdog.ps1'
            Copy-Item -LiteralPath $script:WatchdogPath -Destination $self
            Install-Watchdog -Source $self -BasePath $script:Target | Out-Null
            (Get-FileHash -LiteralPath $self).Hash | Should -Be (Get-FileHash -LiteralPath $script:WatchdogPath).Hash
            Should -Invoke Register-WTask -Times 1 -Exactly
        }

        It 'wrong hash after copying -> task NOT registered' {
            Mock Get-FileHash { [pscustomobject]@{ Hash = 'DIFFERENT' } } -ParameterFilter { $LiteralPath -like '*\target\*' }
            { Install-Watchdog -Source $script:WatchdogPath -BasePath $script:Target } | Should -Throw '*differs*'
            Should -Invoke Register-WTask -Times 0 -Exactly
        }

        It 'permissions cannot be set -> nothing copied, nothing registered' {
            Mock Set-WFolderAcl { throw 'NTFS permissions not as expected' }
            { Install-Watchdog -Source $script:WatchdogPath -BasePath $script:Target } | Should -Throw '*NTFS*'
            Test-Path -LiteralPath (Join-Path $script:Target 'NspCaeWatchdog.ps1') | Should -BeFalse
            Should -Invoke Register-WTask -Times 0 -Exactly
        }

        It 'version not 15.6 -> install with a clear warning' {
            Mock Get-WInterventionLock { [pscustomobject]@{ Allowed = $false; Action = 'VersionNotSupported'; Text = 'NoSpamProxy 15.7.0.5194 is not 15.6.x.' } }
            Install-Watchdog -Source $script:WatchdogPath -BasePath $script:Target | Out-Null
            ($script:Output -join "`n") | Should -Match 'WARNING: NoSpamProxy 15\.7.*will not intervene'
        }

        It 'without admin or without a unique service nothing is installed' {
            Mock Test-IsAdmin { $false }
            { Install-Watchdog -Source $script:WatchdogPath -BasePath $script:B } | Should -Throw '*administrator*'
            Mock Test-IsAdmin { $true }
            Mock Get-CaeService { @() }
            { Install-Watchdog -Source $script:WatchdogPath -BasePath $script:B } | Should -Throw '*not found uniquely*'
            Should -Invoke Register-WTask -Times 0 -Exactly
            Should -Invoke Set-WFolderAcl -Times 0 -Exactly
        }
    }

    Context 'Register-WTask (task scheduler mocked)' {
        BeforeAll { Import-Module ScheduledTasks -ErrorAction Stop }
        BeforeEach { Mock Register-ScheduledTask { } }

        It '-Disabled registers the task disabled, otherwise enabled; -BasePath in the arguments' {
            Register-WTask -Target 'D:\w\NspCaeWatchdog.ps1' -BasePath 'D:\w' -Disabled
            Should -Invoke Register-ScheduledTask -Times 1 -Exactly -ParameterFilter { $Settings.Enabled -eq $false -and $Action[0].Arguments -match '-BasePath "D:\\w" -Run$' -and $TaskName -eq 'NSP CAE Watchdog' }
            Register-WTask -Target 'D:\w\NspCaeWatchdog.ps1' -BasePath 'D:\w'
            Should -Invoke Register-ScheduledTask -Times 1 -Exactly -ParameterFilter { $Settings.Enabled -eq $true }
        }
    }

    It 'status shows the mail configuration without password' {
        Set-TestMail -Base $script:B
        Show-WMailStatus -BasePath $script:B
        $out = $script:Output -join "`n"
        $out | Should -Match 'Mail: configured'
        $out | Should -Match 'password set'
        $out | Should -Not -Match ([regex]::Escape($script:Secret))
    }

    It 'status without file: not configured' {
        Show-WMailStatus -BasePath $script:B
        ($script:Output -join "`n") | Should -Match 'NOT configured'
    }

    It 'status: version, intervention lock and pending acknowledge are shown' {
        $script:TestNow = [datetime]'2026-12-17 12:00:00'
        Mock Get-ScheduledTask { $null }
        Mock Test-IsAdmin { $true }
        Mock Get-EventLog { @() }
        Mock Get-WInterventionLock { [pscustomobject]@{ Allowed = $false; Action = 'VersionNotSupported'; Text = 'NoSpamProxy 16.3.0.439 is not 15.6.x.' } }
        Mock Get-CaeService { [pscustomobject]@{ Name = 'NspCae'; State = 'Running'; StartMode = 'Auto'; PathName = '"C:\NSP\CAE\amserver.exe"' } }
        Mock Get-NspInstallFolders { @() }
        Mock Get-Process { @([pscustomobject]@{ Id = 11; Path = 'C:\NSP\CAE\amserver.exe' }, [pscustomobject]@{ Id = 22; Path = 'D:\Other\amserver.exe' }) } -ParameterFilter { $Name -eq 'amserver' }
        Set-TestState -Base $script:B -AckRequired
        Show-WatchdogStatus -Source $script:WatchdogPath -BasePath $script:B | Out-Null
        $out = $script:Output -join "`n"
        $out | Should -Match 'amserver.exe only counts below: C:\\NSP\\CAE\\'
        $out | Should -Match 'PID 11: C:\\NSP\\CAE\\amserver.exe - counts'
        $out | Should -Match 'PID 22: D:\\Other\\amserver.exe - IGNORED'
        $out | Should -Match 'Script version of this file: 1\.0\.0'
        $out | Should -Match 'Intervention lock \(VersionNotSupported\)'
        $out | Should -Match '-Acknowledge'
    }

    It 'uninstall: hint that mail.config.txt with plain-text password is kept; no run active' {
        Mock Test-IsAdmin { $true }
        Mock Get-ScheduledTask { $null }
        Set-TestMail -Base $script:B
        Uninstall-Watchdog -BasePath $script:B | Should -Be 'Free'
        ($script:Output -join "`n") | Should -Match 'plain text'
        ($script:Output -join "`n") | Should -Match 'No watchdog run active any more'
        Test-Path -LiteralPath (Join-Path $script:B 'mail.config.txt') | Should -BeTrue
    }

    It 'uninstall waits up to 10 minutes for a running run and reports it' {
        Mock Test-IsAdmin { $true }
        Mock Get-ScheduledTask { [pscustomobject]@{ TaskName = 'NSP CAE Watchdog' } }
        Mock Unregister-ScheduledTask { }
        Mock Start-Sleep { }
        $h = [IO.File]::Open((Join-Path $script:B 'running.lock'), 'OpenOrCreate', 'ReadWrite', 'None')
        try { $r = Uninstall-Watchdog -BasePath $script:B } finally { $h.Dispose() }
        $r | Should -Be 'Busy'
        Should -Invoke Unregister-ScheduledTask -Times 1 -Exactly
        Should -Invoke Start-Sleep -Times 60 -Exactly -ParameterFilter { $Seconds -eq 10 }
        ($script:Output -join "`n") | Should -Match 'WARNING: After 10 minutes a watchdog run is still active'
    }

    It 'run ends while waiting -> Free' {
        Mock Test-IsAdmin { $true }
        Mock Get-ScheduledTask { $null }
        $script:Holder = [IO.File]::Open((Join-Path $script:B 'running.lock'), 'OpenOrCreate', 'ReadWrite', 'None')
        Mock Start-Sleep { if ($script:Holder) { $script:Holder.Dispose(); $script:Holder = $null } }
        try { Uninstall-Watchdog -BasePath $script:B | Should -Be 'Free' } finally { if ($script:Holder) { $script:Holder.Dispose() } }
        Should -Invoke Start-Sleep -Times 1 -Exactly
    }
}

Describe 'Send-WSmtpMail (nothing sent)' {
    It 'enforces TLS 1.2 and reports errors as exceptions (port 1 on localhost, nothing sent)' {
        $k = [pscustomobject]@{ SmtpServer = '127.0.0.1'; Port = 1; StartTls = $true; From = 'a@example.invalid'; To = 'b@example.invalid'; User = 'u'; Password = 'p' }
        $old = [Net.ServicePointManager]::SecurityProtocol
        try {
            { Send-WSmtpMail -Config $k -Subject 't' -Body 't' } | Should -Throw
            [Net.ServicePointManager]::SecurityProtocol | Should -Be ([Net.SecurityProtocolType]::Tls12)
        } finally { [Net.ServicePointManager]::SecurityProtocol = $old }
    }
}
