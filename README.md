# NSP CAE Watchdog

A small PowerShell watchdog for **NoSpamProxy 15.6.x** that detects the restart loop of the
*Core Antispam Engine* (CAE, `amserver.exe`, Bitdefender based) and resets the engine folder in a controlled,
reversible way. It bridges the time until you can upgrade to NoSpamProxy 15.7 or later.

Version **1.0.0** - one file: `NspCaeWatchdog.ps1` (Windows PowerShell 5.1).

> **Disclaimer - please read**
>
> - This is an **unofficial community tool**. It is **not** made, endorsed, reviewed or supported by the
>   NoSpamProxy vendor (Net at Work GmbH). "NoSpamProxy" is a trademark of its owner and is only used to
>   describe what the script works with.
> - **Use at your own risk.** The script stops and starts services and moves files on your mail gateway.
>   There is no warranty of any kind (see [LICENSE](LICENSE)).
> - It is **only a workaround until the upgrade to 15.7 or later**. It does not fix the root cause.
>   Remove it before you upgrade (see [Uninstall before upgrading](#uninstall-before-upgrading-to-157)).
> - Test it in observe-only mode first.

## The problem

Since mid-August 2026 several NoSpamProxy installations have reported that the Core Antispam Engine keeps crashing
(see the NoSpamProxy community forum thread
["CAE Probleme"](https://forum.nospamproxy.com/threads/cae-probleme.1838/)). Typical symptoms:

- The process `amserver.exe` gets a new process ID almost every second (it crashes and is restarted over and over).
- Nothing listens on `127.0.0.1:8093`. The NoSpamProxy event log shows, about once per second:
  `The email could not be checked using 'Integrated'.` with `HttpRequestException` / `WebException` and
  `SocketException ... 127.0.0.1:8093` (connection refused).
- Mails are temporarily rejected (for example with `4.7.1`), especially mails with attachments, or - depending on
  the rule configuration - all inbound and outbound mail is rejected.
- Large Files may answer with "Internal Server Error".
- Restarting the service or even rebooting the server often does not help.

The manual fix described in the forum thread is: stop the service "NoSpamProxy - Core Antispam Engine", empty
`C:\ProgramData\Net at Work Mail Gateway\Core Antispam Engine` **except `bdamserver.conf`**, start the service
again. The vendor recommends upgrading to at least 15.7.0.4925 together with that cleanup.

The problem can come back (for example after engine/signature updates). This watchdog automates the manual fix for
15.6.x servers that cannot be upgraded right away - with many safety checks, and **without deleting anything**.

## How it works

The script installs itself as a scheduled task **"NSP CAE Watchdog"** that runs every 5 minutes as SYSTEM.
Each run:

1. Measures for about 60 seconds (6 samples, 10 s apart) the PIDs of `amserver.exe` (only processes below the
   service binary folder or the NoSpamProxy install folder) and whether port `8093` listens (no WMI needed).
2. Classifies the result:
   - **Healthy** - one PID and port 8093 listens (an additional short-lived PID next to a stable one is fine).
   - **Loop** - port 8093 never listens, the service is running, and the PIDs change (within the window, or since
     the previous run if that was at most 12 minutes ago).
   - **Starting** - one young PID (< 10 minutes), port not open yet: signatures still loading, no action.
   - **Hung** - one old PID, port never open, no PID change: no reset, event 3001 (check manually).
   - **Unclear** - anything else, including any error of the port query: no action.
3. Resets only if the loop was detected in **two consecutive runs** (at most 12 minutes apart), and all safety
   checks pass (see below).
4. **Reset** = stop the CAE service, kill only its own `amserver.exe`, **move** everything in the CAE folder except
   `bdamserver.conf` into `<working folder>\Backup-yyyyMMdd-HHmm`, start the service and the dependent services
   that were running before, and watch for up to 5 minutes until one stable PID listens on 8093 and all dependent
   services run again.
5. If moving fails halfway, everything already moved is moved back (rollback) and event 3001 is raised.

Backups: the oldest backup (state before the first intervention) is always kept. Others are only deleted when they
are older than 7 days **and** not among the 3 newest. Folders with junctions/symlinks inside are never deleted.

Fail closed: any uncertainty means nothing is changed and an error is logged.

## When it does NOT act

- The NoSpamProxy version is not **15.6.x**, or cannot be determined reliably, or is inconsistent (e.g. during an
  upgrade). Checked via the registry, fallback file version of the NSP services.
- `msiexec` or a NoSpamProxy setup is running (checked before the measurement **and again right before the reset**).
- The CAE service is disabled, or stays stopped in two checks 45 seconds apart (intentionally stopped).
- Within the first 5 minutes after system start.
- Exactly one engine process younger than 10 minutes with an unchanged PID (still starting up).
- The port query fails ("Unclear").
- The last reset was less than 60 minutes ago (cool-down).
- There were already **2 resets within 24 hours** - then only event 3001 is raised until you run `-Acknowledge`.
- Less than 5 GB free on the drive of the working folder.
- The `bdamserver.conf` file or the CAE folder is missing, the service is not unique, or the folder of
  `amserver.exe` cannot be determined.
- Another watchdog run is still active (lock file).

## Requirements

- Windows Server with NoSpamProxy 15.6.x (gateway role or web portal with the Core Antispam Engine).
- Windows PowerShell 5.1, run as administrator for install, status, mail setup and uninstall.

## Install

1. Download `NspCaeWatchdog.ps1` to the server, e.g. to `C:\Setup\`, and unblock it:
   ```powershell
   Unblock-File C:\Setup\NspCaeWatchdog.ps1
   ```
2. Open PowerShell **as administrator**. We recommend observing first for 24 to 48 hours:
   ```powershell
   powershell.exe -NoProfile -ExecutionPolicy Bypass -File C:\Setup\NspCaeWatchdog.ps1 -ObserveOnly
   ```
   In observe-only mode the task runs as a dry run and never changes anything. Event 2003 ("would reset now")
   tells you when it would have acted. Search `watchdog.log` for "Restart loop detected" and "Would reset".
3. Check the line `Intervention allowed: NoSpamProxy 15.6...`. If it says `WARNING`, the watchdog will not
   intervene on this server (e.g. other version).
4. Answer the mail questions (optional, see [Mail](#mail)) or answer `N` to skip mail.
5. When you are happy with what you saw, run it again **without** a switch to switch to active mode:
   ```powershell
   powershell.exe -NoProfile -ExecutionPolicy Bypass -File C:\Setup\NspCaeWatchdog.ps1
   ```
6. After about 15 minutes check `-Status`.

The script copies itself to `C:\ProgramData\NspCaeWatchdog\` (change with `-BasePath <folder>`), restricts that
folder to SYSTEM and Administrators (inheritance off), registers the event source `NspCaeWatchdog` and the task.
Running it again without a switch updates script and task and leaves the mail configuration alone. A task you
disabled stays disabled; enable it with `Enable-ScheduledTask -TaskName 'NSP CAE Watchdog'`. If it stops with
"Service 'Core Antispam Engine' not found uniquely", there is no Core Antispam Engine on this server and nothing
was installed.

## Status

```powershell
powershell.exe -NoProfile -ExecutionPolicy Bypass -File C:\ProgramData\NspCaeWatchdog\NspCaeWatchdog.ps1 -Status
```

Shows the task (state, mode, last result), NSP version and intervention lock, which `amserver.exe` processes count,
the state files, the mail configuration (without password), backups, the last 10 log lines and the last events.

## Switches

| Switch | What happens |
|---|---|
| none | install or update (as administrator) |
| `-ObserveOnly` | install, the task runs as a dry run only |
| `-Status` | show task, version lock, state, mail configuration, backups, log, events |
| `-Acknowledge` | re-enable automatic resets after the limit (2 in 24 hours) was reached - only after checking |
| `-MailTest` | send a test mail (as administrator) |
| `-MailReset` | ask for the mail settings again, e.g. after a password change (as administrator, interactive) |
| `-DryRun` | one check without changing anything |
| `-Uninstall` | remove the task and wait until a running run has finished |
| `-Run` | one watchdog run (used by the task) |
| `-BasePath <folder>` | working folder (default `C:\ProgramData\NspCaeWatchdog`) |
| `-CaePath <folder>` | CAE data folder (default `C:\ProgramData\Net at Work Mail Gateway\Core Antispam Engine`) |

Log: `<working folder>\watchdog.log` (rotated to `watchdog.log.1` at 5 MB).
Exit codes of a run: 0 ok/nothing to do, 1 loop detected (no reset yet) or dry run would reset, 2 reset succeeded,
3 error / hung / reset failed or aborted / acknowledge needed.

## Mail

Mail notification is **optional**. During an interactive install you are asked whether to set it up, then for:
SMTP server, port (suggested 587), STARTTLS (suggested yes), user (empty = anonymous relay), password, from and
to (one or more addresses separated by `,` or `;`). Afterwards you can send a test mail.

- Mails are sent for events **2002, 2003 and 3001** - not for 1000 and 2001.
- At most one mail per event ID per 60 minutes (also if sending fails).
- Subject: `[NSP CAE Watchdog] <SERVER>: <short text>`. The body contains the event text, time and the last
  20 log lines.
- The settings are stored in `<working folder>\mail.config.txt` (key=value). **The file contains the SMTP password
  in plain text.** It is readable for SYSTEM and Administrators only. Never upload or share it.
- System.Net.Mail with TLS 1.2 when STARTTLS is on, timeout 30 s. Port 465 (implicit SSL) is not supported by
  System.Net.Mail - use 587 with STARTTLS.
- If the file is missing or unusable, the watchdog keeps running without mail (one log line). If sending fails:
  log line and event 3002. The password is never written to the log.
- Change the settings later with `-MailReset`, test them with `-MailTest`.

## Event IDs

Application log, source `NspCaeWatchdog`:

| ID | Type | Meaning | What to do |
|---|---|---|---|
| 1000 | Information | engine healthy (at most once per hour), also written at install | nothing |
| 2001 | Warning | restart loop detected | nothing, the reset follows on the second detection |
| 2002 | Warning | CAE folder reset, with result (mail) | read the result in the text |
| 2003 | Warning | dry run: would reset now (mail) | during observation, check whether this is correct |
| 3001 | Error | reset aborted or failed, hung engine, limit reached, lock file blocked, other error (mail) | check manually, read the text |
| 3002 | Warning | sending mail failed (reason in the text) | `-MailTest`, if needed `-MailReset` |

## Limit reached: -Acknowledge

After 2 automatic resets within 24 hours the watchdog stops resetting and raises 3001 for every further loop
(at most one mail per hour).

1. Find the cause (service, log, vendor support). A third reset rarely helps.
2. When automatic resets may run again:
   ```powershell
   powershell.exe -NoProfile -ExecutionPolicy Bypass -File C:\ProgramData\NspCaeWatchdog\NspCaeWatchdog.ps1 -Acknowledge
   ```
   The 60-minute cool-down after the last reset still applies.

## Maintenance on NoSpamProxy

- Stopping the CAE service on purpose is safe; the watchdog does not intervene then.
- For maintenance with the service running that takes longer than 10 minutes: disable the task first, otherwise the
  watchdog might treat it as a loop. Running the script again does not re-enable it.

## Uninstall before upgrading to 15.7+

Remove the watchdog **before** upgrading NoSpamProxy. The version lock (it only acts on 15.6.x) is an additional
safeguard, not a replacement for this step.

1. As administrator:
   ```powershell
   powershell.exe -NoProfile -ExecutionPolicy Bypass -File C:\ProgramData\NspCaeWatchdog\NspCaeWatchdog.ps1 -Uninstall
   ```
   If a watchdog run is active (possibly in the middle of a reset), the script waits up to 10 minutes. Start the
   upgrade only after "No watchdog run active any more" is shown.
2. Check that the task is gone: `Get-ScheduledTask 'NSP CAE Watchdog'` must report an error.
3. Do **not** reinstall the watchdog after the upgrade. It is only a bridge until 15.7.
4. Delete `C:\ProgramData\NspCaeWatchdog\mail.config.txt` manually (plain-text password).

`-Uninstall` only removes the task. Folder, log, backups, `mail.config.txt` and the event source stay. Delete the
folder manually when you no longer need the backups.

## Rollback

Nothing is ever deleted by a reset. To undo a reset: stop the CAE service, move the content of the backup folder
(`<working folder>\Backup-yyyyMMdd-HHmm`) back to `C:\ProgramData\Net at Work Mail Gateway\Core Antispam Engine`,
start the service. The state before the very first intervention is in the oldest backup.

## Limitations

- Only for NoSpamProxy **15.6.x**; it deliberately does nothing on other versions.
- It treats the symptom (restart loop), not the cause. If the loop returns quickly after each reset, the limit of
  2 resets in 24 hours stops it - contact vendor support and plan the upgrade.
- A "hung" engine (one process, port never open, no restarts) is reported, not reset.
- Detection relies on port 8093 and the `amserver.exe` process name used by NoSpamProxy 15.6. If the vendor changes
  either, the result is "Unclear" and nothing happens.
- Up to about 10 minutes (two 5-minute runs) pass between the start of a loop and the reset.
- Mail via System.Net.Mail: no implicit SSL (port 465), no OAuth.
- Tested with Windows PowerShell 5.1 (Pester tests with mocks). Not tested on every NoSpamProxy setup.

## Tests

Pester 5 tests (only use TestDrive; event log, SMTP, task scheduler, services and processes are mocked):

```powershell
powershell.exe -NoProfile -Command "Invoke-Pester -Path .\tests -Output Detailed"
```

## License

MIT - see [LICENSE](LICENSE). Copyright (c) 2026 Lars Bahlmann.

---

## Deutsche Kurzfassung

**Inoffizielles Community-Werkzeug, nicht vom Hersteller von NoSpamProxy, ohne Gewähr und auf eigene Gefahr. Nur
eine Übergangslösung bis zum Update auf 15.7 oder neuer.**

- **Problem:** Die Core Antispam Engine (`amserver.exe`) von NoSpamProxy 15.6 stürzt in einer Schleife ab (neue
  Prozess-ID fast jede Sekunde), Port `127.0.0.1:8093` lauscht nicht, Mails werden temporär abgewiesen
  ("The email could not be checked using 'Integrated'"). Siehe Forum-Thread
  ["CAE Probleme"](https://forum.nospamproxy.com/threads/cae-probleme.1838/).
- **Was das Skript tut:** Geplante Aufgabe "NSP CAE Watchdog" alle 5 Minuten unter SYSTEM. Erkennt es die Schleife
  in zwei Läufen hintereinander, stoppt es den Dienst, **verschiebt** den Inhalt des CAE-Ordners (außer
  `bdamserver.conf`) in eine Sicherung, startet Dienst und abhängige Dienste neu und prüft den Erfolg. Es löscht
  nichts; scheitert das Verschieben, rollt es zurück.
- **Sicherungen:** nur bei 15.6.x, nie während eines Setups, nicht bei absichtlich gestopptem Dienst, höchstens
  2 Resets in 24 Stunden (danach nur Meldung bis `-Acknowledge`), 60 Minuten Sperre nach jedem Reset.
- **Installation:** Als Administrator `NspCaeWatchdog.ps1 -ObserveOnly` (erst 24 bis 48 Stunden beobachten),
  danach ohne Schalter. Arbeitsordner `C:\ProgramData\NspCaeWatchdog`.
- **Mail (optional):** Bei der Installation fragt das Skript SMTP-Server, Port (587), STARTTLS (ja), Benutzer,
  Kennwort, Absender und Empfänger ab; mit `N` ganz weglassen. Das Kennwort steht im Klartext in
  `mail.config.txt` (nur SYSTEM und Administratoren).
- **Status:** `-Status`. **Ereignisse:** Anwendungsprotokoll, Quelle `NspCaeWatchdog` (1000, 2001, 2002, 2003,
  3001, 3002).
- **Vor dem Update auf 15.7+:** `-Uninstall` ausführen, warten bis "No watchdog run active any more" erscheint,
  danach nicht wieder installieren und `mail.config.txt` von Hand löschen.
- **Rückweg:** Dienst stoppen, Inhalt der Sicherung `Backup-JJJJMMTT-HHMM` zurück in den CAE-Ordner verschieben,
  Dienst starten.
