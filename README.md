<a id="deutsch"></a>

**Sprache / Language:** [Deutsch](#deutsch) | [English](#english)

# NSP CAE Watchdog

Ein kleiner PowerShell-Watchdog für **NoSpamProxy 15.6.x**. Er erkennt die Absturzschleife der
*Core Antispam Engine* (CAE, `amserver.exe`, auf Basis von Bitdefender) und setzt den Engine-Ordner kontrolliert und
umkehrbar zurück. Er überbrückt die Zeit, bis Du auf NoSpamProxy 15.7 oder neuer aktualisieren kannst.

Version **1.0.0**, eine Datei: `NspCaeWatchdog.ps1` (Windows PowerShell 5.1).

> **Haftungsausschluss, bitte lesen**
>
> - Dies ist ein **inoffizielles Community-Werkzeug**. Es wird **nicht** vom Hersteller von NoSpamProxy
>   (Net at Work GmbH) erstellt, empfohlen, geprüft oder unterstützt. "NoSpamProxy" ist eine Marke ihres Inhabers und
>   wird hier nur genannt, um zu beschreiben, womit das Skript arbeitet.
> - **Nutzung auf eigene Gefahr.** Das Skript stoppt und startet Dienste und verschiebt Dateien auf Deinem
>   Mail-Gateway. Es gibt keinerlei Gewährleistung (siehe [LICENSE](LICENSE)).
> - Es ist **nur eine Übergangslösung bis zum Update auf 15.7 oder neuer**. Die Ursache behebt es nicht.
>   Entferne es vor dem Update (siehe [Deinstallation vor dem Update auf 15.7+](#deinstallation-vor-dem-update-auf-157)).
> - Teste es zuerst im reinen Beobachtungsmodus.

## Das Problem

Seit Mitte August 2026 melden mehrere NoSpamProxy-Installationen, dass die Core Antispam Engine immer wieder abstürzt
(siehe Thread im NoSpamProxy-Community-Forum
["CAE Probleme"](https://forum.nospamproxy.com/threads/cae-probleme.1838/)). Typische Symptome:

- Der Prozess `amserver.exe` bekommt fast jede Sekunde eine neue Prozess-ID (er stürzt ab und wird immer wieder
  neu gestartet).
- Nichts lauscht auf `127.0.0.1:8093`. Das NoSpamProxy-Ereignisprotokoll zeigt etwa einmal pro Sekunde:
  `The email could not be checked using 'Integrated'.` mit `HttpRequestException` / `WebException` und
  `SocketException ... 127.0.0.1:8093` (Verbindung abgelehnt).
- Mails werden vorübergehend abgewiesen (zum Beispiel mit `4.7.1`), besonders Mails mit Anhängen, oder je nach
  Regelkonfiguration alle eingehenden und ausgehenden Mails.
- Large Files antworten unter Umständen mit "Internal Server Error".
- Ein Neustart des Dienstes oder sogar des Servers hilft oft nicht.

Die manuelle Lösung aus dem Forum-Thread: Dienst "NoSpamProxy - Core Antispam Engine" stoppen,
`C:\ProgramData\Net at Work Mail Gateway\Core Antispam Engine` **außer `bdamserver.conf`** leeren, Dienst wieder
starten. Der Hersteller empfiehlt zusammen mit dieser Bereinigung das Update auf mindestens 15.7.0.4925.

Das Problem kann zurückkehren (zum Beispiel nach Engine- oder Signatur-Updates). Dieser Watchdog automatisiert die
manuelle Lösung für 15.6.x-Server, die nicht sofort aktualisiert werden können, mit vielen Sicherheitsprüfungen und
**ohne etwas zu löschen**.

## Funktionsweise

Das Skript installiert sich selbst als geplante Aufgabe **"NSP CAE Watchdog"**, die alle 5 Minuten unter SYSTEM
läuft. Jeder Lauf:

1. Misst etwa 60 Sekunden lang (6 Messpunkte im Abstand von 10 s) die PIDs von `amserver.exe` (nur Prozesse unterhalb
   des Ordners der Dienst-Programmdatei oder des NoSpamProxy-Installationsordners) und ob Port `8093` lauscht
   (ohne WMI).
2. Ordnet das Ergebnis ein:
   - **Healthy** (gesund): eine PID und Port 8093 lauscht (eine zusätzliche kurzlebige PID neben einer stabilen ist
     in Ordnung).
   - **Loop** (Schleife): Port 8093 lauscht nie, der Dienst läuft und die PIDs wechseln (innerhalb des Messfensters
     oder seit dem vorigen Lauf, wenn dieser höchstens 12 Minuten zurückliegt).
   - **Starting** (startet): eine junge PID (unter 10 Minuten), Port noch nicht offen: Signaturen werden noch
     geladen, keine Aktion.
   - **Hung** (hängt): eine alte PID, Port nie offen, kein PID-Wechsel: kein Reset, Ereignis 3001 (manuell prüfen).
   - **Unclear** (unklar): alles andere, auch jeder Fehler bei der Portabfrage: keine Aktion.
3. Er setzt nur zurück, wenn die Schleife in **zwei aufeinanderfolgenden Läufen** erkannt wurde (höchstens 12 Minuten
   Abstand) und alle Sicherheitsprüfungen bestanden sind (siehe unten).
4. **Reset** = CAE-Dienst stoppen, nur den eigenen `amserver.exe` beenden, alles im CAE-Ordner außer
   `bdamserver.conf` nach `<Arbeitsordner>\Backup-yyyyMMdd-HHmm` **verschieben**, Dienst und die zuvor laufenden
   abhängigen Dienste starten und bis zu 5 Minuten beobachten, bis eine stabile PID auf 8093 lauscht und alle
   abhängigen Dienste wieder laufen.
5. Scheitert das Verschieben auf halbem Weg, wird alles bereits Verschobene zurückverschoben (Rollback) und Ereignis
   3001 ausgelöst.

Sicherungen: Die älteste Sicherung (Zustand vor dem ersten Eingriff) bleibt immer erhalten. Andere werden nur
gelöscht, wenn sie älter als 7 Tage sind **und** nicht zu den 3 neuesten gehören. Ordner mit Junctions oder Symlinks
darin werden nie gelöscht.

Fail closed: Bei jeder Unsicherheit wird nichts verändert und ein Fehler protokolliert.

## Wann er NICHT eingreift

- Die NoSpamProxy-Version ist nicht **15.6.x**, lässt sich nicht verlässlich bestimmen oder ist widersprüchlich
  (z. B. während eines Updates). Geprüft über die Registry, ersatzweise über die Dateiversion der NSP-Dienste.
- `msiexec` oder ein NoSpamProxy-Setup läuft (geprüft vor der Messung **und noch einmal unmittelbar vor dem Reset**).
- Der CAE-Dienst ist deaktiviert oder bleibt bei zwei Prüfungen im Abstand von 45 Sekunden gestoppt (absichtlich
  gestoppt).
- In den ersten 5 Minuten nach dem Systemstart.
- Genau ein Engine-Prozess, jünger als 10 Minuten, mit unveränderter PID (startet noch).
- Die Portabfrage schlägt fehl ("Unclear").
- Der letzte Reset liegt weniger als 60 Minuten zurück (Sperrzeit).
- Es gab bereits **2 Resets innerhalb von 24 Stunden**: Dann wird nur Ereignis 3001 ausgelöst, bis Du `-Acknowledge`
  ausführst.
- Auf dem Laufwerk des Arbeitsordners sind weniger als 5 GB frei.
- Die Datei `bdamserver.conf` oder der CAE-Ordner fehlt, der Dienst ist nicht eindeutig oder der Ordner von
  `amserver.exe` lässt sich nicht bestimmen.
- Ein anderer Watchdog-Lauf ist noch aktiv (Sperrdatei).

## Voraussetzungen

- Windows Server mit NoSpamProxy 15.6.x (Gateway-Rolle oder Web Portal mit der Core Antispam Engine).
- Windows PowerShell 5.1, für Installation, Status, Mail-Einrichtung und Deinstallation als Administrator ausführen.

## Installation

1. Lade `NspCaeWatchdog.ps1` auf den Server, z. B. nach `C:\Setup\`, und hebe die Blockierung auf:
   ```powershell
   Unblock-File C:\Setup\NspCaeWatchdog.ps1
   ```
2. Öffne PowerShell **als Administrator**. Wir empfehlen, zuerst 24 bis 48 Stunden zu beobachten:
   ```powershell
   powershell.exe -NoProfile -ExecutionPolicy Bypass -File C:\Setup\NspCaeWatchdog.ps1 -ObserveOnly
   ```
   Im Beobachtungsmodus läuft die Aufgabe als Trockenlauf und ändert nie etwas. Ereignis 2003 ("would reset now")
   zeigt Dir, wann er eingegriffen hätte. Suche in `watchdog.log` nach "Restart loop detected" und "Would reset".
3. Prüfe die Zeile `Intervention allowed: NoSpamProxy 15.6...`. Steht dort `WARNING`, greift der Watchdog auf diesem
   Server nicht ein (z. B. andere Version).
4. Beantworte die Mail-Fragen (optional, siehe [E-Mail-Benachrichtigung](#e-mail-benachrichtigung)) oder antworte mit
   `N`, um Mail zu überspringen.
5. Wenn Du mit dem Beobachteten zufrieden bist, führe das Skript noch einmal **ohne** Schalter aus, um in den
   aktiven Modus zu wechseln:
   ```powershell
   powershell.exe -NoProfile -ExecutionPolicy Bypass -File C:\Setup\NspCaeWatchdog.ps1
   ```
6. Prüfe nach etwa 15 Minuten mit `-Status`.

Das Skript kopiert sich selbst nach `C:\ProgramData\NspCaeWatchdog\` (änderbar mit `-BasePath <Ordner>`), beschränkt
diesen Ordner auf SYSTEM und Administratoren (Vererbung aus), registriert die Ereignisquelle `NspCaeWatchdog` und die
Aufgabe. Ein erneuter Aufruf ohne Schalter aktualisiert Skript und Aufgabe und lässt die Mail-Konfiguration
unberührt. Eine von Dir deaktivierte Aufgabe bleibt deaktiviert; aktiviere sie mit
`Enable-ScheduledTask -TaskName 'NSP CAE Watchdog'`. Bricht das Skript mit
"Service 'Core Antispam Engine' not found uniquely" ab, gibt es auf diesem Server keine Core Antispam Engine und es
wurde nichts installiert.

## Status

```powershell
powershell.exe -NoProfile -ExecutionPolicy Bypass -File C:\ProgramData\NspCaeWatchdog\NspCaeWatchdog.ps1 -Status
```

Zeigt die Aufgabe (Zustand, Modus, letztes Ergebnis), NSP-Version und Eingriffssperre, welche `amserver.exe`-Prozesse
zählen, die Zustandsdateien, die Mail-Konfiguration (ohne Kennwort), Sicherungen, die letzten 10 Logzeilen und die
letzten Ereignisse.

## Schalter

| Schalter | Wirkung |
|---|---|
| keiner | installieren oder aktualisieren (als Administrator) |
| `-ObserveOnly` | installieren, die Aufgabe läuft nur als Trockenlauf |
| `-Status` | Aufgabe, Versionssperre, Zustand, Mail-Konfiguration, Sicherungen, Log und Ereignisse anzeigen |
| `-Acknowledge` | automatische Resets nach Erreichen des Limits (2 in 24 Stunden) wieder freigeben, erst nach Prüfung |
| `-MailTest` | Test-Mail senden (als Administrator) |
| `-MailReset` | Mail-Einstellungen erneut abfragen, z. B. nach einem Kennwortwechsel (als Administrator, interaktiv) |
| `-DryRun` | eine Prüfung, ohne etwas zu ändern |
| `-Uninstall` | Aufgabe entfernen und warten, bis ein laufender Lauf beendet ist |
| `-Run` | ein Watchdog-Lauf (wird von der Aufgabe benutzt) |
| `-BasePath <Ordner>` | Arbeitsordner (Standard `C:\ProgramData\NspCaeWatchdog`) |
| `-CaePath <Ordner>` | CAE-Datenordner (Standard `C:\ProgramData\Net at Work Mail Gateway\Core Antispam Engine`) |
| `-Samples <3-20>` | Anzahl der Messpunkte je Messung (Standard 6) |
| `-SampleInterval <1-60>` | Sekunden zwischen zwei Messpunkten (Standard 10) |

Log: `<Arbeitsordner>\watchdog.log` (bei 5 MB nach `watchdog.log.1` rotiert).
Exit-Codes eines Laufs: 0 in Ordnung oder nichts zu tun, 1 Schleife erkannt (noch kein Reset) oder Trockenlauf würde
zurücksetzen, 2 Reset erfolgreich, 3 Fehler, hängt, Reset fehlgeschlagen oder abgebrochen, Freigabe nötig.

## E-Mail-Benachrichtigung

Die Mail-Benachrichtigung ist **optional**. Bei einer interaktiven Installation wirst Du gefragt, ob Du sie einrichten
möchtest, danach nach: SMTP-Server, Port (Vorschlag 587), STARTTLS (Vorschlag ja), Benutzer (leer = anonymes Relay),
Kennwort, Absender und Empfänger (eine oder mehrere Adressen, getrennt durch `,` oder `;`). Anschließend kannst Du
eine Test-Mail senden.

- Mails gibt es für die Ereignisse **2002, 2003 und 3001**, nicht für 1000 und 2001.
- Höchstens eine Mail je Ereignis-ID in 60 Minuten (auch wenn das Senden fehlschlägt).
- Betreff: `[NSP CAE Watchdog] <SERVER>: <Kurztext>`. Der Text enthält den Ereignistext, die Uhrzeit und die letzten
  20 Logzeilen.
- Die Einstellungen liegen in `<Arbeitsordner>\mail.config.txt` (Schlüssel=Wert). **Die Datei enthält das
  SMTP-Kennwort im Klartext.** Sie ist nur für SYSTEM und Administratoren lesbar. Lade sie nie hoch und gib sie nie
  weiter.
- System.Net.Mail mit TLS 1.2, wenn STARTTLS aktiv ist, Zeitlimit 30 s. Port 465 (implizites SSL) wird von
  System.Net.Mail nicht unterstützt, nutze 587 mit STARTTLS.
- Fehlt die Datei oder ist sie unbrauchbar, läuft der Watchdog ohne Mail weiter (eine Logzeile). Schlägt das Senden
  fehl: Logzeile und Ereignis 3002. Das Kennwort wird nie ins Log geschrieben.
- Ändere die Einstellungen später mit `-MailReset` und teste sie mit `-MailTest`.

## Ereignis-IDs

Anwendungsprotokoll, Quelle `NspCaeWatchdog`:

| ID | Typ | Bedeutung | Was zu tun ist |
|---|---|---|---|
| 1000 | Information | Engine gesund (höchstens einmal pro Stunde), wird auch bei der Installation geschrieben | nichts |
| 2001 | Warnung | Absturzschleife erkannt | nichts, der Reset folgt bei der zweiten Erkennung |
| 2002 | Warnung | CAE-Ordner zurückgesetzt, mit Ergebnis (Mail) | Ergebnis im Text lesen |
| 2003 | Warnung | Trockenlauf: würde jetzt zurücksetzen (Mail) | in der Beobachtungsphase prüfen, ob das richtig ist |
| 3001 | Fehler | Reset abgebrochen oder fehlgeschlagen, hängende Engine, Limit erreicht, Sperrdatei blockiert, anderer Fehler (Mail) | manuell prüfen, Text lesen |
| 3002 | Warnung | Mail-Versand fehlgeschlagen (Grund im Text) | `-MailTest`, bei Bedarf `-MailReset` |

## Limit erreicht: -Acknowledge

Nach 2 automatischen Resets innerhalb von 24 Stunden setzt der Watchdog nicht mehr zurück und löst bei jeder weiteren
Schleife 3001 aus (höchstens eine Mail pro Stunde).

1. Suche die Ursache (Dienst, Log, Hersteller-Support). Ein dritter Reset hilft selten.
2. Wenn automatische Resets wieder laufen dürfen:
   ```powershell
   powershell.exe -NoProfile -ExecutionPolicy Bypass -File C:\ProgramData\NspCaeWatchdog\NspCaeWatchdog.ps1 -Acknowledge
   ```
   Die Sperrzeit von 60 Minuten nach dem letzten Reset gilt weiterhin.

## Wartung an NoSpamProxy

- Den CAE-Dienst absichtlich zu stoppen ist unbedenklich; der Watchdog greift dann nicht ein.
- Bei Wartungsarbeiten mit laufendem Dienst, die länger als 10 Minuten dauern: Deaktiviere zuerst die Aufgabe,
  sonst könnte der Watchdog sie als Schleife werten. Ein erneuter Aufruf des Skripts aktiviert sie nicht wieder.

## Deinstallation vor dem Update auf 15.7+

Entferne den Watchdog **vor** dem Update von NoSpamProxy. Die Versionssperre (er greift nur bei 15.6.x ein) ist eine
zusätzliche Absicherung, kein Ersatz für diesen Schritt.

1. Als Administrator:
   ```powershell
   powershell.exe -NoProfile -ExecutionPolicy Bypass -File C:\ProgramData\NspCaeWatchdog\NspCaeWatchdog.ps1 -Uninstall
   ```
   Ist ein Watchdog-Lauf aktiv (womöglich mitten in einem Reset), wartet das Skript bis zu 10 Minuten. Starte das
   Update erst, wenn "No watchdog run active any more" angezeigt wird.
2. Prüfe, dass die Aufgabe weg ist: `Get-ScheduledTask 'NSP CAE Watchdog'` muss einen Fehler melden.
3. Installiere den Watchdog nach dem Update **nicht** wieder. Er ist nur eine Brücke bis 15.7.
4. Lösche `C:\ProgramData\NspCaeWatchdog\mail.config.txt` von Hand (Kennwort im Klartext).

`-Uninstall` entfernt nur die Aufgabe. Ordner, Log, Sicherungen, `mail.config.txt` und die Ereignisquelle bleiben
bestehen. Lösche den Ordner von Hand, wenn Du die Sicherungen nicht mehr brauchst.

## Rückweg

Ein Reset löscht nie etwas. So machst Du einen Reset rückgängig: CAE-Dienst stoppen, den Inhalt des Sicherungsordners
(`<Arbeitsordner>\Backup-yyyyMMdd-HHmm`) zurück nach `C:\ProgramData\Net at Work Mail Gateway\Core Antispam Engine`
verschieben, Dienst starten. Der Zustand vor dem allerersten Eingriff liegt in der ältesten Sicherung.

## Einschränkungen

- Nur für NoSpamProxy **15.6.x**; auf anderen Versionen tut er absichtlich nichts.
- Er behandelt das Symptom (Absturzschleife), nicht die Ursache. Kehrt die Schleife nach jedem Reset schnell zurück,
  stoppt ihn das Limit von 2 Resets in 24 Stunden. Wende Dich dann an den Hersteller-Support und plane das Update.
- Eine "hängende" Engine (ein Prozess, Port nie offen, keine Neustarts) wird gemeldet, nicht zurückgesetzt.
- Die Erkennung stützt sich auf Port 8093 und den Prozessnamen `amserver.exe`, wie NoSpamProxy 15.6 sie nutzt. Ändert
  der Hersteller eines von beiden, lautet das Ergebnis "Unclear" und es passiert nichts.
- Zwischen Beginn einer Schleife und dem Reset vergehen bis zu etwa 10 Minuten (zwei Läufe im 5-Minuten-Takt).
- Mail über System.Net.Mail: kein implizites SSL (Port 465), kein OAuth.
- Getestet mit Windows PowerShell 5.1 (Pester-Tests mit Mocks). Nicht an jedem NoSpamProxy-Aufbau getestet.

## Tests

Pester-5-Tests (nutzen nur TestDrive; Ereignisprotokoll, SMTP, Aufgabenplanung, Dienste und Prozesse sind gemockt):

```powershell
powershell.exe -NoProfile -Command "Invoke-Pester -Path .\tests -Output Detailed"
```

## Lizenz

MIT, siehe [LICENSE](LICENSE). Copyright (c) 2026 Lars Bahlmann.

---

<a id="english"></a>

**Sprache / Language:** [Deutsch](#deutsch) | [English](#english)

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
| `-Samples <3-20>` | samples per measurement (default 6) |
| `-SampleInterval <1-60>` | seconds between two samples (default 10) |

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
