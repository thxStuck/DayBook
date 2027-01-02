<p align="center">
  <img src="DayBookEvtxMacOS/Assets.xcassets/AppIcon.appiconset/icon_128x128@2x.png" width="128" alt="DayBookEvtxMacOS">
</p>

# DayBookEvtxMacOS

**English** · [Русский](README.ru.md) · [Documentation](docs/en/index.md)

A native macOS app for viewing and analysing Windows event logs (`.evtx`), SIEM-style. Pick a folder
with logs (for example `C/Windows/System32/winevt/logs` from a triage collection) — every file is
parsed into a case, and you get fast search, click-to-filter, a timeline, a registry of hosts and
users, logon sessions, process trees and Sigma detections. Linux systems are covered too: an extracted
[UAC](https://github.com/tclahr/uac) collection becomes the same kind of case.

## Search and Windows artifacts in 0.4

Use **⌘F** and Enter for a literal search across indexed case values. It clears earlier filters and time bounds. Import an extracted Windows folder with artifacts enabled. Open the Windows artifacts section for per-file parser results and RegRipper reports. Use `./daybook tools install` to install pinned external tools privately. Requires Python 3.10+, Perl and .NET 10. SQLECmd uses an x64 runtime with Rosetta on Apple Silicon. SRUM and UAL use Dissect on macOS. [Formats and limitations in Russian](Agents/Windows.ru.md).

ETL import preserves event headers, raw payloads and unverified printable strings. Run `./daybook tools install` again to add ETL to an existing parser installation. For an installed app, replace `./daybook` with `/Applications/DayBookEvtxMacOS.app/Contents/MacOS/daybook`. The ≈ marker identifies file modification times used when an event timestamp is unavailable.

## AI Agents in 0.4

Open a case, press ⌥⌘A and turn on local access. From this project run `./daybook status`,
`./daybook event selected` or `./daybook query --scope current`. The bundled helper supports
`daybook mcp` over stdio and offline queries with `--case PATH`.
[Agent instructions](Agents/daybook/SKILL.md) · [CLI and MCP guide in Russian](Agents/CLI.ru.md).

## Features

- **Own EVTX parser** (Swift, no external libraries): every physical chunk, not only those listed in a
  stale header; CRC checks; recovery of deleted records from slack space with a `carved` flag; copies
  of one record (live log, VSS, slack) merged into one event that lists every location.
- **Linux (UAC collections)**: syslog, journald (with an own zstd decoder), auditd, wtmp / btmp /
  lastlog, web server logs, dpkg / apt, MySQL, shell histories and the file system timeline from the
  bodyfile; sessions from wtmp, process trees from auditd, a System screen with the collected command
  output and autostart files. Times without a year or zone are reconstructed and flagged.
- **DQL query language** in the style of PDQL/KQL:
  `EventID = 4624 and LogonType in (3, 10) | group by IpAddress`. Queries run as set operations and
  never become SQL.
- **Click-to-filter** on any value in the table, the details or the sidebar.
- **Display time zone** — UTC±HH:MM or IANA, for reports; time is stored in UTC.
- **Timeline** of the selected logs, a time histogram, bookmarks and notes.
- **Logs** — one log at a time, like Windows Event Viewer.
- **Registry of hosts, users and IPs** with links, **logon and RDP sessions**, **process trees**
  (Sysmon by ProcessGuid, Security 4688 by PID — the heuristic is marked).
- **Sigma detections**: 2,933 bundled SigmaHQ and Hayabusa rules for Windows and Linux, 49 built-in rules
  for AD CS abuse (ESC1–ESC16) plus your own rules folder; **Update Sigma Rules** checks GitHub for a newer SigmaHQ release and Hayabusa commit, downloads
  them (SHA-256 checked) and installs the new set. Every rule becomes DQL you can see and run by hand;
  unsupported rules are listed with the reason.
- **Export** to CSV, CSV for Excel (formula-safe), JSON Lines and XLSX — time in the chosen zone and
  UTC, source file, RecordID and the file's SHA-256.
- **Transparency**: heuristics, skips, limits and recovered data are always marked.
- Russian and English user interface.

Source files are opened read-only and never modified.

## Requirements

- macOS 14 or later; built and tested on Apple Silicon (an Intel build has not been tested).
- To build: Xcode with Swift 6 (tested with Xcode 27 on macOS 26).

## Download

The ready build for Apple Silicon is in Releases.
Unzip it and move `DayBookEvtxMacOS.app` to Applications.

The app is signed locally (ad hoc) and is not notarized by Apple, which needs a paid Developer ID.
macOS therefore refuses to open it the first time: close the warning, then System Settings →
Privacy & Security → Open Anyway (an administrator password is required). Or in Terminal:

```bash
xattr -dr com.apple.quarantine /Applications/DayBookEvtxMacOS.app
```

The interface follows the system language; change it in the app with DayBookEvtxMacOS → Interface
Language. Help → DayBookEvtxMacOS Help opens the full documentation offline.

## Build and run

```bash
scripts/build.sh
open build/0.4/DayBookEvtxMacOS.app
```

Or open `DayBookEvtxMacOS.xcodeproj` in Xcode and press ⌘R. If `xcode-select` points to the Command
Line Tools, the script uses `DEVELOPER_DIR=/Applications/Xcode.app/Contents/Developer` by itself.

## Documentation

Full documentation in English and Russian is at
[Documentation](docs/en/index.md): cases and
import, working with events, the complete DQL reference, entities, sessions and processes, Sigma
detections, export, how the app works, FAQ. The page sources are in [`docs/`](docs/).

## Command-line tool

`Packages/DaybookKit/.build/release/evtxdump` (built by the same script):

```bash
evtxdump ingest case.daybook /path/to/winevt/logs     # import into a case
evtxdump ingest linux.daybook /path/to/uac-collection  # an extracted UAC collection (Linux)
evtxdump dql case.daybook 'EventID = 4625 | group by IpAddress'
evtxdump sigma case.daybook --pack DayBookEvtxMacOS/Resources/Rules/rules.json
evtxdump export case.daybook out.xlsx 'EventID = 4688'
evtxdump stats /path/to/logs                           # state of files and chunks
```

## Structure

```
DayBookEvtxMacOS/            the app (SwiftUI + AppKit), RU/EN localization
Packages/DaybookKit/
  Sources/EvtxCore/          EVTX and BinXML parser
  Sources/DaybookStore/      case store (SQLite), DQL, entities, sessions, processes, export
  Sources/DaybookSigma/      Sigma rule parsing and compilation, engine check
  Sources/evtxdump/          CLI
scripts/                     build, rule packing, icon, string sync, help book (make_help.py)
docs/                        documentation site (GitHub Pages), RU and EN
```

## License

DayBook's original code, documentation, assets and rules are available under the
[MIT + NO CLAUDE License (MITNC-1.0)](LICENSE). This is a source-available license.
It permits use, modification, redistribution and commercial use subject to its conditions.
Keep the notices and pass on the exclusions in Section 2 when redistributing the work.

Section 2 excludes Anthropic, its affiliates and other parties defined there. Section 2(c)
allows independent users to choose their own tools for their own non-Anthropic purposes.
That choice grants Anthropic no rights to retain the work or train on it.

[Third-party components](THIRD-PARTY-NOTICES.txt) retain their own licenses.
- [SigmaHQ](https://github.com/SigmaHQ/sigma) and
  [Hayabusa](https://github.com/Yamato-Security/hayabusa-rules) rules —
  [Detection Rule License 1.1](DayBookEvtxMacOS/Resources/Rules/DRL-1.1.md);
  the author of every rule is stated in the rule and shown in the app next to every match;
- [Yams](https://github.com/jpsim/Yams), [LibYAML](https://github.com/yaml/libyaml) — MIT.
