---
title: Sigma detections
parent: English
nav_order: 8
---

# Sigma detections
{: .no_toc }

[Русская версия](../ru/detections.html)

1. TOC
{:toc}

## What it is

[Sigma](https://sigmahq.io) is an open format for detection rules. The app turns every rule into a
[DQL](dql.html) query, runs it against the case and stores the result. The translation is visible in
the rule card; you can copy it and run it by hand.

## Bundled rules

| Set | Rules | Version | Licence |
|---|---|---|---|
| [SigmaHQ](https://github.com/SigmaHQ/sigma) | 2,554 for Windows, 183 for Linux | release r2026-07-01 of 2026-07-09 | Detection Rule License 1.1 |
| [Hayabusa rules](https://github.com/Yamato-Security/hayabusa-rules) | 196 (Windows) | commit 97b3fd9 of 2026-10-28 | Detection Rule License 1.1 |
| DayBook | 49 (Windows): AD CS abuse, [ESC1–ESC16](#ad-cs-abuse-esc1esc16) | 2026-11-10, updated with the app | same as the app (LICENSE) |

- From SigmaHQ: `rules/windows/**` and `rules/linux/**` plus rules with `product: windows` or
  `product: linux` from `rules/` and `rules-emerging-threats/`. From Hayabusa: `hayabusa/**` (its
  copies of SigmaHQ rules in `sigma/` are not taken).
- Hayabusa's field aliases (`config/eventkey_alias.txt`) ship with the Hayabusa rules.
- DayBook's rules are built into the app and `evtxdump`: **Update Sigma Rules** does not replace them.
  They are plain Sigma rules: the YAML is shown in the rule card, the path is `daybook/windows/adcs/…`.
- A case gets the rules of its system: a Windows case the Windows and Hayabusa rules, a Linux case
  the Linux rules. The run's details show how many rules of the other system were skipped.
- The author of every rule is shown next to each match. The sets, versions and the full DRL 1.1 text
  are under Rules → Rule sets and licenses….

### Updating the rules

The **Update Sigma Rules** button on the Detections screen:

1. The app compares the installed set with the latest SigmaHQ release and the latest commit of the
   Hayabusa rules on GitHub and shows both versions.
2. When GitHub has something newer, it shows what will be downloaded (the `sigma_all_rules.zip`
   archive of the SigmaHQ release and the Hayabusa rules archive of that commit, with sizes) and
   downloads them on Download and Install.
3. The SHA-256 of the SigmaHQ archive is checked against the one GitHub publishes; a new rule set is
   built, checked (the rules must load and their number must be plausible) and only then installed
   in `~/Library/Application Support/<app>/Rules/rules.json`.
4. Run Detections Again runs the new rules.

The version of each set, the release or commit date and the SHA-256 of the downloaded archive are
recorded in the set and shown in the update sheet and in Rule sets and licenses. Use Bundled Rules
removes the downloaded set. A damaged downloaded set falls back to the bundled rules.

From the command line the same set is built with
`evtxdump pack-rules <sigma_all_rules.zip> <release tag> <hayabusa-rules.zip> <commit> <rules.json>`.

### Your own rules folder

- Rules → Choose custom rules folder…. Every `.yml` and `.yaml` file is read, including subfolders.
- The set is called "Custom: <folder name>". Changes in the folder are picked up on the next run.
- Turn it off with Stop using folder “…”.

## AD CS abuse (ESC1–ESC16)

DayBook's rules look for traces of Active Directory Certificate Services abuse in the logs — the
techniques ESC1–ESC16 (SpecterOps "Certified Pre-Owned", Certipy, Certify). Rule titles start with
"ADCS"; searching for "ADCS" on the Detections screen lists them all. The sidebar preset group
"AD CS (ESC1–ESC16)" opens the same events for manual review.

| Technique | What the rules look for | Events |
|---|---|---|
| ESC1 | SAN with a UPN or SID in the request attributes; a UPN in the CSR itself; a template that lets the enrollee supply the subject (SigmaHQ rule) | 4886–4889, 4898 |
| ESC2 | template with the Any Purpose EKU or without EKU | 4898, 4899 |
| ESC3 | template with the Certificate Request Agent policy; a request on behalf of another user (RequesterName attribute) | 4898, 4899, 4886–4889 |
| ESC4 | template changes: enrollee supplies the subject, manager approval removed, risky EKUs or the no-SID-extension flag added; changes of template objects and permissions in AD | 4899, 4900, 5136 |
| ESC5 | permissions on PKI objects, NTAuthCertificates, templates published on a CA, PKI objects created and deleted; CA backup | 5136, 5137, 5141, 4876 |
| ESC6 | EDITF_ATTRIBUTESUBJECTALTNAME2 — through the CA interface, in the registry, with certutil; requests with a SAN in the attributes | 4891, Sysmon 13, 4657, Sysmon 1 / 4688, 4886–4889 |
| ESC7 | CA permissions and certificate manager restrictions; templates published on the CA; SubCA requests; resubmitted requests | 4882, 4890, 4892, 4886–4889, 4869 |
| ESC8 | certificate request of a computer account authenticated with NTLM; PKINIT logon of a computer account and PetitPotam coercion (SigmaHQ rules) | 4886–4889, 4768, 5145 |
| ESC9 | template without the SID security extension; UPN without a suffix or in the form of a computer name | 4898, 4899, 4738, 5136 |
| ESC10 | StrongCertificateBindingEnforcement 0 or 1, CertificateMappingMethods with the UPN bit; UPN changes; KDC rejections | Sysmon 13, 4657, Sysmon 1 / 4688, 4738, 5136, System 40, 48, 49 |
| ESC11 | IF_ENFORCEENCRYPTICERTREQUEST removed — through the CA interface, in the registry, with certutil; RPC request without Packet Privacy | 4891, Sysmon 13, 4657, Sysmon 1 / 4688, 4886–4889 |
| ESC12 | access to the YubiHSM registry key (AuthKeysetPassword), command lines using the YubiHSM Key Storage Provider | 4656 / 4663, Sysmon 1 / 4688 |
| ESC13 | issuance policy linked to a group (msDS-OIDToGroupLink) | 5136 |
| ESC14 | explicit certificate mappings (altSecurityIdentities), weak ones by a separate rule | 5136 |
| ESC15 | ApplicationPolicies attribute in a request (CVE-2024-49019) | 4886–4889 |
| ESC16 | szOID_NTDS_CA_SECURITY_EXT in DisableExtensionList — through the CA interface, in the registry, with certutil | 4891, Sysmon 13, 4657, Sysmon 1 / 4688 |

Also: certificate logons (PKINIT) of the built-in Administrator (SID `…-500`) and of users, CA audit
filter changes (4885), rows deleted from the CA database (4896).

### What to enable

- **CA:** `certutil -setreg CA\AuditFilter 127`, restart the CertSvc service and enable the
  Certification Services audit subcategory. Without them there are no events 4868–4900 at all.
- **Templates (4898–4900):** `certutil -setreg policy\EditFlags +EDITF_AUDITCERTTEMPLATELOAD` and
  restart CertSvc. 4898 is written when the CA loads a template for a request, 4899 and 4900 when it
  loads a template that changed since. A template change therefore shows on the CA only at the next
  request for it; in AD it shows at once (5136).
- **New fields of 4886–4889** — `SubjectAlternativeName`, `CertificateTemplate`, `SerialNumber`,
  `AuthenticationService`, `AuthenticationLevel`, `DCOMorRPC` — are written by CAs with the 2025 audit
  update. Rules that need them cannot fire on logs of older CAs: the rule card lists these fields as
  absent.
- **Domain controllers:** Kerberos Authentication Service (4768), User Account Management (4738),
  Directory Service Changes (5136, 5137, 5141) and an auditing entry (SACL) on
  `CN=Public Key Services,CN=Services,CN=Configuration,…` and on user objects. The System log holds
  the KDC events 39–41, 48, 49.
- **Registry:** Sysmon (event 13) or registry auditing (4657, 4656 / 4663) with a SACL on the CertSvc,
  Kdc, Schannel and YubiHSM keys. **Command lines:** Sysmon 1 or 4688 with command line logging.

### What the logs cannot show

- A SAN sent only as a CSR extension is not written by CAs without the 2025 audit update. ESC1 is then
  visible through the template (4898) and the certificate logon (4768): compare the account that logged
  on with the account that requested the certificate (4887).
- A request on behalf of another user (ESC3) is found only when the CA writes the RequesterName
  attribute into the Attributes field. Whether it does so for an attribute sent inside a signed CMC /
  PKCS#7 request was not verified: a silent rule does not prove there were no such requests.
- NTLM relay to web enrollment (ESC8) shows in the IIS logs, which the app does not parse.
- A certificate signed with a stolen CA key outside the CA (ESC12, "golden certificate") never appears
  in the CA's logs: it shows only at logon (4768) — its serial number is not among the issued
  certificates (4887).
- The rules were checked on synthetic events built from Microsoft's documentation and the source code
  of Certipy and Certify, not on logs of real attacks, so all of them have the status `experimental`.

## Running

- Automatically after import when Run Sigma detections after import is on (the default).
- By hand with Run Detections / Run Again on the Detections screen.
- The run is in the background. All rules are compiled first, then the substrings and masks of all
  rules are evaluated in one pass per field (Aho–Corasick), then the rules themselves run.
- Results are stored in the case and replaced by the next run. Stop keeps the previous results.

## How a rule becomes a query

### logsource

| logsource | Events |
|---|---|
| `category: process_creation` | Sysmon 1 **and** Security 4688 |
| other Sysmon categories (`network_connection`, `file_event`, `registry_*`, `dns_query`, `image_load` and more) | the matching Sysmon events |
| `ps_module`, `ps_script`, `ps_classic_*` | PowerShell 4103, 4104, 400/600/800 |
| `service: security`, `system`, … | the log from a table of 42 services |
| only `product: windows` | all logs; the rule sets the channels and EventIDs itself |

For the Security 4688 variant fields are renamed: `Image` → `NewProcessName`,
`ParentImage` → `ParentProcessName`, `IntegrityLevel` → `MandatoryLabel` (integrity levels become
`S-1-16-…` SIDs).

### Linux (UAC collections)

| logsource | Events of a Linux case |
|---|---|
| `category: process_creation` | program launches from auditd (`Action = process_exec`) |
| `service: auditd` | events of `audit/audit.log` |
| `service: auth` | `auth.log`, `secure` and journald entries of the auth/authpriv facility |
| `service: syslog` | `syslog`, `messages` |
| `service: sshd`, `sudo`, `cron`, `clamav`, `vsftpd`, `guacamole` | entries of that program in any log |
| only `product: linux` | every event of the case |

Fields are renamed where the meaning is the same: for process launches `Image` → `exe`,
`CurrentDirectory` → `cwd`, `User` → `UidName`, `LogonId` → `ses`; for auditd `type` → `Type`,
`SYSCALL` → `SyscallName`; for sudo `USER` → `TargetUserName`. auditd records have no `ParentImage`
or `ParentCommandLine` — rules that use them show these fields as absent. The `file_event`,
`network_connection` and other Sysmon for Linux categories do not occur in a UAC collection — such
rules are marked not supported with that reason.

Rules with a `product` other than `windows` and `linux` are not supported.

### Fields

- `EventID`, `Channel`, `Provider_Name`, `Computer`, `Level`, `Keywords` and the like are system fields.
- Other names are matched exactly, case-sensitively.
- If a field does not exist in the case, a condition on it is false and `null` is true. Such fields are
  listed in the rule card under Fields absent from this case.
- Hayabusa aliases (`Event.EventData.X` and so on) apply only to Hayabusa rules.

### Modifiers

| Supported | Not supported |
|---|---|
| `contains`, `startswith`, `endswith`, `all`, `re` (flags `i`, `m`, `s`), `cidr`, `gt`, `gte`, `lt`, `lte`, `exists`, `cased`, `fieldref`, `base64`, `base64offset`, `windash`, `wide`/`utf16le` (with `base64`) | `utf16`, `utf16be`, `expand`, unknown modifiers |

- `*` and `?` in values are masks; `\` escapes `*`, `?` and `\`.
- Matching is case-insensitive; `|cased` makes it case-sensitive. `re` is case-sensitive unless the
  `i` flag is set.
- Keywords are substrings in any field.

### condition

- `and`, `or`, `not`, parentheses.
- `1 of …` and `all of …` — by name, by a `*` pattern or `them`.
- A list of conditions is combined with `or`.
- Not supported: `N of` with N ≠ 1, aggregations with `|` (`count()` and the like), correlation and
  multi-document rules. `timeframe` is ignored.

### When a rule did not run

No rule disappears silently. A mark next to the title in the table, with the reason in the tooltip
and the card:

| Mark | Meaning |
|---|---|
| Grey ⊘ | Not evaluated (unsupported logsource, modifier, aggregation…) |
| Red octagon | Evaluation error |
| Orange triangle | Notes — for example, the regular expression limit |

The Not evaluated / with notes filter collects all such rules. With the bundled SigmaHQ and Hayabusa
set, 2,736 rules are evaluated, 11 are not supported (six `file_access`, one `file_rename`, three with
`count()` aggregation, one without a condition) and 3 Hayabusa correlation files are not loaded. All 49
DayBook rules are evaluated.

### Regular expression limit

A regular expression gets 2 seconds of CPU time per field value. Values that do not fit the limit
count as unchecked, and the rule gets a note saying how many values on which field were not checked.

## The Detections screen

**Toolbar:** Matched / All evaluated / Not evaluated / with notes / All rules, minimum level, search
by title, author, tag, path or id, the Rules menu, and starting or stopping a run with progress.

**Table:** Level, Rule, Events, Hosts, Author, First and Last match, Rule set, Status. Double-click
shows the rule's events. Context menu: Rule events, Rule events in timeline, Copy rule DQL, Copy
events query (`rule = "<id>"`).

**Rule card:**

- title, level, status, rule set, author, path and id, created and modified dates;
- notes and reasons, if any;
- "Matched events: N · hosts: M", the period, Events and In timeline buttons;
- description;
- How it was evaluated: logsource, variants with renamed fields, the final DQL with Run this DQL and
  Copy, evaluation time;
- tags — MITRE ATT&CK techniques linking to attack.mitre.org;
- False positives (according to the author), references from the rule, the source YAML.

**Footer:** run time, how many rules were evaluated, not supported, not loaded, failed and have
notes, how many matched on how many events, duration.

## Where else matches show up

- In the event details — the Matched rules block with level, title, author and rule set. A click opens
  the rule card.
- In the Events sidebar — rule levels with counts and All matched rules….
- In queries — the `rule` and `rulelevel` fields: `rule = "<id or title>"`, `rulelevel >= high`.
- Export of matched rules to CSV — see [Export](export-cli.html#exporting-detections).

## Engine check

`evtxdump sigma <case> --pack rules.json --verify` re-checks every matched rule with an independent
simplified evaluator that reads the original rule directly, and reports differences in both
directions. It checks the engine itself, not the data; the app does not have it.
