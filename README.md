# Project S.C.O.P.E.

**Swift Classification Of Post-Exfiltration Data.** After a suspected data exfiltration, this PowerShell script answers one question: **where in the Microsoft 365 tenant is Canadian sensitive data stored?** It covers SharePoint Online, OneDrive and Exchange Online, using Microsoft Purview's built-in detectors.

It does **not** tell you whether data was accessed or taken. It reads no audit logs, scans no devices, and never labels or changes content.

## What it does

The script doesn't open files itself. Purview already classifies content as it indexes it, so the script asks Purview in three ways and saves every answer locally:

| Source | What it gives | Licence |
|---|---|---|
| Content Explorer export | Which file holds which sensitive type (SIN, passport, driver's licence, health card, bank account, credit card and more) | E5-tier |
| Compliance searches, counts only | Item counts per location for each sensitive type, plus searches for the documents that bundle personal data: tax slips (T4, T4A, T5018, RL-1...), hiring forms (TD1, TP-1015.3), Records of Employment, notices of assessment, pay stubs, telecom statements and Certificate of Indian Status copies | E3 or E5 |
| Auto-labeling simulation | Purview re-checks content against a temporary label in test mode. Nothing is ever labeled. | E5-tier |

Along the way it:

- looks up the sensitive information types in the tenant instead of relying on a hard-coded list;
- optionally adds its own detectors for gaps (void cheques, card number with expiry and CVV, magnetic-stripe data, business and GST/QST numbers, temporary-resident SINs), tests them and removes them if they fail;
- finds the files where identifiers appear together (a SIN with a name or address), which are the ones to review first;
- shows what Purview couldn't evaluate and where its sources disagree.

**What you get**, in a run folder only you can read:

- `report.html` (English and French) and a PDF in each language: cover, executive summary, key findings with charts, evidence by location, methodology and flags for counsel;
- `breach-guide.html` and PDFs: a separate executive guide to Canadian breach notification obligations (general information, not legal advice, and no findings);
- masked CSVs (`findings.csv`, `bundles.csv`, `reconciliation.csv`), the raw results, a transcript and a SHA256 hash of every file.

Sensitive values are always masked. Details: [docs/HOW-IT-WORKS.md](docs/HOW-IT-WORKS.md).

## How a run goes

Purview scans take hours to days, so the work is split into modes you run one after another. Progress is saved in `state.json`, so you can stop and resume at any point.

```
Probe (once) ──► Kickoff ──► wait ──► Collect (repeat) ──► export simulation items from the portal ──► Report ──► Cleanup
```

| Mode | Run it | What it does | Signs in |
|---|---|---|---|
| `Probe` | Once per tenant, before the first engagement | Checks licences, roles and settings, and the Purview behaviours Microsoft doesn't document | Yes |
| `Kickoff` | Once | Creates the run folder, checks the targets, starts the three sources | Yes |
| `Collect` | Every few hours, until only the portal exports are pending | Saves whatever has finished. Safe to re-run. | Yes |
| `Report` | Any time, offline | Builds the report, the guide and the CSVs from the saved files | No |
| `Cleanup` | Once, after the report is kept | Deletes everything the run created in Purview, after checking that every result is saved | Yes |

## Before you start

- **Windows** for every mode that signs in: PowerShell 7.4 or later (recommended) or Windows PowerShell 5.1. Report also runs on macOS. Microsoft doesn't support the Purview connection (`Connect-IPPSSession`) in PowerShell 7 on macOS or Linux.
- **Module** `ExchangeOnlineManagement` 3.9.0 or later.
- **Licence:** E3 gives the compliance searches. E5-tier adds Content Explorer and the simulation.
- **Roles** for a dedicated, MFA-protected account: **Compliance Administrator** and **Content Explorer List Viewer** cover every mode. Global Administrator alone is not enough, because it doesn't include the Content Explorer roles.
- **Microsoft Edge or Google Chrome** for the PDFs. Without one you get the HTML only.

Probe checks most of this. Full list (licensing per feature, roles, tenant settings, workstation): [docs/PREREQUISITES.md](docs/PREREQUISITES.md).

## Install

```powershell
git clone https://github.com/IronBranded/Project-SCOPE.git "$HOME\Project-SCOPE"
cd "$HOME\Project-SCOPE"

winget install --id Microsoft.PowerShell --source winget                   # PowerShell 7
Install-Module ExchangeOnlineManagement -MinimumVersion 3.9.0 -Scope CurrentUser
Install-Module Microsoft.Graph.Authentication -Scope CurrentUser           # optional: licensing check

Get-ChildItem -Recurse | Unblock-File                                      # files downloaded from the internet are blocked
Set-ExecutionPolicy -Scope CurrentUser -ExecutionPolicy RemoteSigned       # only if PowerShell refuses to run scripts

.\tests\Test-ScopeOffline.ps1                                              # self-test, no tenant needed
```

## Run it

Run every command from the repository folder. Full help for every parameter: `Get-Help .\Invoke-Scope.ps1 -Full`.

### 0. Probe (once per tenant, in a test tenant first)

```powershell
# Checks sign-in, licences, roles, search filters and sensitive info types, and writes a synthetic T4 sample file
.\Invoke-Scope.ps1 -Mode Probe

# Upload the sample to a test site, wait until it is indexed, then run the search checks against it
.\Invoke-Scope.ps1 -Mode Probe -ProbeLocation https://contoso.sharepoint.com/sites/ScopeTest
```

Every FAIL or WARN in `Downloads\CSDC-Probe_<timestamp>\probe-summary.txt` comes with its fix. Delete the sample afterwards.

### 1. Kickoff (once)

Copy `samples\targets.sample.csv` to `targets.csv` and list the locations to scan: `Type` (`Site`, `OneDrive` or `Mailbox`), `Identifier` (URL or address) and, for OneDrive rows, `OwnerUpn`.

```powershell
.\Invoke-Scope.ps1 -Mode Kickoff -TargetsCsv .\targets.csv                                         # selected locations
.\Invoke-Scope.ps1 -Mode Kickoff -TargetsCsv .\targets.csv -IncludeCustomSits                      # plus the gap detectors
.\Invoke-Scope.ps1 -Mode Kickoff -TargetsCsv .\targets.csv -SkipContentExplorer -SkipSimulation    # E3 tenant
.\Invoke-Scope.ps1 -Mode Kickoff -Scope TenantWide -ConfirmTenantWide                              # whole tenant: hours to days
```

Kickoff prints the run folder, `Downloads\CSDC-Report_<timestamp>`. Later modes use the most recent one (and ask if there are several), or the folder you give with `-OutputPath`.

### 2. Collect (every few hours)

```powershell
.\Invoke-Scope.ps1 -Mode Collect
.\Invoke-Scope.ps1 -Mode Collect -OutputPath "$HOME\Downloads\CSDC-Report_20261028-140000" -PollMinutes 60
```

Repeat until the only pending items Collect lists are the simulation exports in step 3.

### 3. Export the simulation matches (Purview portal)

PowerShell can't list which files the simulation matched. Once the simulations finish, go to **Information Protection › Policies › Auto-labeling policies › *policy* › Items to review › Export**, and save each CSV in the run folder's `manual-imports\` with the policy name in the file name.

### 4. Report (offline, any time)

```powershell
.\Invoke-Scope.ps1 -Mode Report
.\Invoke-Scope.ps1 -Mode Report -ReportLanguage FR     # opens in French; report.pdf and breach-guide.pdf in French
```

Re-run it after every Collect and after adding portal exports, then open `report\report.html`.

### 5. Cleanup (once, after the report is kept)

```powershell
.\Invoke-Scope.ps1 -Mode Cleanup -WhatIf               # preview
.\Invoke-Scope.ps1 -Mode Cleanup                       # asks for confirmation
.\Invoke-Scope.ps1 -Mode Cleanup -RemoveCustomSits     # also removes the custom detectors
```

Cleanup refuses to run until every result is saved, the report is current and every logged hash matches. If the label is still in use while deletions propagate, run it again an hour later.

## All parameters

| Parameter | Modes | Purpose |
|---|---|---|
| `-Mode` | all | `Kickoff`, `Collect`, `Report`, `Cleanup` or `Probe` |
| `-Scope` | Kickoff | `Selected` (default) or `TenantWide` |
| `-TargetsCsv` | Kickoff | Targets file (Selected scope) |
| `-ConfirmTenantWide` | Kickoff | Required with `-Scope TenantWide` |
| `-OutputPath` | all | Run folder. Kickoff: new or empty folder. Other modes: an existing run folder. |
| `-AllowSyncedFolder` | Kickoff | Accept a OneDrive or cloud-synced run folder (not recommended) |
| `-IncludeCustomSits` | Kickoff | Deploy, test and use the gap detectors |
| `-IncludeExchangeSimulation` | Kickoff | Add an Exchange simulation. Off by default: it only sees mail sent or received during the simulation. |
| `-DocTypeSearches` | Kickoff | `Both` (default), `Structure`, `Validated` or `None`. Both = form text, plus form text with a valid SIN |
| `-IncludeNames` | Kickoff | Selected scope only. Also export "All full names" to corroborate files where identifiers appear together (E5 and advanced classification). |
| `-CeExportMode` | Kickoff | `Auto` (default), `PerTarget` or `Workload`: how Content Explorer is exported for long target lists ([details](docs/HOW-IT-WORKS.md#modes)) |
| `-SkipContentExplorer` / `-SkipSearches` / `-SkipSimulation` | Kickoff | Leave out a source |
| `-SkipLicenseCheck` | Kickoff, Probe | Skip the Microsoft Graph licensing check |
| `-ProbeLocation` | Probe | Site, OneDrive or mailbox holding the probe sample |
| `-ProbeMinutes` | Probe | Minutes to wait for the probe searches (default 10) |
| `-SignInUpn` | all that sign in | Sign-in hint only. The recorded operator is always read from the signed-in session. |
| `-PollMinutes` | Collect | Minutes to keep polling searches (default 20, 0 = no wait) |
| `-PublisherName` | Kickoff | Publisher name in the custom detector rule package |
| `-RemoveCustomSits` | Cleanup | Also remove the custom rule package and keyword dictionary |
| `-ReportLanguage` | Report | `EN` (default) or `FR`: the language the HTML files open in and of the main PDFs. Both languages are always produced. |
| `-AttemptUnsupportedPlatform` | all that sign in | Try anyway on macOS or Linux |

## Test without a tenant

```powershell
.\tests\New-SyntheticRun.ps1 -Path "$env:TEMP\CSDC-Report_SYNTHETIC"
.\Invoke-Scope.ps1 -Mode Report -OutputPath "$env:TEMP\CSDC-Report_SYNTHETIC"
```

This builds a sample report from fake data. Synthetic folders carry a **SYNTHETIC TEST DATA** banner, and Collect and Cleanup refuse to run on them.

## Documentation

- [docs/HOW-IT-WORKS.md](docs/HOW-IT-WORKS.md): each mode in detail, what the report and the breach guide contain, the CSVs, the run folder and the safety rules.
- [docs/PREREQUISITES.md](docs/PREREQUISITES.md): licences per feature, roles, tenant settings and workstation.
- [docs/IDENTIFIERS.md](docs/IDENTIFIERS.md): every detector and document type, how it is validated, and its false positives.
- [docs/LIMITATIONS.md](docs/LIMITATIONS.md): what is verified against Microsoft Learn, what is not, and what to check in the tenant first.

> Results show where sensitive data is stored, not whether it was accessed or exfiltrated. Counts are indicative, not a complete inventory, and do not establish a breach, a risk of harm or notification obligations: those need review by legal and privacy counsel. The breach obligations guide is general information, not legal advice. Consult a qualified, reputable lawyer before deciding whether to notify.
