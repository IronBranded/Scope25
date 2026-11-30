# Project S.C.O.P.E.

**Swift Classification Of Post-Exfiltration Data**: one PowerShell script that maps **where Canadian sensitive data is stored** in a Microsoft 365 tenant (SharePoint Online, OneDrive, Exchange Online), using Microsoft Purview's built-in classifiers. Results are saved locally as an evidence folder and summarized in an HTML/PDF report.

It answers *"where is the sensitive data?"* It does **not** answer *"was it accessed or exfiltrated?"*. There is no audit-log phase, no endpoint scanning, and labels are never applied to content.

## Objectives

- Resolve Microsoft's built-in Canadian and financial sensitive information types (SITs) from the tenant itself; names are never hard-coded.
- Optionally add custom SITs for gaps only, then test them and roll them back automatically if they fail.
- Automate every Purview step: Content Explorer export, statistics-only compliance searches, an auto-labeling **simulation**, collection, reporting and cleanup.
- Report unique files and the files where identifiers co-occur (SIN with an address or name, government ID with financial data), not just detection counts.
- Show what was **not** evaluated (partially indexed items, image files) and where the two Purview sources disagree.
- Find the documents that bundle the data: CRA and Revenu Québec slips (T4, T4A, T5018, T4RSP, T4RIF, T5, RL-1, RL-2), hiring forms (TD1, provincial TD1, TP-1015.3), ROE, notices of assessment, pay stubs and telecom statements, plus Certificate of Indian Status copies, which are flagged for escalation. Each is matched on its printed title and labels, and slips and forms are also counted *with a valid SIN*, which separates completed forms from blank templates.
- Preserve evidence: owner-only run folder, transcript, SHA256 for every output file **and for the script version that produced it**, masked values in the report.
- Leave nothing behind: Cleanup removes every Purview object the run created, but only after the results are saved.

## How it works

Purview scans take hours to days, so the script runs in four modes, plus a one-time Probe. Every mode reads and writes `state.json` in the run folder, so you can stop and resume at any point.

| Mode | When to run it | What it does | Needs M365 sign-in |
|---|---|---|---|
| `Probe` | Once per tenant and module version, **before the first engagement** (test tenant), and again in the incident tenant for its prerequisites | Checks licensing, roles and search permissions filters, and lists the manual checks. Also checks the output shapes Microsoft doesn't document (Content Explorer columns, search statistics format, SensitiveType per workload, accent handling, Test-DataClassification output) and lists any fix needed. Creates only short-lived statistics-only searches and removes them. | Yes (Windows) |
| `Kickoff` | Once, at the start | Prechecks (module, roles, licensing, target existence), SIT discovery, optional custom SITs, compliance searches, temporary label + **simulation-only** auto-labeling policies, Content Explorer export | Yes (Windows) |
| `Collect` | Every few hours, until nothing is pending | Saves search statistics and simulation snapshots, resumes Content Explorer paging, retests pending custom SITs. Safe to re-run. | Yes (Windows) |
| `Report` | Any time; offline | Builds `report\report.html` (English and French, with a toggle), a PDF in each language, executive pie charts and masked `findings.csv`, `bundles.csv` and `reconciliation.csv` from the run folder only, including any portal exports placed in `manual-imports\`. Also writes a separate **breach obligations guide** for executives (`breach-guide.html` and PDFs; general information, not legal advice). | No (Windows or macOS) |
| `Cleanup` | Once, after the report is reviewed and retained | Refuses to run until all results are saved, the report is current and file hashes verify. Then deletes the searches, policies, label policy and label. | Yes (Windows) |

```
(Probe, once) ──► Kickoff ──► wait ──► Collect (repeat) ──► export simulation items from portal ──► Report ──► Cleanup
```

## Prerequisites

Run **Probe** (step 0 below) to check most of this for you: it reports licensing, role coverage and search permissions filters, and ends with a *Manual checks* list for the settings PowerShell can't read from a Security & Compliance session.

### Minimum vs full experience

| | Minimum | Full |
|---|---|---|
| Tenant licence | Microsoft 365 or Office 365 **E3** | **E5-tier**: Microsoft 365 E5, Office 365 E5, Microsoft Purview Suite (formerly Microsoft 365 E5 Compliance) or Microsoft 365 E5 Information Protection and Governance |
| Kickoff switches | `-SkipContentExplorer -SkipSimulation` | none (add `-IncludeCustomSits`, `-IncludeNames` as needed) |
| What you get | Compliance search counts per location: built-in SITs, document types, coverage gaps | Everything in the minimum run, plus Content Explorer item-level results (unique files, co-occurrence bundles, source reconciliation) and the auto-labeling simulation |

### Licensing, per feature

| Feature | Needs | Without it |
|---|---|---|
| Compliance searches (SIT counts, document types, coverage) | eDiscovery (Standard): any E3 or E5 plan | Core feature, nothing to fall back to |
| Content Explorer export | E5-tier (service plan `Content_Explorer`). E3 includes `ContentExplorer_Standard`, which is data aggregation only: Microsoft's service description says the Content Explorer interfaces need E5. | `-SkipContentExplorer`: the report has no unique-file counts, bundles or reconciliation |
| Auto-labeling simulation | E5-tier (service plan `MIP_S_CLP2`, Information Protection for Office 365 - Premium) | `-SkipSimulation` |
| `-IncludeNames` ("All full names") | E5: Microsoft offers named entities and other advanced classifiers to E5 users only | Bundles use SIN, address and financial data only |
| `-IncludeCustomSits` | No extra licence. Custom SITs are then detected by whichever components run. SIT testing needs at least one Exchange Online licence in the tenant. | Gap identifiers (PAD/void cheque, PAN+expiry+CVV, Track 2, BN/GST, NEQ/QST, temporary SIN) are not evaluated |
| OCR of images (optional, configured outside this tool) | Pay-as-you-go: an Azure subscription linked through Microsoft Syntex billing. Each image, and each PDF page, is billed as one transaction. | Images stay in the Coverage section as *not evaluated* |
| On-demand classification (optional) | Pay-as-you-go (Azure subscription), billed per item classified | Unchanged historical files are not re-classified, so custom SITs stay *pending* for them |
| Exact Data Match (recommended follow-up) | Microsoft 365 E5, Office 365 E5, Purview Suite, or E5/A5 Information Protection and Governance | Findings show *where* data is, not *whose* |

Microsoft licenses these features **per user**. The operator, and the users whose mailboxes, OneDrives and sites are in scope, should be covered. The script's Graph check only confirms that the plan exists in the tenant.

### Roles (user rights) for the operator account

Use a dedicated, named, MFA-protected account: app-only (certificate) sign-in is not supported for the eDiscovery cmdlets. A **Global Administrator is not enough**, because it doesn't include the Content Explorer roles. Assign these explicitly.

| Needed for | Role group (any one) | Notes |
|---|---|---|
| All modes: SIT discovery and `Test-DataClassification` | Compliance Administrator, Compliance Data Administrator or Information Protection | |
| Content Explorer export | **Content Explorer List Viewer** | If Probe reports *item names empty*, also add **Content Explorer Content Viewer**: Microsoft says it is needed to see item names in list view. It also lets the holder open item contents in the portal, so agree it with counsel. |
| Compliance searches | **eDiscovery Manager**, or any group with the Compliance Search role (such as Compliance Administrator) | Preview, Export and Search And Purge are **not** needed: searches are statistics only. eDiscovery Administrator is not needed. |
| Temporary label and auto-labeling simulation | **Information Protection Admins**, Information Protection, Compliance Administrator or Compliance Data Administrator | Previewing a matched item in the portal (step 3) also needs Data Classification Content Viewer, which Global Administrators don't have by default |
| Custom SITs and keyword dictionary | Compliance Administrator (or Information Protection Admins, whose role covers all classifier types) | A tenant can hold at most 10 rule packages |
| Cleanup | Same role groups as Kickoff used | |
| Licensing check (optional) | Microsoft Graph delegated permission `LicenseAssignment.Read.All` | The least-privileged permission for `subscribedSkus`. First use may ask for admin consent for *Microsoft Graph Command Line Tools*. |

Two settings can **silently narrow** results even when every role is present:

- **Administrative units.** If the operator's role-group membership is restricted to administrative units, Content Explorer and auto-labeling cover only those units. Assign the operator without administrative units (Purview portal › Settings › Roles and scopes › Role groups).
- **Search permissions filters.** A filter that applies to the operator, directly or through a role group, is ANDed into every search, and the counts shrink with no error. Probe lists filters if the account can see them (that needs Organization Management with the eDiscovery Administrator role).

Assign roles in the Purview portal (Settings › Roles and scopes › Role groups) or in Security & Compliance PowerShell. Either way you need the Role Management role (Organization Management).

```powershell
Connect-IPPSSession
Get-RoleGroup | Sort-Object DisplayName | Format-Table DisplayName, Name       # Name is what -Identity takes
Add-RoleGroupMember -Identity "eDiscoveryManager" -Member analyst@contoso.com  # repeat for each group
```

Open a new session after any role change: a session's cmdlets are fixed when it connects, and the script checks roles by the cmdlets it can see.

### Tenant settings

| Setting | Needed for | How to check | Checked by |
|---|---|---|---|
| Microsoft 365 auditing **on** | Simulation | Exchange Online PowerShell: `Get-AdminAuditLogConfig \| Format-List UnifiedAuditLogIngestionEnabled` (always reads `False` in Security & Compliance PowerShell) | Manual |
| Sensitivity labels enabled for Office files in SharePoint and OneDrive | Simulation in SharePoint and OneDrive (without it, policies can run and match nothing, with no error) | SharePoint Online Management Shell: `(Get-SPOTenant).EnableAIPIntegration` | Manual |
| PDF support for sensitivity labels | Simulation evaluating PDFs | `(Get-SPOTenant).EnableSensitivityLabelforPDF` | Manual |
| Auto-labeling available in the tenant's region | Simulation | The *Auto-labeling* page appears in the Purview portal | Manual (Kickoff stops if policy creation fails) |
| Alert policies on auto-labeling or SIT activity | Telling the SOC: **simulation still triggers these alerts** | Purview portal › alert policies | Manual |
| Advanced classification | `-IncludeNames` (Microsoft says named entities need it before they are discoverable) | Purview data loss prevention settings | Probe (Info) |

Changing any of these is a tenant-wide decision, so agree it with the tenant owner. Turning on PDF support also widens any auto-labeling policy that is already **on**, not just this tool's simulation.

### Workstation

| Item | Detail |
|---|---|
| OS for Kickoff / Collect / Cleanup / Probe | **Windows**, PowerShell 7.4+ (recommended) or Windows PowerShell 5.1. Microsoft Learn says `Connect-IPPSSession` is not available in PowerShell 7 on macOS or Linux. |
| OS for Report | Windows or macOS (PowerShell 7). Needs Microsoft Edge or Google Chrome for the PDF; otherwise you get the HTML only. |
| Modules | `ExchangeOnlineManagement` **3.9.0 or later** (compliance search cmdlets need `-EnableSearchOnlySession`). `Microsoft.Graph.Authentication` (optional) for the licensing check. |
| Disk | BitLocker on. The script warns when it can't confirm encryption. |
| Run folder | A local Downloads folder that isn't redirected to OneDrive, or `-OutputPath` pointing to a local encrypted folder. Kickoff refuses synced folders unless you pass `-AllowSyncedFolder`. |
| Sign-in | Interactive browser sign-in with MFA. Tokens last about an hour; the script reconnects on its own. |

Sources (Microsoft Learn): [Purview service description](https://learn.microsoft.com/office365/servicedescriptions/microsoft-365-service-descriptions/microsoft-365-tenantlevel-services-licensing-guidance/microsoft-purview-service-description), [Content Explorer permissions](https://learn.microsoft.com/purview/data-classification-content-explorer), [auto-labeling prerequisites](https://learn.microsoft.com/purview/apply-sensitivity-label-automatically), [eDiscovery permissions](https://learn.microsoft.com/purview/edisc-permissions), [search permissions filtering](https://learn.microsoft.com/purview/edisc-search-permission-filtering), [administrative units](https://learn.microsoft.com/purview/purview-admin-units), [roles and role groups](https://learn.microsoft.com/defender-office-365/scc-permissions), [auditing](https://learn.microsoft.com/purview/audit-log-enable-disable), [labels in SharePoint and OneDrive](https://learn.microsoft.com/purview/sensitivity-labels-sharepoint-onedrive-files), [named entities](https://learn.microsoft.com/purview/sit-named-entities-learn), [OCR](https://learn.microsoft.com/purview/ocr-learn-about), [on-demand classification](https://learn.microsoft.com/purview/on-demand-classification), [List subscribedSkus](https://learn.microsoft.com/graph/api/subscribedsku-list).

## One-time setup (PowerShell)

Repository: <https://github.com/IronBranded/Project-SCOPE>

```powershell
# Get the code (or download the ZIP from GitHub and extract it to the same folder)
git clone https://github.com/IronBranded/Project-SCOPE.git C:\Users\marvy\Project-SCOPE
cd C:\Users\marvy\Project-SCOPE

# PowerShell 7 (recommended)
winget install --id Microsoft.PowerShell --source winget

# Modules (current user, no admin rights needed)
Install-Module ExchangeOnlineManagement -MinimumVersion 3.9.0 -Scope CurrentUser
Install-Module Microsoft.Graph.Authentication -Scope CurrentUser   # optional: licensing check

# Files downloaded from the internet are blocked by default. Unblock this repository once.
Get-ChildItem -Path C:\Users\marvy\Project-SCOPE -Recurse | Unblock-File

# Only if PowerShell refuses to run scripts (Windows PowerShell 5.1 defaults to Restricted on Windows clients)
Set-ExecutionPolicy -Scope CurrentUser -ExecutionPolicy RemoteSigned

# Check the script on this workstation before first use (no tenant needed)
.\tests\Test-ScopeOffline.ps1
```

## Usage

Run every command from the repository folder: `cd C:\Users\marvy\Project-SCOPE`. Full help for every parameter: `Get-Help .\Invoke-Scope.ps1 -Full`.

### 0. Probe (once, in a test tenant)

Several things this script reads are not documented by Microsoft. Probe checks them in about 15 minutes, so a wrong guess shows up before an incident, not during one.

```powershell
# Step 1: writes probe-sample-T4-SYNTHETIC.txt (a fake bilingual T4 with a random, checksum-valid SIN) and checks
# the connection, licensing, roles, search permissions filters, SIT names, Test-DataClassification and the
# Content Explorer column names. Running only this step in the incident tenant is a quick prerequisite check.
.\Invoke-Scope.ps1 -Mode Probe

# Step 2: upload that file to a test SharePoint site (or paste it into an e-mail to a test mailbox), wait until it is
# indexed (minutes to a few hours), then run the search checks against it.
.\Invoke-Scope.ps1 -Mode Probe -ProbeLocation https://contoso.sharepoint.com/sites/ScopeTest
```

Probe writes `Downloads\CSDC-Probe_<timestamp>\probe-summary.txt` and `probe.json`. Every FAIL or WARN line comes with the fix (for example, which role group to add, or which column name to add to `$script:CeLocationColumns`). The *Manual checks* block lists the commands for the settings Probe can't read. Delete the sample from the test location afterwards.

### 1. Kickoff (once)

Create the targets file first. Copy `samples\targets.sample.csv` and edit it. Columns: `Type` (`Site`, `OneDrive` or `Mailbox`), `Identifier` (site URL, OneDrive URL, or mailbox UPN/SMTP) and an optional `OwnerUpn`. Fill in `OwnerUpn` for OneDrive rows: without it, that OneDrive is left out of the auto-labeling simulation (Content Explorer and searches still cover it).

```powershell
# Selected locations (default scope)
.\Invoke-Scope.ps1 -Mode Kickoff -TargetsCsv .\targets.csv

# Same, plus the custom gap SITs and combination SITs (PAN+expiry+CVV, SIN+DOB+postal code)
.\Invoke-Scope.ps1 -Mode Kickoff -TargetsCsv .\targets.csv -IncludeCustomSits

# Selected locations, with full-name corroboration for item-level bundles (E5 + advanced classification)
.\Invoke-Scope.ps1 -Mode Kickoff -TargetsCsv .\targets.csv -IncludeNames

# Whole tenant: hours to days, very large exports, and eDiscovery job limits apply
.\Invoke-Scope.ps1 -Mode Kickoff -Scope TenantWide -ConfirmTenantWide
```

With more than 50 targets in one workload, Content Explorer switches to one export per SIT and workload. It keeps only records inside your targets and never writes the others to disk. If such an export would exceed 100,000 records, or its records carry no recognisable location, it falls back to one export per target automatically.

Kickoff creates `Downloads\CSDC-Report_<yyyyMMdd-HHmmss>` (UTC timestamp) and prints its path. Keep that path: it is the `-OutputPath` for every later mode.

### 2. Collect (repeat)

```powershell
.\Invoke-Scope.ps1 -Mode Collect -OutputPath "$HOME\Downloads\CSDC-Report_20261028-140000"
.\Invoke-Scope.ps1 -Mode Collect -PollMinutes 60     # keep polling searches for an hour
```

Without `-OutputPath`, every mode after Kickoff uses the most recent `CSDC-Report_*` folder in Downloads, and asks you to confirm if there is more than one.

### 3. Export simulation items (manual, once the simulations finish)

PowerShell cannot retrieve item-level simulation matches. In the Purview portal, go to **Information Protection › Policies › Auto-labeling policies › *policy* › Items to review › Export**, then save each CSV into the run folder's `manual-imports\`, with the policy name in the file name. Report checks each file's columns and lists anything it skipped, with the reason.

### 4. Report (offline, any time)

```powershell
.\Invoke-Scope.ps1 -Mode Report -OutputPath "$HOME\Downloads\CSDC-Report_20261028-140000"
.\Invoke-Scope.ps1 -Mode Report -OutputPath "<run folder>" -ReportLanguage FR    # open in French; report.pdf in French
```

Re-run Report after every Collect and after adding files to `manual-imports\`.

**How the report reads.**

1. **Cover.** Classification band, scope, tenant (masked), scan dates, operator, run and tool version, a strip of what was found by severity, and the short disclaimer.
2. **Contents.** Numbered sections and appendices. In the PDFs each entry carries its page number, read back from a first rendering; in `report.html` the entries are links.
3. **Executive summary.** What the tool is for, what the report shows and does not show, the scan status (**complete** or **partial**, naming every pending item), four headline figures and the full disclaimer.
4. **Key findings** and the charts, then the evidence sections, methodology, flags for counsel and the appendices.

Every PDF page after the cover carries the report title and run, a *Confidential* marking, the short disclaimer and *page / pages*.

**English and French.** `report.html` holds both languages, with an **English | Français** toggle in the top-right corner (it also accepts `report.html?lang=fr`). `-ReportLanguage` (EN by default) sets the language it opens in and the language of `report.pdf`. The other language is written as `report.fr.pdf` or `report.en.pdf`. The French follows Quebec usage: official CRA and Revenu Québec form titles, and the OPC and CAI legal terms. Sensitive info type names are Purview identifiers, so French rows show the portal name under the French label. The CSVs stay in English: they are data for analysts.

**For executives.** In *Key findings*, *Sensitive information at a glance* shows:

- two donut pies, detections by category and by workload;
- one small pie per category, with the sensitive info types inside it.

Every pie has a legend table with exact counts and shares, so nobody has to judge slice angles. The pies count Content Explorer detections when Content Explorer ran, and search item hits otherwise. One file can count under several types, so shares describe detections, not people.

**Appendices.**

- *Sensitive information type definitions*: for every type in the report, what it detects, how Purview validates a match, where it is usually found, and its false positives and gaps. Built-in types are summarized from the Microsoft Learn entity definitions; custom types from this tool's rule package.
- *Document-type definitions*.
- *Tool versions and file hashes*.

**Breach obligations guide (separate document).** Report also writes `breach-guide.html`, with `breach-guide.pdf` and `breach-guide.fr.pdf` (or `.en.pdf`), next to the report. It gives executives general information on Canadian private-sector breach notification requirements:

- what PIPEDA, Quebec's private-sector Act (Law 25), Alberta's PIPA and British Columbia's PIPA require: thresholds, who to notify, timing, records and penalties;
- which law can apply, including the gap for employee records in provinces without their own private-sector law;
- obligations outside privacy law (card brands, insurance, contracts, securities, regulated sectors);
- what the findings report can and cannot tell counsel;
- questions to ask counsel, changes to watch, and official sources.

It is **general information, not legal advice**, and says so on the cover band, on the cover, in section 1, on every page and at the end. It contains no finding from the run (no counts, locations, accounts or values), so it can circulate more widely than the report. The findings report links to it.

The legal content is dated (review date in the guide and in `state.json`). When it is more than 180 days old at generation time, the guide carries an out-of-date warning on the cover and in section 1, and Report logs a warning. Update the guide in `Invoke-Scope.ps1` (region *Breach obligations guide*) after checking the sources it lists, and have counsel review it, especially the French.

Report also writes three masked CSVs to `report\`:

| File | One row per | For |
|---|---|---|
| `findings.csv` | location × detector, document type or coverage gap | Counsel and privacy: sortable list of where the data is |
| `bundles.csv` | file where identifiers co-occur | First files to review (SIN with address or name, ID with financial data, two or more strong identifiers) |
| `reconciliation.csv` | location × SIT where Content Explorer and searches disagree | Spotting stale indexes and the Exchange SensitiveType gap |

Cells that start with `=`, `+`, `-` or `@` are prefixed with `'` so spreadsheets don't run them as formulas.

### 5. Cleanup (once)

```powershell
.\Invoke-Scope.ps1 -Mode Cleanup -OutputPath "<run folder>" -WhatIf             # preview
.\Invoke-Scope.ps1 -Mode Cleanup -OutputPath "<run folder>"                      # asks for confirmation
.\Invoke-Scope.ps1 -Mode Cleanup -OutputPath "<run folder>" -RemoveCustomSits    # also remove the custom SITs
```

Cleanup is idempotent. If the label is still referenced while policy deletions propagate, run it again an hour or two later.

## Parameters

| Parameter | Modes | Purpose |
|---|---|---|
| `-Mode` | all | `Kickoff`, `Collect`, `Report`, `Cleanup` or `Probe` |
| `-Scope` | Kickoff | `Selected` (default) or `TenantWide` |
| `-TargetsCsv` | Kickoff | Targets file (Selected scope) |
| `-ConfirmTenantWide` | Kickoff | Required with `-Scope TenantWide` |
| `-OutputPath` | all | Run folder. Kickoff: new or empty folder. Other modes: an existing run folder. |
| `-AllowSyncedFolder` | Kickoff | Accept a OneDrive/cloud-synced run folder (not recommended) |
| `-IncludeCustomSits` | Kickoff | Deploy, test and use the gap SITs |
| `-IncludeExchangeSimulation` | Kickoff | Add an Exchange auto-labeling simulation. Off by default because it only sees mail *in transit* during the simulation window. |
| `-DocTypeSearches` | Kickoff | `Both` (default), `Structure`, `Validated` or `None`. Both = form text, plus form text with a valid SIN for slips and forms that carry one |
| `-IncludeNames` | Kickoff | Selected scope only. Also export the built-in "All full names" from Content Explorer to corroborate item-level bundles. Needs E5 and advanced classification. |
| `-CeExportMode` | Kickoff | `Auto` (default), `PerTarget` or `Workload`. See Kickoff above. |
| `-ProbeLocation` | Probe | Site, OneDrive or mailbox holding the probe sample. Without it, the search checks are skipped. |
| `-ProbeMinutes` | Probe | Minutes to wait for the probe searches (default 10) |
| `-SkipContentExplorer` / `-SkipSearches` / `-SkipSimulation` | Kickoff | Leave out a component |
| `-SkipLicenseCheck` | Kickoff / Probe | Skip the Microsoft Graph licensing check |
| `-SignInUpn` | Kickoff / Collect / Cleanup / Probe | Sign-in hint only. The recorded operator is always read from the signed-in session. |
| `-PollMinutes` | Collect | Minutes to keep polling searches (default 20, 0 = no wait) |
| `-PublisherName` | Kickoff | Publisher name written into the custom SIT rule package |
| `-RemoveCustomSits` | Cleanup | Also remove the rule package and keyword dictionary this run created |
| `-ReportLanguage` | Report | `EN` (default) or `FR`: the language `report.html` and `breach-guide.html` open in, and the language of `report.pdf` and `breach-guide.pdf`. Both languages are always produced. |
| `-AttemptUnsupportedPlatform` | Kickoff / Collect / Cleanup / Probe | Try anyway on macOS or Linux |

## Run folder

```
CSDC-Report_<yyyyMMdd-HHmmss>\     owner-only permissions (icacls / chmod 700)
  state.json                        scope, targets, operator, object names, timestamps, resolved SITs, run history,
                                    SHA256 of Invoke-Scope.ps1 for every mode run
  data\content-explorer\            one CSV per SIT; pages\ holds the raw JSON pages (source of truth)
  data\searches\                    search statistics (JSON) and per-location counts (CSV)
  data\simulation\                  auto-labeling policy snapshots
  data\custom-sits\                 generated rule package XML (UTF-16) and keyword dictionary
  manual-imports\                   CSVs you export from the Purview portal
  report\                           report.html (EN/FR), report.pdf (default language), report.fr.pdf or report.en.pdf,
                                    findings.csv, bundles.csv, reconciliation.csv (masked),
                                    breach-guide.html, breach-guide.pdf, breach-guide.fr.pdf or .en.pdf (no findings)
  logs\                             transcripts and hashes.csv (SHA256 of every output file)
```

Treat the whole folder as **confidential**. Keep it on an encrypted disk (the script warns if BitLocker or FileVault can't be confirmed) and don't copy it elsewhere. Kickoff refuses OneDrive-synced folders unless you pass `-AllowSyncedFolder`.

## Safety rules built into the script

- Auto-labeling runs in `TestWithoutNotifications` only. If Collect finds a policy in any other mode, it switches the policy back and raises an alert.
- Compliance searches are statistics only: no preview, no export.
- The temporary label has no encryption and is published to the operator only, because Microsoft requires a published label before an auto-labeling policy can use it.
- Cleanup refuses to run until every result is saved locally, the report is newer than the data, and every logged hash still matches.
- The report and its CSVs mask values: card numbers show the first 6 and last 4 digits at most, and SINs are fully masked.
- Workload-level Content Explorer exports never write records outside the selected targets.
- Every mode records the SHA256 of the script; the report lists them and alerts if the script changed between runs.

## Test without a tenant

```powershell
.\tests\New-SyntheticRun.ps1 -Path "$env:TEMP\CSDC-Report_SYNTHETIC"
.\Invoke-Scope.ps1 -Mode Report -OutputPath "$env:TEMP\CSDC-Report_SYNTHETIC"
.\tests\Test-ScopeOffline.ps1        # rule package, regex samples, masking, parsing, document types, scope filtering,
                                     # bundles, reconciliation, CSV safety, Probe with every Purview cmdlet mocked,
                                     # French/English coverage, charts, a bilingual Report on a synthetic folder,
                                     # and the breach obligations guide (sections, notices, no findings, age warning)
```

Synthetic folders carry a red **SYNTHETIC TEST DATA** banner, and Collect and Cleanup refuse to run on them.

## Further reading

- [docs/IDENTIFIERS.md](docs/IDENTIFIERS.md): every identifier (built-in or custom), its validation lever, confidence tiers and keyword false-positive risk, plus the document-type definitions and the official forms they come from.
- [docs/LIMITATIONS.md](docs/LIMITATIONS.md): what is verified against Microsoft Learn, what is not, and what to check in the tenant before relying on it.

> This tool summarizes automated classification results. Counts are indicative, not a complete inventory, and do not establish access, exfiltration, breach, risk of harm or notification obligations. Those require review by legal and privacy counsel. The breach obligations guide is general information, not legal advice: consult a qualified, reputable lawyer before deciding whether to notify.
