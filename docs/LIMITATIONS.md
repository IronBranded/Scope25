# Limitations and verification

Status of every assumption the script relies on, checked against Microsoft Learn in October 2026.

- **Verified**: stated in Microsoft Learn.
- **Partial**: the parameter or behaviour exists, but its details are undocumented.
- **Unverified**: inferred. Confirm it in a test tenant before relying on it.

Re-check this list before each engagement. Purview changes often. **Run `-Mode Probe` in a test tenant first:** it checks most of the items marked Partial or Unverified below and prints the fix for each failure.

## Spec corrections (the script follows Microsoft Learn, not the original spec)

| Spec said | Microsoft Learn says | What the script does |
|---|---|---|
| Downloads registry value `{374DE290-123F-4565-9164-ACA6B6AA0F05}` | FOLDERID_Downloads is `{374DE290-123F-4565-9164-39C4925E467B}` | Uses the correct GUID: first via `SHGetKnownFolderPath`, then the registry value, then `%USERPROFILE%\Downloads` |
| Must run on macOS (PowerShell 7) | `Connect-IPPSSession` is "currently not available in PowerShell 7 on macOS clients" (Linux too) | Kickoff / Collect / Cleanup stop on macOS with an explanation (`-AttemptUnsupportedPlatform` overrides). Report runs on macOS. |
| Temporary **unpublished** label | Auto-labeling needs labels "created and published (to at least one user)" | Publishes the label to the operator only; Cleanup removes the label policy and the label |
| `Test-DataClassification` **before** deployment | It classifies text with SITs already in the tenant | Local lint and regex tests before upload, service tests after upload, automatic rollback if every SIT fails |
| `matchCase="true"` on terms | The schema attribute is `caseSensitive` | Uses `caseSensitive="true"` |
| `minMatches` on `<Match>` | `minMatches` / `maxMatches` belong to `<Any>`; `<Match>` takes `minCount` | Uses `<Any minMatches="1">` |
| Exchange simulation shows stored mail | Exchange auto-labeling evaluates mail **sent or received during the simulation**, not mailbox contents | Exchange simulation is opt-in (`-IncludeExchangeSimulation`). Exchange at rest is covered by Content Explorer and searches. |

## Connection and identity

| Item | Status | Notes |
|---|---|---|
| `ExchangeOnlineManagement` 3.9.0+ and `Connect-IPPSSession -EnableSearchOnlySession` for `*-ComplianceSearch` | Verified | Without it, the compliance search cmdlets fail with an explicit error |
| Non-search cmdlets (labels, auto-labeling, DLP, Content Explorer) work in a search-only session | Partial | Microsoft documents using this session to start simulations; confirm that the other cmdlets run in it too |
| Operator = `Get-ConnectionInformation.UserPrincipalName`; `TenantID`, `IsEopSession`, `TokenExpiryTimeUTC` | Verified | Falls back to the Windows identity or macOS user name, and records which source was used |
| ~1 hour token lifetime during Content Explorer export | Verified | Reconnects when less than 10 minutes remain; resumes from the saved page cookie |
| Role check | Verified basis | RBAC only exposes the cmdlets you may run, so the script checks which cmdlets exist. `Get-RoleGroupMember` hides Global Admins, so it is not used. |
| Licensing via Graph `subscribedSkus`: `MIP_S_CLP2` (auto-labeling), `Content_Explorer` (Content Explorer) | Verified names and SKU membership | Office 365 E5, Microsoft 365 E5 and Microsoft 365 E5 Compliance include both. `ContentExplorer_Standard` ships with Office 365 E3 and Microsoft 365 E3 and is treated as **not licensed** (data aggregation only; fixed in 1.3.0, earlier versions passed it). A tenant-level sanity check, not per-user compliance. Skipped (with a warning) if `Microsoft.Graph.Authentication` is missing. |
| Graph permission `LicenseAssignment.Read.All` | Verified | The least-privileged delegated permission for `GET /subscribedSkus` (Organization.Read.All, used before 1.3.0, is a higher-privileged alternative). Whether first use needs admin consent in a given tenant depends on its consent settings. |
| Auditing on (required for simulation) | Verified: not readable here | `UnifiedAuditLogIngestionEnabled` is always `False` in Security & Compliance PowerShell. Check it in Exchange Online PowerShell: `Get-AdminAuditLogConfig \| Format-List UnifiedAuditLogIngestionEnabled`. Probe lists this as a manual check. |

## Content Explorer (`Export-ContentExplorerData`)

| Item | Status |
|---|---|
| Parameters `TagType SensitiveInformationType`, `TagName`, `Workload` (SPO, ODB, EXO, Teams), `SiteUrl`, `UserPrincipalName`, `PageSize` (1-10000), `PageCookie`, `ConfidenceLevel` | Verified |
| Output: item 0 = `TotalCount`, `MorePagesAvailable`, `RecordsReturned`, `PageCookie`; records from item 1 | Verified. The script guards against `$res[1..0]` returning two items when zero records come back. |
| Record columns | **Unverified**: not documented. Location and item columns are detected from alias lists at the top of the script, and Report lists the columns it saw so you can adjust them. |
| Counts can lag up to 7 days | Verified |
| `-Aggregate` | Private preview: not used |
| Teams workload | Not exported (Teams chats are stored in Exchange) |

## Compliance searches

| Item | Status |
|---|---|
| `SensitiveType:"<name>\|1..\|75.."` for built-in SITs | Verified syntax (count and confidence ranges documented) |
| Custom SITs must be searched by **ID** | Verified. Combining the ID with count and confidence ranges is **unverified**; the query template is configurable (`SearchQueryCustom`). |
| Limits: 1,000 locations per targeted search; 10,000-character query (site URLs count); 20 SITs per query; 25 concurrent processes per user; 5 tenant-wide per user; 500 jobs per day | Verified (standard eDiscovery). The script batches at 1,000 locations / 8,000 URL characters and starts at most 20 searches (4 tenant-wide) at a time. |
| `SuccessResults` format `Location: x, Item count: n, Total size: s` | Partial: it comes from Microsoft's own sample script. Confirm on one search. |
| Target existence check through a validation search | Partial: Exchange locations are validated by default (`AllowNotFoundExchangeLocationsEnabled`). SharePoint URL validation behaviour is undocumented; unconfirmed targets raise a warning but don't stop the run. |
| Partially indexed items are not evaluated by `SensitiveType` | Verified |
| `SensitiveType` on Exchange mail at rest | **Contradictory documentation.** "Finding content in mailboxes" says it is supported; "Finding content in sites" says it can't be used for Exchange at rest. Treat Exchange zeros for SIT searches and for the document-type **With valid SIN** variant as not evaluated; Content Explorer and keyword-only queries are unaffected. |

## Document-type searches

| Item | Status |
|---|---|
| Maximum 10,000 characters and 100 operators (AND, OR, NOT, NEAR) per query; permission filters count | Verified. The script caps document-type queries at 1,900 characters and 90 operators (`Test-ScopeKqlQuery`). |
| Special characters `+ - = : ! @ # % ^ & , ; _ / ? ( ) [ ] { }` are dropped or rejected | Verified. Anchor phrases avoid them; apostrophes are also avoided because their tokenization is not documented. |
| Keyword search is always case-insensitive; operators must be uppercase | Verified. This is why bare "Bell", "Rogers", "Fido" and form codes such as "T4" are not anchors. |
| Free text AND `SensitiveType` in one query (Validated variant) | Partial: documented examples combine `SensitiveType` with other properties (`LastSensitiveContentScan`, `ViewableByExternalUsers`); combination with free-text phrases is standard KQL but not shown explicitly. Check one Validated search returns a subset of its Structure search. |
| Diacritic handling (é vs e) | Unverified per workload. Every accented phrase also runs unaccented. |
| Phrase matching across punctuation (`Lump-sum` vs "Lump sum", `RL-1` vs "RL 1") | Unverified. The offline evaluator treats punctuation as a word break; confirm on a known slip in the tenant. |
| Form labels | Taken from official blank forms and issued samples (sources in IDENTIFIERS.md). French Notice of Assessment labels are unverified. **Verify against issuer documentation** each tax year. |
| Payroll-vendor facsimile slips | Unverified. Payroll providers print their own slip layouts; the issued T4 sample used here kept the CRA titles and labels, but others may differ. Run one Structure search against a known slip from the tenant's payroll provider. |
| Count of searches | Doc types add up to 28 searches per location batch (16 Structure + 12 Validated), plus one image-coverage search per SharePoint batch, against the 500-jobs-per-day limit. Use `-DocTypeSearches Validated` or `Structure` to halve that. |
| Certificate of Indian Status anchors | Unverified: Indigenous Services Canada doesn't publish the card's printed labels. Anchors are the official card names plus registration vocabulary; recall over precision (escalation flag). |

## Item-level analysis, coverage and exports (1.2.0)

| Item | Status |
|---|---|
| Content Explorer item column (unique files, bundles) | Unverified until Probe: the column names are undocumented. Without an item column, the report says unique files are not available instead of guessing. |
| `All full names` in Content Explorer (`-IncludeNames`) | Partial: the cmdlet's own example exports "All Full Names"; named entities need E5 and advanced classification to be discoverable. |
| `UnindexedItems` / `UnindexedSize` on `Get-ComplianceSearch` | Partial: read if present (Probe reports whether they are). The Coverage table shows "not reported" otherwise. |
| Image-file coverage query (`FileExtension:jpg OR ...`) | `FileExtension` is a documented SharePoint/OneDrive search property; run on SharePoint batches only. Scanned PDFs can't be told apart from text PDFs by query. |
| Purview OCR | Verified: OCR covers images and scanned PDFs in Exchange, SharePoint and OneDrive, and is billed per image or PDF page through pay-as-you-go. Unverified: whether it reprocesses files already stored. Not enabled by this tool. |
| Content Explorer vs search reconciliation | Heuristic: Content Explorer counts every confidence level and lags the index (up to 7 days, longer for SharePoint); searches use 75+ and skip partially indexed items. Gaps are flagged with the likely reason, not resolved. |
| Workload-level Content Explorer export (`-CeExportMode`) | `Export-ContentExplorerData` without `SiteUrl` / `UserPrincipalName` returns the whole workload (documented). Records are filtered locally against the targets before anything is written; records without a recognised location column trigger a per-target fall-back instead of being saved. The 100,000-record threshold is a local choice, not a Microsoft limit. |
| Unattended Collect with certificate (app-only) sign-in | Not supported for eDiscovery cmdlets (Microsoft Learn); deliberately not offered. |
| CSV exports | Masked like the report; cells starting with `=`, `+`, `-` or `@` are prefixed with `'` to stop spreadsheet formulas. |
| Script hash per run | SHA256 of the running `Invoke-Scope.ps1` (`$PSCommandPath`) is recorded for every mode in `state.json`; the report alerts when it changes between runs. |

## Prerequisites that block or silently narrow results (1.3.0)

| Item | Status |
|---|---|
| Content Explorer needs E5-tier licensing; E3 gets the data aggregation only | Verified (Purview service description). **Unverified**: whether `Export-ContentExplorerData` refuses on an E3 tenant or returns partial data. Kickoff stops either way unless `-SkipLicenseCheck`. |
| Item names in Content Explorer need **Content Explorer Content Viewer** | Verified for the portal list view. **Unverified** for `Export-ContentExplorerData`. Probe warns when the item column is present but empty in every record; the report then shows unique files and bundles as not evaluated. |
| Administrative units restrict Content Explorer and auto-labeling for restricted administrators | Verified. Not detectable from this session: Probe lists it as a manual check. |
| Search permissions filters are ANDed into every compliance search of the users they apply to | Verified. Probe lists the filters with `Get-ComplianceSecurityFilter` when the account can run it (Organization Management with the eDiscovery Administrator role). It flags filters naming the operator or `All`, but doesn't resolve role-group membership. |
| Auto-labeling simulation triggers alert policies on auto-labeling or SIT activity | Verified ("What simulation mode does and doesn't do"). Logged at Kickoff; listed by Probe. |
| Sensitivity labels enabled for Office files in SharePoint and OneDrive (`EnableAIPIntegration`) | Verified as an auto-labeling pre-flight item; Microsoft says missing it typically makes a policy run without labeling, with no error. **Partial**: its effect on simulation matches specifically isn't stated. Not readable from this session: check with `Get-SPOTenant`. |
| PDF support (`EnableSensitivityLabelforPDF`) | Verified: lets auto-labeling evaluate PDFs; enabling it also widens policies that are already on. Tenant-wide change: the tool never sets it. |
| Previewing matched simulation items needs Data Classification Content Viewer | Verified. Global Administrators don't have it by default. |
| Named entities need advanced classification before they're discoverable | Verified wording ("Learn about named entities"); the setting lives in the DLP settings. **Partial**: whether it gates Content Explorer cloud results or only endpoints. |
| SIT testing needs at least one Exchange Online licence in the tenant | Partial: documented for the portal's Test SIT; assumed for `Test-DataClassification`. |
| Licensing is per user (operator, and the users and sites in scope) | Verified (service description). The tool checks tenant-level plans only. |

## Auto-labeling simulation

| Item | Status |
|---|---|
| `New-AutoSensitivityLabelPolicy -Mode TestWithoutNotifications`, `SharePointLocation`, `OneDriveLocation All` + `OneDriveSharedBy`, `ExchangeLocation All` + `ExchangeSender` | Verified |
| Limits: 1,000 explicit sites, 100 OneDrive users/groups, 100 policies per tenant, 20,000,000 matched files per simulation, about 12 hours per simulation | Verified (portal figures). The Exchange sender count per policy is not documented; the script uses 100. |
| `New-AutoSensitivityLabelRule -ContentContainsSensitiveInformation @(@{Name; minCount; minConfidence})` | Verified syntax. Whether several SITs in one rule are ANDed or ORed is **unverified** (expected: OR). |
| `Set-AutoSensitivityLabelPolicy -StartSimulation $true` | Partial: the parameter exists but has no description. Collect retries it when it fails. |
| `Get-AutoSensitivityLabelPolicy -IncludeTestModeResults` output properties | Partial: property names undocumented. The full object is saved, and Report shows any property matching simulation, test mode or distribution. |
| Item-level simulation results through PowerShell | Not available (no documented cmdlet). Export them from the portal (CSV export capped at 50,000 records) into `manual-imports\`. |
| `New-Label -ContentType 'File, Email'` | Partial: accepted values documented; confirm the string form |
| A label can't be deleted while a policy references it | Verified. Cleanup is re-runnable. |

## Custom SITs

| Item | Status |
|---|---|
| Rule package schema | Verified. Validated locally against Microsoft's published XSD after correcting two errors in it: the XML Schema namespace is written with `https`, and the `validators` attribute that Microsoft's own examples use is missing from `Regex`. |
| `validators="Func_credit_card"` and `"Func_canadian_sin"` on a custom regex | Verified (documented validator list) |
| Generic `Checksum` validator (`Weights`, `Mod`, `CheckDigit`) | Semantics undocumented: not used (OHIP mod-10, BC PHN mod-11) |
| Limits: 10 rule packages per tenant, ≤770 KB file, ≤2,048 keywords per SIT, ≤50 characters per keyword, keyword dictionaries ≤1 MB per tenant, ≤50 dictionary-based SITs, UTF-16 file | Verified |
| `Test-DataClassification` → `ClassificationResults` with name, confidence and count | Partial: property names read defensively |
| `Remove-DlpSensitiveInformationTypeRulePackage -Identity <RulePack GUID>` | Unverified identity format. If it fails, find the package with `Get-DlpSensitiveInformationTypeRulePackage`. |
| Existing content reclassified with new SITs | Only after re-indexing or **on-demand classification** (billed, pay-as-you-go). Results stay "pending" in the report. |

## Identifier formats: verify against issuer documentation

All custom formats are **assumptions until checked with the issuer**:

- Document-type anchors: CRA slip and TD1 labels, Revenu Québec TP-1015.3 / RL-1 / RL-2 labels, ROE block labels, carrier brand names (see IDENTIFIERS.md)
- Payments Canada institution numbers (`$script:InstitutionNumbers`)
- RAMQ NAM structure (letters, date, +50 month offset)
- OHIP 10 digits + version code
- BC PHN leading 9 and 10 digits
- CRA program identifiers RT, RP, RC, RR, RM, RZ
- TVQ `TQ` suffix
- NEQ leading 1, 22 or 33
- 9-series temporary-resident SIN
- Track 2 layout (ISO/IEC 7813)
- Canadian postal-code letter rules

## Workstation

| Item | Status |
|---|---|
| `SHGetKnownFolderPath(FOLDERID_Downloads)` then `User Shell Folders` registry value (expanded with `ExpandEnvironmentVariables`) | Verified GUID |
| Owner-only ACL: `icacls /inheritance:r /grant:r *<SID>:(OI)(CI)F`; macOS `chmod 700` | Standard tools |
| BitLocker: `Get-BitLockerVolume` (needs elevation), else the shell property `System.Volume.BitLockerProtection` (`1` = on) | The shell property's values are undocumented; anything other than `1` is reported as "not confirmed" |
| FileVault: `fdesetup status` | Standard |
| OneDrive sync detection: `OneDrive`, `OneDriveCommercial`, `OneDriveConsumer` environment variables, "OneDrive" in the path, macOS `~/Library/CloudStorage` | Heuristic |
| PDF via `msedge --headless --print-to-pdf` (Chrome fallback; `SCOPE_BROWSER` overrides the path) | Chromium flags, not Microsoft Learn. Tested here with Chromium's headless shell; confirm with Edge on the investigation workstation. |

## Report language and charts (1.4.0)

| Item | Status |
|---|---|
| French translation | The tool's own translation (Quebec usage). Official French titles of the CRA, Revenu Québec and Service Canada forms; OPC (PIPEDA: *risque réel de préjudice grave*) and CAI (Law 25: *risque qu'un préjudice sérieux soit causé*) terms. **Have counsel review the legal wording and the disclaimer in French before relying on it.** |
| SIT names in French | Purview SIT names are identifiers resolved from the tenant (English); French rows show a French label with the Purview name underneath. Microsoft's own French display names are not used, because PowerShell returns the English names. |
| Built-in SIT descriptions in the appendix | Summarized from the Microsoft Learn entity definitions (format, pattern, checksum, confidence patterns, keyword lists), checked November 2026. Microsoft can change them; each row names its `sit-defn-*` page. |
| Pie chart measure | Content Explorer detections (SIT x item, every confidence level) when Content Explorer holds data, otherwise compliance search items (75+). Detections overlap across types, so shares are not files or people. Tier 4 and corroboration-only types are excluded. |
| Palette | Validated categorical palette (light surface; adjacent-pair colour-vision checks pass). Three slots are below 3:1 contrast on white, which is why every pie has a legend table with the values. |
| PDF per language | Printed from a temporary single-language copy inside the owner-only `report\` folder, deleted afterwards. `report.en.pdf` and `report.fr.pdf` from an earlier run are deleted before rendering, so a stale alternate PDF never remains. |
| Toggle | Inline script, no network, no storage. Without JavaScript the page shows the `-ReportLanguage` version only. |

## Report layout (1.5.0)

| Item | Status |
|---|---|
| Disclaimer placement | The spec asks for the full disclaimer on page 1. With a cover page, page 1 now carries the short disclaimer and points to section 1, where the full text sits inside the executive summary (page 3). Every later page footer repeats the short form. Revert by moving the disclaimer callout onto the cover if counsel requires page 1 verbatim. |
| Page header and footer | CSS `@page` margin boxes (`counter(page)` / `counter(pages)`), supported from Chromium 131. Tested with Chromium's headless shell; current Edge on Windows is Chromium-based. An older browser ignores the margin boxes and prints the pages without header, footer or page numbers. |
| Contents page numbers | Chromium does not support CSS `target-counter()`, so each PDF is rendered twice: the first rendering's named destinations (`/Dests` in the PDF catalog) give the page of each section, and the second prints those numbers. If the PDF layout is not readable, the contents list sections without page numbers and Report logs a warning. Verified against Chromium output and a nested page tree. |
| Fonts | System fonts only (no network): Bahnschrift for headings and figures and Segoe UI for text on Windows; DIN Alternate (or Avenir Next Condensed) for headings and the system font for text on macOS; Arial or the default sans-serif elsewhere. PDFs made on another platform use its fallback fonts, so line breaks and page counts can differ slightly. |
| Cover | Full-bleed first page (`@page :first { margin: 0 }`), sized for Letter. |
| Small screens | Below 760 px the layout becomes one column and wide tables scroll inside themselves; the page never scrolls sideways (checked at 390 px). |

## Breach obligations guide (1.6.0)

The guide is general information written by the tool's authors, not by lawyers. Its legal content was checked against official sources on **November 29, 2026** (statutes, regulations, regulator guidance, LEGISinfo), with law-firm summaries used only to cross-check. **Have privacy counsel review it, in both languages, before an organization relies on it**, and re-check it at least every six months.

| Item | Status |
|---|---|
| PIPEDA: breach definition, RROSH test, significant-harm list, factors, timing ("as soon as feasible"), notice to other organizations, records of every breach for 24 months, fines (s. 28: $100,000 / $10,000), employee information limited to federal works (s. 4(1)(b)) | Verified: statute and OPC guidance |
| Quebec: confidentiality incident definition, risk of serious injury factors, consultation of the person in charge (default: highest authority), "promptly" / *avec diligence*, delay for investigations, register, AMP ($10M or 2%), penal fines ($15,000 to $25M or 4%), punitive damages (at least $1,000) | Verified: statute (ss. 3.1, 3.5 to 3.8, 90.1, 90.12, 91, 93.1) |
| Quebec: contents of the notices and the register; 5-year register retention | Partial: taken from law-firm summaries of the Regulation respecting confidentiality incidents; the official text could not be retrieved during the review. Verify against the regulation. |
| Alberta: s. 34.1 test and timing, notice contents (Reg. s. 19), Commissioner may require notice to individuals, fine up to $100,000 | Verified: OIPC Alberta guidance (April 2024) |
| Alberta and British Columbia: "no breach register prescribed" | Unverified: no record-keeping duty found in the sources consulted. Confirm with counsel. |
| British Columbia: no mandatory breach notification for private-sector organizations | Verified: OIPC BC (the Commissioner recommends voluntary reporting and calls for an amendment) |
| Ontario PHIPA summary (custodians only) | Verified: IPC Ontario guidance |
| Bill C-36 status and content (first reading June 15, 2026; AMPs $10M or 3%; fines $25M or 5%; in force by order tied to Bill C-34) | Verified status on LEGISinfo; content from law-firm summaries of the bill as introduced. Bills change at committee. |
| Critical Cyber Systems Protection Act (S.C. 2026, c. 9, s. 11): enacted, not in force; report within a prescribed period of at most 72 hours | Verified: Justice Laws (current to November 12, 2026) |
| OSFI and AMF 24-hour incident reporting | Partial: from a law-firm summary (May 2026), out of scope for a general enterprise |
| Card brand, insurance, contract and securities obligations | General statements only. Check the actual merchant agreement, policy and contracts. |
| French legal terms | OPC, CAI and statute terminology where published. The French names of Bill C-36's new Act and of Alberta's and British Columbia's PIPA are not used (no official French version consulted). Have counsel review the French. |
| Age warning | The review date is a constant in the script (`$script:BreachGuideReviewed`); the warning appears when the guide is generated more than 180 days later (`$script:BreachGuideMaxAgeDays`). |
| Hash log on a language switch | Report deletes the alternate-language PDFs it replaces (`report.en.pdf`, `breach-guide.fr.pdf` and so on) and now logs each deletion in `logs\hashes.csv` as `REMOVED`. Before 1.6.0, Cleanup refused to run after a language switch ("Hashed file missing"). Tested. |
| No findings in the guide | By design and tested: no counts, locations, accounts, values or charts, so it can be shared more widely than the report. It still names the run and the tool version for traceability. |

## Testing done so far

Done offline (Linux, PowerShell 7.4.6):

- Parser check and PSScriptAnalyzer: no errors.
- Rule package: 11 SITs generated, linted and validated against the corrected XSD.
- Regex samples: every custom SIT matches its positive sample; structure-breaking negatives are rejected.
- Masking, `SuccessResults` parsing, batching, targets-CSV validation and the state JSON round-trip.
- Document types: every query is lint-clean; 40 synthetic samples built from the official labels give the expected result for both variants (completed, blank, near-miss, French without accents); no form matches another type's query.
- Target scope matching for workload-level exports; filtering, oversized-export fall-back and missing-location fall-back with a mocked `Export-ContentExplorerData`.
- Unique files, bundles, reconciliation, CSV formula and masking safety, and script-hash alerts on fixed datasets.
- Probe end to end with every Purview cmdlet mocked (all checks and search cleanup), and again with an E3-only Content Explorer plan, a search permissions filter on the operator and empty item names (each flagged).
- Licensing verdicts: E3 plans (Content Explorer aggregation only) stop Kickoff; E5 plans pass; skipped features raise nothing.
- Full Report run on a synthetic folder, with both PDFs rendered (English and French) and the pages checked visually: charts, SIT appendix, page 1.
- French/English coverage: every built-in Canadian SIT, custom SIT, document type and category has both languages; French number format; donut geometry; charts exclude Tier 4 and corroboration-only types.
- The EN/FR toggle in Chromium: default language, switch on click, `?lang=fr`.
- Report layout (1.5.0): cover, contents with page numbers from the first rendering, page header and footer, section links, phone width (390 px) without horizontal scroll; PDF destinations read through a nested page tree.
- Breach obligations guide (1.6.0): both languages, 12 sections, the not-legal-advice notices, no findings from the run, report links, age warning, date formats, print header and footer; PDFs checked page by page in English and French; toggle and phone width (390 px) checked in Chromium.
- Guards: platform, missing targets file, TenantWide without confirmation, synced folder, synthetic-folder refusal.
- `Get-Help .\Invoke-Scope.ps1` (1.6.1): synopsis, parameters and repository link. Before 1.6.1 the help block sat directly under `#Requires` and PowerShell ignored it, so `Get-Help` showed only the syntax.

**Not executed yet:**

- Anything that needs a tenant (Probe, Kickoff, Collect, Cleanup against Purview). Run Probe first.
- Windows PowerShell 5.1: the syntax is kept 5.1-compatible, but run `tests\Test-ScopeOffline.ps1` there before first use.
