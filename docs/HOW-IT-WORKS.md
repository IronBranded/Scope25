# How it works

Detail behind the README: what each mode does, what Report produces, where everything is saved and the safety rules built into the script.

## Modes

Purview scans take hours to days, so the script runs in four modes, plus a one-time Probe. Every mode reads and writes `state.json` in the run folder, so you can stop and resume at any point.

| Mode | When to run it | What it does | Needs M365 sign-in |
|---|---|---|---|
| `Probe` | Once per tenant and module version, **before the first engagement** (test tenant), and again in the incident tenant for its prerequisites | Checks licensing, roles and search permissions filters, and lists the manual checks. Also checks the output shapes Microsoft doesn't document (Content Explorer columns, search statistics format, SensitiveType per workload, accent handling, Test-DataClassification output) and lists any fix needed. Creates only short-lived statistics-only searches and removes them. | Yes (Windows) |
| `Kickoff` | Once, at the start | Prechecks (module, roles, licensing, target existence), SIT discovery, optional custom SITs, compliance searches, temporary label + **simulation-only** auto-labeling policies, Content Explorer export | Yes (Windows) |
| `Collect` | Every few hours, until only the portal exports of simulation matches are pending | Saves search statistics and simulation snapshots, resumes Content Explorer paging, retests pending custom SITs. Safe to re-run. | Yes (Windows) |
| `Report` | Any time; offline | Builds `report\report.html` (English and French, with a toggle), a PDF in each language, executive pie charts and masked `findings.csv`, `bundles.csv` and `reconciliation.csv` from the run folder only, including any portal exports placed in `manual-imports\`. Also writes a separate **breach obligations guide** for executives (`breach-guide.html` and PDFs; general information, not legal advice). | No (Windows or macOS) |
| `Cleanup` | Once, after the report is reviewed and retained | Refuses to run until all results are saved, the report is current and file hashes verify. Then deletes the searches, policies, label policy and label. | Yes (Windows) |

**Probe output.** Probe writes `Downloads\CSDC-Probe_<timestamp>\probe-summary.txt` and `probe.json`. Every FAIL or WARN line comes with the fix (for example, which role group to add, or which column name to add to `$script:CeLocationColumns`). The *Manual checks* block lists the commands for the settings Probe can't read. Delete the sample from the test location afterwards.

**Large target lists.** With more than 50 targets in one workload, Content Explorer switches to one export per SIT and workload. It keeps only records inside your targets and never writes the others to disk. If such an export would exceed 100,000 records, or its records carry no recognisable location, it falls back to one export per target automatically.

**Choosing the run folder.** Without `-OutputPath`, every mode after Kickoff uses the most recent `CSDC-Report_*` folder in Downloads, and asks you to confirm if there is more than one.

**Portal exports.** Report checks the columns of each CSV in `manual-imports\` and lists anything it skipped, with the reason.

## The report

Re-run Report after every Collect and after adding files to `manual-imports\`.

**How it reads.**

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

## Breach obligations guide (separate document)

Report also writes `breach-guide.html`, with `breach-guide.pdf` and `breach-guide.fr.pdf` (or `.en.pdf`), next to the report. It gives executives general information on Canadian private-sector breach notification requirements:

- what PIPEDA, Quebec's private-sector Act (Law 25), Alberta's PIPA and British Columbia's PIPA require: thresholds, who to notify, timing, records and penalties;
- which law can apply, including the gap for employee records in provinces without their own private-sector law;
- obligations outside privacy law (card brands, insurance, contracts, securities, regulated sectors);
- what the findings report can and cannot tell counsel;
- questions to ask counsel, changes to watch, and official sources.

It is **general information, not legal advice**, and says so on the cover band, on the cover, in section 1, on every page and at the end. It contains no finding from the run (no counts, locations, accounts or values), so it can circulate more widely than the report. The findings report links to it.

The legal content is dated (review date in the guide and in `state.json`). When it is more than 180 days old at generation time, the guide carries an out-of-date warning on the cover and in section 1, and Report logs a warning. Update the guide in `Invoke-Scope.ps1` (region *Breach obligations guide*) after checking the sources it lists, and have counsel review it, especially the French.

## CSV exports

Report also writes three masked CSVs to `report\`:

| File | One row per | For |
|---|---|---|
| `findings.csv` | location × detector, document type or coverage gap | Counsel and privacy: sortable list of where the data is |
| `bundles.csv` | file where identifiers co-occur | First files to review (SIN with address or name, ID with financial data, two or more strong identifiers) |
| `reconciliation.csv` | location × SIT where Content Explorer and searches disagree | Spotting stale indexes and the Exchange SensitiveType gap |

Cells that start with `=`, `+`, `-` or `@` are prefixed with `'` so spreadsheets don't run them as formulas.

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
