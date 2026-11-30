#Requires -Version 5.1

<#
.SYNOPSIS
    Project S.C.O.P.E. - Swift Classification Of Post-Exfiltration Data.

.DESCRIPTION
    Shows WHERE Canadian sensitive data is stored in Microsoft 365 cloud locations (SharePoint
    Online, OneDrive, Exchange Online) using Microsoft Purview's built-in classifiers. Purview scans
    take hours to days, so the workflow is asynchronous and resumable:

      Kickoff  Preconditions, sensitive information type (SIT) discovery, optional gap SITs,
               statistics-only compliance searches, auto-labeling SIMULATION (never enforced),
               Content Explorer export. Writes state.json and exits.
      Collect  Resumable and idempotent. Saves search statistics, simulation snapshots and any
               remaining Content Explorer pages to the run folder. Re-run until nothing is pending.
      Report   Offline. Builds report\report.html and report\report.pdf from the run folder only,
               plus breach-guide.html and PDFs: a separate guide to Canadian breach notification
               obligations (general information for executives, not legal advice, no findings).
      Cleanup  Gated. Removes the Purview objects this run created; custom SITs only on request.
      Probe    Run once in a test tenant before relying on the tool. Checks the undocumented output
               shapes this script depends on (Content Explorer columns, search statistics format,
               SensitiveType behaviour, accents) and writes probe.json. Creates only short-lived
               statistics-only searches, which it removes.

    Out of scope: audit-log / exfiltration proof, devices and endpoints, label enforcement.
    Purview stores results in the service only; this script is what saves them locally.

.PARAMETER Mode
    Kickoff | Collect | Report | Cleanup | Probe.

.PARAMETER Scope
    Kickoff only. Selected (default, needs -TargetsCsv) or TenantWide (needs -ConfirmTenantWide).

.PARAMETER TargetsCsv
    Kickoff only. CSV with columns Type (Site | OneDrive | Mailbox) and Identifier, plus optional
    OwnerUpn for OneDrive rows (needed for the OneDrive auto-labeling simulation).

.PARAMETER ConfirmTenantWide
    Required with -Scope TenantWide. Acknowledges duration, volume and eDiscovery job limits.

.PARAMETER OutputPath
    Run folder. Kickoff: created (must be new or empty). Other modes: an existing run folder.
    When omitted, Kickoff creates <Downloads>\CSDC-Report_<yyyyMMdd-HHmmss> (UTC) and the other
    modes use the most recent CSDC-Report_* folder in Downloads.

.PARAMETER AllowSyncedFolder
    Allow a run folder inside OneDrive or another cloud-synced folder. Exported scan data would
    then sync to the cloud. Avoid.

.PARAMETER PublisherName
    Publisher name written into the custom SIT rule package (default 'Project SCOPE').

.PARAMETER IncludeCustomSits
    Kickoff only. Deploy the gap SITs (rule package + keyword dictionary), test them with
    Test-DataClassification and roll back automatically if none pass.

.PARAMETER IncludeExchangeSimulation
    Kickoff only. Also create an Exchange auto-labeling simulation. Off by default because Exchange
    auto-labeling evaluates mail in transit during the simulation window, not mailbox contents.

.PARAMETER SkipContentExplorer
    Kickoff only. Skip the Content Explorer export.

.PARAMETER SkipSimulation
    Kickoff only. Skip the temporary label and the auto-labeling simulation.

.PARAMETER SkipSearches
    Kickoff only. Skip the statistics-only compliance searches (and Selected-scope target
    existence validation, which uses a search).

.PARAMETER DocTypeSearches
    Kickoff only. Document-type supporting layer (statistics-only searches built from the printed
    labels of official forms and statements). Both (default) runs a Structure query (form text) and,
    for forms that carry a SIN, a Validated query (form text AND the built-in Canada SIN SIT at 75+).
    Structure | Validated | None restrict it.

.PARAMETER IncludeNames
    Kickoff, Selected scope only. Also export the built-in "All full names" named entity from
    Content Explorer, used only to corroborate item-level bundles (SIN + address + name). Needs E5
    and advanced classification; refused tenant-wide because the export would be enormous.

.PARAMETER CeExportMode
    Kickoff only. Auto (default) | PerTarget | Workload. PerTarget runs one Content Explorer export per
    SIT and target. Workload runs one export per SIT and workload and keeps only records inside the
    selected targets (out-of-scope records are never written). Auto picks Workload when a workload has
    more than 50 targets, and falls back to PerTarget if the workload export would be too large.

.PARAMETER ProbeLocation
    Probe only. A SharePoint or OneDrive URL, or a mailbox address, holding the synthetic test file that
    Probe writes (probe-sample-T4-SYNTHETIC.txt). Without it, Probe skips the search checks.

.PARAMETER ProbeMinutes
    Probe only. Minutes to wait for the probe searches (default 10).

.PARAMETER SkipLicenseCheck
    Kickoff only. Skip the optional Microsoft Graph licensing check.

.PARAMETER SignInUpn
    Optional sign-in hint passed to Connect-IPPSSession. The operator recorded in state.json and
    the report is ALWAYS read back from the signed-in session, never from this value.

.PARAMETER PollMinutes
    Kickoff/Collect. Minutes to keep polling searches before saving and exiting (default 20; 0 = no
    waiting).

.PARAMETER RemoveCustomSits
    Cleanup only. Also remove the custom SIT rule package and keyword dictionary created by this run.

.PARAMETER ReportLanguage
    Report only. EN (default) or FR: the language report.html and breach-guide.html open in and the
    language of report.pdf and breach-guide.pdf. Both languages are always in the HTML files (toggle)
    and the other language is written as report.fr.pdf / breach-guide.fr.pdf (or .en.pdf).

.PARAMETER AttemptUnsupportedPlatform
    Try Kickoff/Collect/Cleanup on macOS or Linux even though Microsoft Learn states that
    Connect-IPPSSession is not available in PowerShell 7 on those platforms.

.EXAMPLE
    .\Invoke-Scope.ps1 -Mode Probe -ProbeLocation https://contoso.sharepoint.com/sites/ScopeTest

.EXAMPLE
    .\Invoke-Scope.ps1 -Mode Kickoff -TargetsCsv .\targets.csv

.EXAMPLE
    .\Invoke-Scope.ps1 -Mode Kickoff -Scope TenantWide -ConfirmTenantWide -IncludeCustomSits

.EXAMPLE
    .\Invoke-Scope.ps1 -Mode Collect -PollMinutes 30

.EXAMPLE
    .\Invoke-Scope.ps1 -Mode Report

.EXAMPLE
    .\Invoke-Scope.ps1 -Mode Report -ReportLanguage FR

.EXAMPLE
    .\Invoke-Scope.ps1 -Mode Cleanup -RemoveCustomSits

.NOTES
    Built against Microsoft Learn documentation (October 2026). Read docs\LIMITATIONS.md before every
    engagement: several cmdlet behaviours used here are undocumented and must be verified in the tenant.

.LINK
    https://github.com/IronBranded/Project-SCOPE
#>
[CmdletBinding(SupportsShouldProcess = $true, ConfirmImpact = 'High')]
param(
    [Parameter(Mandatory = $true)]
    [ValidateSet('Kickoff', 'Collect', 'Report', 'Cleanup', 'Probe')]
    [string]$Mode,

    [ValidateSet('Selected', 'TenantWide')]
    [string]$Scope = 'Selected',

    [string]$TargetsCsv,

    [switch]$ConfirmTenantWide,

    [string]$OutputPath,

    [switch]$AllowSyncedFolder,

    [ValidateLength(1, 64)]
    [string]$PublisherName = 'Project SCOPE',

    [switch]$IncludeCustomSits,

    [switch]$IncludeExchangeSimulation,

    [switch]$SkipContentExplorer,

    [switch]$SkipSimulation,

    [switch]$SkipSearches,

    [ValidateSet('Both', 'Structure', 'Validated', 'None')]
    [string]$DocTypeSearches = 'Both',

    [switch]$IncludeNames,

    [ValidateSet('Auto', 'PerTarget', 'Workload')]
    [string]$CeExportMode = 'Auto',

    [string]$ProbeLocation,

    [ValidateRange(1, 120)]
    [int]$ProbeMinutes = 10,

    [switch]$SkipLicenseCheck,

    [string]$SignInUpn,

    [ValidateRange(0, 1440)]
    [int]$PollMinutes = 20,

    [switch]$RemoveCustomSits,

    [ValidateSet('EN', 'FR')]
    [string]$ReportLanguage = 'EN',

    [switch]$AttemptUnsupportedPlatform
)

$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'

#region ---------------------------------------------------------------- Configuration
# Every value below was checked against Microsoft Learn in October 2026. Re-verify before each
# engagement (docs\LIMITATIONS.md lists the source and confidence of each).
$script:Cfg = @{
    ToolName                 = 'Project S.C.O.P.E.'
    ToolVersion              = '1.6.1'
    FolderPrefix             = 'CSDC-Report_'
    ObjectPrefix             = 'SCOPE'
    MinExoModule             = '3.9.0'      # compliance search cmdlets need 3.9.0+ and -EnableSearchOnlySession
    # FOLDERID_Downloads (KNOWNFOLDERID, Microsoft Learn). Also the value name under
    # HKCU\Software\Microsoft\Windows\CurrentVersion\Explorer\User Shell Folders.
    DownloadsFolderId        = '374DE290-123F-4565-9164-39C4925E467B'
    # eDiscovery limits (Microsoft Learn "Limits in eDiscovery")
    SearchMaxLocations       = 1000         # recommended max locations per targeted search
    SearchMaxLocationChars   = 8000         # site URL characters count toward the 10,000-char query limit
    SearchMaxConcurrent      = 20           # 25 concurrent processes per user (standard); keep headroom
    SearchMaxConcurrentTenantWide = 4       # 5 concurrent tenant-wide processes per user
    SearchDailyJobWarn       = 400          # 500 jobs per day per organization (standard)
    # Auto-labeling limits (Microsoft Learn "Automatically apply a sensitivity label")
    SpoSitesPerPolicy        = 1000         # explicitly selected SharePoint sites per policy
    OneDriveUsersPerPolicy   = 100          # explicitly selected OneDrive users/groups per policy
    ExchangeSendersPerPolicy = 100          # not documented: conservative
    MaxAutoLabelPolicies     = 100          # per tenant
    RuleConfidences          = @(75, 85)    # Medium and High, one rule each
    # Content Explorer (Export-ContentExplorerData)
    CePageSize               = 1000         # 1..10000
    CeWorkloads              = @('SPO', 'ODB', 'EXO')
    TokenRefreshMinutes      = 10           # reconnect when the token has less than this left (~1 h tokens)
    # Compliance search query: count range 1+, confidence 75+ (Medium and High)
    SearchQueryBuiltIn       = 'SensitiveType:"{0}|1..|75.."'   # {0} = built-in SIT name (documented syntax)
    SearchQueryCustom        = 'SensitiveType:"{0}|1..|75.."'   # {0} = custom SIT GUID (custom SITs need the ID)
    # Document-type queries: 100 operators and 10,000 characters per query (site URLs included), so
    # keep headroom for SharePoint batches (SearchMaxLocationChars) and search permission filters.
    DocTypeMaxQueryChars     = 1900
    DocTypeMaxOperators      = 90
    DocTypeSinSitPattern     = '^Canada social insurance number$'   # built-in SIT used by the Validated variant
    # Content Explorer export strategy (-CeExportMode Auto)
    CeTargetsPerWorkloadMax  = 50           # above this many targets in one workload, export per workload and filter locally
    CeWorkloadExportMaxRecords = 100000     # larger workload exports fall back to per-target jobs
    NamesSitPattern          = '^All full names$'   # built-in named entity, corroboration only (-IncludeNames)
    # Coverage: image files are invisible to SITs and keyword search unless Purview OCR is enabled
    ImageExtensions          = @('jpg', 'jpeg', 'png', 'tif', 'tiff', 'bmp', 'gif', 'heic', 'heif')
    # Content Explorer vs compliance search reconciliation
    ReconcileMinItems        = 5            # ignore gaps where both sources are below this
    ReconcileRatio           = 3            # flag when one source is this many times the other
    # Probe mode
    ProbeFolderPrefix        = 'CSDC-Probe_'
    # Prerequisite notes (Microsoft Learn "Automatically apply a sensitivity label": pre-flight checklist and
    # "What simulation mode does and doesn't do"). Logged at Kickoff when simulation runs, and listed by Probe.
    SimulationAlertNote      = 'Auto-labeling simulation still triggers alert policies configured on auto-labeling or sensitive information type activity. Tell the SOC before Kickoff, or scope those alert policies for the run.'
    SpoLabelsNote            = 'Auto-labeling in SharePoint and OneDrive needs sensitivity labels enabled for Office files ((Get-SPOTenant).EnableAIPIntegration = True); PDF support ((Get-SPOTenant).EnableSensitivityLabelforPDF = True) lets it evaluate PDFs. Without them, policies can run and match nothing, with no error.'
    # Custom SIT service-test retries (propagation is not instant)
    CustomSitTestAttempts    = 6
    CustomSitTestDelaySec    = 90
    KeywordDictionaryName    = 'SCOPE-CA-FinancialInstitutions'
}

# Built-in SIT selection. Names are never guessed: these patterns are matched against the tenant's own
# Get-DlpSensitiveInformationType output and only Publisher = 'Microsoft Corporation' entries are kept.
$script:SitSelectors = @(
    @{ Pattern = '^Canada';                                Why = 'Canadian identifier (name starts with "Canada")' }
    @{ Pattern = '^Canadian';                              Why = 'Canadian identifier (name starts with "Canadian")' }
    @{ Pattern = '^Credit card number$';                   Why = 'Payment card number (Luhn-validated built-in)' }
    @{ Pattern = '^International Banking Account Number';  Why = 'Related bank type (IBAN)' }
)

# Payments Canada institution numbers used as the closed-list lever of the PAD / void-cheque SIT.
# VERIFY AGAINST ISSUER DOCUMENTATION (Payments Canada financial institutions directory) before use.
$script:InstitutionNumbers = @(
    '001', '002', '003', '004', '006', '010', '016', '030', '039', '117', '177', '219', '260', '320',
    '540', '614', '621', '623', '809', '815', '828', '829', '837', '879', '889', '899'
)

# Long bank / issuer name list goes into a keyword dictionary (New-DlpKeywordDictionary), not inline.
# Entities (&#233; etc.) keep this file pure ASCII so Windows PowerShell 5.1 reads it correctly.
$script:FinancialInstitutionTerms = @(
    'Royal Bank of Canada', 'Banque Royale du Canada', 'Banque Royale', 'Toronto-Dominion Bank', 'TD Canada Trust',
    'Banque TD', 'Bank of Montreal', 'Banque de Montr&#233;al', 'Bank of Nova Scotia', 'Scotiabank', 'Banque Scotia',
    'Canadian Imperial Bank of Commerce', 'Banque Canadienne Imp&#233;riale de Commerce', 'National Bank of Canada',
    'Banque Nationale du Canada', 'Banque Nationale', 'Desjardins', 'Caisse Desjardins', 'Mouvement Desjardins',
    'caisse populaire', 'Laurentian Bank', 'Banque Laurentienne', 'HSBC Bank Canada', 'Tangerine', 'Simplii Financial',
    'EQ Bank', 'Equitable Bank', 'Banque &#201;quitable', 'ATB Financial', 'Canadian Western Bank',
    'Banque canadienne de l''Ouest', 'Manulife Bank', 'Banque Manuvie', 'Coast Capital', 'Vancity',
    'Meridian Credit Union', 'Alterna Savings', 'PC Financial', 'Services financiers le Choix du Pr&#233;sident',
    'Peoples Trust', 'Wealthsimple', 'KOHO', 'Interac', 'Payments Canada', 'Paiements Canada', 'credit union'
)

# Content Explorer export record columns are not documented. These aliases are tried in order; adjust
# them after looking at a real export (Report lists the columns it saw).
$script:CeLocationColumns = @('SiteUrl', 'SiteURL', 'Site', 'Location', 'UserPrincipalName', 'Upn', 'Mailbox', 'ContainerUrl', 'FolderPath')
$script:CeItemColumns     = @('FileUrl', 'FileURL', 'Url', 'Path', 'FilePath', 'FileName', 'Name', 'Subject', 'ItemName', 'Title')

# Schema for CSVs the operator exports by hand from the Purview portal into manual-imports\.
# A file is accepted if it has at least one location column. Aliases are case-insensitive.
$script:ManualImportSchema = @{
    LocationColumns = @('Location', 'Item URL', 'ItemUrl', 'File URL', 'FileUrl', 'Url', 'Path', 'File path', 'Site URL', 'SiteUrl', 'Document link', 'Mailbox')
    SitColumns      = @('Sensitive info types', 'Sensitive information types', 'SensitiveInfoTypes', 'Sensitive info type', 'SIT', 'Classifiers')
    PolicyColumns   = @('Policy', 'Policy name', 'PolicyName')
    WorkloadColumns = @('Workload', 'Location type', 'Source')
}

# Supporting layer (kept separate from SIT counts): document-type searches, statistics only.
# A document matches when EVERY group matches (AND); the terms inside a group are alternatives (OR).
# Group 1 is the form title; the other groups are printed box or section labels. Phrases were copied
# from the official blank forms and real issued samples (sources in docs\IDENTIFIERS.md) and avoid
# apostrophes, hyphens, commas and slashes, which the eDiscovery index drops or tokenizes unevenly.
# Accented phrases get an unaccented twin automatically. Validated = $true adds a second query that
# also requires the built-in Canada SIN SIT (count 1+, confidence 75+): blank templates, guides and
# SIN-less copies drop out of it. Keyword search is case-insensitive (Microsoft Learn), so short
# brand or code tokens are only used next to strong structure groups.
$script:DocTypes = @(
    [ordered]@{ Key = 'T4'; Name = 'T4 slip - Statement of Remuneration Paid'; Category = 'Employment income slip (CRA)'; Tier = 2; Validated = $true
        Groups = @(
            @('"Statement of Remuneration Paid"', '"&#201;tat de la r&#233;mun&#233;ration pay&#233;e"'),
            @('"Income tax deducted"', '"Imp&#244;t sur le revenu retenu"'),
            @('"insurable earnings"', '"pensionable earnings"', '"Gains assurables"', '"ouvrant droit &#224; pension"'))
        Carries = 'Employee name and address, SIN (box 12), employer payroll account BN + RP (box 54), employment income and deductions'
        FalsePositives = 'Blank slips and payroll guides match Structure only. T4 Summary (Summary of Remuneration Paid) is excluded by the title.'
        Source = 'CRA T4 slip, bilingual, form code "T4 (yy)"; CRA T619 T4 specification' }
    [ordered]@{ Key = 'RL1'; Name = 'RL-1 slip - Revenus d''emploi et revenus divers'; Category = 'Employment income slip (Revenu Qu&#233;bec)'; Tier = 2; Validated = $true
        Groups = @(
            @('"Relev&#233; 1"', '"RL 1"'),
            @('"Imp&#244;t du Qu&#233;bec retenu"', '"Qu&#233;bec income tax"'),
            @('"Salaire admissible"', '"Pensionable salary or wages"', '"Eligible salary or wages"'))
        Carries = 'Individual name and address, SIN, employment income, QPP / QPIP / EI contributions'
        FalsePositives = 'Revenu Qu&#233;bec guides (RL-1.G) quote the box labels and match Structure only.'
        Source = 'Revenu Qu&#233;bec RL-1 slip, form code "RL-1 (yyyy-mm)"' }
    [ordered]@{ Key = 'ROE'; Name = 'Record of Employment (ROE)'; Category = 'Employment separation record (Service Canada)'; Tier = 2; Validated = $true
        Groups = @(
            @('"Record of Employment"'),
            @('"insurable hours"', '"insurable earnings"', '"Heures assurables"', '"R&#233;mun&#233;ration assurable"'),
            @('"Reason for issuing"', '"First day worked"', '"Last day for which paid"'))
        Carries = 'Employee name and address, SIN (block 8), insurable earnings and hours, reason for separation'
        FalsePositives = 'ROE guides quote the block labels and match Structure only.'
        Source = 'Service Canada ROE form, blocks 1-18' }
    [ordered]@{ Key = 'PayStub'; Name = 'Pay stub or earnings statement'; Category = 'Payroll document'; Tier = 3; Validated = $false
        Groups = @(
            @('"pay stub"', 'paystub', '"pay statement"', '"earnings statement"', '"talon de paie"', '"bulletin de paie"', '"relev&#233; de paie"', '"relev&#233; de salaire"'),
            @('"Net pay"', '"Gross pay"', '"Gross earnings"', '"salaire net"', '"salaire brut"', '"paie nette"'),
            @('"Year to date"', 'YTD', '"Cumul annuel"', 'cumulatif'))
        Carries = 'Employee name, pay and deductions; some layouts add an employee number, a partial SIN or direct-deposit details'
        FalsePositives = 'Payroll vendor templates and HR policy documents. No Validated variant: full SINs are rarely printed on stubs.'
        Source = 'No official template (vendor layouts vary); terms from common Canadian payroll layouts' }
    [ordered]@{ Key = 'T4A'; Name = 'T4A slip - Pension, Retirement, Annuity and Other Income'; Category = 'Contractor / pension income slip (CRA)'; Tier = 2; Validated = $true
        Groups = @(
            @('"Statement of Pension Retirement Annuity and Other Income"', '"&#201;tat du revenu de pension"'),
            @('"Income tax deducted"', '"Imp&#244;t sur le revenu retenu"'),
            @('"Fees for services"', '"Pension or superannuation"', '"Self employed commissions"', '"Lump sum payments"', '"Honoraires ou autres sommes"', '"Prestations de retraite ou autres pensions"', '"Paiements forfaitaires"'))
        Carries = 'Recipient name and address, SIN (box 012) or recipient business number (box 013), payer BN + RP (box 061), pension, fees or commission amounts'
        FalsePositives = 'Blank slips and guides match Structure only. Recipients identified only by a business number (box 013) have no SIN and drop out of Validated.'
        Source = 'CRA T4A slip, bilingual, form code "T4A (yy)"; CRA T619 T4A specification' }
    [ordered]@{ Key = 'T5018'; Name = 'T5018 slip - Statement of Contract Payments'; Category = 'Contractor payment slip (CRA)'; Tier = 2; Validated = $true
        Groups = @(
            @('"Statement of Contract Payments"', '"&#201;tat des paiements contractuels"'),
            @('"Construction subcontractor payments"', '"For the period ending"', '"sous traitant de la construction"', '"p&#233;riode se terminant"'),
            @('"program account number"', '"compte de programme"', '"Social insurance number"', '"assurance sociale"'))
        Carries = 'Recipient name and address, SIN or recipient program account BN + RT (box 24), payer BN + RZ, subcontractor payments (box 22)'
        FalsePositives = 'Most T5018 recipients are businesses (BN, no SIN); only individual subcontractors carry a SIN, so expect Validated to be much lower than Structure.'
        Source = 'CRA T5018 slip, bilingual, form code "T5018 (yy)"; CRA T619 T5018 specification' }
    [ordered]@{ Key = 'T4RSP'; Name = 'T4RSP slip - Statement of RRSP Income'; Category = 'Retirement income slip (CRA)'; Tier = 2; Validated = $true
        Groups = @(
            @('"Statement of RRSP Income"', '"Retrait et paiements de conversion"'),
            @('"Income tax deducted"', '"Imp&#244;t sur le revenu retenu"'),
            @('"Refund of premiums"', '"Withdrawal and commutation payments"', '"Remboursement de primes"', '"Contract number"', '"Num&#233;ro de contrat"'))
        Carries = 'Recipient name and address, SIN (box 12), spouse SIN (box 36), contract number (box 14), RRSP withdrawals'
        FalsePositives = 'Financial-institution guides and blank slips match Structure only.'
        Source = 'CRA T4RSP slip, bilingual, form code "T4RSP (yy)"' }
    [ordered]@{ Key = 'T4RIF'; Name = 'T4RIF slip - Income from a Registered Retirement Income Fund'; Category = 'Retirement income slip (CRA)'; Tier = 2; Validated = $true
        Groups = @(
            @('"Registered Retirement Income Fund"', '"fonds enregistr&#233; de revenu de retraite"'),
            @('"Income tax deducted"', '"Imp&#244;t sur le revenu retenu"'),
            @('"Taxable amounts"', '"Excess amount"', '"Montants imposables"', '"Montants exc&#233;dent"'),
            @('"Contract number"', '"Num&#233;ro de contrat"'))
        Carries = 'Recipient name and address, SIN (box 12), spouse SIN (box 32), contract number (box 14), RRIF payments'
        FalsePositives = 'RRIF planning material rarely carries all four groups; blank slips match Structure only.'
        Source = 'CRA T4RIF slip, bilingual, form code "T4RIF (yy)"' }
    [ordered]@{ Key = 'RL2'; Name = 'RL-2 slip - Revenus de retraite et rentes'; Category = 'Retirement income slip (Revenu Qu&#233;bec)'; Tier = 2; Validated = $true
        Groups = @(
            @('"Relev&#233; 2"', '"RL 2"'),
            @('"Revenus de retraite et rentes"', '"Retirement and annuity income"'),
            @('"Imp&#244;t du Qu&#233;bec retenu"', '"Qu&#233;bec income tax"'))
        Carries = 'Beneficiary name and address, SIN, contributing spouse SIN (box N), pension and RRSP / RRIF income'
        FalsePositives = 'Revenu Qu&#233;bec guides (RL-2.G) match Structure only.'
        Source = 'Revenu Qu&#233;bec RL-2 slip, form code "RL-2 (yyyy-mm)"' }
    [ordered]@{ Key = 'T5'; Name = 'T5 slip - Statement of Investment Income'; Category = 'Investment income slip (CRA)'; Tier = 2; Validated = $true
        Groups = @(
            @('"Statement of Investment Income"', '"&#201;tat des revenus de placement"'),
            @('"Recipient identification number"', '"identification du b&#233;n&#233;ficiaire"'),
            @('"Interest from Canadian sources"', '"Int&#233;r&#234;ts de source canadienne"', '"eligible dividends"', '"dividendes d&#233;termin&#233;s"'))
        Carries = 'Recipient name and address, SIN or BN (box 22), recipient account number (box 29), transit (box 28), investment income'
        FalsePositives = 'Blank slips and brokerage guides match Structure only.'
        Source = 'CRA T5 slip, bilingual, form code "T5 (mm/yy)"' }
    [ordered]@{ Key = 'TD1'; Name = 'TD1 - Personal Tax Credits Return (federal or provincial)'; Category = 'Hiring form, employee to employer (CRA)'; Tier = 1; Validated = $true
        Groups = @(
            @('"Personal Tax Credits Return"', '"D&#233;claration des cr&#233;dits"'),
            @('"Basic personal amount"', '"Montant personnel de base"'),
            @('"Total claim amount"', '"Montant total de la demande"'))
        Carries = 'When completed: name, date of birth, address, postal code, SIN, employee number, dependants and disability claims (an identity bundle)'
        FalsePositives = 'Blank TD1 forms in HR onboarding libraries match Structure only and usually dominate it.'
        Source = 'CRA TD1 (form code "TD1 E (yy)" / "TD1 F (yy)") and provincial TD1AB...TD1YT forms' }
    [ordered]@{ Key = 'TD1Prov'; Name = 'Provincial or territorial TD1 (TD1AB ... TD1YT)'; Category = 'Hiring form, employee to employer (CRA)'; Tier = 1; Validated = $true
        Groups = @(
            @('TD1AB', 'TD1BC', 'TD1MB', 'TD1NB', 'TD1NL', 'TD1NS', 'TD1NT', 'TD1NU', 'TD1ON', 'TD1PE', 'TD1SK', 'TD1YT'),
            @('"Personal Tax Credits Return"', '"D&#233;claration des cr&#233;dits"'),
            @('"Basic personal amount"', '"Montant personnel de base"'))
        Carries = 'Same as the federal TD1 (name, date of birth, address, SIN). Subset of the TD1 row; there is no TD1QC (Quebec uses TP-1015.3)'
        FalsePositives = 'Federal TD1 pages that list the provincial form codes would match; blank forms match Structure only.'
        Source = 'CRA provincial TD1 forms, form code printed as "TD1ON E (yy)" etc.' }
    [ordered]@{ Key = 'TP1015'; Name = 'TP-1015.3 - Source Deductions Return (Quebec TD1 equivalent)'; Category = 'Hiring form, employee to employer (Revenu Qu&#233;bec)'; Tier = 1; Validated = $true
        Groups = @(
            @('"Source Deductions Return"', '"D&#233;claration pour la retenue"'),
            @('"Basic personal amount"', '"Montant personnel de base"'),
            @('"Additional income tax to be withheld"', '"Retenue suppl&#233;mentaire"'))
        Carries = 'When completed: name, date of birth, SIN, employee number, dependants and disability claims'
        FalsePositives = 'Blank forms in onboarding libraries match Structure only.'
        Source = 'Revenu Qu&#233;bec TP-1015.3 (French) and TP-1015.3-V (English), prescribed form' }
    [ordered]@{ Key = 'NOA'; Name = 'Notice of Assessment (personal income tax)'; Category = 'Tax assessment'; Tier = 2; Validated = $false
        Groups = @(
            @('"Notice of Assessment"', '"Avis de cotisation"'),
            @('"Taxable income"', '"Net income"', '"Revenu imposable"', '"Revenu net"'),
            @('"Balance from this assessment"', '"Total income tax deducted"', '"Total credits"', '"Solde de cette cotisation"'))
        Carries = 'Name, address, income, tax balance and refund details. The current CRA notice masks the SIN completely (XXX XXX XXX), so there is no Validated variant'
        FalsePositives = '"Avis de cotisation" is also used for professional and municipal dues; the income groups filter most of them.'
        Source = 'CRA Notice of Assessment (issued sample); French labels to be verified on an issued notice' }
    [ordered]@{ Key = 'Telecom'; Name = 'Telecom or ISP statement (major Canadian carriers)'; Category = 'Proof-of-address / account statement'; Tier = 3; Validated = $false
        Groups = @(
            @('"Vid&#233;otron"', 'TELUS', 'Koodo', '"Virgin Plus"', '"Virgin Mobile"', '"Bell Canada"', '"Bell Mobility"', '"Bell Mobilit&#233;"', '"Rogers Communications"', '"Rogers Wireless"', '"Fido Solutions"', '"Freedom Mobile"', '"Public Mobile"', '"Lucky Mobile"', 'Chatr', 'Fizz', 'Cogeco', 'Eastlink', 'SaskTel'),
            @('"Account number"', '"Num&#233;ro de compte"', '"Customer ID"', '"Client ID"', '"Num&#233;ro de client"'),
            @('"Amount due"', '"Total due"', '"Montant d&#251;"', '"Total &#224; payer"', '"Montant &#224; payer"', '"Solde &#224; payer"', '"Due date"', '"Date limite de paiement"'),
            @('"Monthly charges"', '"Monthly services"', '"Usage summary"', '"Frais mensuels"', '"Services mensuels"', '"Long distance"', '"Interurbain"', '"Itin&#233;rance"'))
        Exclude = @('"Bell Business"', '"Bell Affaires"', '"Rogers for Business"', '"TELUS Business"', '"TELUS Affaires"', '"Vid&#233;otron Affaires"', '"Vid&#233;otron Business"')
        Carries = 'Subscriber name, service address, account number, phone numbers, usage and call details. Used as proof of address in identity fraud; account details support SIM-swap and account-takeover social engineering'
        FalsePositives = 'Corporate telecom invoices in accounts payable are the main source; business-branded invoices are excluded, but employee expense claims with personal bills remain (they are personal data). Bare Bell, Rogers and Fido are not used as anchors (common words and surnames).'
        Source = 'Carrier bill explainers (Bell One Bill, Rogers invoice summary, TELUS e.Bill, Fido monthly bill); no single official template' }
    # Escalation flag (project spec): Indian Status certificates are escalated, never handled routinely.
    # Card field labels are not published; anchors are the official card names plus the registration
    # vocabulary. Recall matters more than precision here, so policy text that names the card also matches.
    [ordered]@{ Key = 'IndianStatus'; Name = 'Certificate of Indian Status (status card) - ESCALATE'; Category = 'Indigenous status record (Indigenous Services Canada)'; Tier = 2; Validated = $false; Escalate = $true
        Groups = @(
            @('"Certificate of Indian Status"', '"Temporary Confirmation of Registration"', '"Certificat s&#233;curis&#233; de statut"', '"Certificat de statut"'),
            @('"Registration number"', '"Indian Act"', '"Loi sur les Indiens"', '"Indian Registrar"', '"registraire des Indiens"', '"Indigenous Services Canada"', '"Services aux Autochtones Canada"'))
        Carries = 'Name, photo, 9- or 10-digit registration number (3-digit band, family number, 2-digit position), renewal date; confirms registration under the Indian Act'
        FalsePositives = 'HR, payroll and sales-tax exemption procedures that mention the card match too: review every hit. Card copies are usually scans or photos, which only OCR makes searchable (see Coverage).'
        Source = 'Indigenous Services Canada status card verification pages (SCIS, CIS, TCRD); Revenu Qu&#233;bec definition (9- or 10-digit number)' }
)

# Cmdlets each feature needs. RBAC only exposes cmdlets the signed-in account may run, so a missing cmdlet
# is a reliable "missing role" signal (Get-RoleGroupMember hides Global Admins, so membership checks are not).
$script:CapabilityMap = [ordered]@{
    Core            = @{ Cmdlets = @('Get-DlpSensitiveInformationType'); Roles = 'Compliance Administrator, Compliance Data Administrator or Information Protection' }
    ContentExplorer = @{ Cmdlets = @('Export-ContentExplorerData'); Roles = 'Content Explorer List Viewer (also Content Explorer Content Viewer if item names come back empty: Microsoft Learn says it is needed to see item names in list view)' }
    Searches        = @{ Cmdlets = @('New-ComplianceSearch', 'Start-ComplianceSearch', 'Get-ComplianceSearch', 'Remove-ComplianceSearch'); Roles = 'eDiscovery Manager (Compliance Search role)' }
    Simulation      = @{ Cmdlets = @('New-Label', 'New-LabelPolicy', 'New-AutoSensitivityLabelPolicy', 'New-AutoSensitivityLabelRule', 'Set-AutoSensitivityLabelPolicy', 'Get-AutoSensitivityLabelPolicy'); Roles = 'Compliance Administrator or Information Protection Admin' }
    CustomSits      = @{ Cmdlets = @('New-DlpSensitiveInformationTypeRulePackage', 'New-DlpKeywordDictionary', 'Get-DlpKeywordDictionary', 'Test-DataClassification', 'Remove-DlpSensitiveInformationTypeRulePackage'); Roles = 'Compliance Administrator (DLP Compliance Management)' }
    Cleanup         = @{ Cmdlets = @('Remove-ComplianceSearch', 'Remove-AutoSensitivityLabelPolicy', 'Remove-AutoSensitivityLabelRule', 'Remove-LabelPolicy', 'Remove-Label'); Roles = 'eDiscovery Manager and Compliance Administrator' }
}

# Search kinds this tool creates and must collect, report and clean up.
$script:SearchKinds = @('Sit', 'DocType', 'Coverage')

$script:DisclaimerLong = 'This report summarizes automated classification results from Microsoft Purview. Counts are indicative and are not a complete inventory of sensitive data. Built-in detectors can produce false positives and false negatives, and scans may be incomplete, as shown in the scan status table. Results show where sensitive data is stored, not whether it was accessed, copied or exfiltrated. This report does not constitute a legal determination of breach, risk of harm or notification obligations; those require review by legal and privacy counsel. Sensitive values are masked. Handle this document as confidential.'
$script:DisclaimerShort = 'CONFIDENTIAL - Automated Purview classification summary. Indicative counts, not a complete inventory; false positives/negatives possible. Shows where data is stored, not whether it was accessed or exfiltrated. Not a legal determination. Values masked.'
#endregion

#region ---------------------------------------------------------------- General utilities
$script:Mode = $Mode
$script:RunFolder = $null
$script:State = $null
$script:TranscriptPath = $null
$script:ScopeConnectionId = $null
$script:ScopeConnection = $null
$script:Rng = New-Object System.Random

function Write-ScopeLog {
    param([string]$Message, [ValidateSet('INFO', 'WARN', 'ERROR', 'OK', 'STEP')][string]$Level = 'INFO')
    $colors = @{ INFO = 'Gray'; WARN = 'Yellow'; ERROR = 'Red'; OK = 'Green'; STEP = 'Cyan' }
    Write-Host ('[{0}Z] [{1}] {2}' -f [datetime]::UtcNow.ToString('yyyy-MM-dd HH:mm:ss'), $Level, $Message) -ForegroundColor $colors[$Level]
}

function Get-UtcNow { [datetime]::UtcNow.ToString('o') }

function ConvertTo-UtcDateTime {
    param($Value)
    if ($null -eq $Value) { return $null }
    if ($Value -is [datetime]) { return $Value.ToUniversalTime() }
    if ($Value -is [DateTimeOffset]) { return $Value.UtcDateTime }
    $s = [string]$Value
    if ([string]::IsNullOrWhiteSpace($s)) { return $null }
    $styles = [Globalization.DateTimeStyles]::AssumeUniversal -bor [Globalization.DateTimeStyles]::AdjustToUniversal
    $parsed = [datetime]::MinValue
    if ([datetime]::TryParse($s, [Globalization.CultureInfo]::InvariantCulture, $styles, [ref]$parsed)) { return $parsed }
    return $null
}

function ConvertFrom-ScopeEntity {
    # Decodes &#NNN; entities used to keep this script ASCII-only.
    param([string]$Text)
    return [System.Net.WebUtility]::HtmlDecode($Text)
}

function Get-ScopePlatform {
    # Windows PowerShell 5.1 has no $IsWindows/$IsMacOS: use $env:OS there.
    if ($PSVersionTable.PSVersion.Major -lt 6) {
        if ($env:OS -eq 'Windows_NT') { return 'Windows' }
        return 'Unknown'
    }
    if ($IsWindows) { return 'Windows' }
    if ($IsMacOS) { return 'macOS' }
    if ($IsLinux) { return 'Linux' }
    return 'Unknown'
}

function Get-ScopeProp {
    # Reads a property from a dictionary or object, case-insensitively, without throwing.
    param($Object, [string]$Name, $Default = $null)
    if ($null -eq $Object) { return $Default }
    if ($Object -is [System.Collections.IDictionary]) {
        if ($Object.Contains($Name)) { return $Object[$Name] }
        foreach ($k in @($Object.Keys)) { if ([string]$k -ieq $Name) { return $Object[$k] } }
        return $Default
    }
    $p = $Object.PSObject.Properties[$Name]
    if ($p) { return $p.Value }
    return $Default
}

function Get-ScopeFirstProp {
    param($Object, [string[]]$Names)
    foreach ($n in $Names) {
        $v = Get-ScopeProp -Object $Object -Name $n
        if ($null -ne $v -and -not ($v -is [string] -and [string]::IsNullOrWhiteSpace($v))) { return $v }
    }
    return $null
}

function ConvertTo-ScopeData {
    # Converts PSObjects / arrays / JSON results into ordered dictionaries and List[object] so state can be
    # edited and saved identically on Windows PowerShell 5.1 and PowerShell 7 (no -AsHashtable on 5.1).
    param($InputObject, [int]$MaxDepth = 12, [int]$Depth = 0)
    if ($null -eq $InputObject) { return $null }
    if ($InputObject -is [datetime]) { return $InputObject.ToUniversalTime().ToString('o') }
    if ($InputObject -is [DateTimeOffset]) { return $InputObject.UtcDateTime.ToString('o') }
    if ($InputObject -is [string] -or $InputObject -is [char] -or $InputObject -is [bool] -or $InputObject -is [guid]) {
        if ($InputObject -is [guid]) { return $InputObject.ToString() }
        return $InputObject
    }
    if ($InputObject -is [enum]) { return $InputObject.ToString() }
    if ($InputObject -is [ValueType]) { return $InputObject }
    if ($Depth -ge $MaxDepth) { return [string]$InputObject }
    if ($InputObject -is [System.Collections.IDictionary]) {
        $h = [ordered]@{}
        foreach ($k in @($InputObject.Keys)) { $h[[string]$k] = ConvertTo-ScopeData -InputObject $InputObject[$k] -MaxDepth $MaxDepth -Depth ($Depth + 1) }
        return $h
    }
    if ($InputObject -is [System.Collections.IEnumerable]) {
        $list = [System.Collections.Generic.List[object]]::new()
        foreach ($i in $InputObject) { $list.Add((ConvertTo-ScopeData -InputObject $i -MaxDepth $MaxDepth -Depth ($Depth + 1))) }
        return , $list
    }
    $props = @($InputObject.PSObject.Properties | Where-Object { $_.MemberType -match 'Property' })
    if ($props.Count -eq 0) { return [string]$InputObject }
    $h = [ordered]@{}
    foreach ($p in $props) {
        $val = $null
        try { $val = $p.Value } catch { $val = '<unreadable>' }
        $h[$p.Name] = ConvertTo-ScopeData -InputObject $val -MaxDepth $MaxDepth -Depth ($Depth + 1)
    }
    return $h
}

function New-ScopeList { return , ([System.Collections.Generic.List[object]]::new()) }

function Write-ScopeTextFile {
    param([string]$Path, [string]$Content, [switch]$Bom)
    $enc = New-Object System.Text.UTF8Encoding ([bool]$Bom)
    [System.IO.File]::WriteAllText($Path, $Content, $enc)
}

function Get-ScopeRelativePath {
    param([string]$Base, [string]$Path)
    $b = [System.IO.Path]::GetFullPath($Base).TrimEnd('\', '/')
    $p = [System.IO.Path]::GetFullPath($Path)
    if ($p.StartsWith($b, [StringComparison]::OrdinalIgnoreCase)) { return $p.Substring($b.Length).TrimStart('\', '/') }
    return $p
}

function Get-ScopePath {
    # Join-Path with several children on Windows PowerShell 5.1.
    param([string]$Base, [string[]]$Child)
    $p = $Base
    foreach ($c in $Child) { $p = Join-Path $p $c }
    return $p
}

function Add-ScopeHash {
    # SHA256 of every output file goes into logs\hashes.csv.
    param([string]$Path)
    if (-not $script:RunFolder -or -not (Test-Path -LiteralPath $Path)) { return }
    $hashLog = Get-ScopePath $script:RunFolder @('logs', 'hashes.csv')
    if (-not (Test-Path -LiteralPath $hashLog)) { Write-ScopeTextFile -Path $hashLog -Content ("UtcTime,Mode,RelativePath,SHA256,Bytes`r`n") }
    $h = Get-FileHash -LiteralPath $Path -Algorithm SHA256
    $len = (Get-Item -LiteralPath $Path).Length
    $rel = (Get-ScopeRelativePath -Base $script:RunFolder -Path $Path).Replace('"', '""')
    $line = '"{0}","{1}","{2}","{3}","{4}"' -f (Get-UtcNow), $script:Mode, $rel, $h.Hash, $len
    [System.IO.File]::AppendAllText($hashLog, $line + "`r`n", (New-Object System.Text.UTF8Encoding $false))
}

function Remove-ScopeOutputFile {
    # Deletes an output file that Report replaces (the alternate-language PDF) and logs the removal in
    # logs\hashes.csv (SHA256 REMOVED), so Cleanup's hash check does not report it as missing.
    param([string]$Path)
    if (-not (Test-Path -LiteralPath $Path)) { return }
    Remove-Item -LiteralPath $Path -Force
    if (-not $script:RunFolder) { return }
    $hashLog = Get-ScopePath $script:RunFolder @('logs', 'hashes.csv')
    if (-not (Test-Path -LiteralPath $hashLog)) { return }
    $rel = (Get-ScopeRelativePath -Base $script:RunFolder -Path $Path).Replace('"', '""')
    $line = '"{0}","{1}","{2}","{3}","{4}"' -f (Get-UtcNow), $script:Mode, $rel, 'REMOVED', 0
    [System.IO.File]::AppendAllText($hashLog, $line + "`r`n", (New-Object System.Text.UTF8Encoding $false))
}

function Save-ScopeJson {
    param($Object, [string]$Path, [switch]$NoHash)
    $json = ConvertTo-Json -InputObject $Object -Depth 30
    Write-ScopeTextFile -Path $Path -Content $json
    if (-not $NoHash) { Add-ScopeHash -Path $Path }
}

function Read-ScopeJson {
    param([string]$Path)
    $raw = [System.IO.File]::ReadAllText($Path, [System.Text.Encoding]::UTF8)
    if ([string]::IsNullOrWhiteSpace($raw)) { return $null }
    return (ConvertTo-ScopeData -InputObject ($raw | ConvertFrom-Json) -MaxDepth 40)
}

function ConvertTo-ScopeUniformRows {
    # ConvertTo-Csv uses the FIRST object's properties as the header; give every row every column.
    param([object[]]$Rows)
    $cols = [System.Collections.Generic.List[string]]::new()
    foreach ($r in $Rows) {
        $names = if ($r -is [System.Collections.IDictionary]) { @($r.Keys) } else { @($r.PSObject.Properties.Name) }
        foreach ($n in $names) { if (-not $cols.Contains([string]$n)) { $cols.Add([string]$n) } }
    }
    foreach ($r in $Rows) {
        $o = [ordered]@{}
        foreach ($c in $cols) {
            $v = Get-ScopeProp -Object $r -Name $c
            if ($null -ne $v -and -not ($v -is [string]) -and -not ($v -is [ValueType])) { $v = (ConvertTo-Json -InputObject $v -Depth 8 -Compress) }
            $o[$c] = $v
        }
        [pscustomobject]$o
    }
}

function Write-ScopeCsv {
    param([object[]]$Rows, [string]$Path, [switch]$NoHash)
    if (-not $Rows -or $Rows.Count -eq 0) {
        Write-ScopeTextFile -Path $Path -Content '' -Bom
    }
    else {
        $lines = @(ConvertTo-ScopeUniformRows -Rows $Rows | ConvertTo-Csv -NoTypeInformation)
        Write-ScopeTextFile -Path $Path -Content (($lines -join "`r`n") + "`r`n") -Bom
    }
    if (-not $NoHash) { Add-ScopeHash -Path $Path }
}

function Get-ScopeSafeName {
    param([string]$Name)
    $s = ($Name -replace '[^A-Za-z0-9._-]+', '_').Trim('_')
    if ($s.Length -gt 80) { $s = $s.Substring(0, 80) }
    return $s
}

function Test-ScopeLuhn {
    param([string]$Digits)
    $d = ($Digits -replace '[^0-9]', '')
    if ($d.Length -lt 2) { return $false }
    $sum = 0; $alt = $false
    for ($i = $d.Length - 1; $i -ge 0; $i--) {
        $n = [int][string]$d[$i]
        if ($alt) { $n *= 2; if ($n -gt 9) { $n -= 9 } }
        $sum += $n; $alt = -not $alt
    }
    return (($sum % 10) -eq 0)
}

function New-ScopeLuhnNumber {
    # Random Luhn-valid number for synthetic test strings. Built-in validators reject well-known test
    # numbers (Microsoft Learn: Credit card number SIT), so samples are generated at run time.
    param([string]$Prefix, [int]$Length)
    $digits = [System.Collections.Generic.List[int]]::new()
    foreach ($c in $Prefix.ToCharArray()) { $digits.Add([int][string]$c) }
    while ($digits.Count -lt ($Length - 1)) { $digits.Add($script:Rng.Next(0, 10)) }
    $sum = 0; $double = $true
    for ($i = $digits.Count - 1; $i -ge 0; $i--) {
        $n = $digits[$i]
        if ($double) { $n *= 2; if ($n -gt 9) { $n -= 9 } }
        $sum += $n; $double = -not $double
    }
    $digits.Add((10 - ($sum % 10)) % 10)
    return (-join $digits)
}

function New-ScopeDigits { param([int]$Count) return (-join (1..$Count | ForEach-Object { $script:Rng.Next(0, 10) })) }

function Protect-ScopeText {
    # Masks anything that looks like a sensitive value before it reaches the report.
    param([string]$Text)
    if ([string]::IsNullOrEmpty($Text)) { return $Text }
    $t = $Text
    # Card-like runs (13-19 digits, optional single separators): first 6 / last 4 if Luhn-valid.
    $t = [regex]::Replace($t, '(?<![0-9])[0-9](?:[ -]?[0-9]){12,18}(?![0-9])', [System.Text.RegularExpressions.MatchEvaluator] {
            param($m)
            $d = ($m.Value -replace '[^0-9]', '')
            if (Test-ScopeLuhn $d) { return ($d.Substring(0, 6) + ('*' * ($d.Length - 10)) + $d.Substring($d.Length - 4)) }
            return ('#' * $d.Length)
        })
    # SIN-like 3-3-3 / 9 digits: fully masked.
    $t = [regex]::Replace($t, '(?<![0-9])[0-9]{3}[ -]?[0-9]{3}[ -]?[0-9]{3}(?![0-9])', '***-***-***')
    # RAMQ-like (4 letters + 8 digits).
    $t = [regex]::Replace($t, '(?<![A-Za-z])[A-Z]{4} ?[0-9]{4} ?[0-9]{4}(?![0-9])', 'XXXX **** ****')
    # Any remaining run of 9+ digits.
    $t = [regex]::Replace($t, '[0-9]{9,}', [System.Text.RegularExpressions.MatchEvaluator] { param($m) ('#' * $m.Value.Length) })
    return $t
}

function ConvertTo-ScopeHtml {
    param($Value, [switch]$NoMask)
    $s = [string]$Value
    if (-not $NoMask) { $s = Protect-ScopeText $s }
    return [System.Net.WebUtility]::HtmlEncode($s)
}

function Protect-ScopeTenantId {
    param([string]$TenantId)
    if ([string]::IsNullOrWhiteSpace($TenantId)) { return 'not recorded' }
    if ($TenantId.Length -le 4) { return '****' }
    return ('********-****-****-****-********' + $TenantId.Substring($TenantId.Length - 4))
}

function Invoke-ScopeWithRetry {
    # Retries transient service errors (throttling, timeouts, expired tokens) with exponential backoff.
    param([scriptblock]$Script, [string]$What, [int]$MaxAttempts = 4)
    $retryDelay = 5
    for ($attempt = 1; $attempt -le $MaxAttempts; $attempt++) {
        try { return (& $Script) }
        catch {
            $errText = $_.Exception.Message
            $isAuth = $errText -match '(?i)unauthori[sz]ed|token.*expired|expired.*token|401'
            $isTransient = $isAuth -or ($errText -match '(?i)throttl|too many|timed? ?out|temporar|server busy|503|429|try again')
            if (-not $isTransient -or $attempt -eq $MaxAttempts) { throw }
            if ($isAuth) { Connect-ScopeSession -Reconnect | Out-Null }
            Write-ScopeLog ('{0}: transient error (attempt {1}/{2}): {3} Retrying in {4}s.' -f $What, $attempt, $MaxAttempts, $errText, $retryDelay) WARN
            Start-Sleep -Seconds $retryDelay
            $retryDelay = [Math]::Min($retryDelay * 2, 120)
        }
    }
}

function Add-ScopeAlert {
    param([string]$Message, [string]$Level = 'WARN')
    Write-ScopeLog $Message $Level
    if ($script:State) { $script:State.Alerts.Add([ordered]@{ Utc = (Get-UtcNow); Mode = $script:Mode; Level = $Level; Message = $Message }) }
}
#endregion

#region ---------------------------------------------------------------- Output folder (Windows and macOS)
function Get-ScopeDownloadsPath {
    $platform = Get-ScopePlatform
    if ($platform -eq 'Windows') {
        # 1) Shell API: authoritative and honours redirected Downloads folders.
        try {
            if (-not ('ScopeNative.KnownFolders' -as [type])) {
                Add-Type -Namespace ScopeNative -Name KnownFolders -MemberDefinition @'
[DllImport("shell32.dll", CharSet = CharSet.Unicode, ExactSpelling = true)]
public static extern int SHGetKnownFolderPath([MarshalAs(UnmanagedType.LPStruct)] Guid rfid, uint dwFlags, IntPtr hToken, out IntPtr ppszPath);
'@
            }
            $ptr = [IntPtr]::Zero
            $hr = [ScopeNative.KnownFolders]::SHGetKnownFolderPath([guid]$script:Cfg.DownloadsFolderId, 0, [IntPtr]::Zero, [ref]$ptr)
            if ($hr -eq 0 -and $ptr -ne [IntPtr]::Zero) {
                try { $p = [Runtime.InteropServices.Marshal]::PtrToStringUni($ptr) }
                finally { [Runtime.InteropServices.Marshal]::FreeCoTaskMem($ptr) }
                if ($p -and (Test-Path -LiteralPath $p)) { return @{ Path = $p; Source = 'SHGetKnownFolderPath(FOLDERID_Downloads)' } }
            }
        }
        catch { Write-Verbose "SHGetKnownFolderPath failed: $($_.Exception.Message)" }
        # 2) Registry: User Shell Folders value {374DE290-...-39C4925E467B} (REG_EXPAND_SZ), expanded explicitly.
        try {
            $key = Get-Item -LiteralPath 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Explorer\User Shell Folders'
            $raw = $key.GetValue('{' + $script:Cfg.DownloadsFolderId + '}', $null, [Microsoft.Win32.RegistryValueOptions]::DoNotExpandEnvironmentNames)
            if ($raw) {
                $p = [Environment]::ExpandEnvironmentVariables([string]$raw)
                if (Test-Path -LiteralPath $p) { return @{ Path = $p; Source = 'Registry: User Shell Folders {' + $script:Cfg.DownloadsFolderId + '}' } }
            }
        }
        catch { Write-Verbose "Registry lookup failed: $($_.Exception.Message)" }
        # 3) Fallback.
        return @{ Path = (Join-Path $env:USERPROFILE 'Downloads'); Source = 'Fallback: %USERPROFILE%\Downloads' }
    }
    return @{ Path = (Join-Path $HOME 'Downloads'); Source = 'macOS/Linux: $HOME/Downloads' }
}

function Test-ScopeCloudSyncedPath {
    param([string]$Path)
    $full = [System.IO.Path]::GetFullPath($Path)
    $reasons = [System.Collections.Generic.List[string]]::new()
    foreach ($v in @('OneDrive', 'OneDriveCommercial', 'OneDriveConsumer')) {
        $root = [Environment]::GetEnvironmentVariable($v)
        if ($root -and $full.StartsWith($root.TrimEnd('\', '/'), [StringComparison]::OrdinalIgnoreCase)) { $reasons.Add("inside `$env:$v ($root)") }
    }
    if ($full -match '(?i)onedrive') { $reasons.Add('path contains "OneDrive"') }
    if ($full -match '(?i)/Library/CloudStorage/|/Library/Mobile Documents/|Dropbox|Google Drive|iCloudDrive|Box Sync') { $reasons.Add('path is inside another cloud-sync provider folder') }
    return , $reasons
}

function Set-ScopeOwnerOnlyAcl {
    param([string]$Path)
    if ((Get-ScopePlatform) -eq 'Windows') {
        $sid = [Security.Principal.WindowsIdentity]::GetCurrent().User.Value
        $out = & icacls.exe $Path /inheritance:r /grant:r ('*{0}:(OI)(CI)F' -f $sid) 2>&1
        if ($LASTEXITCODE -ne 0) { throw "icacls failed on ${Path}: $out" }
        return "icacls: inheritance removed; full control for the current user only ($sid)"
    }
    & chmod 700 $Path
    if ($LASTEXITCODE -ne 0) { throw "chmod 700 failed on $Path" }
    return 'chmod 700 (owner only)'
}

function Get-ScopeDiskEncryption {
    param([string]$Path)
    $platform = Get-ScopePlatform
    try {
        if ($platform -eq 'Windows') {
            $drive = [System.IO.Path]::GetPathRoot([System.IO.Path]::GetFullPath($Path)).TrimEnd('\')
            if (Get-Command Get-BitLockerVolume -ErrorAction SilentlyContinue) {
                try {
                    $v = Get-BitLockerVolume -MountPoint $drive -ErrorAction Stop
                    if ([string]$v.ProtectionStatus -eq 'On') { return @{ Confirmed = $true; Detail = "BitLocker protection On ($drive)" } }
                    return @{ Confirmed = $false; Detail = "BitLocker protection status '$($v.ProtectionStatus)' ($drive)" }
                }
                catch { Write-Verbose 'Get-BitLockerVolume needs elevation; trying the shell property.' }
            }
            try {
                $shell = New-Object -ComObject Shell.Application
                $val = $shell.NameSpace($drive + '\').Self.ExtendedProperty('System.Volume.BitLockerProtection')
                if ($val -eq 1) { return @{ Confirmed = $true; Detail = "BitLocker reported On by the shell ($drive)" } }
                if ($null -ne $val) { return @{ Confirmed = $false; Detail = "BitLocker shell property = $val ($drive); not confirmed On" } }
            }
            catch { Write-Verbose 'Shell BitLocker property unavailable.' }
            return @{ Confirmed = $false; Detail = 'BitLocker status unreadable (run elevated for Get-BitLockerVolume)' }
        }
        if ($platform -eq 'macOS') {
            $out = (& fdesetup status 2>&1) -join ' '
            if ($out -match 'FileVault is On') { return @{ Confirmed = $true; Detail = 'FileVault is On' } }
            return @{ Confirmed = $false; Detail = "fdesetup: $out" }
        }
        return @{ Confirmed = $false; Detail = "No disk-encryption check for $platform" }
    }
    catch { return @{ Confirmed = $false; Detail = "Encryption check failed: $($_.Exception.Message)" } }
}

function New-ScopeRunFolder {
    param([string]$RunId, [string]$Prefix = $script:Cfg.FolderPrefix, [string[]]$SubFolders = @('data', 'data/content-explorer', 'data/content-explorer/pages', 'data/searches', 'data/simulation', 'data/custom-sits', 'manual-imports', 'report', 'logs'))
    if ($OutputPath) {
        $root = [System.IO.Path]::GetFullPath($OutputPath)
        $source = '-OutputPath'
    }
    else {
        $dl = Get-ScopeDownloadsPath
        $root = Join-Path $dl.Path ($Prefix + $RunId)
        $source = $dl.Source
    }
    if ((Test-Path -LiteralPath $root) -and @(Get-ChildItem -LiteralPath $root -Force).Count -gt 0) {
        throw "Run folder already exists and is not empty: $root. Use a new -OutputPath."
    }
    $synced = Test-ScopeCloudSyncedPath -Path $root
    if ($synced.Count -gt 0) {
        $msg = "Run folder '$root' looks cloud-synced (" + ($synced -join '; ') + '). Exported scan data would sync to the cloud.'
        if (-not $AllowSyncedFolder) { throw ($msg + ' Use a local -OutputPath, or -AllowSyncedFolder to accept the risk.') }
        Write-ScopeLog ($msg + ' Continuing because -AllowSyncedFolder was given.') WARN
    }
    New-Item -ItemType Directory -Path $root -Force | Out-Null
    $acl = Set-ScopeOwnerOnlyAcl -Path $root   # before subfolders, so they inherit owner-only access
    foreach ($sub in $SubFolders) {
        New-Item -ItemType Directory -Path (Join-Path $root $sub) -Force | Out-Null
    }
    $enc = Get-ScopeDiskEncryption -Path $root
    if (-not $enc.Confirmed) { Write-ScopeLog "Disk encryption NOT confirmed: $($enc.Detail). Treat this folder as sensitive." WARN }
    return @{ Path = $root; Source = $source; Acl = $acl; Encryption = $enc; Synced = @($synced) }
}

function Resolve-ScopeExistingRunFolder {
    if ($OutputPath) {
        $p = [System.IO.Path]::GetFullPath($OutputPath)
        if (-not (Test-Path -LiteralPath (Join-Path $p 'state.json'))) { throw "No state.json in $p. Point -OutputPath at a run folder created by Kickoff." }
        return $p
    }
    $dl = (Get-ScopeDownloadsPath).Path
    $candidates = @(Get-ChildItem -LiteralPath $dl -Directory -Filter ($script:Cfg.FolderPrefix + '*') -ErrorAction SilentlyContinue |
            Where-Object { Test-Path -LiteralPath (Join-Path $_.FullName 'state.json') } |
            Sort-Object LastWriteTimeUtc -Descending)
    if ($candidates.Count -eq 0) { throw "No $($script:Cfg.FolderPrefix)* run folder with a state.json found in $dl. Use -OutputPath." }
    $chosen = $candidates[0].FullName
    Write-ScopeLog "Using run folder: $chosen"
    if ($candidates.Count -gt 1) {
        Write-ScopeLog ('{0} run folders found in {1}:' -f $candidates.Count, $dl) WARN
        foreach ($c in ($candidates | Select-Object -First 10)) { Write-ScopeLog ('   {0}   (modified {1:u})' -f $c.FullName, $c.LastWriteTimeUtc) WARN }
        $answer = Read-Host "Use the most recent folder '$chosen'? Type Y to continue"
        if ($answer -notmatch '^(?i)(y|yes|o|oui)$') { throw 'Aborted. Re-run with -OutputPath <run folder>.' }
    }
    return $chosen
}

function Start-ScopeTranscript {
    $script:TranscriptPath = Get-ScopePath $script:RunFolder @('logs', ('transcript_{0}_{1}.txt' -f $script:Mode, [datetime]::UtcNow.ToString('yyyyMMdd-HHmmss')))
    Start-Transcript -Path $script:TranscriptPath -IncludeInvocationHeader | Out-Null
}

function Stop-ScopeTranscript {
    if ($script:TranscriptPath) {
        try { Stop-Transcript | Out-Null } catch { Write-Verbose 'Transcript already stopped.' }
        Add-ScopeHash -Path $script:TranscriptPath
        $script:TranscriptPath = $null
    }
}
#endregion

#region ---------------------------------------------------------------- State
function New-ScopeState {
    param([string]$RunId, $Folder)
    return [ordered]@{
        SchemaVersion       = 1
        Tool                = $script:Cfg.ToolName
        ToolVersion         = $script:Cfg.ToolVersion
        RunId               = $RunId
        Synthetic           = $false
        CreatedUtc          = Get-UtcNow
        LastSavedUtc        = $null
        Scope               = [ordered]@{ Mode = $Scope; TargetsCsvName = $null; TargetsCsvSha256 = $null; Targets = (New-ScopeList); Validation = $null }
        Operator            = [ordered]@{ Name = $null; Source = $null; RecordedUtc = $null }
        Tenant              = [ordered]@{ TenantId = $null }
        Environment         = [ordered]@{ Platform = (Get-ScopePlatform); PSVersion = $PSVersionTable.PSVersion.ToString(); PSEdition = [string]$PSVersionTable.PSEdition; ExoModuleVersion = $null }
        OutputFolder        = [ordered]@{ Path = $Folder.Path; Source = $Folder.Source; Acl = $Folder.Acl; EncryptionConfirmed = $Folder.Encryption.Confirmed; EncryptionDetail = $Folder.Encryption.Detail; SyncedReasons = $Folder.Synced }
        Options             = [ordered]@{ IncludeCustomSits = [bool]$IncludeCustomSits; IncludeExchangeSimulation = [bool]$IncludeExchangeSimulation; SkipContentExplorer = [bool]$SkipContentExplorer; SkipSimulation = [bool]$SkipSimulation; SkipSearches = [bool]$SkipSearches; DocTypeSearches = $DocTypeSearches; IncludeNames = [bool]$IncludeNames; CeExportMode = $CeExportMode }
        Prechecks          = [ordered]@{ Capabilities = $null; Licensing = $null; AuditingNote = 'Simulation requires Microsoft 365 auditing to be on. It cannot be read reliably from Security & Compliance PowerShell; confirm it in the Purview portal (Audit).' }
        Sits                = New-ScopeList
        TenantCustomSitsIgnored = New-ScopeList
        CustomSits          = [ordered]@{ Requested = [bool]$IncludeCustomSits; Status = 'NotRequested'; PublisherName = $PublisherName; RulePackageId = $null; RulePackageFile = $null; DictionaryName = $null; DictionaryId = $null; DictionaryCreatedByThisRun = $false; PackageCreatedByThisRun = $false; Definitions = (New-ScopeList) }
        Batches             = New-ScopeList
        DocTypes            = New-ScopeList
        Objects             = [ordered]@{ Label = $null; LabelPolicy = $null; AutoLabelPolicies = (New-ScopeList); ComplianceSearches = (New-ScopeList) }
        ContentExplorerJobs = New-ScopeList
        ToolRuns            = New-ScopeList
        CollectRuns         = New-ScopeList
        ReportRuns          = New-ScopeList
        CleanupRuns         = New-ScopeList
        Alerts              = New-ScopeList
        Errors              = New-ScopeList
    }
}

function Get-ScopeToolIdentity {
    # SHA256 of the Invoke-Scope.ps1 file that is running, so every output can be tied to the exact tool.
    $path = $script:ScopeScriptPath
    $hash = 'unknown'
    if ($path -and (Test-Path -LiteralPath $path)) { $hash = (Get-FileHash -LiteralPath $path -Algorithm SHA256).Hash }
    $leaf = 'unknown'; if ($path) { $leaf = Split-Path -Leaf $path }
    return [ordered]@{ Utc = (Get-UtcNow); Mode = $script:Mode; ToolVersion = $script:Cfg.ToolVersion; Script = $leaf; ScriptSha256 = $hash; PSVersion = $PSVersionTable.PSVersion.ToString(); Platform = (Get-ScopePlatform) }
}

function Add-ScopeToolRun {
    # Records the tool identity for this mode run and warns when the script changed since the last run.
    if (-not $script:State) { return }
    if ($null -eq $script:State['ToolRuns']) { $script:State['ToolRuns'] = New-ScopeList }
    $id = Get-ScopeToolIdentity
    $prev = @($script:State.ToolRuns | Where-Object { $_.ScriptSha256 -and $_.ScriptSha256 -ne 'unknown' }) | Select-Object -Last 1
    $script:State.ToolRuns.Add($id)
    Write-ScopeLog ('Tool: {0} {1}, {2} SHA256 {3}' -f $script:Cfg.ToolName, $id.ToolVersion, $id.Script, $id.ScriptSha256)
    if ($prev -and $id.ScriptSha256 -ne 'unknown' -and $prev.ScriptSha256 -ne $id.ScriptSha256) {
        Add-ScopeAlert ('Invoke-Scope.ps1 changed since the previous run ({0} {1} -> {2} {3}). Results in this folder come from more than one version of the tool.' -f $prev.ToolVersion, $prev.ScriptSha256.Substring(0, 12), $id.ToolVersion, $id.ScriptSha256.Substring(0, 12))
    }
}

function Save-ScopeState {
    param([switch]$Hash)
    if (-not $script:State -or -not $script:RunFolder) { return }
    $script:State.LastSavedUtc = Get-UtcNow
    $path = Join-Path $script:RunFolder 'state.json'
    $tmp = $path + '.tmp'
    Save-ScopeJson -Object $script:State -Path $tmp -NoHash
    Move-Item -LiteralPath $tmp -Destination $path -Force
    if ($Hash) { Add-ScopeHash -Path $path }
}

function Read-ScopeState {
    $path = Join-Path $script:RunFolder 'state.json'
    $s = Read-ScopeJson -Path $path
    if (-not $s -or -not $s.Contains('RunId')) { throw "state.json in $script:RunFolder is empty or invalid." }
    # Make sure every list exists (older or synthetic states).
    foreach ($k in @('Sits', 'Batches', 'DocTypes', 'ContentExplorerJobs', 'ToolRuns', 'CollectRuns', 'ReportRuns', 'CleanupRuns', 'Alerts', 'Errors', 'TenantCustomSitsIgnored')) {
        if (-not $s.Contains($k) -or $null -eq $s[$k]) { $s[$k] = New-ScopeList }
    }
    foreach ($k in @('AutoLabelPolicies', 'ComplianceSearches')) {
        if ($null -eq $s.Objects[$k]) { $s.Objects[$k] = New-ScopeList }
    }
    if ($null -eq $s.CustomSits.Definitions) { $s.CustomSits.Definitions = New-ScopeList }
    return $s
}
#endregion

#region ---------------------------------------------------------------- Session, operator, roles, licensing
function Assert-ScopeOnlinePlatform {
    $platform = Get-ScopePlatform
    if ($platform -eq 'Windows') { return }
    $msg = "Mode $script:Mode needs Connect-IPPSSession. Microsoft Learn currently states that Security & Compliance PowerShell isn't available in PowerShell 7 on $platform. Run Kickoff, Collect and Cleanup from Windows (PowerShell 7 or Windows PowerShell 5.1). Report mode works on $platform."
    if ($AttemptUnsupportedPlatform) { Write-ScopeLog ($msg + ' Trying anyway (-AttemptUnsupportedPlatform).') WARN; return }
    throw $msg
}

function Assert-ScopeModule {
    $mod = Get-Module -ListAvailable -Name ExchangeOnlineManagement | Sort-Object Version -Descending | Select-Object -First 1
    if (-not $mod) {
        throw "ExchangeOnlineManagement is not installed. Run: Install-Module ExchangeOnlineManagement -MinimumVersion $($script:Cfg.MinExoModule) -Scope CurrentUser"
    }
    if ($mod.Version -lt [version]$script:Cfg.MinExoModule) {
        throw "ExchangeOnlineManagement $($mod.Version) found; $($script:Cfg.MinExoModule) or later is required (compliance search cmdlets need -EnableSearchOnlySession). Run: Update-Module ExchangeOnlineManagement"
    }
    Import-Module ExchangeOnlineManagement -MinimumVersion $script:Cfg.MinExoModule -ErrorAction Stop
    return $mod.Version.ToString()
}

function Connect-ScopeSession {
    param([switch]$Reconnect)
    if ($Reconnect -and $script:ScopeConnectionId) {
        try { Disconnect-ExchangeOnline -ConnectionId $script:ScopeConnectionId -Confirm:$false -ErrorAction Stop } catch { Write-Verbose 'Old connection already closed.' }
    }
    # -EnableSearchOnlySession: required for *-ComplianceSearch (module 3.9.0+) and for starting
    # auto-labeling simulations from PowerShell (Microsoft Learn).
    $cp = @{ EnableSearchOnlySession = $true; ShowBanner = $false; ErrorAction = 'Stop' }
    if ($SignInUpn) { $cp.UserPrincipalName = $SignInUpn }
    Write-ScopeLog 'Connecting to Security & Compliance PowerShell (sign-in may be prompted)...' STEP
    Connect-IPPSSession @cp
    $conn = @(Get-ConnectionInformation | Where-Object { $_.IsEopSession -eq $true -and [string]$_.State -eq 'Connected' } | Sort-Object Id -Descending) | Select-Object -First 1
    if (-not $conn) { throw 'Connect-IPPSSession returned, but Get-ConnectionInformation shows no connected Security & Compliance session.' }
    $script:ScopeConnectionId = $conn.ConnectionId
    $script:ScopeConnection = $conn
    return $conn
}

function Assert-ScopeSession {
    # Content Explorer exports fail when the ~1 hour token expires (Microsoft Learn). Reconnect early.
    if (-not $script:ScopeConnectionId) { Connect-ScopeSession | Out-Null; return }
    $c = $null
    try { $c = Get-ConnectionInformation -ConnectionId $script:ScopeConnectionId -ErrorAction Stop } catch { $c = $null }
    $expiry = $null
    if ($c) { $expiry = ConvertTo-UtcDateTime (Get-ScopeProp $c 'TokenExpiryTimeUTC') }
    if (-not $c -or [string]$c.State -ne 'Connected' -or ($expiry -and $expiry -lt [datetime]::UtcNow.AddMinutes($script:Cfg.TokenRefreshMinutes))) {
        Write-ScopeLog 'Session token is close to expiry or the session dropped; reconnecting.' WARN
        Connect-ScopeSession -Reconnect | Out-Null
    }
}

function Get-ScopeOperator {
    # Operator = account used for Connect-IPPSSession (Get-ConnectionInformation.UserPrincipalName).
    # Never a free-text parameter.
    $upn = $null
    if ($script:ScopeConnection) { $upn = [string](Get-ScopeProp $script:ScopeConnection 'UserPrincipalName') }
    if ($upn -and $upn -match '@') {
        return [ordered]@{ Name = $upn; Source = 'Get-ConnectionInformation.UserPrincipalName (Security & Compliance session)'; RecordedUtc = (Get-UtcNow) }
    }
    return (Get-ScopeLocalIdentity)
}

function Get-ScopeLocalIdentity {
    $platform = Get-ScopePlatform
    if ($platform -eq 'Windows') {
        return [ordered]@{ Name = [Security.Principal.WindowsIdentity]::GetCurrent().Name; Source = 'Windows identity (WindowsIdentity.GetCurrent); session UPN not readable'; RecordedUtc = (Get-UtcNow) }
    }
    $u = $env:USER
    if (-not $u) { try { $u = (& id -un) } catch { $u = 'unknown' } }
    return [ordered]@{ Name = $u; Source = "$platform user name; session UPN not readable"; RecordedUtc = (Get-UtcNow) }
}

function Test-ScopeCapabilities {
    param([string[]]$Features)
    $missing = [System.Collections.Generic.List[string]]::new()
    $result = [ordered]@{}
    foreach ($f in $Features) {
        $entry = $script:CapabilityMap[$f]
        $absent = @($entry.Cmdlets | Where-Object { -not (Get-Command -Name $_ -ErrorAction SilentlyContinue) })
        $result[$f] = [ordered]@{ Ok = ($absent.Count -eq 0); Missing = $absent; Roles = $entry.Roles }
        if ($absent.Count -gt 0) { $missing.Add(('{0}: missing {1}. Typically granted by: {2}' -f $f, ($absent -join ', '), $entry.Roles)) }
    }
    if ($missing.Count -gt 0) {
        throw ("The signed-in account cannot run the cmdlets this run needs (RBAC hides cmdlets you lack). Add the role groups below, sign out, and retry:`n  " + ($missing -join "`n  "))
    }
    return $result
}

function Test-ScopeGraphAvailable {
    return [bool](Get-Module -ListAvailable -Name Microsoft.Graph.Authentication)
}

function Get-ScopeServicePlans {
    # Enabled service plan names in the tenant, from Microsoft Graph subscribedSkus.
    # LicenseAssignment.Read.All is the least-privileged delegated permission Microsoft Learn lists for
    # GET /subscribedSkus (Organization.Read.All and Directory.Read.All are higher-privileged alternatives).
    Import-Module Microsoft.Graph.Authentication -ErrorAction Stop
    Write-ScopeLog 'Checking tenant service plans with Microsoft Graph (LicenseAssignment.Read.All; sign-in and admin consent may be prompted)...' STEP
    Connect-MgGraph -Scopes 'LicenseAssignment.Read.All' -NoWelcome -ErrorAction Stop | Out-Null
    try {
        $resp = Invoke-MgGraphRequest -Method GET -Uri 'https://graph.microsoft.com/v1.0/subscribedSkus' -ErrorAction Stop
        $plans = [System.Collections.Generic.List[string]]::new()
        foreach ($sku in @($resp['value'])) {
            if ([string]$sku['capabilityStatus'] -ne 'Enabled') { continue }
            foreach ($sp in @($sku['servicePlans'])) { if ([string]$sp['provisioningStatus'] -ne 'Disabled') { $plans.Add([string]$sp['servicePlanName']) } }
        }
        return , $plans
    }
    finally {
        try { Disconnect-MgGraph -ErrorAction SilentlyContinue | Out-Null } catch { Write-Verbose 'Graph already disconnected.' }
    }
}

function Get-ScopeLicenseVerdict {
    # Pure function: maps service plan names to a per-feature verdict. Plan names from Microsoft Learn
    # "Product names and service plan identifiers for licensing":
    #   MIP_S_CLP2               Information Protection for Office 365 - Premium (auto-labeling policies)
    #   Content_Explorer         Information Protection and Governance Analytics - Premium (Content Explorer)
    #   ContentExplorer_Standard Information Protection and Governance Analytics - Standard. Ships with
    #                            Office 365 E3 and Microsoft 365 E3: the Purview service description says the
    #                            data aggregation runs on E3, but the Content Explorer interfaces need E5-tier.
    param([string[]]$Plans)
    $set = [System.Collections.Generic.HashSet[string]]::new([string[]]@($Plans), [System.StringComparer]::OrdinalIgnoreCase)
    $ce = 'Missing'
    if ($set.Contains('Content_Explorer')) { $ce = 'Licensed' } elseif ($set.Contains('ContentExplorer_Standard')) { $ce = 'AggregationOnly' }
    return [ordered]@{
        AutoLabel       = $(if ($set.Contains('MIP_S_CLP2')) { 'Licensed' } else { 'Missing' })
        ContentExplorer = $ce
    }
}

function Get-ScopeLicenseProblems {
    param($Verdict, [bool]$NeedAutoLabel, [bool]$NeedContentExplorer)
    $problems = @()
    if ($NeedAutoLabel -and $Verdict.AutoLabel -ne 'Licensed') { $problems += 'auto-labeling simulation (service plan MIP_S_CLP2, Information Protection for Office 365 - Premium, not found)' }
    if ($NeedContentExplorer -and $Verdict.ContentExplorer -eq 'AggregationOnly') { $problems += 'Content Explorer (only ContentExplorer_Standard found: that is the E3-tier data aggregation; Content Explorer and its export need the E5-tier plan Content_Explorer)' }
    elseif ($NeedContentExplorer -and $Verdict.ContentExplorer -ne 'Licensed') { $problems += 'Content Explorer (service plan Content_Explorer, Information Protection and Governance Analytics - Premium, not found)' }
    return , $problems
}

function Test-ScopeLicensing {
    param([bool]$NeedAutoLabel, [bool]$NeedContentExplorer)
    if ($SkipLicenseCheck) { return [ordered]@{ Checked = $false; Detail = 'Skipped (-SkipLicenseCheck).' } }
    if (-not (Test-ScopeGraphAvailable)) {
        $d = 'Licensing NOT verified: Microsoft.Graph.Authentication is not installed (Install-Module Microsoft.Graph.Authentication -Scope CurrentUser). Auto-labeling and Content Explorer both need an E5-tier plan (Microsoft 365 E5, Microsoft Purview Suite / E5 Compliance, or E5 Information Protection and Governance).'
        Write-ScopeLog $d WARN
        return [ordered]@{ Checked = $false; Detail = $d }
    }
    try {
        $plans = Get-ScopeServicePlans
        $verdict = Get-ScopeLicenseVerdict -Plans $plans
        $problems = Get-ScopeLicenseProblems -Verdict $verdict -NeedAutoLabel $NeedAutoLabel -NeedContentExplorer $NeedContentExplorer
        if ($problems.Count -gt 0) {
            throw ('Licensing check failed for: ' + ($problems -join '; ') + '. Use -SkipSimulation / -SkipContentExplorer, or -SkipLicenseCheck if you are certain the tenant is licensed.')
        }
        return [ordered]@{ Checked = $true; Detail = ('Tenant-level service plans found. AutoLabel(MIP_S_CLP2)={0}; ContentExplorer={1}. This is a tenant-level sanity check, not per-user license compliance.' -f $verdict.AutoLabel, $verdict.ContentExplorer) }
    }
    catch {
        if ($_.Exception.Message -like 'Licensing check failed*') { throw }
        $d = "Licensing NOT verified (Graph check failed: $($_.Exception.Message))."
        Write-ScopeLog $d WARN
        return [ordered]@{ Checked = $false; Detail = $d }
    }
}
#endregion

#region ---------------------------------------------------------------- Targets
function Import-ScopeTargets {
    param([string]$Path)
    if (-not (Test-Path -LiteralPath $Path)) { throw "TargetsCsv not found: $Path" }
    $rows = @(Import-Csv -LiteralPath $Path)
    if ($rows.Count -eq 0) { throw 'TargetsCsv has no rows.' }
    $cols = @($rows[0].PSObject.Properties.Name)
    foreach ($req in @('Type', 'Identifier')) {
        if ($cols -notcontains $req) { throw "TargetsCsv needs the columns Type and Identifier (optional: OwnerUpn). Missing: $req" }
    }
    $hasOwner = $cols -contains 'OwnerUpn'
    $targets = New-ScopeList
    $problems = [System.Collections.Generic.List[string]]::new()
    $seen = @{}
    $line = 1
    $smtp = '^[^@\s,;]+@[^@\s,;]+\.[^@\s,;]+$'
    foreach ($r in $rows) {
        $line++
        $type = ([string]$r.Type).Trim()
        $id = ([string]$r.Identifier).Trim().TrimEnd('/')
        $owner = if ($hasOwner) { ([string]$r.OwnerUpn).Trim() } else { '' }
        if (-not $type -and -not $id) { continue }
        switch -Regex ($type) {
            '^(?i)site$' {
                $type = 'Site'
                if ($id -notmatch '^https://[^/\s?#]+(/(sites|teams)/[^/\s?#]+)?$' -or $id -match '^https://[^/]+-my\.') { $problems.Add("Line ${line}: Site must be a SharePoint site URL (https://<tenant>.sharepoint.com/sites/<name>); got '$id'") }
            }
            '^(?i)onedrive$' {
                $type = 'OneDrive'
                if ($id -notmatch '^https://[^/\s?#]+-my\.[^/\s?#]+/personal/[^/\s?#]+$') { $problems.Add("Line ${line}: OneDrive must be a OneDrive URL (https://<tenant>-my.sharepoint.com/personal/<user>); got '$id'") }
                if ($owner -and $owner -notmatch $smtp) { $problems.Add("Line ${line}: OwnerUpn '$owner' is not a UPN") }
            }
            '^(?i)mailbox$' {
                $type = 'Mailbox'
                if ($id -notmatch $smtp) { $problems.Add("Line ${line}: Mailbox must be a UPN or SMTP address; got '$id'") }
            }
            default { $problems.Add("Line ${line}: Type must be Site, OneDrive or Mailbox; got '$type'") }
        }
        $key = ($type + '|' + $id).ToLowerInvariant()
        if ($seen.ContainsKey($key)) { $problems.Add("Line ${line}: duplicate of line $($seen[$key])"); continue }
        $seen[$key] = $line
        $targets.Add([ordered]@{ Type = $type; Identifier = $id; OwnerUpn = $owner; Validation = 'Syntax OK'; ValidationDetail = $null })
    }
    if ($problems.Count -gt 0) { throw ("TargetsCsv has errors:`n  " + ($problems -join "`n  ")) }
    if ($targets.Count -eq 0) { throw 'TargetsCsv contains no targets.' }
    return , $targets
}

function Split-ScopeBatches {
    # Respects the per-search location count and the URL characters that count toward the query limit.
    param([string[]]$Items, [int]$MaxCount, [int]$MaxChars = 0)
    $batches = [System.Collections.Generic.List[object]]::new()
    $cur = [System.Collections.Generic.List[string]]::new()
    $chars = 0
    foreach ($it in $Items) {
        $len = $it.Length + 1
        if ($cur.Count -gt 0 -and ($cur.Count -ge $MaxCount -or ($MaxChars -gt 0 -and ($chars + $len) -gt $MaxChars))) {
            $batches.Add($cur.ToArray())
            $cur = [System.Collections.Generic.List[string]]::new()
            $chars = 0
        }
        $cur.Add($it); $chars += $len
    }
    if ($cur.Count -gt 0) { $batches.Add($cur.ToArray()) }
    return , $batches
}

function New-ScopeSearchBatches {
    # Search batches: Exchange and SharePoint/OneDrive locations are batched separately.
    $batches = New-ScopeList
    if ($script:State.Scope.Mode -eq 'TenantWide') {
        $batches.Add([ordered]@{ Index = 1; Workload = 'All'; Locations = @('All') })
        return , $batches
    }
    $targets = @($script:State.Scope.Targets)
    $mbx = @($targets | Where-Object { $_.Type -eq 'Mailbox' } | ForEach-Object { $_.Identifier })
    $spo = @($targets | Where-Object { $_.Type -in @('Site', 'OneDrive') } | ForEach-Object { $_.Identifier })
    $i = 0
    if ($mbx.Count -gt 0) {
        foreach ($b in (Split-ScopeBatches -Items $mbx -MaxCount $script:Cfg.SearchMaxLocations)) { $i++; $batches.Add([ordered]@{ Index = $i; Workload = 'Exchange'; Locations = @($b) }) }
    }
    if ($spo.Count -gt 0) {
        foreach ($b in (Split-ScopeBatches -Items $spo -MaxCount $script:Cfg.SearchMaxLocations -MaxChars $script:Cfg.SearchMaxLocationChars)) { $i++; $batches.Add([ordered]@{ Index = $i; Workload = 'SharePoint'; Locations = @($b) }) }
    }
    return , $batches
}

function ConvertFrom-ScopeSuccessResults {
    # Get-ComplianceSearch SuccessResults: one line per location, "Location: x, Item count: n, Total size: s"
    # (format used by Microsoft's own sample script; verify in your tenant).
    param([string]$Text)
    $rows = New-ScopeList
    if ([string]::IsNullOrWhiteSpace($Text)) { return , $rows }
    foreach ($ln in ($Text -split '[\r\n]+')) {
        if ($ln -match 'Location:\s*(?<loc>[^,]+),\s*Item count:\s*(?<items>\d+)(?:,\s*Total size:\s*(?<size>\d+))?') {
            $loc = $Matches['loc'].Trim().TrimEnd('}')
            $size = 0
            if ($Matches['size']) { $size = [int64]$Matches['size'] }
            $rows.Add([ordered]@{ Location = $loc; Workload = (Get-ScopeWorkloadFromLocation $loc); Items = [int64]$Matches['items']; SizeBytes = $size })
        }
    }
    return , $rows
}

function Get-ScopeWorkloadFromLocation {
    param([string]$Location)
    if ($Location -match '@' -and $Location -notmatch '^https?://') { return 'Exchange' }
    if ($Location -match '^https?://[^/]+-my\.') { return 'OneDrive' }
    if ($Location -match '^https?://') { return 'SharePoint' }
    return 'Unknown'
}

function Invoke-ScopeTargetValidation {
    # Existence check with one statistics-only search per batch whose query cannot match anything.
    # Locations listed in SuccessResults were reachable; errors name the ones that were not.
    if ($script:State.Scope.Mode -ne 'Selected') { return }
    $batches = New-ScopeSearchBatches
    $token = 'scopevalidation' + ([guid]::NewGuid().ToString('N').Substring(0, 12))
    $summary = New-ScopeList
    foreach ($b in $batches) {
        $name = '{0}-{1}-VAL-B{2:D2}' -f $script:Cfg.ObjectPrefix, $script:State.RunId, $b.Index
        $p = @{ Name = $name; ContentMatchQuery = ('"{0}"' -f $token); Description = 'Project S.C.O.P.E. target validation (statistics only; matches nothing).'; ErrorAction = 'Stop' }
        if ($b.Workload -eq 'Exchange') { $p.ExchangeLocation = @($b.Locations) } else { $p.SharePointLocation = @($b.Locations) }
        Write-ScopeLog ("Validating {0} {1} location(s) with search {2}..." -f $b.Locations.Count, $b.Workload, $name) STEP
        try {
            Invoke-ScopeWithRetry -What "New-ComplianceSearch $name" -Script { New-ComplianceSearch @p | Out-Null } | Out-Null
        }
        catch {
            throw "Target validation failed while creating $name (an invalid or unreachable location is the usual cause): $($_.Exception.Message)"
        }
        try {
            Invoke-ScopeWithRetry -What "Start-ComplianceSearch $name" -Script { Start-ComplianceSearch -Identity $name -ErrorAction Stop } | Out-Null
            $deadline = [datetime]::UtcNow.AddMinutes(15)
            $s = $null
            do {
                Start-Sleep -Seconds 15
                $s = Get-ComplianceSearch -Identity $name -ErrorAction Stop
            } while ([string]$s.Status -notin @('Completed', 'Failed', 'Stopped') -and [datetime]::UtcNow -lt $deadline)
            $ok = @{}
            foreach ($r in (ConvertFrom-ScopeSuccessResults -Text ([string]$s.SuccessResults))) { $ok[$r.Location.ToLowerInvariant()] = $true }
            $errText = [string](Get-ScopeProp $s 'Errors')
            $snap = [ordered]@{ Name = $name; Status = [string]$s.Status; Errors = $errText; SuccessResults = [string]$s.SuccessResults; CollectedUtc = (Get-UtcNow) }
            Save-ScopeJson -Object $snap -Path (Get-ScopePath $script:RunFolder @('data', 'searches', ('validation_B{0:D2}.json' -f $b.Index)))
            foreach ($t in @($script:State.Scope.Targets | Where-Object { $b.Locations -contains $_.Identifier })) {
                $key = $t.Identifier.ToLowerInvariant()
                if ($ok.ContainsKey($key)) { $t.Validation = 'Exists'; $t.ValidationDetail = 'Reached by validation search' }
                elseif ($errText -and $errText.ToLowerInvariant().Contains($key)) { $t.Validation = 'NotFound'; $t.ValidationDetail = 'Named in validation search errors' }
                elseif ([string]$s.Status -ne 'Completed') { $t.Validation = 'Unconfirmed'; $t.ValidationDetail = "Validation search status: $($s.Status)" }
                else { $t.Validation = 'Unconfirmed'; $t.ValidationDetail = 'Not listed in SuccessResults or Errors' }
            }
            $summary.Add([ordered]@{ Batch = $b.Index; Search = $name; Status = [string]$s.Status })
        }
        finally {
            try { Remove-ComplianceSearch -Identity $name -Confirm:$false -ErrorAction Stop } catch { Add-ScopeAlert "Could not remove validation search ${name}: $($_.Exception.Message). Remove it manually." }
        }
    }
    $notFound = @($script:State.Scope.Targets | Where-Object { $_.Validation -eq 'NotFound' })
    $unconfirmed = @($script:State.Scope.Targets | Where-Object { $_.Validation -eq 'Unconfirmed' })
    $script:State.Scope.Validation = [ordered]@{ Utc = (Get-UtcNow); Batches = $summary; NotFound = $notFound.Count; Unconfirmed = $unconfirmed.Count }
    Save-ScopeState
    if ($notFound.Count -gt 0) {
        throw ("These targets do not exist or are not reachable; fix TargetsCsv and run Kickoff again:`n  " + (($notFound | ForEach-Object { "$($_.Type): $($_.Identifier)" }) -join "`n  "))
    }
    if ($unconfirmed.Count -gt 0) { Add-ScopeAlert ("{0} target(s) could not be confirmed by the validation search; continuing. See state.json Scope.Targets." -f $unconfirmed.Count) }
    else { Write-ScopeLog 'All targets confirmed by the validation search.' OK }
}
#endregion

#region ---------------------------------------------------------------- Phase 1: built-in SIT discovery
function Get-ScopeSitProfile {
    param([string]$Name)
    if ($Name -match '(?i)physical address') { return @{ Tier = 4; Category = 'Weak identifier (corroboration only)'; InRules = $false } }
    if ($Name -match '(?i)social insurance|passport|driver|health|PHIN') { return @{ Tier = 2; Category = 'Government / health identifier'; InRules = $true } }
    if ($Name -match '(?i)bank|credit card|IBAN') { return @{ Tier = 2; Category = 'Financial identifier'; InRules = $true } }
    return @{ Tier = 3; Category = 'Other identifier'; InRules = $true }
}

function Invoke-ScopeSitDiscovery {
    Write-ScopeLog 'Phase 1: resolving built-in sensitive information types from the tenant...' STEP
    $all = @(Invoke-ScopeWithRetry -What 'Get-DlpSensitiveInformationType' -Script { Get-DlpSensitiveInformationType -ErrorAction Stop })
    if ($all.Count -eq 0) { throw 'Get-DlpSensitiveInformationType returned nothing.' }
    $script:ScopeAllSits = $all
    foreach ($s in $all) {
        $name = [string]$s.Name
        $publisher = [string]$s.Publisher
        foreach ($sel in $script:SitSelectors) {
            if ($name -notmatch $sel.Pattern) { continue }
            if ($publisher -ne 'Microsoft Corporation') {
                $script:State.TenantCustomSitsIgnored.Add([ordered]@{ Name = $name; Publisher = $publisher; Reason = 'Matches a selection pattern but is not built-in; not used (quality unknown).' })
                break
            }
            $prof = Get-ScopeSitProfile -Name $name
            $id = [string](Get-ScopeFirstProp $s @('Id', 'Identity', 'ImmutableId'))
            $script:State.Sits.Add([ordered]@{
                    Name      = $name
                    Id        = $id
                    Publisher = $publisher
                    BuiltIn   = $true
                    Key       = $null
                    Tier      = $prof.Tier
                    Category  = $prof.Category
                    InRules   = $prof.InRules
                    Status    = 'Available'
                    Lever     = 'Microsoft definition (see Microsoft Learn entity definition)'
                    Reason    = ('Built-in: Publisher = Microsoft Corporation. Selected because: {0}.' -f $sel.Why)
                })
            break
        }
    }
    $count = @($script:State.Sits | Where-Object { $_.BuiltIn }).Count
    if ($count -eq 0) { throw 'No Canadian or financial built-in SIT matched the selection patterns. Check $script:SitSelectors.' }
    if ($script:State.Options.IncludeNames) {
        # Named entity, corroboration only: exported from Content Explorer for item-level bundles, never
        # searched or used in simulation rules (it matches almost every business document).
        $nm = @($all | Where-Object { [string]$_.Name -match $script:Cfg.NamesSitPattern -and [string]$_.Publisher -eq 'Microsoft Corporation' }) | Select-Object -First 1
        if ($nm) {
            $script:State.Sits.Add([ordered]@{ Name = [string]$nm.Name; Id = [string](Get-ScopeFirstProp $nm @('Id', 'Identity', 'ImmutableId')); Publisher = 'Microsoft Corporation'; BuiltIn = $true; Key = 'Names'
                    Tier = 4; Category = 'Corroboration only (named entity)'; InRules = $false; CeOnly = $true; Status = 'Available'
                    Lever = 'Microsoft named entity (dictionary and pattern based); needs E5 and advanced classification'
                    Reason = 'Built-in named entity, requested with -IncludeNames; used only to corroborate item-level bundles.' })
            Write-ScopeLog ("Names corroboration: '{0}' added for Content Explorer only." -f $nm.Name) OK
        }
        else { Add-ScopeAlert "-IncludeNames: no built-in SIT matching '$($script:Cfg.NamesSitPattern)' in this tenant; bundles use addresses only." }
    }
    Write-ScopeLog ("Resolved {0} built-in SIT(s): {1}" -f $count, ((@($script:State.Sits | Where-Object { $_.BuiltIn }) | ForEach-Object { $_.Name }) -join '; ')) OK
    Save-ScopeState
}
#endregion

#region ---------------------------------------------------------------- Phase 2: custom SITs for gaps only
# Each definition is turned into XML by Build-ScopeRulePackageXml. Confidence tiers follow Purview's
# levels: 65 = Low, 75 = Medium, 85 = High. Weak (no checksum) identifiers never get a pattern-only tier.
# Keyword terms are written once; English/French, accented/unaccented and straight/curly apostrophe
# variants are generated automatically. Short acronyms are case-sensitive groups.
function Get-ScopeCustomSitDefinitions {
    $inst = $script:InstitutionNumbers -join '|'
    $B = '(?:^|[\s,;:\(\)\[\]"''#])'          # left boundary (non-capturing)
    $E = '(?:$|[\s,;:\.\(\)\[\]"''])'         # right boundary (non-capturing)
    $sinWords = @('social insurance number', 'social insurance', 'num&#233;ro d''assurance sociale', 'num&#233;ro d''assurance social', 'carte d''assurance sociale', 'assurance sociale')
    $defs = @(
        [ordered]@{
            Key = 'PadRouting'; Tier = 2; Category = 'Financial identifier'; Combination = $false
            Name = 'SCOPE CA PAD or void cheque routing'; NameFr = 'SCOPE CA Acheminement DPA ou cheque annule'
            Description = 'Canadian transit + institution routing (cheque MICR or EFT format) next to void-cheque / PAD / direct-deposit context.'
            BuiltInEquivalent = $null
            WhyCustom = 'Built-in Canada bank account number keys on account digits and generic keywords; it does not validate the institution number against the Payments Canada list or target void-cheque / PAD forms.'
            Lever = 'Closed list of Payments Canada institution numbers (verify against issuer documentation) + mandatory PAD/void-cheque keyword. No checksum exists.'
            RecommendedConfidence = 75
            Regexes = @(
                @{ Id = 'Regex_scope_pad_routing'; Pattern = ($B + '([0-9]{5}-(?:' + $inst + ')|[0-9]{5} (?:' + $inst + ')|[0-9]{5}(?:' + $inst + ')|0(?:' + $inst + ')[0-9]{5})' + $E) }
                @{ Id = 'Regex_scope_pad_account'; Pattern = ($B + '([0-9]{7,12})' + $E) }
            )
            Keywords = @(
                @{ Id = 'Keyword_scope_pad_context'; Groups = @(
                        @{ CaseSensitive = $false; Terms = @('void cheque', 'voided cheque', 'void check', 'voided check', 'specimen cheque', 'ch&#232;que annul&#233;', 'ch&#232;que sp&#233;cimen', 'pre-authorized debit', 'preauthorized debit', 'pre-authorised debit', 'PAD agreement', 'd&#233;bit pr&#233;autoris&#233;', 'd&#233;bits pr&#233;autoris&#233;s', 'pr&#233;l&#232;vement automatique', 'direct deposit', 'd&#233;p&#244;t direct', 'transit number', 'num&#233;ro de transit', 'branch transit', 'num&#233;ro de succursale', 'institution number', 'num&#233;ro d''institution', 'banking information', 'renseignements bancaires', 'coordonn&#233;es bancaires', 'financial institution', 'institution financi&#232;re') }
                        @{ CaseSensitive = $true; Terms = @('PAD', 'DPA') }
                    )
                }
                @{ Id = 'Keyword_scope_bank_acronyms'; Groups = @(@{ CaseSensitive = $true; Terms = @('RBC', 'BMO', 'CIBC', 'HSBC', 'ATB', 'BNC') }) }
            )
            Patterns = @(
                @{ Confidence = 75; IdMatch = 'Regex_scope_pad_routing'; Match = @('Keyword_scope_pad_context') }
                @{ Confidence = 85; IdMatch = 'Regex_scope_pad_routing'; Match = @('Keyword_scope_pad_context'); Any = @('Regex_scope_pad_account', 'Keyword_scope_bank_acronyms', '{{DICTIONARY}}') }
            )
            Sample = {
                $transit = New-ScopeDigits 5; $instNo = $script:InstitutionNumbers[$script:Rng.Next(0, $script:InstitutionNumbers.Count)]
                @{ Positive = ('Void cheque attached for the pre-authorized debit agreement. Transit {0}-{1}, account {2}. Royal Bank of Canada.' -f $transit, $instNo, (New-ScopeDigits 7))
                   Negative = ('Void cheque attached for the pre-authorized debit agreement. Transit {0}-999, account {1}.' -f $transit, (New-ScopeDigits 7)); NegativeBreaksStructure = $true }
            }
        }
        [ordered]@{
            Key = 'PanCombo'; Tier = 1; Category = 'Combination: PAN + expiry + CVV'; Combination = $true
            Name = 'SCOPE Card PAN with expiry and CVV'; NameFr = 'SCOPE Carte numero de carte avec expiration et CVV'
            Description = 'Luhn-valid card number with an expiry date (Medium) and a labelled CVV/CVC value (High) within 300 characters.'
            BuiltInEquivalent = $null
            WhyCustom = 'Built-in Credit card number treats an expiry date OR a keyword as corroboration; it cannot require the PAN + expiry + CVV combination that drives PCI severity.'
            Lever = 'Luhn checksum via the documented Func_credit_card validator + Func_expiration_date + labelled 3-4 digit CVV. Does not infer debit vs credit.'
            RecommendedConfidence = 85
            Regexes = @(
                @{ Id = 'Regex_scope_pan'; Validators = 'Func_credit_card'; Pattern = ($B + '([0-9]{4} [0-9]{4} [0-9]{4} [0-9]{4}|[0-9]{4}-[0-9]{4}-[0-9]{4}-[0-9]{4}|[0-9]{16}|3[47][0-9]{2} [0-9]{6} [0-9]{5}|3[47][0-9]{2}-[0-9]{6}-[0-9]{5}|3[47][0-9]{13})' + $E) }
                @{ Id = 'Regex_scope_cvv'; Pattern = '(?:CVV2|CVC2|CVV|CVC|CID|CSC|cvv2|cvc2|cvv|cvc|Cvv|Cvc|Cryptogramme|cryptogramme|Security code|security code|Code de s&#233;curit&#233;|code de s&#233;curit&#233;)(?::|: | : | :|#|# |=| = | )([0-9]{3,4})(?:$|[\s,;\.\)\]"''])' }
            )
            Keywords = @()
            Patterns = @(
                @{ Confidence = 75; IdMatch = 'Regex_scope_pan'; Match = @('Func_expiration_date') }
                @{ Confidence = 85; IdMatch = 'Regex_scope_pan'; Match = @('Func_expiration_date', 'Regex_scope_cvv') }
            )
            Sample = {
                $pan = New-ScopeLuhnNumber -Prefix '45' -Length 16
                $bad = $pan.Substring(0, 15) + ((([int][string]$pan[15]) + 1) % 10)
                $fmt = { param($p) ('{0} {1} {2} {3}' -f $p.Substring(0, 4), $p.Substring(4, 4), $p.Substring(8, 4), $p.Substring(12, 4)) }
                @{ Positive = ('Card number {0} expiry 09/29 CVV: {1}' -f (& $fmt $pan), (New-ScopeDigits 3))
                   Negative = ('Card number {0} expiry 09/29 CVV: {1}' -f (& $fmt $bad), (New-ScopeDigits 3)); NegativeBreaksStructure = $false }
            }
        }
        [ordered]@{
            Key = 'Track2'; Tier = 1; Category = 'Payment card track data'; Combination = $false
            Name = 'SCOPE Card magnetic stripe Track 2 data'; NameFr = 'SCOPE Carte donnees de piste 2'
            Description = 'ISO/IEC 7813 Track 2 layout: PAN, separator, YYMM expiry, service code and discretionary data.'
            BuiltInEquivalent = '(?i)track ?2|magnetic stripe'
            WhyCustom = 'No built-in SIT detects full-track data, which PCI DSS prohibits storing after authorization.'
            Lever = 'Structure: PAN (3-6 prefix, 13-19 digits) + "=" + valid YYMM month + service code/discretionary digits (verify against issuer documentation, ISO/IEC 7813).'
            RecommendedConfidence = 75
            Regexes = @(
                @{ Id = 'Regex_scope_track2'; Pattern = '(?:^|[\s,;:"''%B])([3-6][0-9]{12,18}=[0-9]{2}(?:0[1-9]|1[0-2])[0-9]{3,23})(?:$|[\s,;"''\?])' }
            )
            Keywords = @(
                @{ Id = 'Keyword_scope_track2'; Groups = @(@{ CaseSensitive = $false; Terms = @('track 2', 'track2', 'track data', 'magstripe', 'mag stripe', 'magnetic stripe', 'piste magn&#233;tique', 'bande magn&#233;tique', 'card swipe', 'card reader', 'lecteur de carte') }) }
            )
            Patterns = @(
                @{ Confidence = 75; IdMatch = 'Regex_scope_track2'; Match = @() }
                @{ Confidence = 85; IdMatch = 'Regex_scope_track2'; Match = @('Keyword_scope_track2') }
            )
            Sample = {
                $pan = New-ScopeLuhnNumber -Prefix '45' -Length 16
                @{ Positive = ('Track 2 data: ;{0}=2912101{1}?' -f $pan, (New-ScopeDigits 12))
                   Negative = ('Track 2 data: ;{0}=2913101{1}?' -f $pan, (New-ScopeDigits 12)); NegativeBreaksStructure = $true }
            }
        }
        [ordered]@{
            Key = 'Ramq'; Tier = 2; Category = 'Government / health identifier'; Combination = $false
            Name = 'SCOPE QC RAMQ health insurance number'; NameFr = 'SCOPE QC Numero d assurance maladie RAMQ'
            Description = 'Quebec health insurance number (NAM): 4 letters + YYMMDD (+50 on the month for women) + 2 digits.'
            BuiltInEquivalent = '(?i)RAMQ|Quebec health|Qu.bec health'
            WhyCustom = 'Built-in Canada health service number / PHIN are numeric only and cannot match the alphanumeric NAM.'
            Lever = 'Embedded date of birth (closed month list 01-12 and 51-62, day 01-31). Letters derive from the name and cannot be validated. Verify against issuer documentation (RAMQ).'
            RecommendedConfidence = 75
            Regexes = @(
                @{ Id = 'Regex_scope_ramq'; Pattern = ($B + '([A-Z]{4} [0-9]{2}(?:0[1-9]|1[0-2]|5[1-9]|6[0-2]) (?:0[1-9]|[12][0-9]|3[01])[0-9]{2}|[A-Z]{4}[0-9]{2}(?:0[1-9]|1[0-2]|5[1-9]|6[0-2])(?:0[1-9]|[12][0-9]|3[01])[0-9]{2}|[A-Z]{4} [0-9]{2}(?:0[1-9]|1[0-2]|5[1-9]|6[0-2])(?:0[1-9]|[12][0-9]|3[01])[0-9]{2})' + $E) }
            )
            Keywords = @(
                @{ Id = 'Keyword_scope_ramq'; Groups = @(
                        @{ CaseSensitive = $false; Terms = @('assurance maladie', 'assurance-maladie', 'carte d''assurance maladie', 'num&#233;ro d''assurance maladie', 'health insurance card', 'Quebec health insurance', 'R&#233;gie de l''assurance maladie', 'carte soleil', 'carte-soleil') }
                        @{ CaseSensitive = $true; Terms = @('RAMQ', 'NAM') }
                    )
                }
            )
            Patterns = @(
                @{ Confidence = 65; IdMatch = 'Regex_scope_ramq'; Match = @() }
                @{ Confidence = 75; IdMatch = 'Regex_scope_ramq'; Match = @('Keyword_scope_ramq') }
                @{ Confidence = 85; IdMatch = 'Regex_scope_ramq'; Match = @('Keyword_scope_ramq'); Any = @('Func_eu_date', 'Func_us_date') }
            )
            Sample = {
                $l = -join (1..4 | ForEach-Object { [char]$script:Rng.Next(65, 91) })
                @{ Positive = (ConvertFrom-ScopeEntity ('Num&#233;ro d''assurance maladie (RAMQ) : {0} 8551 1512. Date de naissance : 15/01/1985.' -f $l))
                   Negative = (ConvertFrom-ScopeEntity ('Num&#233;ro d''assurance maladie (RAMQ) : {0} 8513 1512.' -f $l)); NegativeBreaksStructure = $true }
            }
        }
        [ordered]@{
            Key = 'Ohip'; Tier = 2; Category = 'Government / health identifier'; Combination = $false
            Name = 'SCOPE ON OHIP health card number'; NameFr = 'SCOPE ON Numero de carte Sante RAMO'
            Description = 'Ontario health number: 10 digits (4-3-3), High when followed by the 2-letter version code.'
            BuiltInEquivalent = '(?i)Ontario health|OHIP'
            WhyCustom = 'Built-in Canada health service number is a generic 10-digit match with generic health keywords; it does not use the OHIP version code or Ontario-specific context. Expect overlap.'
            Lever = 'Structure (4-3-3 grouping, 2-letter version code) + mandatory OHIP keyword. The number carries a mod-10 check digit, but no documented Purview validator implements it for this format. Verify against issuer documentation (Ontario Ministry of Health).'
            RecommendedConfidence = 75
            Regexes = @(
                @{ Id = 'Regex_scope_ohip_plain'; Pattern = ($B + '([0-9]{4} [0-9]{3} [0-9]{3}|[0-9]{4}-[0-9]{3}-[0-9]{3}|[0-9]{10})' + $E) }
                @{ Id = 'Regex_scope_ohip_versioned'; Pattern = ($B + '([0-9]{4} [0-9]{3} [0-9]{3} [A-Z]{2}|[0-9]{4}-[0-9]{3}-[0-9]{3}-[A-Z]{2}|[0-9]{4} [0-9]{3} [0-9]{3}[A-Z]{2}|[0-9]{4}-[0-9]{3}-[0-9]{3}[A-Z]{2}|[0-9]{10} [A-Z]{2}|[0-9]{10}[A-Z]{2})' + $E) }
            )
            Keywords = @(
                @{ Id = 'Keyword_scope_ohip'; Groups = @(
                        @{ CaseSensitive = $false; Terms = @('Ontario Health Insurance', 'Ontario health card', 'health card number', 'health number', 'version code', 'Assurance-sant&#233; de l''Ontario', 'R&#233;gime d''assurance-maladie de l''Ontario', 'carte Sant&#233;', 'num&#233;ro de carte Sant&#233;') }
                        @{ CaseSensitive = $true; Terms = @('OHIP', 'RAMO') }
                    )
                }
            )
            Patterns = @(
                @{ Confidence = 75; IdMatch = 'Regex_scope_ohip_plain'; Match = @('Keyword_scope_ohip') }
                @{ Confidence = 85; IdMatch = 'Regex_scope_ohip_versioned'; Match = @('Keyword_scope_ohip') }
            )
            Sample = {
                $d = New-ScopeDigits 10
                @{ Positive = ('OHIP health card number {0}-{1}-{2}-AB' -f $d.Substring(0, 4), $d.Substring(4, 3), $d.Substring(7, 3))
                   Negative = ('OHIP health card number {0}-{1}-{2}' -f $d.Substring(0, 4), $d.Substring(4, 3), $d.Substring(7, 2)); NegativeBreaksStructure = $true }
            }
        }
        [ordered]@{
            Key = 'BcPhn'; Tier = 2; Category = 'Government / health identifier'; Combination = $false
            Name = 'SCOPE BC Personal Health Number'; NameFr = 'SCOPE C.-B. Numero personnel de sante'
            Description = 'British Columbia PHN: 10 digits starting with 9, with PHN / Services Card context.'
            BuiltInEquivalent = '(?i)British Columbia.*health|BC PHN|BC personal health'
            WhyCustom = 'Built-in Canada health service number does not use the leading-9 structure or BC-specific context. Expect overlap.'
            Lever = 'Structure (leading 9, 10 digits) + mandatory PHN keyword. The PHN has a mod-11 check digit, but the generic Checksum validator semantics are undocumented, so it is not used. Verify against issuer documentation (BC Ministry of Health).'
            RecommendedConfidence = 75
            Regexes = @(
                @{ Id = 'Regex_scope_bcphn'; Pattern = ($B + '(9[0-9]{3} [0-9]{3} [0-9]{3}|9[0-9]{3}-[0-9]{3}-[0-9]{3}|9[0-9]{9})' + $E) }
            )
            Keywords = @(
                @{ Id = 'Keyword_scope_bcphn'; Groups = @(
                        @{ CaseSensitive = $false; Terms = @('personal health number', 'BC Services Card', 'Medical Services Plan', 'CareCard', 'Care Card', 'Health Insurance BC', 'num&#233;ro personnel de sant&#233;') }
                        @{ CaseSensitive = $true; Terms = @('PHN') }
                    )
                }
                @{ Id = 'Keyword_scope_bc_place'; Groups = @(@{ CaseSensitive = $false; Terms = @('British Columbia', 'Colombie-Britannique') }) }
            )
            Patterns = @(
                @{ Confidence = 75; IdMatch = 'Regex_scope_bcphn'; Match = @('Keyword_scope_bcphn') }
                @{ Confidence = 85; IdMatch = 'Regex_scope_bcphn'; Match = @('Keyword_scope_bcphn'); Any = @('Func_eu_date', 'Func_us_date', 'Keyword_scope_bc_place') }
            )
            Sample = {
                $d = New-ScopeDigits 9
                @{ Positive = ('Personal Health Number (PHN) 9{0} {1} {2}, British Columbia' -f $d.Substring(0, 3), $d.Substring(3, 3), $d.Substring(6, 3))
                   Negative = ('Personal Health Number (PHN) 8{0} {1} {2}, British Columbia' -f $d.Substring(0, 3), $d.Substring(3, 3), $d.Substring(6, 3)); NegativeBreaksStructure = $true }
            }
        }
        [ordered]@{
            Key = 'BnProgram'; Tier = 3; Category = 'Business identifier'; Combination = $false
            Name = 'SCOPE CA CRA Business Number with program account'; NameFr = 'SCOPE CA NE de l ARC avec compte de programme'
            Description = 'CRA Business Number (9 digits) + program identifier (RT GST/HST, RP payroll, RC corporate tax, RR charity, RM import/export, RZ information returns) + 4-digit reference.'
            BuiltInEquivalent = '(?i)business number'
            WhyCustom = 'No built-in SIT for CRA program accounts. Payroll (RP) and sole-proprietor numbers can link to individuals; GST/HST numbers are often public on invoices (low sensitivity).'
            Lever = 'Closed program-identifier suffix list + fixed structure. A BN check digit may exist but is not documented by CRA for this use; not applied. Verify against issuer documentation (CRA).'
            RecommendedConfidence = 75
            Regexes = @(
                @{ Id = 'Regex_scope_bn_program'; Pattern = ($B + '([0-9]{9} (?:RT|RP|RC|RR|RM|RZ) [0-9]{4}|[0-9]{9} (?:RT|RP|RC|RR|RM|RZ)[0-9]{4}|[0-9]{9}(?:RT|RP|RC|RR|RM|RZ)[0-9]{4}|[0-9]{9}-(?:RT|RP|RC|RR|RM|RZ)-[0-9]{4}|[0-9]{9}-(?:RT|RP|RC|RR|RM|RZ)[0-9]{4})' + $E) }
            )
            Keywords = @(
                @{ Id = 'Keyword_scope_bn'; Groups = @(
                        @{ CaseSensitive = $false; Terms = @('business number', 'num&#233;ro d''entreprise', 'program account', 'compte de programme', 'payroll account', 'compte de retenues sur la paie', 'Canada Revenue Agency', 'Agence du revenu du Canada', 'GST/HST', 'TPS/TVH') }
                        @{ CaseSensitive = $true; Terms = @('CRA', 'ARC', 'GST', 'HST', 'TPS', 'TVH', 'BN') }
                    )
                }
            )
            Patterns = @(
                @{ Confidence = 75; IdMatch = 'Regex_scope_bn_program'; Match = @() }
                @{ Confidence = 85; IdMatch = 'Regex_scope_bn_program'; Match = @('Keyword_scope_bn') }
            )
            Sample = {
                $d = New-ScopeDigits 9
                @{ Positive = ('Business Number {0} RP0001 (payroll account, CRA)' -f $d); Negative = ('Business Number {0} XX0001 (payroll account, CRA)' -f $d); NegativeBreaksStructure = $true }
            }
        }
        [ordered]@{
            Key = 'Tvq'; Tier = 3; Category = 'Business identifier'; Combination = $false
            Name = 'SCOPE QC TVQ QST registration number'; NameFr = 'SCOPE QC Numero d inscription TVQ'
            Description = 'Quebec sales tax (TVQ/QST) registration number: 10 digits + TQ + 4 digits.'
            BuiltInEquivalent = '(?i)\bQST\b|\bTVQ\b|Quebec sales tax'
            WhyCustom = 'No built-in SIT. Usually public on invoices (low sensitivity); useful to locate Quebec tax filings.'
            Lever = 'TQ suffix + fixed structure. Verify against issuer documentation (Revenu Quebec).'
            RecommendedConfidence = 75
            Regexes = @(
                @{ Id = 'Regex_scope_tvq'; Pattern = ($B + '([0-9]{10} TQ[0-9]{4}|[0-9]{10}TQ[0-9]{4}|[0-9]{10} TQ [0-9]{4}|[0-9]{10}-TQ-[0-9]{4}|[0-9]{10}-TQ[0-9]{4})' + $E) }
            )
            Keywords = @(
                @{ Id = 'Keyword_scope_tvq'; Groups = @(
                        @{ CaseSensitive = $false; Terms = @('taxe de vente du Qu&#233;bec', 'Quebec sales tax', 'num&#233;ro d''inscription', 'Revenu Qu&#233;bec') }
                        @{ CaseSensitive = $true; Terms = @('TVQ', 'QST') }
                    )
                }
            )
            Patterns = @(
                @{ Confidence = 75; IdMatch = 'Regex_scope_tvq'; Match = @() }
                @{ Confidence = 85; IdMatch = 'Regex_scope_tvq'; Match = @('Keyword_scope_tvq') }
            )
            Sample = {
                $d = New-ScopeDigits 10
                @{ Positive = (ConvertFrom-ScopeEntity ('Num&#233;ro TVQ {0} TQ0001 - Revenu Qu&#233;bec' -f $d)); Negative = (ConvertFrom-ScopeEntity ('Num&#233;ro TVQ {0} TX0001 - Revenu Qu&#233;bec' -f $d)); NegativeBreaksStructure = $true }
            }
        }
        [ordered]@{
            Key = 'Neq'; Tier = 3; Category = 'Business identifier'; Combination = $false
            Name = 'SCOPE QC NEQ enterprise number'; NameFr = 'SCOPE QC Numero d entreprise du Quebec NEQ'
            Description = 'Quebec enterprise number (NEQ): 10 digits with NEQ context.'
            BuiltInEquivalent = '(?i)\bNEQ\b|Quebec enterprise'
            WhyCustom = 'No built-in SIT. The NEQ is public in the Registraire des entreprises; low sensitivity, but it ties records to Quebec entities.'
            Lever = 'Structure (10 digits; leading 1, 22 or 33 assumed by entity type - verify against issuer documentation, Registraire des entreprises) + mandatory NEQ keyword.'
            RecommendedConfidence = 75
            Regexes = @(
                @{ Id = 'Regex_scope_neq'; Pattern = ($B + '(1[0-9]{9}|22[0-9]{8}|33[0-9]{8})' + $E) }
            )
            Keywords = @(
                @{ Id = 'Keyword_scope_neq_specific'; Groups = @(
                        @{ CaseSensitive = $false; Terms = @('num&#233;ro d''entreprise du Qu&#233;bec', 'Quebec enterprise number') }
                        @{ CaseSensitive = $true; Terms = @('NEQ') }
                    )
                }
                @{ Id = 'Keyword_scope_neq_context'; Groups = @(@{ CaseSensitive = $false; Terms = @('Registraire des entreprises', 'registre des entreprises', 'enterprise register', 'd&#233;claration de mise &#224; jour', 'annual updating declaration') }) }
            )
            Patterns = @(
                @{ Confidence = 75; IdMatch = 'Regex_scope_neq'; Match = @('Keyword_scope_neq_specific') }
                @{ Confidence = 85; IdMatch = 'Regex_scope_neq'; Match = @('Keyword_scope_neq_specific', 'Keyword_scope_neq_context') }
            )
            Sample = {
                $d = New-ScopeDigits 9
                @{ Positive = ('NEQ 1{0} - Registraire des entreprises' -f $d); Negative = ('NEQ 9{0} - Registraire des entreprises' -f $d); NegativeBreaksStructure = $true }
            }
        }
        [ordered]@{
            Key = 'Sin9'; Tier = 2; Category = 'Government / health identifier'; Combination = $false
            Name = 'SCOPE CA temporary resident SIN'; NameFr = 'SCOPE CA NAS de resident temporaire'
            Description = 'Social Insurance Number starting with 9 (issued to temporary residents), Luhn-validated.'
            BuiltInEquivalent = $null
            WhyCustom = 'Microsoft does not document whether the built-in Canada social insurance number validator accepts 9-series SINs; this makes the temporary-resident subset explicit. Expect overlap with the built-in.'
            Lever = 'Luhn checksum via the documented Func_canadian_sin validator + leading 9. If the validator rejects 9-series numbers, the service test fails and this SIT is excluded.'
            RecommendedConfidence = 75
            Regexes = @(
                @{ Id = 'Regex_scope_sin9'; Validators = 'Func_canadian_sin'; Pattern = ($B + '(9[0-9]{2} [0-9]{3} [0-9]{3}|9[0-9]{2}-[0-9]{3}-[0-9]{3}|9[0-9]{8})' + $E) }
            )
            Keywords = @(
                @{ Id = 'Keyword_scope_sin9_sin'; Groups = @(
                        @{ CaseSensitive = $false; Terms = $sinWords }
                        @{ CaseSensitive = $true; Terms = @('SIN', 'NAS') }
                    )
                }
                @{ Id = 'Keyword_scope_sin9_temp'; Groups = @(
                        @{ CaseSensitive = $false; Terms = @('temporary resident', 'r&#233;sident temporaire', 'work permit', 'permis de travail', 'study permit', 'permis d''&#233;tudes', 'foreign worker', 'travailleur &#233;tranger') }
                        @{ CaseSensitive = $true; Terms = @('IRCC') }
                    )
                }
            )
            Patterns = @(
                @{ Confidence = 65; IdMatch = 'Regex_scope_sin9'; Match = @() }
                @{ Confidence = 75; IdMatch = 'Regex_scope_sin9'; Match = @('Keyword_scope_sin9_sin') }
                @{ Confidence = 85; IdMatch = 'Regex_scope_sin9'; Match = @('Keyword_scope_sin9_sin'); Any = @('Keyword_scope_sin9_temp', 'Func_eu_date', 'Func_us_date') }
            )
            Sample = {
                $s = New-ScopeLuhnNumber -Prefix '9' -Length 9
                $bad = $s.Substring(0, 8) + ((([int][string]$s[8]) + 1) % 10)
                @{ Positive = ('Social insurance number (SIN): {0} {1} {2} - temporary resident, work permit' -f $s.Substring(0, 3), $s.Substring(3, 3), $s.Substring(6, 3))
                   Negative = ('Social insurance number (SIN): {0} {1} {2} - temporary resident, work permit' -f $bad.Substring(0, 3), $bad.Substring(3, 3), $bad.Substring(6, 3)); NegativeBreaksStructure = $false }
            }
        }
        [ordered]@{
            Key = 'IdentityBundle'; Tier = 1; Category = 'Combination: SIN + DOB + postal code'; Combination = $true
            Name = 'SCOPE CA identity bundle SIN DOB postal code'; NameFr = 'SCOPE CA Ensemble identite NAS date naissance code postal'
            Description = 'Luhn-valid SIN with SIN keyword and a date (Medium); plus a Canadian postal code (High) within 300 characters.'
            BuiltInEquivalent = $null
            WhyCustom = 'No built-in SIT requires a strong ID together with date of birth and postal code (identity-theft kit). Names cannot be required in a custom SIT; corroborate names separately.'
            Lever = 'Luhn via Func_canadian_sin + Func_eu_date/Func_us_date + postal code closed letter set (no D, F, I, O, Q, U; first letter not W or Z). Postal code and date are weak identifiers used only as corroboration.'
            RecommendedConfidence = 85
            Regexes = @(
                @{ Id = 'Regex_scope_bundle_sin'; Validators = 'Func_canadian_sin'; Pattern = ($B + '([0-9]{3} [0-9]{3} [0-9]{3}|[0-9]{3}-[0-9]{3}-[0-9]{3}|[0-9]{9})' + $E) }
                @{ Id = 'Regex_scope_ca_postal'; Pattern = ($B + '([ABCEGHJ-NPRSTVXY][0-9][ABCEGHJ-NPRSTV-Z] [0-9][ABCEGHJ-NPRSTV-Z][0-9]|[ABCEGHJ-NPRSTVXY][0-9][ABCEGHJ-NPRSTV-Z][0-9][ABCEGHJ-NPRSTV-Z][0-9])' + $E) }
            )
            Keywords = @(
                @{ Id = 'Keyword_scope_bundle_sin'; Groups = @(
                        @{ CaseSensitive = $false; Terms = $sinWords }
                        @{ CaseSensitive = $true; Terms = @('SIN', 'NAS') }
                    )
                }
            )
            Patterns = @(
                @{ Confidence = 75; IdMatch = 'Regex_scope_bundle_sin'; Match = @('Keyword_scope_bundle_sin'); Any = @('Func_eu_date', 'Func_us_date') }
                @{ Confidence = 85; IdMatch = 'Regex_scope_bundle_sin'; Match = @('Keyword_scope_bundle_sin', 'Regex_scope_ca_postal'); Any = @('Func_eu_date', 'Func_us_date') }
            )
            Sample = {
                $s = New-ScopeLuhnNumber -Prefix ([string]$script:Rng.Next(1, 8)) -Length 9
                $bad = $s.Substring(0, 8) + ((([int][string]$s[8]) + 1) % 10)
                @{ Positive = ('SIN {0} {1} {2}, date of birth 15 March 1984, postal code H2X 1Y4' -f $s.Substring(0, 3), $s.Substring(3, 3), $s.Substring(6, 3))
                   Negative = ('SIN {0} {1} {2}, date of birth 15 March 1984, postal code H2X 1Y4' -f $bad.Substring(0, 3), $bad.Substring(3, 3), $bad.Substring(6, 3)); NegativeBreaksStructure = $false }
            }
        }
    )
    return $defs
}

function Remove-ScopeDiacritics {
    param([string]$Text)
    $n = $Text.Normalize([Text.NormalizationForm]::FormD)
    $sb = New-Object System.Text.StringBuilder
    foreach ($c in $n.ToCharArray()) {
        if ([Globalization.CharUnicodeInfo]::GetUnicodeCategory($c) -ne [Globalization.UnicodeCategory]::NonSpacingMark) { [void]$sb.Append($c) }
    }
    return $sb.ToString().Normalize([Text.NormalizationForm]::FormC)
}

function Expand-ScopeKeywordVariants {
    # One term in, every accented/unaccented x straight/curly apostrophe variant out.
    param([string[]]$Terms)
    $out = [System.Collections.Generic.List[string]]::new()
    $seen = @{}
    $curly = [string][char]0x2019
    foreach ($raw in $Terms) {
        $t = ConvertFrom-ScopeEntity $raw
        $variants = @($t, (Remove-ScopeDiacritics $t))
        $more = @()
        foreach ($v in $variants) { $more += $v; if ($v.Contains("'")) { $more += $v.Replace("'", $curly) }; if ($v.Contains($curly)) { $more += $v.Replace($curly, "'") } }
        foreach ($v in $more) {
            $k = $v.ToLowerInvariant()
            if (-not $seen.ContainsKey($k)) { $seen[$k] = $true; $out.Add($v) }
        }
    }
    return , $out
}

function ConvertTo-ScopeXmlText {
    param([string]$Text)
    return [System.Security.SecurityElement]::Escape($Text)
}

function Build-ScopeRulePackageXml {
    param([object[]]$Definitions, [string]$DictionaryId, [string]$RulePackId, [string]$PublisherId)
    $entities = New-Object System.Text.StringBuilder
    $processors = New-Object System.Text.StringBuilder
    $resources = New-Object System.Text.StringBuilder
    foreach ($d in $Definitions) {
        [void]$entities.AppendLine(('    <Entity id="{0}" patternsProximity="300" recommendedConfidence="{1}">' -f $d.EntityId, $d.RecommendedConfidence))
        foreach ($p in $d.Patterns) {
            [void]$entities.AppendLine(('      <Pattern confidenceLevel="{0}">' -f $p.Confidence))
            [void]$entities.AppendLine(('        <IdMatch idRef="{0}" />' -f $p.IdMatch))
            foreach ($m in @($p.Match)) { if ($m) { [void]$entities.AppendLine(('        <Match idRef="{0}" />' -f $m)) } }
            $any = @()
            foreach ($a in @($p.Any)) {
                if (-not $a) { continue }
                if ($a -eq '{{DICTIONARY}}') { if ($DictionaryId) { $any += $DictionaryId } }
                else { $any += $a }
            }
            if ($any.Count -gt 0) {
                [void]$entities.AppendLine('        <Any minMatches="1">')
                foreach ($a in $any) { [void]$entities.AppendLine(('          <Match idRef="{0}" />' -f $a)) }
                [void]$entities.AppendLine('        </Any>')
            }
            [void]$entities.AppendLine('      </Pattern>')
        }
        [void]$entities.AppendLine('    </Entity>')
        foreach ($r in $d.Regexes) {
            $val = ''
            if ($r.Validators) { $val = ' validators="{0}"' -f $r.Validators }
            [void]$processors.AppendLine(('    <Regex id="{0}"{1}>{2}</Regex>' -f $r.Id, $val, (ConvertTo-ScopeXmlText (ConvertFrom-ScopeEntity $r.Pattern))))
        }
        foreach ($k in $d.Keywords) {
            [void]$processors.AppendLine(('    <Keyword id="{0}">' -f $k.Id))
            foreach ($g in $k.Groups) {
                [void]$processors.AppendLine('      <Group matchStyle="word">')
                if ($g.CaseSensitive) { $terms = @($g.Terms | ForEach-Object { ConvertFrom-ScopeEntity $_ }) }
                else { $terms = Expand-ScopeKeywordVariants -Terms $g.Terms }
                foreach ($t in $terms) {
                    if ($g.CaseSensitive) { [void]$processors.AppendLine(('        <Term caseSensitive="true">{0}</Term>' -f (ConvertTo-ScopeXmlText $t))) }
                    else { [void]$processors.AppendLine(('        <Term>{0}</Term>' -f (ConvertTo-ScopeXmlText $t))) }
                }
                [void]$processors.AppendLine('      </Group>')
            }
            [void]$processors.AppendLine('    </Keyword>')
        }
        [void]$resources.AppendLine(('      <Resource idRef="{0}">' -f $d.EntityId))
        [void]$resources.AppendLine(('        <Name default="true" langcode="en-us">{0}</Name>' -f (ConvertTo-ScopeXmlText $d.Name)))
        [void]$resources.AppendLine(('        <Name default="false" langcode="fr-ca">{0}</Name>' -f (ConvertTo-ScopeXmlText $d.NameFr)))
        [void]$resources.AppendLine(('        <Description default="true" langcode="en-us">{0}</Description>' -f (ConvertTo-ScopeXmlText $d.Description)))
        [void]$resources.AppendLine('      </Resource>')
    }
    # Rule package skeleton (schema: Microsoft Learn "Create a custom sensitive information type using PowerShell").
    # Order inside <Rules> follows the published XSD: entities, then processors, then LocalizedStrings.
    $template = @'
<?xml version="1.0" encoding="utf-16"?>
<RulePackage xmlns="http://schemas.microsoft.com/office/2011/mce">
  <RulePack id="{{RULEPACK_ID}}">
    <Version major="1" minor="0" build="0" revision="0" />
    <Publisher id="{{PUBLISHER_ID}}" />
    <Details defaultLangCode="en-us">
      <LocalizedDetails langcode="en-us">
        <PublisherName>{{PUBLISHER_NAME}}</PublisherName>
        <Name>SCOPE Canadian gap SITs</Name>
        <Description>Project S.C.O.P.E. custom sensitive information types for Canadian identifiers not covered by built-in types.</Description>
      </LocalizedDetails>
    </Details>
  </RulePack>
  <Rules>
{{ENTITIES}}{{PROCESSORS}}    <LocalizedStrings>
{{RESOURCES}}    </LocalizedStrings>
  </Rules>
</RulePackage>
'@
    $xml = $template.Replace('{{RULEPACK_ID}}', $RulePackId).Replace('{{PUBLISHER_ID}}', $PublisherId).Replace('{{PUBLISHER_NAME}}', (ConvertTo-ScopeXmlText $PublisherName))
    $xml = $xml.Replace('{{ENTITIES}}', $entities.ToString()).Replace('{{PROCESSORS}}', $processors.ToString()).Replace('{{RESOURCES}}', $resources.ToString())
    return $xml
}

function Test-ScopeRulePackageXml {
    # Local lint before upload: Microsoft Learn's documented validation rules plus reference integrity.
    param([string]$Xml, [object[]]$Definitions, [string]$DictionaryId)
    $issues = [System.Collections.Generic.List[string]]::new()
    $doc = New-Object System.Xml.XmlDocument
    try { $doc.LoadXml($Xml) } catch { $issues.Add("XML is not well formed: $($_.Exception.Message)"); return , $issues }
    $ns = New-Object System.Xml.XmlNamespaceManager($doc.NameTable)
    $ns.AddNamespace('m', 'http://schemas.microsoft.com/office/2011/mce')
    $ids = @{}
    foreach ($n in $doc.SelectNodes('//m:Regex|//m:Keyword', $ns)) {
        $id = $n.GetAttribute('id')
        if ($ids.ContainsKey($id)) { $issues.Add("Duplicate processor id $id") }
        $ids[$id] = $n
    }
    $resourceRefs = @{}
    foreach ($r in $doc.SelectNodes('//m:LocalizedStrings/m:Resource', $ns)) { $resourceRefs[$r.GetAttribute('idRef')] = $true }
    foreach ($e in $doc.SelectNodes('//m:Entity', $ns)) {
        $eid = $e.GetAttribute('id')
        if (-not $resourceRefs.ContainsKey($eid)) { $issues.Add("Entity $eid has no LocalizedStrings Resource with the same idRef") }
        if (-not $e.GetAttribute('recommendedConfidence')) { $issues.Add("Entity $eid has no recommendedConfidence") }
        $levels = @{}
        foreach ($p in $e.SelectNodes('m:Pattern', $ns)) {
            $lvl = $p.GetAttribute('confidenceLevel')
            if ($levels.ContainsKey($lvl)) { $issues.Add("Entity $eid repeats confidenceLevel $lvl") }
            $levels[$lvl] = $true
        }
        foreach ($m in $e.SelectNodes('.//m:IdMatch|.//m:Match', $ns)) {
            $ref = $m.GetAttribute('idRef')
            if ($ref -like 'Func_*') { continue }
            if ($DictionaryId -and $ref -eq $DictionaryId) { continue }
            if (-not $ids.ContainsKey($ref)) { $issues.Add("Entity $eid references unknown idRef $ref") }
        }
    }
    foreach ($rx in $doc.SelectNodes('//m:Regex', $ns)) {
        $id = $rx.GetAttribute('id'); $pattern = $rx.InnerText
        try {
            $compiled = New-Object System.Text.RegularExpressions.Regex($pattern)
            $groups = $compiled.GetGroupNumbers().Count - 1
            if ($groups -ne 1) { $issues.Add("$id must have exactly one capturing group (has $groups)") }
        }
        catch { $issues.Add("$id does not compile: $($_.Exception.Message)") }
        if ($pattern -match '^\||\|$') { $issues.Add("$id begins or ends with |") }
        if ($pattern -match '\.\*|\.\+|\.\{[01],') { $issues.Add("$id uses an unbounded or {0,m}/{1,m} wildcard") }
        if ($pattern -match '\(\?<[=!]') { $issues.Add("$id uses a lookbehind") }
        if ($pattern -match '\)[\*\+]') { $issues.Add("$id has an unbounded repeater on a group") }
    }
    foreach ($t in $doc.SelectNodes('//m:Term', $ns)) { if ($t.InnerText.Length -gt 50) { $issues.Add("Keyword term longer than 50 characters: $($t.InnerText)") } }
    $bytes = [System.Text.Encoding]::Unicode.GetByteCount($Xml)
    if ($bytes -gt 770KB) { $issues.Add("Rule package is $([int]($bytes / 1KB)) KB; keep it under 770 KB") }
    # Local structure test: the positive sample must match at least one of the SIT's IdMatch regexes and a
    # structure-breaking negative must match none (checksum validators are only applied by the service).
    foreach ($d in $Definitions) {
        $posHit = $false; $negHit = $false
        foreach ($idm in @($d.Patterns | ForEach-Object { $_.IdMatch } | Select-Object -Unique)) {
            $node = $ids[$idm]
            if (-not $node) { continue }
            $rx = New-Object System.Text.RegularExpressions.Regex($node.InnerText)
            if ($rx.IsMatch($d.TestPositive)) { $posHit = $true }
            if ($rx.IsMatch($d.TestNegative)) { $negHit = $true }
        }
        if (-not $posHit) { $issues.Add("$($d.Key): synthetic positive sample matches none of its IdMatch regexes locally") }
        if ($d.NegativeBreaksStructure -and $negHit) { $issues.Add("$($d.Key): structure-breaking negative sample still matches locally") }
    }
    return , $issues
}

function Get-ScopeTestConfidence {
    param($Result)
    $c = Get-ScopeFirstProp $Result @('ConfidenceLevel', 'Confidence', 'MaxConfidence')
    if ($null -eq $c) { return 0 }
    switch -Regex ([string]$c) {
        '^(?i)high$' { return 85 }
        '^(?i)medium$' { return 75 }
        '^(?i)low$' { return 65 }
        '^\d+$' { return [int]$c }
    }
    return 0
}

function Invoke-ScopeCustomSitServiceTest {
    # Test-DataClassification only knows SITs already in the tenant, so service tests run after upload.
    # Samples are synthetic, generated per run, kept in memory only and never written to disk.
    param($Definition, $Sample)
    $pos = $Sample.Positive
    $neg = $Sample.Negative
    $name = $Definition.Name
    $hitPos = 0; $hitNeg = 0
    $rp = Test-DataClassification -TextToClassify $pos -ClassificationNames @($name) -ErrorAction Stop
    foreach ($r in @($rp.ClassificationResults)) {
        $rn = [string](Get-ScopeFirstProp $r @('ClassificationName', 'Name', 'SensitiveInformationTypeName'))
        if (-not $rn -or $rn -eq $name) { $hitPos = [Math]::Max($hitPos, (Get-ScopeTestConfidence $r)) }
    }
    $rn2 = Test-DataClassification -TextToClassify $neg -ClassificationNames @($name) -ErrorAction Stop
    foreach ($r in @($rn2.ClassificationResults)) {
        $rn = [string](Get-ScopeFirstProp $r @('ClassificationName', 'Name', 'SensitiveInformationTypeName'))
        if (-not $rn -or $rn -eq $name) { $hitNeg = [Math]::Max($hitNeg, (Get-ScopeTestConfidence $r)) }
    }
    return @{ Positive = $hitPos; Negative = $hitNeg }
}

function Update-ScopeCustomSitTests {
    # Runs (or re-runs) service tests for custom SITs that are deployed but not yet passed.
    param([int]$Attempts = $script:Cfg.CustomSitTestAttempts)
    $pending = @($script:State.CustomSits.Definitions | Where-Object { $_.Status -in @('Deployed', 'TestPending') })
    if ($pending.Count -eq 0) { return }
    # Synthetic samples are regenerated each run and kept in memory only (never in state.json).
    $samples = @{}
    foreach ($def in (Get-ScopeCustomSitDefinitions)) { $samples[$def.Key] = & $def.Sample }
    for ($a = 1; $a -le $Attempts; $a++) {
        $still = @($pending | Where-Object { $_.Status -in @('Deployed', 'TestPending') })
        if ($still.Count -eq 0) { break }
        Write-ScopeLog ("Custom SIT service tests, attempt {0}/{1} ({2} pending)..." -f $a, $Attempts, $still.Count) STEP
        foreach ($d in $still) {
            try {
                $res = Invoke-ScopeCustomSitServiceTest -Definition $d -Sample $samples[$d.Key]
                $d.LastTestUtc = Get-UtcNow
                $d.TestResult = ('positive max confidence {0}; negative max confidence {1}' -f $res.Positive, $res.Negative)
                if ($res.Positive -ge 75 -and $res.Negative -eq 0) { $d.Status = 'Passed'; Write-ScopeLog "  PASSED  $($d.Name)" OK }
                elseif ($res.Positive -eq 0 -and $res.Negative -eq 0) { $d.Status = 'TestPending' }
                else { $d.Status = 'Failed'; Add-ScopeAlert "Custom SIT '$($d.Name)' failed its service test ($($d.TestResult)); it is excluded from searches, rules and the report." }
            }
            catch { $d.Status = 'TestPending'; $d.TestResult = "Test error: $($_.Exception.Message)" }
        }
        Save-ScopeState
        if (@($pending | Where-Object { $_.Status -eq 'TestPending' }).Count -gt 0 -and $a -lt $Attempts) { Start-Sleep -Seconds $script:Cfg.CustomSitTestDelaySec }
    }
    $samples.Clear()
    foreach ($d in @($pending | Where-Object { $_.Status -eq 'TestPending' })) {
        Add-ScopeAlert "Custom SIT '$($d.Name)' did not classify the synthetic sample yet (propagation). Collect will retest it."
    }
    Sync-ScopeCustomSitsIntoSits
}

function Sync-ScopeCustomSitsIntoSits {
    # Passed or reused custom SITs join the SIT list used by searches, Content Explorer and the report.
    foreach ($d in @($script:State.CustomSits.Definitions)) {
        $existing = @($script:State.Sits | Where-Object { $_.Key -eq $d.Key })
        $usable = $d.Status -in @('Passed', 'Reused')
        if ($existing.Count -eq 0 -and $usable) {
            $script:State.Sits.Add([ordered]@{
                    Name = $d.Name; Id = $d.SitId; Publisher = $script:State.CustomSits.PublisherName; BuiltIn = $false; Key = $d.Key
                    Tier = $d.Tier; Category = $d.Category; InRules = $true; Status = $d.Status; Lever = $d.Lever
                    Reason = ('Custom: {0}' -f $d.WhyCustom); Combination = $d.Combination; AddedUtc = (Get-UtcNow)
                })
        }
        elseif ($existing.Count -gt 0) { $existing[0].Status = $d.Status }
    }
    Save-ScopeState
}

function Invoke-ScopeCustomSitDeployment {
    Write-ScopeLog 'Phase 2: custom SITs for gaps only...' STEP
    $cs = $script:State.CustomSits
    $cs.Status = 'InProgress'
    $builtInNames = @($script:ScopeAllSits | Where-Object { [string]$_.Publisher -eq 'Microsoft Corporation' } | ForEach-Object { [string]$_.Name })
    $existingOurs = @{}
    foreach ($s in @($script:ScopeAllSits | Where-Object { [string]$_.Publisher -eq $PublisherName })) { $existingOurs[[string]$s.Name] = $s }

    $toDeploy = [System.Collections.Generic.List[object]]::new()
    foreach ($def in (Get-ScopeCustomSitDefinitions)) {
        $rec = [ordered]@{ Key = $def.Key; Name = $def.Name; Tier = $def.Tier; Category = $def.Category; Combination = $def.Combination; Lever = $def.Lever; WhyCustom = $def.WhyCustom; Status = 'Planned'; SitId = $null; EntityId = $null; TestResult = $null; LastTestUtc = $null }
        $equivalent = $null
        if ($def.BuiltInEquivalent) { $equivalent = @($builtInNames | Where-Object { $_ -match $def.BuiltInEquivalent }) | Select-Object -First 1 }
        if ($equivalent) {
            $rec.Status = 'SkippedBuiltInExists'; $rec.TestResult = "Built-in equivalent found: $equivalent"
            Write-ScopeLog "  Skipped $($def.Name): built-in '$equivalent' exists." WARN
        }
        elseif ($existingOurs.ContainsKey($def.Name)) {
            $s = $existingOurs[$def.Name]
            $rec.Status = 'Reused'; $rec.SitId = [string](Get-ScopeFirstProp $s @('Id', 'Identity')); $rec.TestResult = 'Already in the tenant from an earlier run (not re-tested).'
            Write-ScopeLog "  Reusing existing $($def.Name)." OK
        }
        else {
            $rec.EntityId = (New-Guid).ToString()
            $sample = & $def.Sample
            $def.EntityId = $rec.EntityId
            $def.TestPositive = $sample.Positive; $def.TestNegative = $sample.Negative; $def.NegativeBreaksStructure = $sample.NegativeBreaksStructure
            $toDeploy.Add($def)
        }
        $cs.Definitions.Add($rec)
    }
    Save-ScopeState
    if ($toDeploy.Count -eq 0) { $cs.Status = 'NothingToDeploy'; Sync-ScopeCustomSitsIntoSits; return }

    # Keyword dictionary for long bank / issuer lists (confidence booster only).
    $dictId = $null
    try {
        $existingDict = $null
        try { $existingDict = Get-DlpKeywordDictionary -Name $script:Cfg.KeywordDictionaryName -ErrorAction Stop } catch { $existingDict = $null }
        if ($existingDict) {
            $dictId = [string](Get-ScopeFirstProp @($existingDict)[0] @('Identity', 'Id'))
            Write-ScopeLog "  Reusing keyword dictionary $($script:Cfg.KeywordDictionaryName)." OK
        }
        else {
            $terms = Expand-ScopeKeywordVariants -Terms $script:FinancialInstitutionTerms
            $dictFile = Get-ScopePath $script:RunFolder @('data', 'custom-sits', 'keyword-dictionary.txt')
            [System.IO.File]::WriteAllText($dictFile, ($terms -join "`r`n"), [System.Text.Encoding]::Unicode)
            Add-ScopeHash -Path $dictFile
            $created = New-DlpKeywordDictionary -Name $script:Cfg.KeywordDictionaryName -Description 'Project S.C.O.P.E.: Canadian financial institution names (confidence booster only).' -FileData ([System.IO.File]::ReadAllBytes($dictFile)) -ErrorAction Stop
            $dictId = [string](Get-ScopeFirstProp $created @('Identity', 'Id'))
            $cs.DictionaryCreatedByThisRun = $true
            Write-ScopeLog "  Created keyword dictionary $($script:Cfg.KeywordDictionaryName)." OK
        }
        $cs.DictionaryName = $script:Cfg.KeywordDictionaryName; $cs.DictionaryId = $dictId
    }
    catch { Add-ScopeAlert "Keyword dictionary unavailable ($($_.Exception.Message)); High tiers fall back to inline acronyms and account patterns." ; $dictId = $null }

    $rulePackId = (New-Guid).ToString(); $publisherId = (New-Guid).ToString()
    $xml = Build-ScopeRulePackageXml -Definitions $toDeploy -DictionaryId $dictId -RulePackId $rulePackId -PublisherId $publisherId
    $issues = Test-ScopeRulePackageXml -Xml $xml -Definitions $toDeploy -DictionaryId $dictId
    $xmlPath = Get-ScopePath $script:RunFolder @('data', 'custom-sits', ('rulepack_{0}.xml' -f $script:State.RunId))
    [System.IO.File]::WriteAllText($xmlPath, $xml, [System.Text.Encoding]::Unicode)   # UTF-16, as Microsoft Learn requires
    Add-ScopeHash -Path $xmlPath
    $cs.RulePackageFile = Get-ScopeRelativePath -Base $script:RunFolder -Path $xmlPath
    if ($issues.Count -gt 0) {
        $cs.Status = 'LintFailed'
        foreach ($rec in @($cs.Definitions | Where-Object { $_.Status -eq 'Planned' })) { $rec.Status = 'NotDeployed' }
        Add-ScopeAlert ("Custom SIT rule package failed local validation and was NOT uploaded:`n  " + ($issues -join "`n  ")) 'ERROR'
        Save-ScopeState
        return
    }
    Write-ScopeLog "  Local lint passed ($($toDeploy.Count) SIT(s)). Uploading rule package..." STEP
    Invoke-ScopeWithRetry -What 'New-DlpSensitiveInformationTypeRulePackage' -Script { New-DlpSensitiveInformationTypeRulePackage -FileData ([System.IO.File]::ReadAllBytes($xmlPath)) -Confirm:$false -ErrorAction Stop } | Out-Null
    $cs.RulePackageId = $rulePackId; $cs.PackageCreatedByThisRun = $true
    foreach ($rec in @($cs.Definitions | Where-Object { $_.Status -eq 'Planned' })) { $rec.Status = 'Deployed' }
    Save-ScopeState

    # Wait for the new SITs to be listed, then record their IDs.
    $deadline = [datetime]::UtcNow.AddMinutes(10)
    do {
        $listed = @{}
        foreach ($s in @(Get-DlpSensitiveInformationType -ErrorAction Stop | Where-Object { [string]$_.Publisher -eq $PublisherName })) { $listed[[string]$s.Name] = $s }
        $missing = @($cs.Definitions | Where-Object { $_.Status -eq 'Deployed' -and -not $listed.ContainsKey($_.Name) })
        if ($missing.Count -gt 0) { Start-Sleep -Seconds 30 }
    } while ($missing.Count -gt 0 -and [datetime]::UtcNow -lt $deadline)
    foreach ($rec in @($cs.Definitions | Where-Object { $_.Status -eq 'Deployed' })) {
        if ($listed.ContainsKey($rec.Name)) { $rec.SitId = [string](Get-ScopeFirstProp $listed[$rec.Name] @('Id', 'Identity')) }
        if (-not $rec.SitId) { $rec.SitId = $rec.EntityId }
    }
    Save-ScopeState

    Update-ScopeCustomSitTests
    $deployed = @($cs.Definitions | Where-Object { $_.EntityId })
    $passed = @($deployed | Where-Object { $_.Status -eq 'Passed' })
    $pending = @($deployed | Where-Object { $_.Status -eq 'TestPending' })
    if ($passed.Count -eq 0 -and $pending.Count -eq 0) {
        Add-ScopeAlert 'Every deployed custom SIT failed its service test. Rolling back the rule package.' 'ERROR'
        Undo-ScopeCustomSits -Reason 'Automatic rollback: all service tests failed'
        return
    }
    $cs.Status = 'Deployed'
    Save-ScopeState
}

function Undo-ScopeCustomSits {
    # Rollback / cleanup: removes only what this run created.
    param([string]$Reason)
    $cs = $script:State.CustomSits
    if ($cs.PackageCreatedByThisRun -and $cs.RulePackageId) {
        try {
            Remove-DlpSensitiveInformationTypeRulePackage -Identity $cs.RulePackageId -Confirm:$false -ErrorAction Stop
            Write-ScopeLog "Removed custom SIT rule package $($cs.RulePackageId)." OK
            foreach ($d in @($cs.Definitions | Where-Object { $_.EntityId })) { $d.Status = 'Removed' }
            $cs.PackageCreatedByThisRun = $false
        }
        catch { Add-ScopeAlert "Could not remove rule package $($cs.RulePackageId): $($_.Exception.Message). Find it with Get-DlpSensitiveInformationTypeRulePackage and remove it manually." 'ERROR' }
    }
    if ($cs.DictionaryCreatedByThisRun -and $cs.DictionaryName) {
        try {
            Remove-DlpKeywordDictionary -Identity $cs.DictionaryName -Confirm:$false -ErrorAction Stop
            Write-ScopeLog "Removed keyword dictionary $($cs.DictionaryName)." OK
            $cs.DictionaryCreatedByThisRun = $false
        }
        catch { Add-ScopeAlert "Could not remove keyword dictionary $($cs.DictionaryName): $($_.Exception.Message)" 'ERROR' }
    }
    foreach ($s in @($script:State.Sits | Where-Object { -not $_.BuiltIn })) { $s.Status = 'Removed' }
    $cs.Status = 'RolledBack'
    $cs.RollbackReason = $Reason
    $cs.RollbackUtc = Get-UtcNow
    Save-ScopeState
}
#endregion

#region ---------------------------------------------------------------- Phase 3a: Content Explorer export
function Get-ScopeUsableSits {
    param([switch]$ForRules, [switch]$ForSearches)
    $s = @($script:State.Sits | Where-Object { $_.BuiltIn -or $_.Status -in @('Passed', 'Reused') })
    if ($ForRules) { $s = @($s | Where-Object { $_.InRules }) }
    if ($ForSearches) { $s = @($s | Where-Object { -not (Get-ScopeProp $_ 'CeOnly' $false) }) }
    return , $s
}

function Get-ScopeCeWorkloadMode {
    # PerTarget or Workload for one workload's targets (-CeExportMode; Auto decides by target count).
    param([int]$TargetCount)
    $m = [string]$script:State.Options.CeExportMode
    if (-not $m) { $m = 'PerTarget' }   # runs created before this option existed
    if ($m -eq 'Auto') { if ($TargetCount -gt $script:Cfg.CeTargetsPerWorkloadMax) { return 'Workload' } else { return 'PerTarget' } }
    return $m
}

function New-ScopeCeJob {
    param([string]$SitName, $SitKey, [string]$Workload, [string]$SiteUrl, [string]$Upn, [string]$Target, [bool]$Filtered)
    $jobs = $script:State.ContentExplorerJobs
    $id = 'CE{0:D4}' -f ($jobs.Count + 1)
    $jobs.Add([ordered]@{ Id = $id; Sit = $SitName; SitKey = $SitKey; Workload = $Workload; SiteUrl = $SiteUrl; Upn = $Upn; Target = $Target; Filtered = $Filtered
            Status = 'Pending'; PageCookie = $null; Pages = 0; RecordsSaved = 0; RecordsSeen = 0; TotalCount = $null; WorkloadTotalCount = $null; Attempts = 0; LastUpdatedUtc = $null; Error = $null })
}

function Add-ScopeCePerTargetJobs {
    # One export per selected target of a workload (the service filters by SiteUrl / UserPrincipalName).
    param([string]$SitName, $SitKey, [string]$Workload)
    $type = @{ SPO = 'Site'; ODB = 'OneDrive'; EXO = 'Mailbox' }[$Workload]
    foreach ($t in @($script:State.Scope.Targets | Where-Object { $_.Type -eq $type })) {
        if ($Workload -eq 'EXO') { New-ScopeCeJob -SitName $SitName -SitKey $SitKey -Workload $Workload -SiteUrl $null -Upn $t.Identifier -Target $t.Identifier -Filtered $false }
        else { New-ScopeCeJob -SitName $SitName -SitKey $SitKey -Workload $Workload -SiteUrl $t.Identifier -Upn $null -Target $t.Identifier -Filtered $false }
    }
}

function Add-ScopeCeJobsForSit {
    param($Sit)
    if (@($script:State.ContentExplorerJobs | Where-Object { $_.Sit -eq $Sit.Name }).Count -gt 0) { return }
    if ($script:State.Scope.Mode -eq 'TenantWide') {
        foreach ($w in $script:Cfg.CeWorkloads) { New-ScopeCeJob -SitName $Sit.Name -SitKey $Sit.Key -Workload $w -SiteUrl $null -Upn $null -Target 'All' -Filtered $false }
        return
    }
    $types = [ordered]@{ SPO = 'Site'; ODB = 'OneDrive'; EXO = 'Mailbox' }
    foreach ($w in $types.Keys) {
        $n = @($script:State.Scope.Targets | Where-Object { $_.Type -eq $types[$w] }).Count
        if ($n -eq 0) { continue }
        if ((Get-ScopeCeWorkloadMode -TargetCount $n) -eq 'Workload') {
            New-ScopeCeJob -SitName $Sit.Name -SitKey $Sit.Key -Workload $w -SiteUrl $null -Upn $null -Target ('{0} selected target(s), filtered locally' -f $n) -Filtered $true
        }
        else { Add-ScopeCePerTargetJobs -SitName $Sit.Name -SitKey $Sit.Key -Workload $w }
    }
}

function Get-ScopeTargetIndex {
    # Normalized selected targets per Content Explorer workload, for filtering workload-level exports.
    $idx = @{ SPO = [System.Collections.Generic.HashSet[string]]::new(); ODB = [System.Collections.Generic.HashSet[string]]::new(); EXO = [System.Collections.Generic.HashSet[string]]::new() }
    foreach ($t in @($script:State.Scope.Targets)) {
        $id = ([string]$t.Identifier).Trim().ToLowerInvariant().TrimEnd('/')
        switch ($t.Type) { 'Site' { [void]$idx.SPO.Add($id) } 'OneDrive' { [void]$idx.ODB.Add($id) } 'Mailbox' { [void]$idx.EXO.Add($id) } }
    }
    return $idx
}

function Test-ScopeLocationInScope {
    # True when a Content Explorer location (site, item URL or mailbox) falls inside a selected target.
    # URLs match the target itself or anything below it (".../sites/HR" does not match ".../sites/HR2").
    param([string]$Location, [string]$Workload, $Index)
    if ([string]::IsNullOrWhiteSpace($Location)) { return $false }
    $set = $Index[$Workload]
    if (-not $set) { return $false }
    $u = $Location.Trim().ToLowerInvariant().TrimEnd('/')
    if ($Workload -eq 'EXO') { return $set.Contains($u) }
    while ($u) {
        if ($set.Contains($u)) { return $true }
        $cut = $u.LastIndexOf('/')
        if ($cut -le 8) { break }   # stop at https://host
        $u = $u.Substring(0, $cut)
    }
    return $false
}

function Get-ScopeCeRecordLocation {
    # Location of a Content Explorer record: a location column, else an item column holding a URL.
    param($Record)
    $loc = [string](Get-ScopeFirstProp $Record $script:CeLocationColumns)
    if ($loc) { return $loc }
    $item = [string](Get-ScopeFirstProp $Record $script:CeItemColumns)
    if ($item -match '^https?://') { return $item }
    return $null
}

function Invoke-ScopeCeJob {
    param($Job)
    if ($Job.Status -in @('Complete', 'Replaced')) { return }
    $pagesDir = Get-ScopePath $script:RunFolder @('data', 'content-explorer', 'pages')
    $Job.Attempts = [int]$Job.Attempts + 1
    $Job.Status = 'Running'
    $filtered = [bool](Get-ScopeProp $Job 'Filtered' $false)
    $index = $null; if ($filtered) { $index = Get-ScopeTargetIndex }
    try {
        do {
            Assert-ScopeSession
            $ceParams = @{ TagType = 'SensitiveInformationType'; TagName = $Job.Sit; PageSize = $script:Cfg.CePageSize; Workload = $Job.Workload; ErrorAction = 'Stop' }
            if ($Job.SiteUrl) { $ceParams.SiteUrl = $Job.SiteUrl }
            if ($Job.Upn) { $ceParams.UserPrincipalName = $Job.Upn }
            if ($Job.PageCookie) { $ceParams.PageCookie = $Job.PageCookie }
            $res = @(Invoke-ScopeWithRetry -What ("Export-ContentExplorerData {0}/{1}" -f $Job.Sit, $Job.Workload) -Script { Export-ContentExplorerData @ceParams })
            if ($res.Count -eq 0) { throw 'Export-ContentExplorerData returned no output.' }
            $meta = $res[0]
            $returned = [int](Get-ScopeProp $meta 'RecordsReturned' 0)
            $records = @()
            # Guard: $res[1..0] would return two items in PowerShell when RecordsReturned is 0.
            if ($returned -gt 0 -and $res.Count -gt 1) { $records = @($res[1..([Math]::Min($returned, $res.Count - 1))]) }
            $total = Get-ScopeProp $meta 'TotalCount'
            $more = ([string](Get-ScopeProp $meta 'MorePagesAvailable' 'False')) -eq 'True'
            $cookie = [string](Get-ScopeProp $meta 'PageCookie' '')
            $seen = $records.Count
            if ($filtered) {
                if ($null -ne $total) { $Job.WorkloadTotalCount = [int64]$total }
                $reason = $null
                if ([int]$Job.Pages -eq 0 -and $null -ne $total -and [int64]$total -gt $script:Cfg.CeWorkloadExportMaxRecords) {
                    $reason = ('the workload export holds {0} records (limit {1})' -f $total, $script:Cfg.CeWorkloadExportMaxRecords)
                }
                $kept = [System.Collections.Generic.List[object]]::new(); $noLoc = 0
                if (-not $reason) {
                    foreach ($rec in $records) {
                        $loc = Get-ScopeCeRecordLocation $rec
                        if (-not $loc) { $noLoc++; continue }
                        if (Test-ScopeLocationInScope -Location $loc -Workload $Job.Workload -Index $index) { $kept.Add($rec) }
                    }
                    # Without a location column the records can't be limited to the targets: never write them.
                    if ($records.Count -gt 0 -and $noLoc -eq $records.Count) { $reason = 'its records have no recognised location column (run Probe to see the real column names)' }
                }
                if ($reason) {
                    $Job.Status = 'Replaced'; $Job.PageCookie = $null; $Job.Error = $null; $Job.LastUpdatedUtc = Get-UtcNow
                    Add-ScopeAlert ("Content Explorer job {0} ({1}, {2}): {3}; switching to one export per target." -f $Job.Id, $Job.Sit, $Job.Workload, $reason)
                    Add-ScopeCePerTargetJobs -SitName $Job.Sit -SitKey $Job.SitKey -Workload $Job.Workload
                    Save-ScopeState
                    return
                }
                $records = @($kept)
            }
            $page = [int]$Job.Pages + 1
            $pageObj = [ordered]@{
                JobId = $Job.Id; Sit = $Job.Sit; Workload = $Job.Workload; Target = $Job.Target; Page = $page
                RetrievedUtc = (Get-UtcNow); TotalCount = $total; MorePagesAvailable = $more; RecordsReturned = $records.Count
                Filtered = $filtered; RecordsSeen = $seen
                Records = (ConvertTo-ScopeData -InputObject $records -MaxDepth 6)
            }
            # Save the page BEFORE moving on (results exist only in the service until written here).
            Save-ScopeJson -Object $pageObj -Path (Join-Path $pagesDir ('{0}_p{1:D5}.json' -f $Job.Id, $page))
            $Job.Pages = $page
            $Job.RecordsSaved = [int]$Job.RecordsSaved + $records.Count
            $Job.RecordsSeen = [int](Get-ScopeProp $Job 'RecordsSeen' 0) + $seen
            if ($null -ne $total -and -not $filtered) { $Job.TotalCount = [int64]$total }
            $Job.PageCookie = $cookie
            $Job.LastUpdatedUtc = Get-UtcNow
            Save-ScopeState
        } while ($more -and $cookie)
        $Job.Status = 'Complete'; $Job.PageCookie = $null; $Job.Error = $null
    }
    catch {
        $Job.Status = 'Error'; $Job.Error = $_.Exception.Message
        Add-ScopeAlert ("Content Explorer job {0} ({1}, {2}, {3}) stopped: {4}. Collect resumes from the last page cookie." -f $Job.Id, $Job.Sit, $Job.Workload, $Job.Target, $Job.Error)
    }
    $Job.LastUpdatedUtc = Get-UtcNow
    Save-ScopeState
}

function Invoke-ScopeCeExport {
    # Runs every open job once; jobs added by a per-target fallback run in the same pass.
    $attempted = @{}
    $pass = 0
    do {
        $jobs = @($script:State.ContentExplorerJobs | Where-Object { $_.Status -notin @('Complete', 'Replaced') -and -not $attempted.ContainsKey($_.Id) })
        if ($jobs.Count -eq 0) { break }
        Write-ScopeLog ("Content Explorer: {0} export job(s) to run..." -f $jobs.Count) STEP
        $i = 0
        foreach ($j in $jobs) {
            $i++; $attempted[$j.Id] = $true
            Write-ScopeLog ("  [{0}/{1}] {2} | {3} | {4}" -f $i, $jobs.Count, $j.Sit, $j.Workload, $j.Target)
            Invoke-ScopeCeJob -Job $j
        }
        $pass++
    } while ($pass -lt 3)
    if ($attempted.Count -gt 0) { Update-ScopeCeCsv }
}

function Get-ScopeCePages {
    # Saved pages, minus pages of jobs that were replaced by per-target jobs.
    $dir = Get-ScopePath $script:RunFolder @('data', 'content-explorer', 'pages')
    if (-not (Test-Path -LiteralPath $dir)) { return , @() }
    $replaced = @{}
    if ($script:State) { foreach ($j in @($script:State.ContentExplorerJobs | Where-Object { $_.Status -eq 'Replaced' })) { $replaced[[string]$j.Id] = $true } }
    $pages = New-ScopeList
    foreach ($f in @(Get-ChildItem -LiteralPath $dir -Filter '*.json' -File | Sort-Object Name)) {
        try {
            $p = Read-ScopeJson -Path $f.FullName
            if ($replaced.ContainsKey([string]$p.JobId)) { continue }
            $pages.Add($p)
        }
        catch { Write-ScopeLog "Unreadable Content Explorer page $($f.Name): $($_.Exception.Message)" WARN }
    }
    return , $pages
}

function ConvertTo-ScopeCeRows {
    # Flattens saved pages into rows with normalized Scope* columns plus every raw column.
    param($Pages)
    $rows = New-ScopeList
    foreach ($p in $Pages) {
        foreach ($rec in @($p.Records)) {
            if ($null -eq $rec) { continue }
            $loc = [string](Get-ScopeCeRecordLocation $rec)
            if (-not $loc -and $p.Target -and $p.Target -ne 'All' -and -not $p.Filtered) { $loc = [string]$p.Target }
            $item = [string](Get-ScopeFirstProp $rec $script:CeItemColumns)
            $row = [ordered]@{ ScopeSit = $p.Sit; ScopeWorkload = $p.Workload; ScopeTarget = $p.Target; ScopeLocation = $loc; ScopeItem = $item; ScopeJobId = $p.JobId; ScopePage = $p.Page }
            if ($rec -is [System.Collections.IDictionary]) {
                foreach ($k in @($rec.Keys)) { if (-not $row.Contains($k)) { $row[$k] = $rec[$k] } }
            }
            else { $row['Raw'] = [string]$rec }
            $rows.Add($row)
        }
    }
    return , $rows
}

function Update-ScopeCeCsv {
    # One CSV per SIT (human-readable copy). Page JSON files remain the source of truth.
    $pages = Get-ScopeCePages
    if ($pages.Count -eq 0) { return }
    $rows = ConvertTo-ScopeCeRows -Pages $pages
    foreach ($g in @($rows | Group-Object { $_.ScopeSit })) {
        $path = Get-ScopePath $script:RunFolder @('data', 'content-explorer', ((Get-ScopeSafeName $g.Name) + '.csv'))
        Write-ScopeCsv -Rows @($g.Group) -Path $path
    }
    $summary = @($script:State.ContentExplorerJobs | ForEach-Object { [ordered]@{ Job = $_.Id; Sit = $_.Sit; Workload = $_.Workload; Target = $_.Target; Filtered = (Get-ScopeProp $_ 'Filtered' $false); Status = $_.Status; TotalCount = $_.TotalCount; WorkloadTotalCount = (Get-ScopeProp $_ 'WorkloadTotalCount'); RecordsSeen = (Get-ScopeProp $_ 'RecordsSeen'); RecordsSaved = $_.RecordsSaved; Pages = $_.Pages } })
    Write-ScopeCsv -Rows $summary -Path (Get-ScopePath $script:RunFolder @('data', 'content-explorer', '_jobs.csv'))
}
#endregion

#region ---------------------------------------------------------------- Phase 3c: compliance searches (statistics only)
function Add-ScopeSearchesForSit {
    param($Sit, [int]$SitIndex)
    if ($null -eq $Sit.Id -and -not $Sit.BuiltIn) { Add-ScopeAlert "Custom SIT '$($Sit.Name)' has no ID; no search created."; return }
    if ($Sit.BuiltIn) { $query = $script:Cfg.SearchQueryBuiltIn -f $Sit.Name }
    else { $query = $script:Cfg.SearchQueryCustom -f $Sit.Id }   # custom SITs must be searched by ID (Microsoft Learn)
    foreach ($b in @($script:State.Batches)) {
        $name = '{0}-{1}-S{2:D2}-B{3:D2}' -f $script:Cfg.ObjectPrefix, $script:State.RunId, $SitIndex, $b.Index
        if (@($script:State.Objects.ComplianceSearches | Where-Object { $_.Name -eq $name }).Count -gt 0) { continue }
        $script:State.Objects.ComplianceSearches.Add([ordered]@{ Name = $name; Kind = 'Sit'; Sit = $Sit.Name; SitKey = $Sit.Key; DocType = $null; Batch = $b.Index; Workload = $b.Workload; LocationCount = @($b.Locations).Count; Query = $query; Status = 'Planned'; CreatedUtc = $null; StartedUtc = $null; LastStatus = $null; Items = $null; SizeBytes = $null; LastCollectedUtc = $null; Error = $null })
    }
}

function ConvertTo-ScopeKqlGroup {
    # One OR group. Each accented term also gets its unaccented twin, because French documents are
    # often typed without accents and diacritic handling differs between workloads.
    param([string[]]$Terms)
    $parts = [System.Collections.Generic.List[string]]::new()
    foreach ($term in $Terms) {
        $t = ConvertFrom-ScopeEntity $term
        if (-not $parts.Contains($t)) { $parts.Add($t) }
        $plain = Remove-ScopeDiacritics $t
        if (-not $parts.Contains($plain)) { $parts.Add($plain) }
    }
    return ('(' + ($parts -join ' OR ') + ')')
}

function ConvertTo-ScopeDocTypeQuery {
    # Structure: every group must match (AND). Validated: Structure AND the built-in SIN SIT (75+).
    param($Definition, [string]$SinSitName)
    $groups = [System.Collections.Generic.List[string]]::new()
    foreach ($g in $Definition.Groups) { $groups.Add((ConvertTo-ScopeKqlGroup -Terms $g)) }
    $q = $groups -join ' AND '
    if ($Definition.Contains('Exclude') -and $Definition.Exclude) { $q = $q + ' NOT ' + (ConvertTo-ScopeKqlGroup -Terms $Definition.Exclude) }
    if ($SinSitName) { $q = '(' + $q + ') AND ' + ($script:Cfg.SearchQueryBuiltIn -f $SinSitName) }
    return $q
}

function Get-ScopeDocTypeAnchorText {
    # Readable summary of a definition for the report appendix.
    param($Definition)
    $lines = [System.Collections.Generic.List[string]]::new()
    foreach ($g in $Definition.Groups) { $lines.Add((@($g | ForEach-Object { (ConvertFrom-ScopeEntity $_).Trim('"') }) -join ' | ')) }
    $text = $lines -join '  AND  '
    if ($Definition.Contains('Exclude') -and $Definition.Exclude) { $text += '  NOT  ' + (@($Definition.Exclude | ForEach-Object { (ConvertFrom-ScopeEntity $_).Trim('"') }) -join ' | ') }
    return $text
}

function Get-ScopeKqlOperatorCount {
    param([string]$Query)
    $outside = [regex]::Replace($Query, '"[^"]*"', ' ')
    return [regex]::Matches($outside, '\b(AND|OR|NOT|NEAR|ONEAR)\b').Count
}

function Test-ScopeKqlQuery {
    # Local lint: query length and operator limits ("Limits in eDiscovery"), balanced quotes and
    # parentheses, and special characters inside phrases (eDiscovery condition builder article).
    param([string]$Query, [int]$MaxChars = $script:Cfg.DocTypeMaxQueryChars, [int]$MaxOperators = $script:Cfg.DocTypeMaxOperators)
    $issues = [System.Collections.Generic.List[string]]::new()
    if ($Query.Length -gt $MaxChars) { $issues.Add(('Query is {0} characters (limit {1}).' -f $Query.Length, $MaxChars)) }
    $ops = Get-ScopeKqlOperatorCount -Query $Query
    if ($ops -gt $MaxOperators) { $issues.Add(('Query has {0} operators (limit {1}).' -f $ops, $MaxOperators)) }
    if (([regex]::Matches($Query, '"').Count % 2) -ne 0) { $issues.Add('Unbalanced double quotes.') }
    $depth = 0
    foreach ($c in ([regex]::Replace($Query, '"[^"]*"', '""')).ToCharArray()) {
        if ($c -eq '(') { $depth++ } elseif ($c -eq ')') { $depth--; if ($depth -lt 0) { break } }
    }
    if ($depth -ne 0) { $issues.Add('Unbalanced parentheses.') }
    foreach ($m in [regex]::Matches($Query, '"([^"]*)"')) {
        $p = $m.Groups[1].Value
        if ($p.Contains('|')) { continue }   # SensitiveType value: name|count|confidence
        if ($p -match "[+\-=:!@#%^&,;_/?()\[\]{}'\u2019]") { $issues.Add("Phrase contains a special character: $p") }
    }
    return , $issues
}

function Get-ScopeSinSitName {
    $s = @($script:State.Sits | Where-Object { $_.BuiltIn -and $_.Name -match $script:Cfg.DocTypeSinSitPattern })
    if ($s.Count -gt 0) { return [string]$s[0].Name }
    return $null
}

function Add-ScopeDocTypeSearches {
    # Records each definition (queries, anchors, sources) in state.json so Report never depends on the
    # script version, then plans one statistics-only search per document type, variant and batch.
    $mode = [string]$script:State.Options.DocTypeSearches
    if (-not $mode) { $mode = 'Both' }
    if ($mode -eq 'None') { Write-ScopeLog 'Document-type searches skipped (-DocTypeSearches None).'; return }
    $sin = Get-ScopeSinSitName
    if (-not $sin -and $mode -ne 'Structure') { Add-ScopeAlert 'The built-in Canada social insurance number SIT was not resolved: document-type searches run without the Validated (SIN) variant.' }
    $i = 0
    foreach ($d in $script:DocTypes) {
        $i++
        $structure = ConvertTo-ScopeDocTypeQuery -Definition $d
        $validated = $null
        if ($d.Validated -and $sin) { $validated = ConvertTo-ScopeDocTypeQuery -Definition $d -SinSitName $sin }
        $issues = Test-ScopeKqlQuery -Query $structure
        if ($validated) { foreach ($x in (Test-ScopeKqlQuery -Query $validated)) { $issues.Add($x) } }
        if (@($script:State.DocTypes | Where-Object { $_.Key -eq $d.Key }).Count -eq 0) {
            $script:State.DocTypes.Add([ordered]@{
                    Key = $d.Key; Name = (ConvertFrom-ScopeEntity $d.Name); Category = (ConvertFrom-ScopeEntity $d.Category); Tier = $d.Tier
                    HasValidated = [bool]$d.Validated; Escalate = ($d.Contains('Escalate') -and [bool]$d.Escalate)
                    Carries = (ConvertFrom-ScopeEntity $d.Carries); FalsePositives = (ConvertFrom-ScopeEntity $d.FalsePositives)
                    Source = (ConvertFrom-ScopeEntity $d.Source); Anchors = (Get-ScopeDocTypeAnchorText $d)
                    StructureQuery = $structure; ValidatedQuery = $validated; Issues = @($issues) })
        }
        if ($issues.Count -gt 0) { Add-ScopeAlert ("Document type '{0}' skipped: {1}" -f (ConvertFrom-ScopeEntity $d.Name), ($issues -join ' ')); continue }
        $variants = [ordered]@{}
        if ($mode -in @('Both', 'Structure')) { $variants['Structure'] = $structure }
        if ($mode -in @('Both', 'Validated') -and $validated) { $variants['Validated'] = $validated }
        foreach ($v in $variants.Keys) {
            foreach ($b in @($script:State.Batches)) {
                $name = '{0}-{1}-D{2:D2}{3}-B{4:D2}' -f $script:Cfg.ObjectPrefix, $script:State.RunId, $i, $v.Substring(0, 1), $b.Index
                if (@($script:State.Objects.ComplianceSearches | Where-Object { $_.Name -eq $name }).Count -gt 0) { continue }
                $script:State.Objects.ComplianceSearches.Add([ordered]@{ Name = $name; Kind = 'DocType'; Sit = $null; SitKey = $null; DocType = (ConvertFrom-ScopeEntity $d.Name); DocTypeKey = $d.Key; Variant = $v; Batch = $b.Index; Workload = $b.Workload; LocationCount = @($b.Locations).Count; Query = $variants[$v]; Status = 'Planned'; CreatedUtc = $null; StartedUtc = $null; LastStatus = $null; Items = $null; SizeBytes = $null; LastCollectedUtc = $null; Error = $null })
            }
        }
    }
}

function Get-ScopeCoverageQuery {
    # Image files: invisible to SITs and keyword search unless Purview OCR is on. FileExtension is a
    # SharePoint / OneDrive property, so this only runs on SharePoint batches.
    return ((@($script:Cfg.ImageExtensions) | ForEach-Object { 'FileExtension:' + $_ }) -join ' OR ')
}

function Add-ScopeCoverageSearches {
    # One statistics-only search per SharePoint batch counting image files (coverage gap indicator).
    foreach ($b in @($script:State.Batches | Where-Object { $_.Workload -in @('SharePoint', 'All') })) {
        $name = '{0}-{1}-C01-B{2:D2}' -f $script:Cfg.ObjectPrefix, $script:State.RunId, $b.Index
        if (@($script:State.Objects.ComplianceSearches | Where-Object { $_.Name -eq $name }).Count -gt 0) { continue }
        $script:State.Objects.ComplianceSearches.Add([ordered]@{ Name = $name; Kind = 'Coverage'; Sit = $null; SitKey = $null; DocType = 'Image files'; DocTypeKey = 'Images'; Variant = $null; Batch = $b.Index; Workload = $b.Workload; LocationCount = @($b.Locations).Count; Query = (Get-ScopeCoverageQuery); Status = 'Planned'; CreatedUtc = $null; StartedUtc = $null; LastStatus = $null; Items = $null; SizeBytes = $null; LastCollectedUtc = $null; Error = $null })
    }
}

function New-ScopePlannedSearches {
    # Creates (but does not start) every planned search. Statistics only: no preview, no export.
    $planned = @($script:State.Objects.ComplianceSearches | Where-Object { $_.Status -eq 'Planned' })
    foreach ($s in $planned) {
        $b = @($script:State.Batches | Where-Object { $_.Index -eq $s.Batch })[0]
        $np = @{ Name = $s.Name; ContentMatchQuery = $s.Query; Description = 'Project S.C.O.P.E. statistics-only search. Do not preview or export without authorization.'; ErrorAction = 'Stop' }
        switch ($b.Workload) {
            'All' { $np.ExchangeLocation = 'All'; $np.SharePointLocation = 'All' }
            'Exchange' { $np.ExchangeLocation = @($b.Locations) }
            'SharePoint' { $np.SharePointLocation = @($b.Locations) }
        }
        try {
            Invoke-ScopeWithRetry -What "New-ComplianceSearch $($s.Name)" -Script { New-ComplianceSearch @np | Out-Null } | Out-Null
            $s.Status = 'Created'; $s.CreatedUtc = Get-UtcNow
        }
        catch { $s.Status = 'CreateFailed'; $s.Error = $_.Exception.Message; Add-ScopeAlert "Could not create search $($s.Name): $($s.Error)" }
        Save-ScopeState
    }
}

function Start-ScopeQueuedSearches {
    # Starts created searches while respecting the per-user concurrent process limits.
    $limit = $script:Cfg.SearchMaxConcurrent
    if ($script:State.Scope.Mode -eq 'TenantWide') { $limit = $script:Cfg.SearchMaxConcurrentTenantWide }
    $running = @($script:State.Objects.ComplianceSearches | Where-Object { $_.Status -eq 'Started' -and $_.LastStatus -notin @('Completed', 'Failed', 'Stopped') }).Count
    foreach ($s in @($script:State.Objects.ComplianceSearches | Where-Object { $_.Status -eq 'Created' })) {
        if ($running -ge $limit) { break }
        try {
            Invoke-ScopeWithRetry -What "Start-ComplianceSearch $($s.Name)" -Script { Start-ComplianceSearch -Identity $s.Name -ErrorAction Stop } | Out-Null
            $s.Status = 'Started'; $s.StartedUtc = Get-UtcNow; $s.LastStatus = 'Starting'; $running++
        }
        catch { $s.Error = $_.Exception.Message; Add-ScopeAlert "Could not start search $($s.Name): $($s.Error). It stays queued." }
    }
    Save-ScopeState
}

function ConvertTo-ScopeBytes {
    param($Value)
    if ($null -eq $Value) { return $null }
    if ($Value -is [ValueType]) { return [int64]$Value }
    $s = [string]$Value
    if ($s -match '\(([\d,\. ]+) bytes\)') { return [int64](($Matches[1]) -replace '[^\d]', '') }
    if ($s -match '^\d+$') { return [int64]$s }
    return $null
}

function Save-ScopeSearchSnapshot {
    param($Entry)
    $s = Invoke-ScopeWithRetry -What "Get-ComplianceSearch $($Entry.Name)" -Script { Get-ComplianceSearch -Identity $Entry.Name -ErrorAction Stop }
    $snap = [ordered]@{
        Name = [string]$s.Name; Kind = $Entry.Kind; Sit = $Entry.Sit; DocType = $Entry.DocType; Variant = (Get-ScopeProp $Entry 'Variant'); Batch = $Entry.Batch; Workload = $Entry.Workload
        CollectedUtc = (Get-UtcNow); Status = [string]$s.Status; Items = (Get-ScopeProp $s 'Items'); Size = [string](Get-ScopeProp $s 'Size')
        SizeBytes = (ConvertTo-ScopeBytes (Get-ScopeProp $s 'Size')); UnindexedItems = (Get-ScopeProp $s 'UnindexedItems'); UnindexedSize = [string](Get-ScopeProp $s 'UnindexedSize')
        JobStartTime = (ConvertTo-ScopeData (Get-ScopeProp $s 'JobStartTime')); JobEndTime = (ConvertTo-ScopeData (Get-ScopeProp $s 'JobEndTime'))
        ContentMatchQuery = [string](Get-ScopeProp $s 'ContentMatchQuery'); Errors = [string](Get-ScopeProp $s 'Errors')
        SuccessResults = [string](Get-ScopeProp $s 'SuccessResults')
    }
    $base = Get-ScopePath $script:RunFolder @('data', 'searches', $Entry.Name)
    Save-ScopeJson -Object $snap -Path ($base + '.json')
    $parsed = ConvertFrom-ScopeSuccessResults -Text $snap.SuccessResults
    foreach ($r in $parsed) { $r['Search'] = $Entry.Name; $r['Sit'] = $Entry.Sit; $r['DocType'] = $Entry.DocType; $r['Variant'] = (Get-ScopeProp $Entry 'Variant') }
    Write-ScopeCsv -Rows @($parsed) -Path ($base + '_locations.csv')
    $Entry.LastStatus = $snap.Status; $Entry.Items = $snap.Items; $Entry.SizeBytes = $snap.SizeBytes; $Entry.LastCollectedUtc = $snap.CollectedUtc
    return $snap
}

function Update-ScopeSearches {
    # One polling pass: snapshot every started search, then start queued ones if capacity allows.
    foreach ($e in @($script:State.Objects.ComplianceSearches | Where-Object { $_.Status -eq 'Started' })) {
        if ($e.LastStatus -in @('Completed', 'Failed', 'Stopped') -and $e.LastCollectedUtc) { continue }
        try { Save-ScopeSearchSnapshot -Entry $e | Out-Null }
        catch { $e.Error = $_.Exception.Message; Add-ScopeAlert "Could not read search $($e.Name): $($e.Error)" }
    }
    Save-ScopeState
    Start-ScopeQueuedSearches
}

function Get-ScopeSearchPendingCount {
    return @($script:State.Objects.ComplianceSearches | Where-Object { $_.Status -in @('Created', 'Started') -and $_.LastStatus -notin @('Completed', 'Failed', 'Stopped') }).Count
}

function Wait-ScopeSearches {
    param([int]$Minutes)
    $deadline = [datetime]::UtcNow.AddMinutes($Minutes)
    $delay = 30
    while ((Get-ScopeSearchPendingCount) -gt 0 -and [datetime]::UtcNow -lt $deadline) {
        Write-ScopeLog ("{0} search(es) still running; next poll in {1}s (stops at {2:HH:mm} UTC)." -f (Get-ScopeSearchPendingCount), $delay, $deadline)
        Start-Sleep -Seconds $delay
        Assert-ScopeSession
        Update-ScopeSearches
        $delay = [Math]::Min($delay * 2, 300)
    }
}
#endregion

#region ---------------------------------------------------------------- Phase 3b: auto-labeling SIMULATION only
function New-ScopeSimulation {
    $useSits = Get-ScopeUsableSits -ForRules
    if ($useSits.Count -eq 0) { Add-ScopeAlert 'No SIT qualifies for simulation rules; simulation skipped.'; return }
    $runId = $script:State.RunId
    $plans = [System.Collections.Generic.List[object]]::new()
    $isTenant = $script:State.Scope.Mode -eq 'TenantWide'
    $targets = @($script:State.Scope.Targets)
    if ($isTenant) {
        $plans.Add(@{ Workload = 'SharePoint'; Locations = @('All') })
        $plans.Add(@{ Workload = 'OneDriveForBusiness'; Locations = @('All') })
        if ($IncludeExchangeSimulation) { $plans.Add(@{ Workload = 'Exchange'; Locations = @('All') }) }
    }
    else {
        $sites = @($targets | Where-Object { $_.Type -eq 'Site' } | ForEach-Object { $_.Identifier })
        foreach ($b in (Split-ScopeBatches -Items $sites -MaxCount $script:Cfg.SpoSitesPerPolicy)) { $plans.Add(@{ Workload = 'SharePoint'; Locations = @($b) }) }
        $odWithOwner = @($targets | Where-Object { $_.Type -eq 'OneDrive' -and $_.OwnerUpn } | ForEach-Object { $_.OwnerUpn })
        $odNoOwner = @($targets | Where-Object { $_.Type -eq 'OneDrive' -and -not $_.OwnerUpn })
        if ($odNoOwner.Count -gt 0) { Add-ScopeAlert ("{0} OneDrive target(s) have no OwnerUpn and are not in the OneDrive simulation (auto-labeling scopes OneDrive by user). Content Explorer and searches still cover them." -f $odNoOwner.Count) }
        foreach ($b in (Split-ScopeBatches -Items $odWithOwner -MaxCount $script:Cfg.OneDriveUsersPerPolicy)) { $plans.Add(@{ Workload = 'OneDriveForBusiness'; Locations = @($b) }) }
        if ($IncludeExchangeSimulation) {
            $mbx = @($targets | Where-Object { $_.Type -eq 'Mailbox' } | ForEach-Object { $_.Identifier })
            foreach ($b in (Split-ScopeBatches -Items $mbx -MaxCount $script:Cfg.ExchangeSendersPerPolicy)) { $plans.Add(@{ Workload = 'Exchange'; Locations = @($b) }) }
        }
    }
    if ($plans.Count -eq 0) { Write-ScopeLog 'No location qualifies for a simulation policy.' WARN; return }

    $existing = @(Invoke-ScopeWithRetry -What 'Get-AutoSensitivityLabelPolicy' -Script { Get-AutoSensitivityLabelPolicy -ErrorAction Stop }).Count
    if (($existing + $plans.Count) -gt $script:Cfg.MaxAutoLabelPolicies) {
        Add-ScopeAlert ("Simulation skipped: {0} existing + {1} new auto-labeling policies would exceed the tenant limit of {2}." -f $existing, $plans.Count, $script:Cfg.MaxAutoLabelPolicies) 'ERROR'
        return
    }
    $operator = $script:State.Operator.Name
    if ($operator -notmatch '@') { Add-ScopeAlert 'Simulation skipped: the operator UPN is unknown, so the temporary label cannot be published to the operator only.' 'ERROR'; return }

    # 1) Temporary label. Microsoft Learn requires the label to be created AND published to at least one user
    #    before an auto-labeling policy can use it, so it is published to the operator only. No encryption,
    #    no content marking. The label is never applied: every policy stays in simulation.
    $labelName = '{0}-IR-Temp-{1}' -f $script:Cfg.ObjectPrefix, $runId
    if (-not $script:State.Objects.Label) {
        Invoke-ScopeWithRetry -What 'New-Label' -Script {
            New-Label -Name $labelName -DisplayName ('SCOPE IR discovery (temp {0})' -f $runId) -Tooltip 'Temporary label for an incident-response simulation. Do not apply.' -Comment 'Project S.C.O.P.E. temporary label for auto-labeling simulation only. No encryption. Remove with Cleanup mode.' -ContentType 'File, Email' -ErrorAction Stop
        } | Out-Null
        $script:State.Objects.Label = [ordered]@{ Name = $labelName; CreatedUtc = (Get-UtcNow); RemovedUtc = $null }
        Save-ScopeState
    }
    $lpName = '{0}-IR-LabelPolicy-{1}' -f $script:Cfg.ObjectPrefix, $runId
    if (-not $script:State.Objects.LabelPolicy) {
        Invoke-ScopeWithRetry -What 'New-LabelPolicy' -Script {
            New-LabelPolicy -Name $lpName -Labels $labelName -ExchangeLocation $operator -Comment 'Project S.C.O.P.E.: publishes the temporary simulation label to the operator only.' -ErrorAction Stop
        } | Out-Null
        $script:State.Objects.LabelPolicy = [ordered]@{ Name = $lpName; PublishedTo = $operator; CreatedUtc = (Get-UtcNow); RemovedUtc = $null }
        Save-ScopeState
    }

    # 2) One policy per workload (batched for location limits), Mode TestWithoutNotifications. NEVER Enable:
    #    enforcement would modify files and their forensic metadata.
    $n = 0
    foreach ($plan in $plans) {
        $n++
        $short = switch ($plan.Workload) { 'SharePoint' { 'SPO' } 'OneDriveForBusiness' { 'ODB' } 'Exchange' { 'EXO' } }
        $pName = '{0}-AL-{1}-{2}-{3:D2}' -f $script:Cfg.ObjectPrefix, $short, $runId, $n
        if (@($script:State.Objects.AutoLabelPolicies | Where-Object { $_.Name -eq $pName }).Count -gt 0) { continue }
        $pp = @{ Name = $pName; ApplySensitivityLabel = $labelName; Mode = 'TestWithoutNotifications'; Comment = 'Project S.C.O.P.E. - SIMULATION ONLY. Never enable: enforcement modifies files and forensic metadata.'; ErrorAction = 'Stop' }
        $selected = -not ($plan.Locations.Count -eq 1 -and $plan.Locations[0] -eq 'All')
        switch ($plan.Workload) {
            'SharePoint' { $pp.SharePointLocation = @($plan.Locations) }
            'OneDriveForBusiness' { $pp.OneDriveLocation = 'All'; if ($selected) { $pp.OneDriveSharedBy = @($plan.Locations) } }
            'Exchange' { $pp.ExchangeLocation = 'All'; if ($selected) { $pp.ExchangeSender = @($plan.Locations) } }
        }
        $entry = [ordered]@{ Name = $pName; Workload = $plan.Workload; LocationCount = $plan.Locations.Count; Selected = $selected; Rules = (New-ScopeList); CreatedUtc = $null; SimulationStartUtc = $null; SimulationStart = 'NotRequested'; LastMode = $null; LastSnapshotUtc = $null; RemovedUtc = $null; Error = $null }
        try {
            Invoke-ScopeWithRetry -What "New-AutoSensitivityLabelPolicy $pName" -Script { New-AutoSensitivityLabelPolicy @pp | Out-Null } | Out-Null
            $entry.CreatedUtc = Get-UtcNow
            $script:State.Objects.AutoLabelPolicies.Add($entry)
            Save-ScopeState
            foreach ($conf in $script:Cfg.RuleConfidences) {
                $rName = '{0}-C{1}' -f $pName, $conf
                # Flat syntax documented for New-AutoSensitivityLabelRule: Name + minCount + minConfidence.
                $cond = @($useSits | ForEach-Object { @{ Name = $_.Name; minCount = '1'; minConfidence = [string]$conf } })
                Invoke-ScopeWithRetry -What "New-AutoSensitivityLabelRule $rName" -Script {
                    New-AutoSensitivityLabelRule -Name $rName -Policy $pName -Workload $plan.Workload -ContentContainsSensitiveInformation $cond -ErrorAction Stop | Out-Null
                } | Out-Null
                $entry.Rules.Add([ordered]@{ Name = $rName; MinConfidence = $conf; SitCount = $cond.Count })
                Save-ScopeState
            }
            Start-ScopeSimulation -Entry $entry
        }
        catch {
            $entry.Error = $_.Exception.Message
            if (@($script:State.Objects.AutoLabelPolicies | Where-Object { $_.Name -eq $pName }).Count -eq 0) { $script:State.Objects.AutoLabelPolicies.Add($entry) }
            Add-ScopeAlert "Simulation policy $pName failed: $($entry.Error)" 'ERROR'
        }
        Save-ScopeState
    }
}

function Start-ScopeSimulation {
    # Rules are added after the policy exists, so (re)start the simulation explicitly once they are in place.
    param($Entry)
    try {
        Invoke-ScopeWithRetry -What "Set-AutoSensitivityLabelPolicy -StartSimulation $($Entry.Name)" -Script {
            Set-AutoSensitivityLabelPolicy -Identity $Entry.Name -StartSimulation $true -ErrorAction Stop
        } | Out-Null
        $Entry.SimulationStart = 'Requested'; $Entry.SimulationStartUtc = Get-UtcNow
    }
    catch {
        $Entry.SimulationStart = 'Pending'; $Entry.Error = "StartSimulation: $($_.Exception.Message)"
        Write-ScopeLog "Simulation start for $($Entry.Name) deferred ($($_.Exception.Message)). Collect will retry." WARN
    }
    Save-ScopeState
}

function Save-ScopeSimulationSnapshots {
    foreach ($e in @($script:State.Objects.AutoLabelPolicies | Where-Object { $_.CreatedUtc -and -not $_.RemovedUtc })) {
        try {
            $p = Invoke-ScopeWithRetry -What "Get-AutoSensitivityLabelPolicy $($e.Name)" -Script { Get-AutoSensitivityLabelPolicy -Identity $e.Name -IncludeTestModeResults $true -ErrorAction Stop }
            $rules = @()
            try { $rules = @(Get-AutoSensitivityLabelRule -Policy $e.Name -ErrorAction Stop) } catch { $rules = @() }
            $snap = [ordered]@{ Policy = $e.Name; Workload = $e.Workload; CollectedUtc = (Get-UtcNow); PolicyObject = (ConvertTo-ScopeData -InputObject $p -MaxDepth 5); Rules = (ConvertTo-ScopeData -InputObject $rules -MaxDepth 4) }
            $path = Get-ScopePath $script:RunFolder @('data', 'simulation', ('{0}_{1}.json' -f $e.Name, [datetime]::UtcNow.ToString('yyyyMMdd-HHmmss')))
            Save-ScopeJson -Object $snap -Path $path
            $mode = [string](Get-ScopeProp $p 'Mode')
            $e.LastMode = $mode; $e.LastSnapshotUtc = $snap.CollectedUtc
            # Guard: a simulation policy must never be enforced. Revert immediately if someone changed it.
            if ($mode -and $mode -notin @('TestWithoutNotifications', 'TestWithNotifications', 'Disable', 'PendingDeletion')) {
                Add-ScopeAlert "CRITICAL: policy $($e.Name) is in mode '$mode'. Reverting to TestWithoutNotifications. Check whether labels were applied (Activity explorer)." 'ERROR'
                Set-AutoSensitivityLabelPolicy -Identity $e.Name -Mode TestWithoutNotifications -ErrorAction Stop
            }
            if ($e.SimulationStart -eq 'Pending') { Start-ScopeSimulation -Entry $e }
        }
        catch { $e.Error = $_.Exception.Message; Add-ScopeAlert "Could not snapshot simulation policy $($e.Name): $($e.Error)" }
    }
    Save-ScopeState
}
#endregion

#region ---------------------------------------------------------------- Phase 5: Report (offline, from saved files only)
#region ---------------------------------------------------------------- Report language, identifier descriptions and charts
# The report is rendered once per language from the same data and both versions ship in one report.html
# (EN/FR toggle). French text is written with &#NNN; entities to keep this file ASCII-only; strings
# returned by Lx are HTML (never pass them through ConvertTo-ScopeHtml). Quebec French usage; official
# CRA / Revenu Quebec form titles; OPC and CAI legal terms.
$script:ReportLang = 'en'
$script:FrNumberFormat = [Globalization.NumberFormatInfo]::InvariantInfo.Clone()
$script:FrNumberFormat.NumberGroupSeparator = [string][char]0x00A0
$script:FrNumberFormat.NumberDecimalSeparator = ','

function Lx {
    # Picks the report-language variant of an HTML string.
    param([string]$En, [string]$Fr)
    if ($script:ReportLang -eq 'fr' -and -not [string]::IsNullOrEmpty($Fr)) { return $Fr }
    return $En
}

$script:TierLabelsFr = @{
    1 = 'Niveau 1 &#8211; Critique (combinaison ou donn&#233;es de piste de carte)'
    2 = 'Niveau 2 &#8211; &#201;lev&#233; (identifiant gouvernemental, de sant&#233; ou financier)'
    3 = 'Niveau 3 &#8211; Mod&#233;r&#233; (identifiant d&#8217;entreprise)'
    4 = 'Niveau 4 &#8211; Faible (identifiant faible, corroboration seulement)'
}

$script:CategoryFr = @{
    'Government / health identifier'        = 'Identifiant gouvernemental ou de sant&#233;'
    'Financial identifier'                  = 'Identifiant financier'
    'Other identifier'                      = 'Autre identifiant'
    'Weak identifier (corroboration only)'  = 'Identifiant faible (corroboration seulement)'
    'Corroboration only (named entity)'     = 'Corroboration seulement (entit&#233; nomm&#233;e)'
    'Combination: PAN + expiry + CVV'       = 'Combinaison&#160;: num&#233;ro de carte + expiration + CVV'
    'Payment card track data'               = 'Donn&#233;es de piste de carte de paiement'
    'Business identifier'                   = 'Identifiant d&#8217;entreprise'
    'Combination: SIN + DOB + postal code'  = 'Combinaison&#160;: NAS + date de naissance + code postal'
}

$script:SelectorWhyFr = @{
    'Canadian identifier (name starts with "Canada")'   = 'Identifiant canadien (le nom commence par &#171;&#160;Canada&#160;&#187;)'
    'Canadian identifier (name starts with "Canadian")' = 'Identifiant canadien (le nom commence par &#171;&#160;Canadian&#160;&#187;)'
    'Payment card number (Luhn-validated built-in)'     = 'Num&#233;ro de carte de paiement (type int&#233;gr&#233; valid&#233; par Luhn)'
    'Related bank type (IBAN)'                          = 'Type bancaire connexe (IBAN)'
}

# Built-in SITs: descriptions from the Microsoft Learn entity definitions (sit-defn-*, checked November 2026).
# Matched by name pattern so a renamed or re-cased SIT still finds its entry. Strings are HTML.
$script:SitInfo = @(
    [ordered]@{ Pattern = '^Canada social insurance number$'; Source = 'sit-defn-canada-social-insurance-number'
        NameFr = 'Num&#233;ro d&#8217;assurance sociale (NAS) du Canada'
        Detects = '9 digits, formatted (123 456 789 or 123-456-789) or unformatted.'
        DetectsFr = '9 chiffres, avec espaces ou traits d&#8217;union (123 456 789, 123-456-789) ou sans s&#233;parateur.'
        Validation = 'Luhn checksum. High (85): formatted number + a SIN keyword (SIN, social insurance, NAS, num&#233;ro d&#8217;assurance sociale) or a supporting term (date of birth, driver&#8217;s licence). Medium (75): unformatted number + a SIN keyword. Within 300 characters.'
        ValidationFr = 'Somme de contr&#244;le de Luhn. &#201;lev&#233; (85)&#160;: num&#233;ro format&#233; + un mot cl&#233; NAS (SIN, NAS, num&#233;ro d&#8217;assurance sociale) ou un terme d&#8217;appui (date de naissance, permis de conduire). Moyen (75)&#160;: num&#233;ro sans s&#233;parateur + un mot cl&#233; NAS. Dans un rayon de 300 caract&#232;res.'
        Documents = 'Payroll and HR files, T4 and RL-1 slips, TD1 and TP-1015.3 forms, records of employment, benefits and pension enrolments, employment applications, scanned ID copies.'
        DocumentsFr = 'Dossiers de paie et de RH, feuillets T4 et relev&#233;s 1, formulaires TD1 et TP-1015.3, relev&#233;s d&#8217;emploi, adh&#233;sions aux avantages sociaux et aux r&#233;gimes de retraite, demandes d&#8217;emploi, copies num&#233;ris&#233;es de pi&#232;ces d&#8217;identit&#233;.'
        FalsePositives = 'Other 9-digit numbers that pass Luhn near a SIN keyword (employee, policy or reference numbers). The keyword list also contains US terms (SSN, social security).'
        FalsePositivesFr = 'Autres num&#233;ros de 9 chiffres conformes &#224; Luhn pr&#232;s d&#8217;un mot cl&#233; NAS (num&#233;ros d&#8217;employ&#233;, de police ou de r&#233;f&#233;rence). La liste de mots cl&#233;s comprend aussi des termes am&#233;ricains (SSN, social security).' }
    [ordered]@{ Pattern = '^Canada bank account number$'; Source = 'sit-defn-canada-bank-account-number'
        NameFr = 'Num&#233;ro de compte bancaire canadien'
        Detects = 'Account number of 7 or 12 digits; a transit number (5 digits, hyphen, 3-digit institution; or 0 + 8 digits) raises confidence.'
        DetectsFr = 'Num&#233;ro de compte de 7 ou 12 chiffres; un num&#233;ro de transit (5 chiffres, trait d&#8217;union, num&#233;ro d&#8217;institution de 3 chiffres; ou 0 suivi de 8 chiffres) augmente la confiance.'
        Validation = 'No checksum. Medium (75): account number + a keyword. High (85): also a transit number. The keywords are direct-deposit and government-benefit terms (direct deposit, institution number, banking information, Canada Revenue Agency, child tax benefit...); the list contains neither "bank account" nor "account number".'
        ValidationFr = 'Aucune somme de contr&#244;le. Moyen (75)&#160;: num&#233;ro de compte + un mot cl&#233;. &#201;lev&#233; (85)&#160;: plus un num&#233;ro de transit. Les mots cl&#233;s visent le d&#233;p&#244;t direct et les prestations gouvernementales (direct deposit, institution number, banking information, Canada Revenue Agency, child tax benefit...); la liste ne contient ni &#171;&#160;bank account&#160;&#187; ni &#171;&#160;account number&#160;&#187;.'
        Documents = 'Direct-deposit and payroll enrolment forms, void cheques, pre-authorized debit agreements, bank statements, vendor and refund records, CRA benefit correspondence.'
        DocumentsFr = 'Formulaires de d&#233;p&#244;t direct et d&#8217;inscription &#224; la paie, ch&#232;ques annul&#233;s, ententes de d&#233;bit pr&#233;autoris&#233;, relev&#233;s bancaires, dossiers de fournisseurs et de remboursements, correspondance de l&#8217;ARC sur les prestations.'
        FalsePositives = 'Any 7- or 12-digit number (invoice, order or employee numbers) near tax or benefit vocabulary. Gap: the keywords are English only, so French forms (d&#233;p&#244;t direct, num&#233;ro de compte) are missed; the custom PAD / void-cheque type covers part of that.'
        FalsePositivesFr = 'Tout num&#233;ro de 7 ou 12 chiffres (factures, commandes, num&#233;ros d&#8217;employ&#233;) pr&#232;s d&#8217;un vocabulaire fiscal ou de prestations. Lacune&#160;: les mots cl&#233;s sont en anglais seulement, donc les formulaires fran&#231;ais (d&#233;p&#244;t direct, num&#233;ro de compte) passent inaper&#231;us; le type personnalis&#233; DPA / ch&#232;que annul&#233; en couvre une partie.' }
    [ordered]@{ Pattern = '^Canada passport number$'; Source = 'sit-defn-canada-passport-number'
        NameFr = 'Num&#233;ro de passeport canadien'
        Detects = '2 uppercase letters followed by 6 digits (for example AB123456).'
        DetectsFr = '2 lettres majuscules suivies de 6 chiffres (par exemple AB123456).'
        Validation = 'No checksum. Medium (75) only: the pattern + a passport keyword in English or French (passport number, num&#233;ro de passeport, Canadian passport, passport application...) within 300 characters.'
        ValidationFr = 'Aucune somme de contr&#244;le. Moyen (75) seulement&#160;: le motif + un mot cl&#233; de passeport en anglais ou en fran&#231;ais (passport number, num&#233;ro de passeport, Canadian passport, passport application...) dans un rayon de 300 caract&#232;res.'
        Documents = 'Travel bookings and itineraries, immigration and work-permit files, HR identity checks, know-your-customer and onboarding records, scanned passport pages (searchable only with OCR).'
        DocumentsFr = 'R&#233;servations et itin&#233;raires de voyage, dossiers d&#8217;immigration et de permis de travail, v&#233;rifications d&#8217;identit&#233; RH, dossiers de connaissance du client et d&#8217;accueil, pages de passeport num&#233;ris&#233;es (consultables seulement avec la ROC).'
        FalsePositives = 'Product, part or booking codes of 2 letters + 6 digits near the word passport. Gaps: passport scans are images, invisible without Purview OCR; foreign passports use other formats.'
        FalsePositivesFr = 'Codes de produit, de pi&#232;ce ou de r&#233;servation de 2 lettres + 6 chiffres pr&#232;s du mot passeport. Lacunes&#160;: les num&#233;risations de passeport sont des images, invisibles sans la ROC de Purview; les passeports &#233;trangers suivent d&#8217;autres formats.' }
    [ordered]@{ Pattern = '^Canada driver.?s licen[cs]e number$'; Source = 'sit-defn-canada-drivers-license-number'
        NameFr = 'Num&#233;ro de permis de conduire canadien'
        Detects = 'Province-specific formats for Alberta, British Columbia, Manitoba, New Brunswick, Newfoundland and Labrador, Nova Scotia, Ontario, Prince Edward Island, Quebec (1 letter + 12 digits) and Saskatchewan.'
        DetectsFr = 'Formats propres &#224; chaque province&#160;: Alberta, Colombie-Britannique, Manitoba, Nouveau-Brunswick, Terre-Neuve-et-Labrador, Nouvelle-&#201;cosse, Ontario, &#206;le-du-Prince-&#201;douard, Qu&#233;bec (1 lettre + 12 chiffres) et Saskatchewan.'
        Validation = 'No checksum. Medium (75) only: a provincial format + the province name or abbreviation + a licence keyword (DL, driver&#8217;s licence, permis de conduire...) within 300 characters.'
        ValidationFr = 'Aucune somme de contr&#244;le. Moyen (75) seulement&#160;: un format provincial + le nom ou l&#8217;abr&#233;viation de la province + un mot cl&#233; de permis (DL, driver&#8217;s licence, permis de conduire...) dans un rayon de 300 caract&#232;res.'
        Documents = 'Fleet, mileage and vehicle-rental records, insurance and claims files, background checks and hiring files, identity checks, scanned licence copies (searchable only with OCR).'
        DocumentsFr = 'Dossiers de parc automobile, de kilom&#233;trage et de location de v&#233;hicules, dossiers d&#8217;assurance et de r&#233;clamations, v&#233;rifications d&#8217;ant&#233;c&#233;dents et dossiers d&#8217;embauche, v&#233;rifications d&#8217;identit&#233;, copies num&#233;ris&#233;es de permis (consultables seulement avec la ROC).'
        FalsePositives = 'Short numeric formats (British Columbia 7 digits, Saskatchewan 8 digits) collide with other numbers, and the keyword list includes generic terms (id, identification). Gap: Yukon, Northwest Territories and Nunavut formats are not covered.'
        FalsePositivesFr = 'Les formats num&#233;riques courts (Colombie-Britannique 7 chiffres, Saskatchewan 8 chiffres) entrent en collision avec d&#8217;autres num&#233;ros, et la liste de mots cl&#233;s contient des termes g&#233;n&#233;riques (id, identification). Lacune&#160;: les formats du Yukon, des Territoires du Nord-Ouest et du Nunavut ne sont pas couverts.' }
    [ordered]@{ Pattern = '^Canada health service number$'; Source = 'sit-defn-canada-health-service-number'
        NameFr = 'Num&#233;ro d&#8217;assurance maladie (Canada)'
        Detects = 'Any 10-digit number; not province-specific.'
        DetectsFr = 'Tout num&#233;ro de 10 chiffres, sans distinction de province.'
        Validation = 'No checksum. Medium (75) only: 10 digits + a health keyword (personal health number, patient information, health services, workers compensation, disability...) within 300 characters.'
        ValidationFr = 'Aucune somme de contr&#244;le. Moyen (75) seulement&#160;: 10 chiffres + un mot cl&#233; de sant&#233; (personal health number, patient information, health services, workers compensation, disability...) dans un rayon de 300 caract&#232;res.'
        Documents = 'Disability, sick-leave and accommodation files, workers compensation claims (CNESST, WSIB), group-insurance and benefits claims, occupational health records.'
        DocumentsFr = 'Dossiers d&#8217;invalidit&#233;, de cong&#233; de maladie et d&#8217;accommodement, r&#233;clamations d&#8217;indemnisation des travailleurs (CNESST, WSIB), demandes d&#8217;assurance collective et d&#8217;avantages sociaux, dossiers de sant&#233; au travail.'
        FalsePositives = 'Any 10-digit number (phone numbers without separators, account or claim numbers) near health vocabulary. Gaps: English keywords only, and Quebec RAMQ numbers (letters + digits) never match; the custom RAMQ, OHIP and BC PHN types fill these gaps.'
        FalsePositivesFr = 'Tout num&#233;ro de 10 chiffres (t&#233;l&#233;phones sans s&#233;parateur, num&#233;ros de compte ou de r&#233;clamation) pr&#232;s d&#8217;un vocabulaire de sant&#233;. Lacunes&#160;: mots cl&#233;s en anglais seulement, et les num&#233;ros de la RAMQ (lettres + chiffres) ne correspondent jamais; les types personnalis&#233;s RAMQ, RAMO et PHN de la C.-B. comblent ces lacunes.' }
    [ordered]@{ Pattern = '^Canada personal health identification number'; Source = 'sit-defn-canada-personal-health-identification-number'
        NameFr = 'Num&#233;ro d&#8217;identification personnel de sant&#233; (PHIN, Manitoba)'
        Detects = 'Any 9-digit number (the Manitoba Health PHIN format).'
        DetectsFr = 'Tout num&#233;ro de 9 chiffres (format du PHIN de Sant&#233; Manitoba).'
        Validation = 'No checksum. Medium (75) only: 9 digits + at least two keywords taken from a health list (Manitoba health, personal health, health registration, prescription purchases...) or a list of province names that includes "Canada", within 300 characters.'
        ValidationFr = 'Aucune somme de contr&#244;le. Moyen (75) seulement&#160;: 9 chiffres + au moins deux mots cl&#233;s tir&#233;s d&#8217;une liste de sant&#233; (Manitoba health, personal health, health registration, prescription purchases...) ou d&#8217;une liste de noms de provinces qui comprend &#171;&#160;Canada&#160;&#187;, dans un rayon de 300 caract&#232;res.'
        Documents = 'Manitoba health and benefits records, prescription and pharmacy claims, health-registration forms.'
        DocumentsFr = 'Dossiers de sant&#233; et d&#8217;avantages sociaux du Manitoba, demandes de remboursement de m&#233;dicaments, formulaires d&#8217;inscription &#224; l&#8217;assurance maladie.'
        FalsePositives = 'Two province names are enough, so any 9-digit number in a document naming two of them (for example Canada and Quebec) can match, SINs included. Treat hits outside Manitoba with caution.'
        FalsePositivesFr = 'Deux noms de province suffisent&#160;: tout num&#233;ro de 9 chiffres dans un document qui en nomme deux (par exemple Canada et Quebec) peut correspondre, y compris un NAS. Interpr&#233;tez avec prudence les correspondances hors du Manitoba.' }
    [ordered]@{ Pattern = '^Canada physical address'; Source = 'sit-defn-canada-physical-addresses'
        NameFr = 'Adresses (Canada)'
        Detects = 'Canadian street addresses, found with dictionaries of places and street types, postal-code patterns and address formats (named entity).'
        DetectsFr = 'Adresses municipales canadiennes, rep&#233;r&#233;es &#224; l&#8217;aide de dictionnaires de lieux et de types de voies, de motifs de code postal et de formats d&#8217;adresse (entit&#233; nomm&#233;e).'
        Validation = 'No checksum; medium confidence. This report uses it only as corroboration (Tier 4): it feeds the SIN-with-address bundles and is never counted on its own.'
        ValidationFr = 'Aucune somme de contr&#244;le; confiance moyenne. Ce rapport l&#8217;utilise seulement comme corroboration (niveau 4)&#160;: il alimente les ensembles NAS + adresse et n&#8217;est jamais compt&#233; seul.'
        Documents = 'Almost any business document: letters, invoices, HR and customer files.'
        DocumentsFr = 'Presque tous les documents d&#8217;affaires&#160;: lettres, factures, dossiers RH et clients.'
        FalsePositives = 'Business and office addresses are not personal information on their own. A city and postal code without a street is not matched.'
        FalsePositivesFr = 'Les adresses d&#8217;entreprises et de bureaux ne sont pas des renseignements personnels en soi. Une ville et un code postal sans rue ne sont pas rep&#233;r&#233;s.' }
    [ordered]@{ Pattern = '^Credit card number$'; Source = 'sit-defn-credit-card-number'
        NameFr = 'Num&#233;ro de carte de cr&#233;dit'
        Detects = '14 to 19 digits, formatted or not, in the number ranges of the major brands (Visa, Mastercard, American Express, Discover, JCB, Diners, UnionPay...), gift cards included. The number alone does not tell credit from debit.'
        DetectsFr = '14 &#224; 19 chiffres, avec ou sans s&#233;parateurs, dans les plages de num&#233;ros des grandes marques (Visa, Mastercard, American Express, Discover, JCB, Diners, UnionPay...), cartes-cadeaux comprises. Le num&#233;ro seul ne permet pas de distinguer le cr&#233;dit du d&#233;bit.'
        Validation = 'Luhn checksum and brand number ranges; test card numbers are ignored. High (85): plus a card keyword (card number, Visa, carte de cr&#233;dit...), a CVV keyword or an expiry date. Low (65): Luhn alone, which this tool&#8217;s searches (75+) do not count but Content Explorer does.'
        ValidationFr = 'Somme de contr&#244;le de Luhn et plages de num&#233;ros des marques; les num&#233;ros de test sont ignor&#233;s. &#201;lev&#233; (85)&#160;: plus un mot cl&#233; de carte (card number, Visa, carte de cr&#233;dit...), un mot cl&#233; CVV ou une date d&#8217;expiration. Faible (65)&#160;: Luhn seul, que les recherches de cet outil (75 et plus) ne comptent pas, contrairement &#224; l&#8217;Explorateur de contenu.'
        Documents = 'Payment and order forms, expense reports, travel bookings, customer-service e-mails, call-centre notes, refund and chargeback files, exported payment logs.'
        DocumentsFr = 'Formulaires de paiement et de commande, rapports de d&#233;penses, r&#233;servations de voyage, courriels du service &#224; la client&#232;le, notes de centre d&#8217;appels, dossiers de remboursement et de r&#233;trofacturation, journaux de paiement export&#233;s.'
        FalsePositives = 'Luhn-valid long numbers (order, tracking or account numbers) in a matching range, mostly at Low confidence. Masked numbers (first 6 / last 4) do not match. PCI severity needs the PAN + expiry + CVV combination (custom type).'
        FalsePositivesFr = 'Longs num&#233;ros conformes &#224; Luhn (commandes, suivi, comptes) dans une plage correspondante, surtout en confiance faible. Les num&#233;ros masqu&#233;s (6 premiers / 4 derniers) ne correspondent pas. La gravit&#233; PCI exige la combinaison num&#233;ro + expiration + CVV (type personnalis&#233;).' }
    [ordered]@{ Pattern = '^International bank(ing)? account number'; Source = 'sit-defn-international-banking-account-number'
        NameFr = 'Num&#233;ro de compte bancaire international (IBAN)'
        Detects = 'Country code (2 letters) + 2 check digits + up to 30 letters or digits, for 68 countries. Canada does not use IBANs: hits are foreign accounts.'
        DetectsFr = 'Code de pays (2 lettres) + 2 chiffres de contr&#244;le + jusqu&#8217;&#224; 30 lettres ou chiffres, pour 68 pays. Le Canada n&#8217;utilise pas l&#8217;IBAN&#160;: les correspondances sont des comptes &#233;trangers.'
        Validation = 'IBAN check digits must pass. High (85) on the validated number alone: no keyword needed.'
        ValidationFr = 'Les chiffres de contr&#244;le de l&#8217;IBAN doivent &#234;tre valides. &#201;lev&#233; (85) sur le seul num&#233;ro valid&#233;&#160;: aucun mot cl&#233; requis.'
        Documents = 'Supplier master data, international wire and foreign payroll files, invoices from European suppliers, expatriate employee records.'
        DocumentsFr = 'Fichiers ma&#238;tres de fournisseurs, virements internationaux et paie &#224; l&#8217;&#233;tranger, factures de fournisseurs europ&#233;ens, dossiers d&#8217;employ&#233;s expatri&#233;s.'
        FalsePositives = 'Few: the check digits are strong. Most hits are company accounts on invoices, which are not personal information.'
        FalsePositivesFr = 'Peu nombreux&#160;: les chiffres de contr&#244;le sont robustes. La plupart des correspondances sont des comptes d&#8217;entreprise sur des factures, qui ne sont pas des renseignements personnels.' }
    [ordered]@{ Pattern = '^All full names$'; Source = 'sit-defn-all-full-names'
        NameFr = 'Tous les noms complets'
        Detects = 'Person names (given name + family name, and variants such as initials and titles) from name dictionaries and patterns; English and French are among the supported languages (named entity).'
        DetectsFr = 'Noms de personnes (pr&#233;nom + nom de famille, et variantes comme les initiales et les titres) &#224; partir de dictionnaires de noms et de motifs; l&#8217;anglais et le fran&#231;ais figurent parmi les langues prises en charge (entit&#233; nomm&#233;e).'
        Validation = 'No checksum; common names score higher than rare ones. Used only to corroborate item-level bundles (-IncludeNames), never counted on its own. Needs E5.'
        ValidationFr = 'Aucune somme de contr&#244;le; les noms courants obtiennent une confiance plus &#233;lev&#233;e que les noms rares. Sert seulement &#224; corroborer les ensembles au niveau des fichiers (-IncludeNames), jamais compt&#233; seul. Exige E5.'
        Documents = 'Almost every document.'
        DocumentsFr = 'Presque tous les documents.'
        FalsePositives = 'Public figures, authors and company names that look like person names. Gap: the name dictionaries cover Australia, China, Japan, the US and the EU, so many Indigenous and immigrant names in Canada can be missed.'
        FalsePositivesFr = 'Personnalit&#233;s publiques, auteurs et noms d&#8217;entreprises qui ressemblent &#224; des noms de personnes. Lacune&#160;: les dictionnaires de noms couvrent l&#8217;Australie, la Chine, le Japon, les &#201;tats-Unis et l&#8217;UE, de sorte que de nombreux noms autochtones et issus de l&#8217;immigration au Canada peuvent &#233;chapper &#224; la d&#233;tection.' }
)

# Custom SITs (keyed by definition Key): English description repeated here so Report can describe runs
# made by any version; French text for every field. Strings are HTML.
$script:CustomSitInfo = @{
    PadRouting = [ordered]@{ NameFr = 'Acheminement DPA ou ch&#232;que annul&#233; (Canada)'
        Description = 'Canadian transit + institution routing (cheque MICR or EFT format) next to void-cheque, PAD or direct-deposit context.'
        DescriptionFr = 'Num&#233;ro de transit + num&#233;ro d&#8217;institution canadiens (format MICR de ch&#232;que ou format TEF) &#224; proximit&#233; d&#8217;un contexte de ch&#232;que annul&#233;, de DPA ou de d&#233;p&#244;t direct.'
        LeverFr = 'Liste ferm&#233;e des num&#233;ros d&#8217;institution de Paiements Canada (&#224; v&#233;rifier aupr&#232;s de l&#8217;&#233;metteur) + mot cl&#233; obligatoire DPA ou ch&#232;que annul&#233;. Il n&#8217;existe aucune somme de contr&#244;le.'
        WhyFr = 'Le type int&#233;gr&#233; Num&#233;ro de compte bancaire canadien repose sur les chiffres du compte et des mots cl&#233;s g&#233;n&#233;riques; il ne valide pas le num&#233;ro d&#8217;institution selon la liste de Paiements Canada et ne cible pas les formulaires de ch&#232;que annul&#233; ou de DPA.'
        Documents = 'Void cheques, pre-authorized debit (PAD) agreements, direct-deposit and payroll enrolment forms, vendor banking forms.'
        DocumentsFr = 'Ch&#232;ques annul&#233;s, ententes de d&#233;bit pr&#233;autoris&#233; (DPA), formulaires de d&#233;p&#244;t direct et d&#8217;inscription &#224; la paie, formulaires bancaires de fournisseurs.'
        FalsePositives = 'PAD and direct-deposit templates or policies that print a sample routing number; company bank details on supplier forms.'
        FalsePositivesFr = 'Mod&#232;les et politiques de DPA ou de d&#233;p&#244;t direct qui affichent un num&#233;ro d&#8217;acheminement fictif; coordonn&#233;es bancaires d&#8217;entreprise sur les formulaires de fournisseurs.' }
    PanCombo = [ordered]@{ NameFr = 'Num&#233;ro de carte avec expiration et CVV'
        Description = 'Luhn-valid card number with an expiry date (Medium) and a labelled CVV/CVC value (High) within 300 characters.'
        DescriptionFr = 'Num&#233;ro de carte conforme &#224; Luhn avec une date d&#8217;expiration (moyen) et une valeur CVV/CVC &#233;tiquet&#233;e (&#233;lev&#233;) dans un rayon de 300 caract&#232;res.'
        LeverFr = 'Somme de contr&#244;le de Luhn par le validateur document&#233; Func_credit_card + Func_expiration_date + CVV &#233;tiquet&#233; de 3 ou 4 chiffres. Ne d&#233;duit pas s&#8217;il s&#8217;agit d&#8217;une carte de d&#233;bit ou de cr&#233;dit.'
        WhyFr = 'Le type int&#233;gr&#233; Num&#233;ro de carte de cr&#233;dit accepte une date d&#8217;expiration OU un mot cl&#233; comme corroboration; il ne peut pas exiger la combinaison num&#233;ro + expiration + CVV qui d&#233;termine la gravit&#233; PCI.'
        Documents = 'Payment and booking forms filled in by hand or e-mail, call-centre notes, customer-service e-mails, spreadsheets of card details.'
        DocumentsFr = 'Formulaires de paiement et de r&#233;servation remplis &#224; la main ou par courriel, notes de centre d&#8217;appels, courriels du service &#224; la client&#232;le, chiffriers de donn&#233;es de cartes.'
        FalsePositives = 'Few: the combination is strict. Test card numbers in development or QA documents can match.'
        FalsePositivesFr = 'Peu nombreux&#160;: la combinaison est stricte. Les num&#233;ros de carte de test dans des documents de d&#233;veloppement ou d&#8217;assurance qualit&#233; peuvent correspondre.' }
    Track2 = [ordered]@{ NameFr = 'Donn&#233;es de piste 2 de bande magn&#233;tique'
        Description = 'ISO/IEC 7813 Track 2 layout: PAN, separator, YYMM expiry, service code and discretionary data.'
        DescriptionFr = 'Structure de piste 2 ISO/IEC 7813&#160;: num&#233;ro de carte, s&#233;parateur, expiration AAMM, code de service et donn&#233;es discr&#233;tionnaires.'
        LeverFr = 'Structure&#160;: num&#233;ro de carte (pr&#233;fixe de 3 &#224; 6 chiffres, 13 &#224; 19 chiffres) + &#171;&#160;=&#160;&#187; + mois AAMM valide + chiffres du code de service et des donn&#233;es discr&#233;tionnaires (&#224; v&#233;rifier aupr&#232;s de l&#8217;&#233;metteur, ISO/IEC 7813).'
        WhyFr = 'Aucun type int&#233;gr&#233; ne d&#233;tecte les donn&#233;es de piste compl&#232;tes, dont la norme PCI DSS interdit le stockage apr&#232;s l&#8217;autorisation.'
        Documents = 'Point-of-sale and terminal logs, debug traces, exported transaction files, payment-application databases dumped to files.'
        DocumentsFr = 'Journaux de points de vente et de terminaux, traces de d&#233;bogage, fichiers de transactions export&#233;s, bases de donn&#233;es d&#8217;applications de paiement extraites dans des fichiers.'
        FalsePositives = 'Very few: the layout is specific. Every hit is a PCI finding to confirm.'
        FalsePositivesFr = 'Tr&#232;s peu&#160;: la structure est particuli&#232;re. Chaque correspondance est une constatation PCI &#224; confirmer.' }
    Ramq = [ordered]@{ NameFr = 'Num&#233;ro d&#8217;assurance maladie du Qu&#233;bec (RAMQ)'
        Description = 'Quebec health insurance number (NAM): 4 letters + YYMMDD (+50 on the month for women) + 2 digits.'
        DescriptionFr = 'Num&#233;ro d&#8217;assurance maladie du Qu&#233;bec (NAM)&#160;: 4 lettres + AAMMJJ (+50 au mois pour les femmes) + 2 chiffres.'
        LeverFr = 'Date de naissance int&#233;gr&#233;e (liste ferm&#233;e de mois 01-12 et 51-62, jour 01-31). Les lettres d&#233;rivent du nom et ne peuvent pas &#234;tre valid&#233;es. &#192; v&#233;rifier aupr&#232;s de l&#8217;&#233;metteur (RAMQ).'
        WhyFr = 'Les types int&#233;gr&#233;s Num&#233;ro d&#8217;assurance maladie et PHIN sont purement num&#233;riques et ne peuvent pas reconna&#238;tre le NAM alphanum&#233;rique.'
        Documents = 'Medical certificates and sick-leave notes, CNESST and SAAQ claims, group-insurance claims, accommodation files, copies of health cards.'
        DocumentsFr = 'Certificats m&#233;dicaux et billets d&#8217;absence, r&#233;clamations &#224; la CNESST et &#224; la SAAQ, demandes d&#8217;assurance collective, dossiers d&#8217;accommodement, copies de cartes d&#8217;assurance maladie.'
        FalsePositives = 'Codes of 4 letters + 8 digits whose middle digits form a valid date, such as some reference or permit numbers.'
        FalsePositivesFr = 'Codes de 4 lettres + 8 chiffres dont les chiffres centraux forment une date valide, comme certains num&#233;ros de r&#233;f&#233;rence ou de permis.' }
    Ohip = [ordered]@{ NameFr = 'Num&#233;ro de carte Sant&#233; de l&#8217;Ontario (RAMO)'
        Description = 'Ontario health number: 10 digits (4-3-3), High when followed by the 2-letter version code.'
        DescriptionFr = 'Num&#233;ro de carte Sant&#233; de l&#8217;Ontario&#160;: 10 chiffres (4-3-3), &#233;lev&#233; lorsqu&#8217;il est suivi du code de version de 2 lettres.'
        LeverFr = 'Structure (groupement 4-3-3, code de version de 2 lettres) + mot cl&#233; OHIP obligatoire. Le num&#233;ro comporte un chiffre de contr&#244;le modulo 10, mais aucun validateur Purview document&#233; ne l&#8217;applique &#224; ce format. &#192; v&#233;rifier aupr&#232;s de l&#8217;&#233;metteur (minist&#232;re de la Sant&#233; de l&#8217;Ontario).'
        WhyFr = 'Le type int&#233;gr&#233; Num&#233;ro d&#8217;assurance maladie est une correspondance g&#233;n&#233;rique de 10 chiffres avec des mots cl&#233;s de sant&#233; g&#233;n&#233;riques; il n&#8217;utilise ni le code de version OHIP ni le contexte ontarien. Chevauchement attendu.'
        Documents = 'Ontario sick-leave and disability files, WSIB claims, benefits enrolments, copies of health cards.'
        DocumentsFr = 'Dossiers de cong&#233; de maladie et d&#8217;invalidit&#233; en Ontario, r&#233;clamations &#224; la WSIB, adh&#233;sions aux avantages sociaux, copies de cartes Sant&#233;.'
        FalsePositives = 'Other 4-3-3 numbers (phone numbers) next to the OHIP keyword. Overlaps with the built-in health service number.'
        FalsePositivesFr = 'Autres num&#233;ros 4-3-3 (t&#233;l&#233;phones) pr&#232;s du mot cl&#233; OHIP. Chevauche le type int&#233;gr&#233; Num&#233;ro d&#8217;assurance maladie.' }
    BcPhn = [ordered]@{ NameFr = 'Num&#233;ro personnel de sant&#233; de la Colombie-Britannique (PHN)'
        Description = 'British Columbia PHN: 10 digits starting with 9, with PHN or Services Card context.'
        DescriptionFr = 'PHN de la Colombie-Britannique&#160;: 10 chiffres commen&#231;ant par 9, avec un contexte PHN ou BC Services Card.'
        LeverFr = 'Structure (9 en t&#234;te, 10 chiffres) + mot cl&#233; PHN obligatoire. Le PHN comporte un chiffre de contr&#244;le modulo 11, mais la s&#233;mantique du validateur g&#233;n&#233;rique Checksum n&#8217;est pas document&#233;e; il n&#8217;est donc pas utilis&#233;. &#192; v&#233;rifier aupr&#232;s de l&#8217;&#233;metteur (minist&#232;re de la Sant&#233; de la C.-B.).'
        WhyFr = 'Le type int&#233;gr&#233; Num&#233;ro d&#8217;assurance maladie n&#8217;utilise ni la structure commen&#231;ant par 9 ni le contexte propre &#224; la C.-B. Chevauchement attendu.'
        Documents = 'British Columbia sick-leave, WorkSafeBC and benefits files, copies of BC Services Cards.'
        DocumentsFr = 'Dossiers de cong&#233; de maladie, de WorkSafeBC et d&#8217;avantages sociaux en Colombie-Britannique, copies de cartes BC Services.'
        FalsePositives = '10-digit numbers starting with 9 near the PHN keyword. Overlaps with the built-in health service number.'
        FalsePositivesFr = 'Num&#233;ros de 10 chiffres commen&#231;ant par 9 pr&#232;s du mot cl&#233; PHN. Chevauche le type int&#233;gr&#233; Num&#233;ro d&#8217;assurance maladie.' }
    BnProgram = [ordered]@{ NameFr = 'Num&#233;ro d&#8217;entreprise de l&#8217;ARC avec compte de programme'
        Description = 'CRA Business Number (9 digits) + program identifier (RT GST/HST, RP payroll, RC corporate tax, RR charity, RM import/export, RZ information returns) + 4-digit reference.'
        DescriptionFr = 'Num&#233;ro d&#8217;entreprise de l&#8217;ARC (9 chiffres) + identificateur de programme (RT TPS/TVH, RP retenues sur la paie, RC imp&#244;t des soci&#233;t&#233;s, RR organisme de bienfaisance, RM importations-exportations, RZ d&#233;clarations de renseignements) + num&#233;ro de r&#233;f&#233;rence de 4 chiffres.'
        LeverFr = 'Liste ferm&#233;e de suffixes de programme + structure fixe. Un chiffre de contr&#244;le du NE pourrait exister, mais l&#8217;ARC ne le documente pas pour cet usage; il n&#8217;est pas appliqu&#233;. &#192; v&#233;rifier aupr&#232;s de l&#8217;&#233;metteur (ARC).'
        WhyFr = 'Aucun type int&#233;gr&#233; pour les comptes de programme de l&#8217;ARC. Les num&#233;ros de retenues sur la paie (RP) et de travailleurs autonomes peuvent mener &#224; des personnes; les num&#233;ros de TPS/TVH figurent souvent sur les factures (faible sensibilit&#233;).'
        Documents = 'Invoices, T4 and T4A slips (payer account), remittance vouchers, CRA correspondence, contractor files.'
        DocumentsFr = 'Factures, feuillets T4 et T4A (compte du payeur), pi&#232;ces de versement, correspondance de l&#8217;ARC, dossiers de sous-traitants.'
        FalsePositives = 'The organization&#8217;s own numbers on every invoice and slip: expect high volume and low sensitivity.'
        FalsePositivesFr = 'Les propres num&#233;ros de l&#8217;organisation sur chaque facture et feuillet&#160;: volume &#233;lev&#233;, faible sensibilit&#233;.' }
    Tvq = [ordered]@{ NameFr = 'Num&#233;ro d&#8217;inscription &#224; la TVQ (Qu&#233;bec)'
        Description = 'Quebec sales tax (TVQ/QST) registration number: 10 digits + TQ + 4 digits.'
        DescriptionFr = 'Num&#233;ro d&#8217;inscription &#224; la TVQ&#160;: 10 chiffres + TQ + 4 chiffres.'
        LeverFr = 'Suffixe TQ + structure fixe. &#192; v&#233;rifier aupr&#232;s de l&#8217;&#233;metteur (Revenu Qu&#233;bec).'
        WhyFr = 'Aucun type int&#233;gr&#233;. G&#233;n&#233;ralement public sur les factures (faible sensibilit&#233;); utile pour rep&#233;rer les d&#233;clarations fiscales qu&#233;b&#233;coises.'
        Documents = 'Quebec invoices, sales-tax returns, supplier records.'
        DocumentsFr = 'Factures qu&#233;b&#233;coises, d&#233;clarations de taxes, dossiers de fournisseurs.'
        FalsePositives = 'Mostly business numbers printed on invoices.'
        FalsePositivesFr = 'Surtout des num&#233;ros d&#8217;entreprise imprim&#233;s sur les factures.' }
    Neq = [ordered]@{ NameFr = 'Num&#233;ro d&#8217;entreprise du Qu&#233;bec (NEQ)'
        Description = 'Quebec enterprise number (NEQ): 10 digits with NEQ context.'
        DescriptionFr = 'Num&#233;ro d&#8217;entreprise du Qu&#233;bec (NEQ)&#160;: 10 chiffres avec un contexte NEQ.'
        LeverFr = 'Structure (10 chiffres; 1, 22 ou 33 en t&#234;te selon le type d&#8217;entit&#233;, &#224; v&#233;rifier aupr&#232;s de l&#8217;&#233;metteur, Registraire des entreprises) + mot cl&#233; NEQ obligatoire.'
        WhyFr = 'Aucun type int&#233;gr&#233;. Le NEQ est public au Registraire des entreprises; faible sensibilit&#233;, mais il relie des dossiers &#224; des entit&#233;s qu&#233;b&#233;coises.'
        Documents = 'Contracts, supplier onboarding, corporate filings, invoices.'
        DocumentsFr = 'Contrats, inscription de fournisseurs, d&#233;clarations d&#8217;entreprise, factures.'
        FalsePositives = 'Public business identifiers; sole proprietorships are the only personal angle.'
        FalsePositivesFr = 'Identifiants d&#8217;entreprise publics; seules les entreprises individuelles touchent des personnes.' }
    Sin9 = [ordered]@{ NameFr = 'NAS de r&#233;sident temporaire (s&#233;rie 9)'
        Description = 'Social Insurance Number starting with 9 (issued to temporary residents), Luhn-validated.'
        DescriptionFr = 'Num&#233;ro d&#8217;assurance sociale commen&#231;ant par 9 (attribu&#233; aux r&#233;sidents temporaires), valid&#233; par Luhn.'
        LeverFr = 'Somme de contr&#244;le de Luhn par le validateur document&#233; Func_canadian_sin + 9 en t&#234;te. Si le validateur rejette les NAS de s&#233;rie 9, le test de service &#233;choue et ce type est exclu.'
        WhyFr = 'Microsoft ne pr&#233;cise pas si le validateur int&#233;gr&#233; du NAS accepte les NAS de s&#233;rie 9; ce type rend explicite le sous-ensemble des r&#233;sidents temporaires. Chevauchement attendu avec le type int&#233;gr&#233;.'
        Documents = 'HR files of temporary foreign workers and international students, work-permit and LMIA records, payroll.'
        DocumentsFr = 'Dossiers RH de travailleurs &#233;trangers temporaires et d&#8217;&#233;tudiants &#233;trangers, dossiers de permis de travail et d&#8217;EIMT, paie.'
        FalsePositives = 'Same as the built-in SIN. A hit also points to immigration-related personal information: handle with care.'
        FalsePositivesFr = 'Comme pour le NAS int&#233;gr&#233;. Une correspondance signale aussi des renseignements personnels li&#233;s &#224; l&#8217;immigration&#160;: &#224; traiter avec soin.' }
    IdentityBundle = [ordered]@{ NameFr = 'Ensemble d&#8217;identit&#233; NAS + date de naissance + code postal'
        Description = 'Luhn-valid SIN with a SIN keyword and a date (Medium), plus a Canadian postal code (High), within 300 characters.'
        DescriptionFr = 'NAS conforme &#224; Luhn avec un mot cl&#233; NAS et une date (moyen), plus un code postal canadien (&#233;lev&#233;), dans un rayon de 300 caract&#232;res.'
        LeverFr = 'Luhn par Func_canadian_sin + Func_eu_date ou Func_us_date + jeu ferm&#233; de lettres de code postal (sans D, F, I, O, Q, U; premi&#232;re lettre autre que W ou Z). Le code postal et la date sont des identifiants faibles utilis&#233;s seulement comme corroboration.'
        WhyFr = 'Aucun type int&#233;gr&#233; n&#8217;exige un identifiant fort avec la date de naissance et le code postal (trousse de vol d&#8217;identit&#233;). Les noms ne peuvent pas &#234;tre exig&#233;s dans un type personnalis&#233;; corroborez-les s&#233;par&#233;ment.'
        Documents = 'Completed TD1 and TP-1015.3 forms, employment applications, benefits enrolments, HR exports and spreadsheets.'
        DocumentsFr = 'Formulaires TD1 et TP-1015.3 remplis, demandes d&#8217;emploi, adh&#233;sions aux avantages sociaux, exportations et chiffriers RH.'
        FalsePositives = 'Few once all three elements are present; HR system exports produce many hits per file.'
        FalsePositivesFr = 'Peu nombreux lorsque les trois &#233;l&#233;ments sont pr&#233;sents; les exportations de syst&#232;mes RH produisent de nombreuses correspondances par fichier.' }
}

# Document types in French (keyed by Key). Official French titles of the CRA, Revenu Quebec and Service Canada forms.
$script:DocTypesFr = @{
    T4 = @{ Name = 'Feuillet T4 &#8211; &#201;tat de la r&#233;mun&#233;ration pay&#233;e'; Category = 'Feuillet de revenus d&#8217;emploi (ARC)'
        Carries = 'Nom et adresse de l&#8217;employ&#233;, NAS (case 12), compte de retenues sur la paie de l&#8217;employeur NE + RP (case 54), revenus d&#8217;emploi et retenues'
        FalsePositives = 'Les feuillets vierges et les guides de paie correspondent seulement au texte du formulaire. Le T4 Sommaire (Sommaire de la r&#233;mun&#233;ration pay&#233;e) est exclu par le titre.' }
    RL1 = @{ Name = 'Relev&#233; 1 &#8211; Revenus d&#8217;emploi et revenus divers'; Category = 'Relev&#233; de revenus d&#8217;emploi (Revenu Qu&#233;bec)'
        Carries = 'Nom et adresse du particulier, NAS, revenus d&#8217;emploi, cotisations au RRQ, au RQAP et &#224; l&#8217;assurance-emploi'
        FalsePositives = 'Les guides de Revenu Qu&#233;bec (RL-1.G) citent les libell&#233;s des cases et correspondent seulement au texte du formulaire.' }
    ROE = @{ Name = 'Relev&#233; d&#8217;emploi (RE)'; Category = 'Relev&#233; de cessation d&#8217;emploi (Service Canada)'
        Carries = 'Nom et adresse de l&#8217;employ&#233;, NAS (bloc 8), r&#233;mun&#233;ration et heures assurables, motif de la cessation d&#8217;emploi'
        FalsePositives = 'Les guides du RE citent les libell&#233;s des blocs et correspondent seulement au texte du formulaire.' }
    PayStub = @{ Name = 'Talon de paie ou relev&#233; de r&#233;mun&#233;ration'; Category = 'Document de paie'
        Carries = 'Nom de l&#8217;employ&#233;, salaire et retenues; certaines mises en page ajoutent un num&#233;ro d&#8217;employ&#233;, un NAS partiel ou les coordonn&#233;es de d&#233;p&#244;t direct'
        FalsePositives = 'Mod&#232;les de fournisseurs de paie et politiques RH. Aucune variante avec NAS valide&#160;: les NAS complets sont rarement imprim&#233;s sur les talons.' }
    T4A = @{ Name = 'Feuillet T4A &#8211; &#201;tat du revenu de pension, de retraite, de rente ou d&#8217;autres sources'; Category = 'Feuillet de revenus d&#8217;entrepreneur ou de pension (ARC)'
        Carries = 'Nom et adresse du b&#233;n&#233;ficiaire, NAS (case 012) ou num&#233;ro d&#8217;entreprise du b&#233;n&#233;ficiaire (case 013), NE + RP du payeur (case 061), montants de pension, d&#8217;honoraires ou de commissions'
        FalsePositives = 'Les feuillets vierges et les guides correspondent seulement au texte du formulaire. Les b&#233;n&#233;ficiaires identifi&#233;s seulement par un num&#233;ro d&#8217;entreprise (case 013) n&#8217;ont pas de NAS et sortent de la variante avec NAS valide.' }
    T5018 = @{ Name = 'Feuillet T5018 &#8211; &#201;tat des paiements contractuels'; Category = 'Feuillet de paiements &#224; des entrepreneurs (ARC)'
        Carries = 'Nom et adresse du b&#233;n&#233;ficiaire, NAS ou compte de programme du b&#233;n&#233;ficiaire NE + RT (case 24), NE + RZ du payeur, paiements aux sous-traitants (case 22)'
        FalsePositives = 'La plupart des b&#233;n&#233;ficiaires de T5018 sont des entreprises (NE, sans NAS); seuls les sous-traitants particuliers ont un NAS, d&#8217;o&#249; un d&#233;compte avec NAS valide bien inf&#233;rieur au texte du formulaire.' }
    T4RSP = @{ Name = 'Feuillet T4RSP &#8211; &#201;tat du revenu provenant d&#8217;un REER'; Category = 'Feuillet de revenus de retraite (ARC)'
        Carries = 'Nom et adresse du b&#233;n&#233;ficiaire, NAS (case 12), NAS de l&#8217;&#233;poux ou du conjoint de fait (case 36), num&#233;ro de contrat (case 14), retraits d&#8217;un REER'
        FalsePositives = 'Les guides des institutions financi&#232;res et les feuillets vierges correspondent seulement au texte du formulaire.' }
    T4RIF = @{ Name = 'Feuillet T4RIF &#8211; &#201;tat du revenu provenant d&#8217;un fonds enregistr&#233; de revenu de retraite'; Category = 'Feuillet de revenus de retraite (ARC)'
        Carries = 'Nom et adresse du b&#233;n&#233;ficiaire, NAS (case 12), NAS de l&#8217;&#233;poux ou du conjoint de fait (case 32), num&#233;ro de contrat (case 14), paiements d&#8217;un FERR'
        FalsePositives = 'La documentation de planification des FERR contient rarement les quatre groupes; les feuillets vierges correspondent seulement au texte du formulaire.' }
    RL2 = @{ Name = 'Relev&#233; 2 &#8211; Revenus de retraite et rentes'; Category = 'Relev&#233; de revenus de retraite (Revenu Qu&#233;bec)'
        Carries = 'Nom et adresse du b&#233;n&#233;ficiaire, NAS, NAS du conjoint cotisant (case N), revenus de pension, de REER et de FERR'
        FalsePositives = 'Les guides de Revenu Qu&#233;bec (RL-2.G) correspondent seulement au texte du formulaire.' }
    T5 = @{ Name = 'Feuillet T5 &#8211; &#201;tat des revenus de placements'; Category = 'Feuillet de revenus de placement (ARC)'
        Carries = 'Nom et adresse du b&#233;n&#233;ficiaire, NAS ou NE (case 22), num&#233;ro de compte du b&#233;n&#233;ficiaire (case 29), num&#233;ro de transit (case 28), revenus de placement'
        FalsePositives = 'Les feuillets vierges et les guides de courtage correspondent seulement au texte du formulaire.' }
    TD1 = @{ Name = 'TD1 &#8211; D&#233;claration des cr&#233;dits d&#8217;imp&#244;t personnels (f&#233;d&#233;rale ou provinciale)'; Category = 'Formulaire d&#8217;embauche, de l&#8217;employ&#233; &#224; l&#8217;employeur (ARC)'
        Carries = 'Une fois rempli&#160;: nom, date de naissance, adresse, code postal, NAS, num&#233;ro d&#8217;employ&#233;, personnes &#224; charge et demandes li&#233;es &#224; une invalidit&#233; (un ensemble d&#8217;identit&#233;)'
        FalsePositives = 'Les formulaires TD1 vierges des biblioth&#232;ques d&#8217;accueil RH correspondent seulement au texte du formulaire et le dominent souvent.' }
    TD1Prov = @{ Name = 'TD1 provincial ou territorial (TD1AB ... TD1YT)'; Category = 'Formulaire d&#8217;embauche, de l&#8217;employ&#233; &#224; l&#8217;employeur (ARC)'
        Carries = 'Comme le TD1 f&#233;d&#233;ral (nom, date de naissance, adresse, NAS). Sous-ensemble de la ligne TD1; il n&#8217;existe pas de TD1QC (le Qu&#233;bec utilise le TP-1015.3)'
        FalsePositives = 'Les pages du TD1 f&#233;d&#233;ral qui &#233;num&#232;rent les codes des formulaires provinciaux correspondent; les formulaires vierges correspondent seulement au texte du formulaire.' }
    TP1015 = @{ Name = 'TP-1015.3 &#8211; D&#233;claration pour la retenue d&#8217;imp&#244;t (&#233;quivalent qu&#233;b&#233;cois du TD1)'; Category = 'Formulaire d&#8217;embauche, de l&#8217;employ&#233; &#224; l&#8217;employeur (Revenu Qu&#233;bec)'
        Carries = 'Une fois rempli&#160;: nom, date de naissance, NAS, num&#233;ro d&#8217;employ&#233;, personnes &#224; charge et demandes li&#233;es &#224; une invalidit&#233;'
        FalsePositives = 'Les formulaires vierges des biblioth&#232;ques d&#8217;accueil correspondent seulement au texte du formulaire.' }
    NOA = @{ Name = 'Avis de cotisation (imp&#244;t sur le revenu des particuliers)'; Category = 'Cotisation fiscale'
        Carries = 'Nom, adresse, revenu, solde d&#8217;imp&#244;t et remboursement. L&#8217;avis actuel de l&#8217;ARC masque enti&#232;rement le NAS (XXX XXX XXX), d&#8217;o&#249; l&#8217;absence de variante avec NAS valide'
        FalsePositives = '&#171;&#160;Avis de cotisation&#160;&#187; d&#233;signe aussi des cotisations professionnelles et municipales; les groupes sur le revenu en &#233;liminent la plupart.' }
    Telecom = @{ Name = 'Relev&#233; de t&#233;l&#233;communications ou de fournisseur Internet (grands fournisseurs canadiens)'; Category = 'Preuve d&#8217;adresse ou relev&#233; de compte'
        Carries = 'Nom de l&#8217;abonn&#233;, adresse de service, num&#233;ro de compte, num&#233;ros de t&#233;l&#233;phone, d&#233;tails d&#8217;utilisation et d&#8217;appels. Sert de preuve d&#8217;adresse dans les fraudes d&#8217;identit&#233;; les d&#233;tails du compte facilitent l&#8217;&#233;change de carte SIM et l&#8217;ing&#233;nierie sociale visant la prise de contr&#244;le de comptes'
        FalsePositives = 'Les factures de t&#233;l&#233;communications d&#8217;entreprise aux comptes fournisseurs en sont la principale source; les factures au nom d&#8217;entreprises sont exclues, mais les demandes de remboursement de d&#233;penses d&#8217;employ&#233;s accompagn&#233;es de factures personnelles restent (ce sont des renseignements personnels). Bell, Rogers et Fido seuls ne servent pas d&#8217;ancres (mots courants et noms de famille).' }
    IndianStatus = @{ Name = 'Certificat de statut d&#8217;Indien (carte de statut) &#8211; SIGNALEMENT PRIORITAIRE'; Category = 'Dossier de statut autochtone (Services aux Autochtones Canada)'
        Carries = 'Nom, photo, num&#233;ro d&#8217;inscription de 9 ou 10 chiffres (bande de 3 chiffres, num&#233;ro de famille, position de 2 chiffres), date de renouvellement; confirme l&#8217;inscription en vertu de la Loi sur les Indiens'
        FalsePositives = 'Les proc&#233;dures RH, de paie et d&#8217;exemption de taxes qui mentionnent la carte correspondent aussi&#160;: examinez chaque correspondance. Les copies de cartes sont g&#233;n&#233;ralement des num&#233;risations ou des photos, que seule la ROC rend consultables (voir Couverture).' }
}

# Chart groups for the executive charts. Fixed order = fixed colour, so a colour always means the same
# group (validated categorical palette, light surface, adjacent pairs; slots below 3:1 contrast are
# relieved by the legend tables that print every value).
$script:ChartGroups = [ordered]@{
    GovId     = @{ En = 'Government identifiers'; Fr = 'Identifiants gouvernementaux'; Color = '#2a78d6' }
    Health    = @{ En = 'Health insurance numbers'; Fr = 'Num&#233;ros d&#8217;assurance maladie'; Color = '#eb6834' }
    Financial = @{ En = 'Bank account and routing numbers'; Fr = 'Num&#233;ros de compte et de transit bancaires'; Color = '#1baf7a' }
    Card      = @{ En = 'Payment card data'; Fr = 'Donn&#233;es de cartes de paiement'; Color = '#eda100' }
    Bundle    = @{ En = 'Identity bundles'; Fr = 'Ensembles d&#8217;identit&#233;'; Color = '#e87ba4' }
    Business  = @{ En = 'Business and tax numbers'; Fr = 'Num&#233;ros d&#8217;entreprise et de taxes'; Color = '#008300' }
    Other     = @{ En = 'Other identifiers'; Fr = 'Autres identifiants'; Color = '#6250d6' }
}
$script:ChartSeries = @('#2a78d6', '#eb6834', '#1baf7a', '#eda100', '#e87ba4')   # slices inside a group card
$script:ChartOther = '#8a919c'                                                     # folded tail ("Other")
$script:WorkloadColors = [ordered]@{ SharePoint = '#2a78d6'; OneDrive = '#eb6834'; Exchange = '#1baf7a' }

function Get-ScopeChartGroup {
    param($Sit)
    $key = [string](Get-ScopeProp $Sit 'Key')
    $n = [string]$Sit.Name
    $cat = [string]$Sit.Category
    if ($key -eq 'IdentityBundle') { return 'Bundle' }
    if ($key -in @('PanCombo', 'Track2') -or $n -match '(?i)credit card') { return 'Card' }
    if ($key -in @('Ramq', 'Ohip', 'BcPhn') -or $n -match '(?i)health|PHIN') { return 'Health' }
    if ($cat -match '(?i)^Government') { return 'GovId' }
    if ($cat -match '(?i)^Financial' -or $n -match '(?i)bank|IBAN') { return 'Financial' }
    if ($cat -match '(?i)^Business') { return 'Business' }
    return 'Other'
}

function Get-ScopeSitInfo {
    # Description record for a SIT (custom by Key, built-in by name pattern), or $null.
    param($Sit)
    if (-not $Sit) { return $null }
    $key = [string](Get-ScopeProp $Sit 'Key')
    if ($key -and $script:CustomSitInfo.ContainsKey($key)) { return $script:CustomSitInfo[$key] }
    $n = [string]$Sit.Name
    foreach ($i in $script:SitInfo) { if ($n -match ('(?i)' + $i.Pattern)) { return $i } }
    return $null
}

function Get-ScopeSitLabel {
    # Display name of a SIT in the report language (HTML). French adds the Purview name, which is
    # what an analyst searches for in the portal.
    param($Sit, [string]$Name, [switch]$WithOriginal)
    if (-not $Name -and $Sit) { $Name = [string]$Sit.Name }
    $en = ConvertTo-ScopeHtml $Name -NoMask
    if ($script:ReportLang -ne 'fr') { return $en }
    if (-not $Sit) { $Sit = [ordered]@{ Name = $Name } }
    $info = Get-ScopeSitInfo $Sit
    if (-not $info -or -not $info.NameFr) { return $en }
    if ($WithOriginal) { return ('{0}<br><span class="cat">{1}</span>' -f $info.NameFr, $en) }
    return $info.NameFr
}

function Get-ScopeCategoryLabel {
    param([string]$Category)
    $en = ConvertTo-ScopeHtml $Category -NoMask
    if ($script:ReportLang -eq 'fr' -and $script:CategoryFr.ContainsKey($Category)) { return $script:CategoryFr[$Category] }
    return $en
}

function Get-ScopeDocTypeField {
    # Document-type field in the report language (HTML). English comes from state.json (plain text).
    param($Def, [string]$Field)
    $key = [string](Get-ScopeProp $Def 'Key')
    if ($script:ReportLang -eq 'fr' -and $key -and $script:DocTypesFr.ContainsKey($key) -and $script:DocTypesFr[$key].ContainsKey($Field)) { return $script:DocTypesFr[$key][$Field] }
    return (ConvertTo-ScopeHtml ([string](Get-ScopeProp $Def $Field)) -NoMask)
}

function Format-ScopePercent {
    param([double]$Part, [double]$Whole)
    if ($Whole -le 0) { return '-' }
    $p = 100 * $Part / $Whole
    $sep = ''; if ($script:ReportLang -eq 'fr') { $sep = '&#160;' }
    if ($p -gt 0 -and $p -lt 1) { return ('&lt;1{0}%' -f $sep) }
    return ('{0}{1}%' -f [Math]::Round($p).ToString([Globalization.CultureInfo]::InvariantCulture), $sep)
}

function New-ScopeDonutSvg {
    # Static donut: one stroked circle per slice, 2px surface gap between slices, total in the centre.
    # Each slice carries a <title> (hover tooltip); the legend table beside it carries every value.
    param([object[]]$Slices, [string]$CenterValue, [string]$CenterLabel, [string]$Title, [int]$Size = 168)
    $inv = [Globalization.CultureInfo]::InvariantCulture
    $f = { param([double]$v) $v.ToString('0.###', $inv) }
    $w = [Math]::Round($Size * 0.16)
    $r = ($Size - $w) / 2.0 - 1
    $c = $Size / 2.0
    $circ = 2 * [Math]::PI * $r
    $total = [double]0; foreach ($s in $Slices) { $total += [double]$s.Value }
    $sb = New-Object System.Text.StringBuilder
    [void]$sb.Append(('<svg class="donut" viewBox="0 0 {0} {0}" width="{0}" height="{0}" role="img" aria-label="{1}"><title>{1}</title>' -f $Size, $Title))
    [void]$sb.Append(('<circle cx="{0}" cy="{0}" r="{1}" fill="none" stroke="#eef1f4" stroke-width="{2}"/>' -f (& $f $c), (& $f $r), $w))
    $live = @($Slices | Where-Object { [double]$_.Value -gt 0 })
    $cum = [double]0
    foreach ($s in $live) {
        $len = $circ * [double]$s.Value / $total
        $gap = 0; if ($live.Count -gt 1) { $gap = 2 }
        $dash = [Math]::Max($len - $gap, 0.75)
        [void]$sb.Append(('<circle cx="{0}" cy="{0}" r="{1}" fill="none" stroke="{2}" stroke-width="{3}" stroke-dasharray="{4} {5}" stroke-dashoffset="{6}" transform="rotate(-90 {0} {0})"><title>{7}: {8} ({9})</title></circle>' -f
                (& $f $c), (& $f $r), $s.Color, $w, (& $f $dash), (& $f $circ), (& $f (-$cum)), $s.Label, (Format-ScopeNumber $s.Value), (Format-ScopePercent $s.Value $total)))
        $cum += $len
    }
    [void]$sb.Append(('<text x="{0}" y="{1}" text-anchor="middle" class="dv">{2}</text>' -f (& $f $c), (& $f ($c + 2)), $CenterValue))
    [void]$sb.Append(('<text x="{0}" y="{1}" text-anchor="middle" class="dl">{2}</text>' -f (& $f $c), (& $f ($c + 17)), $CenterLabel))
    [void]$sb.Append('</svg>')
    return $sb.ToString()
}

function New-ScopeChartLegend {
    # Legend as a table: swatch, label (with optional detail line), value, share. Text stays in ink colours.
    param([object[]]$Slices)
    $total = [double]0; foreach ($s in $Slices) { $total += [double]$s.Value }
    $sb = New-Object System.Text.StringBuilder
    [void]$sb.Append('<table class="legend"><tbody>')
    foreach ($s in $Slices) {
        $detail = ''; if ($s.Detail) { $detail = ('<div class="split">{0}</div>' -f $s.Detail) }
        [void]$sb.Append(('<tr><td class="swc"><span class="sw" style="background:{0}"></span></td><td>{1}{2}</td><td class="num">{3}</td><td class="num pct">{4}</td></tr>' -f $s.Color, $s.Label, $detail, (Format-ScopeNumber $s.Value), (Format-ScopePercent $s.Value $total)))
    }
    [void]$sb.Append('</tbody></table>')
    return $sb.ToString()
}

function Get-ScopeChartRows {
    # One row per counted SIT for the executive charts. Content Explorer when it holds data (item level,
    # every confidence level), otherwise compliance search items (Medium/High). Tier 4 and
    # corroboration-only types are never charted on their own.
    param([object[]]$Usable, $CeMatrix, $SearchMatrix, [bool]$UseCe)
    $rows = [System.Collections.Generic.List[object]]::new()
    foreach ($s in $Usable) {
        if ([int]$s.Tier -ge 4 -or (Get-ScopeProp $s 'CeOnly' $false)) { continue }
        if ($UseCe) { $m = $CeMatrix[$s.Name] } else { $m = $SearchMatrix[$s.Name] }
        if (-not $m) { continue }
        $sp = [int64]$m.SharePoint; $od = [int64]$m.OneDrive; $ex = [int64]$m.Exchange
        $v = $sp + $od + $ex
        if (-not $UseCe -and $v -eq 0) { $v = [int64]$m.Total }
        if ($v -le 0) { continue }
        $rows.Add([pscustomobject]@{ Sit = $s; Name = [string]$s.Name; Group = (Get-ScopeChartGroup $s); Value = $v; SharePoint = $sp; OneDrive = $od; Exchange = $ex })
    }
    return , $rows
}

function New-ScopeChartSection {
    # Executive charts in the current report language: by category, by workload, then one card per category.
    param([object[]]$Rows, [bool]$UseCe)
    $sb = New-Object System.Text.StringBuilder
    $unit = Lx 'detections' 'd&#233;tections'
    if (-not $UseCe) { $unit = Lx 'item hits' '&#233;l&#233;ments' }
    $total = [int64]0; foreach ($r in $Rows) { $total += $r.Value }
    if ($Rows.Count -eq 0 -or $total -le 0) {
        [void]$sb.Append(('<p class="note">{0}</p>' -f (Lx 'No sensitive information type detections to chart yet.' 'Aucune d&#233;tection de type d&#8217;information sensible &#224; illustrer pour l&#8217;instant.')))
        return $sb.ToString()
    }
    $wlLabel = @{ SharePoint = 'SharePoint'; OneDrive = 'OneDrive'; Exchange = 'Exchange' }
    $split = { param($r) ('SharePoint {0}, OneDrive {1}, Exchange {2}' -f (Format-ScopeNumber $r.SharePoint), (Format-ScopeNumber $r.OneDrive), (Format-ScopeNumber $r.Exchange)) }

    # By category
    $groupSlices = [System.Collections.Generic.List[object]]::new()
    foreach ($gk in $script:ChartGroups.Keys) {
        $g = @($Rows | Where-Object { $_.Group -eq $gk })
        if ($g.Count -eq 0) { continue }
        $gv = [int64]0; $gsp = [int64]0; $god = [int64]0; $gex = [int64]0
        foreach ($r in $g) { $gv += $r.Value; $gsp += $r.SharePoint; $god += $r.OneDrive; $gex += $r.Exchange }
        $groupSlices.Add([pscustomobject]@{ Key = $gk; Label = (Lx $script:ChartGroups[$gk].En $script:ChartGroups[$gk].Fr); Value = $gv; Color = $script:ChartGroups[$gk].Color
                Detail = (& $split ([pscustomobject]@{ SharePoint = $gsp; OneDrive = $god; Exchange = $gex })); Rows = $g })
    }
    # By workload
    $wlSlices = [System.Collections.Generic.List[object]]::new()
    foreach ($wk in $script:WorkloadColors.Keys) {
        $wv = [int64]0; foreach ($r in $Rows) { $wv += [int64]$r.$wk }
        $wlSlices.Add([pscustomobject]@{ Label = $wlLabel[$wk]; Value = $wv; Color = $script:WorkloadColors[$wk]; Detail = '' })
    }
    $wlTotal = [int64]0; foreach ($w in $wlSlices) { $wlTotal += $w.Value }

    $source = Lx 'Content Explorer detections: one detection = one sensitive info type found in one file or message, at any confidence level.' 'D&#233;tections de l&#8217;Explorateur de contenu&#160;: une d&#233;tection = un type d&#8217;information sensible trouv&#233; dans un fichier ou un message, &#224; tout niveau de confiance.'
    if (-not $UseCe) { $source = Lx 'Compliance search item hits at Medium or High confidence (Content Explorer was not run or holds no data).' '&#201;l&#233;ments correspondants des recherches de conformit&#233;, confiance moyenne ou &#233;lev&#233;e (l&#8217;Explorateur de contenu n&#8217;a pas &#233;t&#233; ex&#233;cut&#233; ou ne contient aucune donn&#233;e).' }
    [void]$sb.Append(('<p class="note">{0} {1}</p>' -f $source, (Lx 'One file can hold several types, so shares describe detections, not files or people. Addresses and names (corroboration only) are excluded.' 'Un fichier peut contenir plusieurs types&#160;: les proportions d&#233;crivent des d&#233;tections, non des fichiers ou des personnes. Les adresses et les noms (corroboration seulement) sont exclus.')))
    [void]$sb.Append('<div class="charts">')
    $t1 = Lx 'By category' 'Par cat&#233;gorie'
    [void]$sb.Append(('<div class="chart-card"><h4>{0}</h4><div class="chart-row">{1}{2}</div></div>' -f $t1, (New-ScopeDonutSvg -Slices $groupSlices -CenterValue (Format-ScopeNumber $total) -CenterLabel $unit -Title $t1), (New-ScopeChartLegend -Slices $groupSlices)))
    $t2 = Lx 'By workload' 'Par charge de travail'
    $wlNote = ''; if ($wlTotal -lt $total) { $wlNote = ('<p class="note">{0}</p>' -f (Lx 'Some search totals have no per-workload breakdown.' 'Certains totaux de recherche n&#8217;ont pas de ventilation par charge de travail.')) }
    [void]$sb.Append(('<div class="chart-card"><h4>{0}</h4><div class="chart-row">{1}{2}</div>{3}</div>' -f $t2, (New-ScopeDonutSvg -Slices $wlSlices -CenterValue (Format-ScopeNumber $wlTotal) -CenterLabel $unit -Title $t2), (New-ScopeChartLegend -Slices $wlSlices), $wlNote))
    [void]$sb.Append('</div>')

    # One card per category: the sensitive info types inside it (largest five, the rest folded into Other).
    [void]$sb.Append(('<h4 class="cards-title">{0}</h4><div class="cat-grid">' -f (Lx 'Detail per category' 'D&#233;tail par cat&#233;gorie')))
    foreach ($gs in $groupSlices) {
        $sorted = @($gs.Rows | Sort-Object @{ Expression = { $_.Value }; Descending = $true }, @{ Expression = { $_.Name } })
        $keep = $sorted; $rest = @()
        if ($sorted.Count -gt 6) { $keep = @($sorted | Select-Object -First 5); $rest = @($sorted | Select-Object -Skip 5) }
        # Colour by stable name order (not by rank), so a type keeps its colour when counts change.
        $byName = @($keep | Sort-Object { $_.Name })
        $slices = [System.Collections.Generic.List[object]]::new()
        for ($i = 0; $i -lt $byName.Count; $i++) {
            $r = $byName[$i]
            $slices.Add([pscustomobject]@{ Label = (Get-ScopeSitLabel -Sit $r.Sit); Value = $r.Value; Color = $script:ChartSeries[$i % $script:ChartSeries.Count]; Detail = (& $split $r) })
        }
        if ($rest.Count -gt 0) {
            $ov = [int64]0; $osp = [int64]0; $ood = [int64]0; $oex = [int64]0
            foreach ($r in $rest) { $ov += $r.Value; $osp += $r.SharePoint; $ood += $r.OneDrive; $oex += $r.Exchange }
            $slices.Add([pscustomobject]@{ Label = ((Lx 'Other ({0} types)' 'Autres ({0} types)') -f $rest.Count); Value = $ov; Color = $script:ChartOther; Detail = (& $split ([pscustomobject]@{ SharePoint = $osp; OneDrive = $ood; Exchange = $oex })) })
        }
        $head = ('<span class="sw" style="background:{0}"></span>{1} <span class="note">{2} {3}, {4}</span>' -f $gs.Color, $gs.Label, (Format-ScopeNumber $gs.Value), $unit, (Format-ScopePercent $gs.Value $total))
        [void]$sb.Append(('<div class="chart-card small"><h4>{0}</h4><div class="chart-row">{1}{2}</div></div>' -f $head, (New-ScopeDonutSvg -Slices $slices -CenterValue (Format-ScopeNumber $gs.Value) -CenterLabel $unit -Title ($gs.Label) -Size 132), (New-ScopeChartLegend -Slices $slices)))
    }
    [void]$sb.Append('</div>')
    return $sb.ToString()
}

$script:DisclaimerLongFr = 'Ce rapport r&#233;sume les r&#233;sultats de classification automatis&#233;e de Microsoft Purview. Les d&#233;comptes sont indicatifs et ne constituent pas un inventaire complet des donn&#233;es sensibles. Les d&#233;tecteurs int&#233;gr&#233;s peuvent produire des faux positifs et des faux n&#233;gatifs, et les analyses peuvent &#234;tre incompl&#232;tes, comme l&#8217;indique le tableau d&#8217;&#233;tat des analyses. Les r&#233;sultats indiquent o&#249; les donn&#233;es sensibles sont stock&#233;es, et non si elles ont &#233;t&#233; consult&#233;es, copi&#233;es ou exfiltr&#233;es. Ce rapport ne constitue pas une d&#233;termination juridique quant &#224; une atteinte, &#224; un risque de pr&#233;judice ou aux obligations de notification; ces questions exigent l&#8217;examen de conseillers juridiques et en protection des renseignements personnels. Les valeurs sensibles sont masqu&#233;es. Traitez ce document comme confidentiel.'
$script:DisclaimerShortFr = 'CONFIDENTIEL &#8211; Sommaire de classification automatis&#233;e Purview. D&#233;comptes indicatifs, pas un inventaire complet; faux positifs et n&#233;gatifs possibles. Indique o&#249; les donn&#233;es sont stock&#233;es, non si elles ont &#233;t&#233; consult&#233;es ou exfiltr&#233;es. Ne constitue pas une d&#233;termination juridique. Valeurs masqu&#233;es.'

function ConvertTo-ScopeCssString {
    # Quoted CSS string from text or HTML with entities: non-ASCII as \XXXXXX escapes (file stays ASCII).
    param([string]$Text)
    $t = ConvertFrom-ScopeEntity $Text
    $sb = New-Object System.Text.StringBuilder
    foreach ($ch in $t.ToCharArray()) {
        $c = [int]$ch
        if ($ch -eq [char]34 -or $ch -eq [char]92) { [void]$sb.Append([char]92); [void]$sb.Append($ch) }
        elseif ($c -lt 32 -or $c -gt 126) { [void]$sb.Append(('\{0:x6}' -f $c)) }
        else { [void]$sb.Append($ch) }
    }
    return ('"' + $sb.ToString() + '"')
}

function Get-ScopePageCss {
    # Print page box for one language: running title and classification at the top, the short
    # disclaimer and "page / pages" at the bottom (CSS margin boxes, Chromium 131 and later), none on
    # the full-bleed cover. Older browsers ignore the margin boxes and still print the pages.
    # -Text (Title, Mark, Footer as English/French pairs) replaces the report's running text (breach guide).
    param([string]$Lang, [string]$RunId, [hashtable]$Text)
    $prev = $script:ReportLang
    $script:ReportLang = $Lang
    try {
        if ($Text) {
            $title = ConvertTo-ScopeCssString (Lx $Text.Title[0] $Text.Title[1])
            $conf = ConvertTo-ScopeCssString (Lx $Text.Mark[0] $Text.Mark[1])
            $short = ConvertTo-ScopeCssString (Lx $Text.Footer[0] $Text.Footer[1])
        }
        else {
            $title = ConvertTo-ScopeCssString ((Lx 'Sensitive data location report, run {0}' 'Rapport sur l&#8217;emplacement des donn&#233;es sensibles, ex&#233;cution {0}') -f $RunId)
            $conf = ConvertTo-ScopeCssString (Lx 'Confidential' 'Confidentiel')
            $short = ConvertTo-ScopeCssString (Lx $script:DisclaimerShort $script:DisclaimerShortFr)
        }
    }
    finally { $script:ReportLang = $prev }
    $font = 'font-family: "Segoe UI", "Helvetica Neue", Arial, sans-serif;'
    $lines = @(
        '@page { size: Letter; margin: 17mm 14mm 19mm 14mm;'
        ('  @top-left { content: ' + $title + '; ' + $font + ' font-size: 7.4pt; color: #5f6c77; vertical-align: bottom; padding-bottom: 4mm; }')
        ('  @top-right { content: ' + $conf + '; ' + $font + ' font-size: 7.4pt; font-weight: 600; color: #a3202c; vertical-align: bottom; padding-bottom: 4mm; }')
        ('  @bottom-left { content: ' + $short + '; ' + $font + ' font-size: 6.3pt; line-height: 1.35; color: #5f6c77; vertical-align: top; padding-top: 4mm; width: 80%; }')
        ('  @bottom-right { content: counter(page) " / " counter(pages); ' + $font + ' font-size: 7.4pt; color: #34434f; vertical-align: top; padding-top: 4mm; }')
        '}'
        '@page :first { margin: 0; @top-left { content: none; } @top-right { content: none; } @bottom-left { content: none; } @bottom-right { content: none; } }'
    )
    return ($lines -join "`n")
}

function Get-ScopePdfDestPages {
    # Page number of every named destination in a Chromium PDF (the anchors the table of contents
    # links to): catalog /Dests dictionary -> page object -> position in the /Pages tree. Returns an
    # empty table when the PDF has another layout; the contents then list sections without numbers.
    param([string]$Path)
    $map = @{}
    try {
        $text = [System.Text.Encoding]::GetEncoding(28591).GetString([System.IO.File]::ReadAllBytes($Path))
        $objs = @{}
        foreach ($m in [regex]::Matches($text, '(?s)(?:^|[\r\n])(\d+) 0 obj\s(.*?)[\r\n]endobj')) { $objs[[int]$m.Groups[1].Value] = $m.Groups[2].Value }
        $catalog = @($objs.Values | Where-Object { $_ -match '/Type\s*/Catalog' })[0]
        if (-not $catalog) { return $map }
        $pagesRef = [regex]::Match($catalog, '/Pages\s+(\d+)\s+0\s+R')
        $destsRef = [regex]::Match($catalog, '/Dests\s+(\d+)\s+0\s+R')
        if (-not $pagesRef.Success -or -not $destsRef.Success) { return $map }
        $order = [System.Collections.Generic.List[int]]::new()
        $walk = {
            param([int]$N, [int]$Depth)
            if ($Depth -gt 32 -or -not $objs.ContainsKey($N)) { return }
            $b = $objs[$N]
            if ($b -match '/Type\s*/Pages\b') {
                $kids = [regex]::Match($b, '/Kids\s*\[([^\]]*)\]').Groups[1].Value
                foreach ($k in [regex]::Matches($kids, '(\d+)\s+0\s+R')) { & $walk ([int]$k.Groups[1].Value) ($Depth + 1) }
            }
            else { $order.Add($N) }
        }
        & $walk ([int]$pagesRef.Groups[1].Value) 0
        $pageNo = @{}
        for ($i = 0; $i -lt $order.Count; $i++) { $pageNo[$order[$i]] = $i + 1 }
        $dests = $objs[[int]$destsRef.Groups[1].Value]
        foreach ($d in [regex]::Matches([string]$dests, '/([^\s/\[\]<>()]+)\s*\[\s*(\d+)\s+0\s+R')) {
            $name = [regex]::Replace($d.Groups[1].Value, '#([0-9A-Fa-f]{2})', { param($h) [string][char][Convert]::ToInt32($h.Groups[1].Value, 16) })
            $obj = [int]$d.Groups[2].Value
            if ($pageNo.ContainsKey($obj)) { $map[$name] = $pageNo[$obj] }
        }
    }
    catch { Write-Verbose ('PDF destinations not read: ' + $_.Exception.Message) }
    return $map
}
#endregion


#region ---------------------------------------------------------------- Breach obligations guide (separate output)
# General information for executives on Canadian private-sector breach notification laws. Report writes it
# next to the findings report as breach-guide.html plus a PDF per language. It carries no finding from the
# run (no counts, locations or values), so it can circulate more widely than the report. The legal content
# below is dated: review it, and BreachGuideReviewed, at least every six months. Report warns when the
# review date is more than BreachGuideMaxAgeDays old at generation time. Sources are listed in section 12.
$script:BreachGuideReviewed = [datetime]::new(2026, 11, 29, 0, 0, 0, [DateTimeKind]::Utc)
$script:BreachGuideMaxAgeDays = 180

function Format-ScopeLongDate {
    # "November 29, 2026" / "29 novembre 2026" (fixed month names: no dependency on OS culture data).
    param([datetime]$Date)
    if ($script:ReportLang -eq 'fr') {
        $m = @('janvier', 'f&#233;vrier', 'mars', 'avril', 'mai', 'juin', 'juillet', 'ao&#251;t', 'septembre', 'octobre', 'novembre', 'd&#233;cembre')
        $d = [string]$Date.Day; if ($Date.Day -eq 1) { $d = '1er' }
        return ('{0} {1} {2}' -f $d, $m[$Date.Month - 1], $Date.Year)
    }
    $m = @('January', 'February', 'March', 'April', 'May', 'June', 'July', 'August', 'September', 'October', 'November', 'December')
    return ('{0} {1}, {2}' -f $m[$Date.Month - 1], $Date.Day, $Date.Year)
}

function Get-ScopeBreachGuideAge {
    # Days between the legal review date and the generation date, and whether that exceeds the limit.
    param([datetime]$GeneratedUtc)
    $days = [int][Math]::Floor(($GeneratedUtc.Date - $script:BreachGuideReviewed.Date).TotalDays)
    return @{ Days = $days; Stale = ($days -gt $script:BreachGuideMaxAgeDays) }
}

function Get-ScopeBreachGuidePageText {
    # Running header, marking and footer of the guide's printed pages (EN, FR pairs for Get-ScopePageCss).
    $prev = $script:ReportLang
    try {
        $script:ReportLang = 'en'; $en = Format-ScopeLongDate $script:BreachGuideReviewed
        $script:ReportLang = 'fr'; $fr = Format-ScopeLongDate $script:BreachGuideReviewed
    }
    finally { $script:ReportLang = $prev }
    return @{
        Title  = @('Data breach obligations in Canada: general information', 'Atteintes &#224; la vie priv&#233;e au Canada&#160;: information g&#233;n&#233;rale')
        Mark   = @('Not legal advice', 'Pas un avis juridique')
        Footer = @(('General information only, current as of {0}. Not legal advice and not a legal opinion. Consult a qualified, reputable lawyer before deciding whether to notify.' -f $en), ('Information g&#233;n&#233;rale seulement, &#224; jour au {0}. Ne constitue ni un avis ni une opinion juridique. Consultez une avocate ou un avocat qualifi&#233; et r&#233;put&#233; avant de d&#233;cider d&#8217;aviser ou non.' -f $fr))
    }
}

function Get-ScopeBreachGuideBody {
    # One language of the guide (the current $script:ReportLang): cover, contents and numbered sections.
    param([string]$RunId, [datetime]$GeneratedUtc, [string]$ToolVersion)
    $lang = $script:ReportLang
    $inv = [Globalization.CultureInfo]::InvariantCulture
    $asOf = Format-ScopeLongDate $script:BreachGuideReviewed
    $age = Get-ScopeBreachGuideAge -GeneratedUtc $GeneratedUtc
    $toc = [System.Collections.Generic.List[object]]::new()
    $secNo = @{ N = 0 }
    $sec = {
        param([string]$Key, [string]$Title)
        $secNo.N++
        $id = '{0}-{1}' -f $lang, $Key
        $toc.Add([ordered]@{ Id = $id; Num = [string]$secNo.N; Title = $Title })
        return ('<h2 class="sec" id="{0}"><span class="sn">{1}</span><span class="st">{2}</span></h2>' -f $id, $secNo.N, $Title)
    }
    $ref = { param([string]$Key, [string]$Title) return ('<a href="#{0}-{1}">{2}</a>' -f $lang, $Key, $Title) }
    $kv = { param([object[]]$Rows) return (New-ScopeHtmlTable -Headers @((Lx 'Topic' 'Sujet'), (Lx 'What applies' 'Ce qui s&#8217;applique')) -Rows $Rows -Class 'kv') }
    $staleHtml = ''
    if ($age.Stale) {
        $staleHtml = ('<div class="callout partial"><h3>{0}</h3><p>{1}</p></div>' -f (Lx 'This guide may be out of date' 'Ce guide est peut-&#234;tre d&#233;pass&#233;'),
            ((Lx 'Its legal content was last reviewed on {0}, {1} days before this copy was generated. Laws, regulations and regulator guidance may have changed since. Check the sources in section 12 and confirm everything with counsel.' 'Son contenu juridique a &#233;t&#233; r&#233;vis&#233; pour la derni&#232;re fois le {0}, soit {1} jours avant la production de cet exemplaire. Les lois, les r&#232;glements et les lignes directrices des autorit&#233;s de contr&#244;le ont pu changer depuis. V&#233;rifiez les sources de la section 12 et faites tout confirmer par vos conseillers juridiques.') -f $asOf, (Format-ScopeNumber $age.Days)))
    }

    # ---------- Cover
    $facts = @(
        , @((Lx 'Law current as of' 'Droit &#224; jour au'), ('<b>{0}</b>' -f $asOf))
        , @((Lx 'Covers' 'Porte sur'), (Lx 'Private-sector organizations: federal law and the provinces with their own private-sector privacy law' 'Les organisations du secteur priv&#233;&#160;: la loi f&#233;d&#233;rale et les provinces dot&#233;es de leur propre loi sur le secteur priv&#233;'))
        , @((Lx 'Companion to' 'Accompagne'), (Lx 'The findings report in the same folder (<a href="report.html">report.html</a>). This guide contains no finding from the run.' 'Le rapport de constats du m&#234;me dossier (<a href="report.html">report.html</a>). Ce guide ne contient aucun constat de l&#8217;ex&#233;cution.'))
        , @((Lx 'Generated' 'Produit'), ('{0} UTC' -f $GeneratedUtc.ToString('yyyy-MM-dd HH:mm', $inv)))
        , @((Lx 'Run' 'Ex&#233;cution'), (ConvertTo-ScopeHtml $RunId -NoMask))
        , @((Lx 'Tool' 'Outil'), ('Project S.C.O.P.E. {0}' -f (ConvertTo-ScopeHtml $ToolVersion -NoMask)))
    )
    $factsHtml = ($facts | ForEach-Object { '<dt>{0}</dt><dd>{1}</dd>' -f $_[0], $_[1] }) -join ''
    $coverLegal = (Lx 'This guide is general information about Canadian breach notification laws as they stood on {0}. <b>It is not legal advice and not a legal opinion.</b> Before deciding whether to notify anyone, consult a qualified, reputable lawyer. The full notice is in section 1.' 'Ce guide pr&#233;sente de l&#8217;information g&#233;n&#233;rale sur les lois canadiennes en mati&#232;re de d&#233;claration des atteintes, dans leur &#233;tat au {0}. <b>Il ne constitue ni un avis ni une opinion juridique.</b> Avant de d&#233;cider d&#8217;aviser qui que ce soit, consultez une avocate ou un avocat qualifi&#233; et r&#233;put&#233;. L&#8217;avis complet figure &#224; la section 1.') -f $asOf
    $staleCover = ''
    if ($age.Stale) { $staleCover = ('<p class="cover-stale">{0}</p>' -f ((Lx 'Reviewed {0} days before this copy was generated: may be out of date.' 'R&#233;vis&#233; {0} jours avant la production de cet exemplaire&#160;: peut &#234;tre d&#233;pass&#233;.') -f (Format-ScopeNumber $age.Days))) }
    $coverHtml = ('<section class="cover guide"><div class="cover-band"><span>{0}</span></div><div class="cover-body"><p class="cover-product">Project S.C.O.P.E.</p><h1 class="cover-title">{1}</h1><p class="cover-sub">{2}</p><dl class="cover-facts">{3}</dl><div class="cover-legal"><p class="cl-title">{4}</p><p>{5}</p>{6}</div></div></section>' -f
        (Lx 'NOT LEGAL ADVICE' 'PAS UN AVIS JURIDIQUE'), (Lx 'Data breach obligations in Canada' 'Atteintes &#224; la vie priv&#233;e&#160;: obligations au Canada'),
        (Lx 'An executive guide to federal and provincial notification requirements for private-sector organizations.' 'Guide &#224; l&#8217;intention de la direction sur les exigences f&#233;d&#233;rales et provinciales de d&#233;claration et d&#8217;avis applicables aux organisations du secteur priv&#233;.'),
        $factsHtml, (Lx 'General information, not legal advice' 'Information g&#233;n&#233;rale, pas un avis juridique'), $coverLegal, $staleCover)

    $b = New-Object System.Text.StringBuilder

    # ---------- 1. Read this first
    [void]$b.Append((& $sec 'notice' (Lx 'Read this first: not legal advice' '&#192; lire d&#8217;abord&#160;: ceci n&#8217;est pas un avis juridique')))
    [void]$b.Append('<div class="callout legal">')
    [void]$b.Append(('<p class="legal-lead">{0}</p>' -f (Lx 'This guide is general information. It is not legal advice and must not be relied on as legal advice.' 'Ce guide fournit de l&#8217;information g&#233;n&#233;rale. Il ne constitue pas un avis juridique et ne doit pas &#234;tre utilis&#233; comme tel.')))
    [void]$b.Append(('<p>{0}</p>' -f ((Lx 'It summarizes Canadian private-sector breach notification laws as they stood on {0}, to help executives understand the decisions ahead and the questions their legal counsel will ask. It does not apply the law to your organization or to this incident, it is not a legal opinion, and it does not create a lawyer&#8211;client relationship with anyone.' 'Il r&#233;sume les lois canadiennes applicables au secteur priv&#233; en mati&#232;re de d&#233;claration des atteintes, dans leur &#233;tat au {0}, afin d&#8217;aider la direction &#224; comprendre les d&#233;cisions &#224; venir et les questions que poseront ses conseillers juridiques. Il n&#8217;applique pas le droit &#224; votre organisation ni &#224; cet incident, il ne constitue pas une opinion juridique et il ne cr&#233;e aucune relation avocat-client avec quiconque.') -f $asOf)))
    [void]$b.Append(('<p>{0}</p>' -f (Lx 'Whether an incident must be reported, to whom and by when depends on facts this tool cannot establish: whether information was actually accessed or taken, who the affected people are and where they live, which laws govern your organization, and what your contracts and insurance policies require. Laws, regulations and regulator guidance change, sometimes quickly, and this guide may be incomplete or out of date.' 'L&#8217;obligation de d&#233;clarer un incident, les destinataires et les d&#233;lais d&#233;pendent de faits que cet outil ne peut pas &#233;tablir&#160;: si des renseignements ont r&#233;ellement &#233;t&#233; consult&#233;s ou subtilis&#233;s, qui sont les personnes touch&#233;es et o&#249; elles r&#233;sident, quelles lois r&#233;gissent votre organisation et ce qu&#8217;exigent vos contrats et vos polices d&#8217;assurance. Les lois, les r&#232;glements et les lignes directrices des autorit&#233;s de contr&#244;le &#233;voluent, parfois rapidement, et ce guide peut &#234;tre incomplet ou d&#233;pass&#233;.')))
    [void]$b.Append(('<p>{0}</p>' -f (Lx '<b>Do not decide to notify, or not to notify, on the basis of this guide.</b> For legal advice, consult a qualified, reputable lawyer authorized to practise in each province or territory concerned, ideally one experienced in privacy law and breach response. Engage counsel early: several obligations run from the moment the organization becomes aware of an incident, and some apply even when no notification is required, such as keeping a breach record.' '<b>Ne d&#233;cidez pas d&#8217;aviser, ou de ne pas aviser, sur la foi de ce guide.</b> Pour obtenir un avis juridique, consultez une avocate ou un avocat qualifi&#233; et r&#233;put&#233;, autoris&#233; &#224; exercer dans chaque province ou territoire concern&#233;, id&#233;alement d&#8217;exp&#233;rience en protection des renseignements personnels et en intervention en cas d&#8217;atteinte. Faites appel &#224; vos conseillers juridiques sans tarder&#160;: plusieurs obligations courent d&#232;s que l&#8217;organisation prend connaissance d&#8217;un incident, et certaines s&#8217;appliquent m&#234;me lorsqu&#8217;aucun avis n&#8217;est requis, comme la tenue d&#8217;un registre des atteintes.')))
    [void]$b.Append(('<p class="legal-small">{0}</p>' -f (Lx 'Project S.C.O.P.E. and its authors provide this guide as is, without warranty of any kind, and accept no liability for decisions made on the basis of it.' 'Project S.C.O.P.E. et ses auteurs fournissent ce guide tel quel, sans garantie d&#8217;aucune sorte, et d&#233;clinent toute responsabilit&#233; &#224; l&#8217;&#233;gard des d&#233;cisions prises sur la foi de celui-ci.')))
    [void]$b.Append('</div>')
    [void]$b.Append($staleHtml)
    [void]$b.Append(('<h3>{0}</h3><p>{1}</p>' -f (Lx 'How to use this guide' 'Comment utiliser ce guide'),
        ((Lx 'Use it to prepare the first conversation with counsel. {0} compares the regimes on one page; {1} explains which law can apply; sections 4 to 7 describe each regime; {2} lists obligations outside privacy law; {3} explains what the findings report can and cannot establish; {4} lists questions to put to counsel.' 'Utilisez-le pour pr&#233;parer la premi&#232;re rencontre avec vos conseillers juridiques. La section {0} compare les r&#233;gimes sur une page; la section {1} explique quelle loi peut s&#8217;appliquer; les sections 4 &#224; 7 d&#233;crivent chaque r&#233;gime; la section {2} &#233;num&#232;re les obligations hors du droit de la vie priv&#233;e; la section {3} explique ce que le rapport de constats peut et ne peut pas &#233;tablir; la section {4} propose des questions &#224; poser &#224; vos conseillers juridiques.') -f
            (& $ref 'glance' (Lx 'Section 2' '2')), (& $ref 'which' (Lx 'section 3' '3')), (& $ref 'other' (Lx 'section 8' '8')), (& $ref 'report' (Lx 'section 9' '9')), (& $ref 'questions' (Lx 'section 10' '10')))))

    # ---------- 2. At a glance
    [void]$b.Append((& $sec 'glance' (Lx 'At a glance' 'En un coup d&#8217;&#339;il')))
    [void]$b.Append(('<p class="note">{0}</p>' -f (Lx 'Private-sector organizations, simplified. Exceptions and details are in sections 3 to 7; amounts are maximums set by statute.' 'Organisations du secteur priv&#233;, en version simplifi&#233;e. Les exceptions et les d&#233;tails figurent aux sections 3 &#224; 7; les montants sont les maximums pr&#233;vus par la loi.')))
    $gRows = @(
        , @((Lx 'Law' 'Loi'), (Lx 'Personal Information Protection and Electronic Documents Act (PIPEDA)' 'Loi sur la protection des renseignements personnels et les documents &#233;lectroniques (LPRPDE)'), (Lx 'Act respecting the protection of personal information in the private sector (as amended by Law 25)' 'Loi sur la protection des renseignements personnels dans le secteur priv&#233; (modifi&#233;e par la Loi 25)'), (Lx 'Personal Information Protection Act (PIPA)' 'Personal Information Protection Act (PIPA)'), (Lx 'Personal Information Protection Act (PIPA)' 'Personal Information Protection Act (PIPA)'))
        , @((Lx 'Event' '&#201;v&#233;nement'), (Lx 'Breach of security safeguards' 'Atteinte aux mesures de s&#233;curit&#233;'), (Lx 'Confidentiality incident' 'Incident de confidentialit&#233;'), (Lx 'Loss of, or unauthorized access to or disclosure of, personal information' 'Perte de renseignements personnels, ou acc&#232;s ou communication non autoris&#233;s'), (Lx 'No breach notification provisions' 'Aucune disposition sur la d&#233;claration des atteintes'))
        , @((Lx 'Threshold' 'Seuil'), (Lx 'Real risk of significant harm' 'Risque r&#233;el de pr&#233;judice grave'), (Lx 'Risk of serious injury' 'Risque qu&#8217;un pr&#233;judice s&#233;rieux soit caus&#233;'), (Lx 'Real risk of significant harm (reasonable person test)' 'Risque r&#233;el de pr&#233;judice grave (crit&#232;re de la personne raisonnable)'), (Lx 'None (no mandatory notice)' 'Aucun (pas d&#8217;avis obligatoire)'))
        , @((Lx 'Regulator' 'Autorit&#233; de contr&#244;le'), (Lx 'Report to the Privacy Commissioner of Canada' 'D&#233;claration au commissaire &#224; la protection de la vie priv&#233;e du Canada'), (Lx 'Notify the Commission d&#8217;acc&#232;s &#224; l&#8217;information' 'Aviser la Commission d&#8217;acc&#232;s &#224; l&#8217;information'), (Lx 'Notify the Information and Privacy Commissioner of Alberta' 'Aviser le commissaire &#224; l&#8217;information et &#224; la protection de la vie priv&#233;e de l&#8217;Alberta'), (Lx 'Voluntary report; strongly recommended by the Commissioner' 'D&#233;claration volontaire, fortement recommand&#233;e par le commissaire'))
        , @((Lx 'Individuals' 'Personnes touch&#233;es'), (Lx 'Notify' 'Aviser'), (Lx 'Notify (may be delayed to avoid hampering a criminal investigation)' 'Aviser (peut &#234;tre report&#233; pour ne pas entraver une enqu&#234;te criminelle)'), (Lx 'Notify when the Commissioner requires it; notifying directly is allowed and encouraged' 'Aviser lorsque le commissaire l&#8217;exige; l&#8217;avis direct est permis et encourag&#233;'), (Lx 'Voluntary' 'Volontaire'))
        , @((Lx 'Timing' 'D&#233;lai'), (Lx 'As soon as feasible after determining the breach occurred' 'D&#232;s que possible apr&#232;s avoir conclu &#224; l&#8217;atteinte'), (Lx 'Promptly' 'Avec diligence'), (Lx 'Without unreasonable delay' 'Sans d&#233;lai d&#233;raisonnable'), '&#8212;')
        , @((Lx 'Others' 'Autres'), (Lx 'Notify organizations or government institutions that can reduce the harm' 'Aviser les organisations ou institutions gouvernementales qui peuvent r&#233;duire le pr&#233;judice'), (Lx 'May inform persons or bodies that can reduce the risk' 'Peut informer les personnes ou organismes susceptibles de diminuer le risque'), '&#8212;', '&#8212;')
        , @((Lx 'Records' 'Registre'), (Lx 'Every breach, kept at least 24 months' 'Toute atteinte, conserv&#233;e au moins 24 mois'), (Lx 'Every incident, in a register kept 5 years' 'Tout incident, dans un registre conserv&#233; 5 ans'), (Lx 'No breach register prescribed' 'Aucun registre des atteintes prescrit'), (Lx 'No breach register prescribed' 'Aucun registre des atteintes prescrit'))
        , @((Lx 'Maximum penalty' 'Sanction maximale'), (Lx 'Fine up to $100,000 for knowingly failing to report, notify or keep records' 'Amende jusqu&#8217;&#224; 100&#160;000&#160;$ pour omission d&#233;lib&#233;r&#233;e de d&#233;clarer, d&#8217;aviser ou de tenir le registre'), (Lx 'Administrative penalty up to $10 million or 2% of worldwide turnover; fine up to $25 million or 4%; punitive damages' 'Sanction administrative jusqu&#8217;&#224; 10&#160;M$ ou 2&#160;% du chiffre d&#8217;affaires mondial; amende jusqu&#8217;&#224; 25&#160;M$ ou 4&#160;%; dommages-int&#233;r&#234;ts punitifs'), (Lx 'Fine up to $100,000 for failing to notify the Commissioner' 'Amende jusqu&#8217;&#224; 100&#160;000&#160;$ pour omission d&#8217;aviser le commissaire'), '&#8212;')
    )
    [void]$b.Append((New-ScopeHtmlTable -Headers @('', (Lx 'Federal' 'F&#233;d&#233;ral'), (Lx 'Quebec' 'Qu&#233;bec'), 'Alberta', (Lx 'British Columbia' 'Colombie-Britannique')) -Rows $gRows -Class 'glance'))

    # ---------- 3. Which law applies
    [void]$b.Append((& $sec 'which' (Lx 'Which law applies' 'Quelle loi s&#8217;applique')))
    [void]$b.Append('<ul class="tight">')
    foreach ($li in @(
            (Lx '<b>Quebec.</b> Enterprises carrying on business in Quebec follow Quebec&#8217;s private-sector Act for the personal information they hold, including employee information.' '<b>Qu&#233;bec.</b> Les entreprises exploit&#233;es au Qu&#233;bec suivent la loi qu&#233;b&#233;coise sur le secteur priv&#233; pour les renseignements personnels qu&#8217;elles d&#233;tiennent, y compris ceux de leurs employ&#233;s.')
            (Lx '<b>Alberta and British Columbia.</b> Organizations follow their province&#8217;s PIPA for personal information within the province, including employee information. Only Alberta&#8217;s PIPA requires breach notification.' '<b>Alberta et Colombie-Britannique.</b> Les organisations suivent la PIPA de leur province pour les renseignements personnels trait&#233;s dans la province, y compris ceux des employ&#233;s. Seule la PIPA de l&#8217;Alberta impose la d&#233;claration des atteintes.')
            (Lx '<b>Other provinces and the territories</b> (for example Ontario, the Atlantic provinces, Manitoba, Saskatchewan and the territories): PIPEDA applies to personal information handled in the course of commercial activities.' '<b>Autres provinces et territoires</b> (par exemple l&#8217;Ontario, les provinces de l&#8217;Atlantique, le Manitoba, la Saskatchewan et les territoires)&#160;: la LPRPDE s&#8217;applique aux renseignements personnels trait&#233;s dans le cadre d&#8217;activit&#233;s commerciales.')
            (Lx '<b>Federally regulated businesses</b> (for example banks, telecommunications, airlines and interprovincial transportation) follow PIPEDA in every province, including for employee information.' '<b>Entreprises sous r&#233;glementation f&#233;d&#233;rale</b> (par exemple les banques, les t&#233;l&#233;communications, les transporteurs a&#233;riens et le transport interprovincial)&#160;: la LPRPDE s&#8217;applique dans toutes les provinces, y compris aux renseignements sur les employ&#233;s.')
            (Lx '<b>Information crossing provincial or national borders</b> in the course of commercial activity can bring PIPEDA into play alongside a provincial law.' '<b>Renseignements qui franchissent une fronti&#232;re provinciale ou nationale</b> dans le cadre d&#8217;activit&#233;s commerciales&#160;: la LPRPDE peut s&#8217;appliquer en plus d&#8217;une loi provinciale.')
            (Lx '<b>Several laws can apply to one incident</b>, for example when the people affected live in more than one province. Counsel maps which ones.' '<b>Plusieurs lois peuvent viser un m&#234;me incident</b>, par exemple lorsque les personnes touch&#233;es r&#233;sident dans plus d&#8217;une province. Vos conseillers juridiques d&#233;termineront lesquelles.')
            (Lx '<b>Health information custodians</b> (for example hospitals, clinics, pharmacies and practitioners) follow provincial health-information laws with their own breach rules. Ontario&#8217;s PHIPA, for instance, requires notice to affected individuals, a report to the Information and Privacy Commissioner of Ontario at the first reasonable opportunity for prescribed breaches, and annual breach statistics by March 1. In Quebec, health and social services bodies have a separate act with similar breach rules. Ask counsel whether any of these laws apply to you.' '<b>D&#233;positaires de renseignements sur la sant&#233;</b> (par exemple h&#244;pitaux, cliniques, pharmacies et praticiens)&#160;: des lois provinciales sur les renseignements de sant&#233; pr&#233;voient leurs propres r&#232;gles. La LPRPS de l&#8217;Ontario, par exemple, exige un avis aux personnes touch&#233;es, une d&#233;claration au commissaire &#224; l&#8217;information et &#224; la protection de la vie priv&#233;e de l&#8217;Ontario &#224; la premi&#232;re occasion raisonnable pour les atteintes prescrites, et des statistiques annuelles au plus tard le 1er mars. Au Qu&#233;bec, les organismes de sant&#233; et de services sociaux rel&#232;vent d&#8217;une loi distincte aux r&#232;gles semblables. Demandez &#224; vos conseillers juridiques si l&#8217;une de ces lois vous vise.')
            (Lx '<b>Public bodies</b> (governments, municipalities, school boards, universities and other public institutions) are governed by separate public-sector laws that this guide does not cover.' '<b>Organismes publics</b> (gouvernements, municipalit&#233;s, centres de services scolaires, universit&#233;s et autres institutions publiques)&#160;: des lois distinctes sur le secteur public s&#8217;appliquent; ce guide ne les couvre pas.')
        )) { [void]$b.Append(('<li>{0}</li>' -f $li)) }
    [void]$b.Append('</ul>')
    [void]$b.Append(('<div class="callout partial"><h3>{0}</h3><p>{1}</p></div>' -f (Lx 'Employee information: a gap to raise early' 'Renseignements sur les employ&#233;s&#160;: une lacune &#224; soulever t&#244;t'),
        (Lx 'PIPEDA covers employee information only for federally regulated employers (PIPEDA, s. 4(1)(b)). For other employers in provinces without their own private-sector law, such as Ontario, a breach of employee records, including the T4 slips, TD1 forms, Records of Employment and pay stubs the findings report looks for, may fall outside the statutory breach-reporting regimes described here. Other duties may still apply: employment contracts, collective agreements, common law and other statutes. Ask counsel.' 'La LPRPDE ne vise les renseignements sur les employ&#233;s que pour les employeurs sous r&#233;glementation f&#233;d&#233;rale (LPRPDE, al. 4(1)b)). Pour les autres employeurs des provinces sans loi propre au secteur priv&#233;, comme l&#8217;Ontario, une atteinte aux dossiers des employ&#233;s, y compris les feuillets T4, formulaires TD1, relev&#233;s d&#8217;emploi et talons de paie que recherche le rapport de constats, peut &#233;chapper aux r&#233;gimes l&#233;gaux de d&#233;claration d&#233;crits ici. D&#8217;autres obligations peuvent n&#233;anmoins s&#8217;appliquer&#160;: contrats de travail, conventions collectives, common law et autres lois. Consultez vos conseillers juridiques.')))

    # ---------- 4. PIPEDA
    [void]$b.Append((& $sec 'pipeda' (Lx 'Federal: PIPEDA' 'F&#233;d&#233;ral&#160;: LPRPDE')))
    [void]$b.Append((& $kv @(
                , @((Lx 'What counts' 'Ce qui est vis&#233;'), (Lx 'A <i>breach of security safeguards</i>: the loss of, unauthorized access to or unauthorized disclosure of personal information resulting from a breach of an organization&#8217;s security safeguards, or from a failure to establish them.' 'Une <i>atteinte aux mesures de s&#233;curit&#233;</i>&#160;: la perte de renseignements personnels, ou leur communication ou l&#8217;acc&#232;s &#224; ceux-ci non autoris&#233;s, r&#233;sultant d&#8217;une atteinte aux mesures de s&#233;curit&#233; de l&#8217;organisation ou de l&#8217;absence de telles mesures.'))
                , @((Lx 'Threshold' 'Seuil'), (Lx 'When it is reasonable in the circumstances to believe the breach creates a <i>real risk of significant harm</i> to an individual.' 'Lorsqu&#8217;il est raisonnable de croire, dans les circonstances, que l&#8217;atteinte pr&#233;sente un <i>risque r&#233;el de pr&#233;judice grave</i> &#224; l&#8217;endroit d&#8217;une personne.'))
                , @((Lx 'Significant harm' 'Pr&#233;judice grave'), (Lx 'Includes bodily harm, humiliation, damage to reputation or relationships, loss of employment, business or professional opportunities, financial loss, identity theft, negative effects on the credit record, and damage to or loss of property.' 'Comprend la l&#233;sion corporelle, l&#8217;humiliation, le dommage &#224; la r&#233;putation ou aux relations, la perte financi&#232;re, le vol d&#8217;identit&#233;, l&#8217;effet n&#233;gatif sur le dossier de cr&#233;dit, le dommage aux biens ou leur perte, et la perte de possibilit&#233;s d&#8217;emploi ou d&#8217;occasions d&#8217;affaires ou d&#8217;activit&#233;s professionnelles.'))
                , @((Lx 'Factors' 'Facteurs'), (Lx 'The sensitivity of the information (financial and health information are generally sensitive) and the probability that it has been, is being or will be misused (for example evidence of malicious intent such as theft or hacking, or whether the information was recovered).' 'La sensibilit&#233; des renseignements (les renseignements financiers et de sant&#233; sont g&#233;n&#233;ralement sensibles) et la probabilit&#233; qu&#8217;ils aient &#233;t&#233;, soient ou soient mal utilis&#233;s (par exemple des signes d&#8217;intention malveillante comme un vol ou un piratage, ou la r&#233;cup&#233;ration des renseignements).'))
                , @((Lx 'Report to the OPC' 'D&#233;claration au CPVP'), (Lx 'To the Office of the Privacy Commissioner of Canada, as soon as feasible after the organization determines that the breach occurred. The report covers the circumstances and cause if known, the date or period, the information involved, the number of individuals affected, steps taken to reduce harm, notification plans and a contact person. It can be updated as facts emerge.' 'Au Commissariat &#224; la protection de la vie priv&#233;e du Canada, d&#232;s que possible apr&#232;s que l&#8217;organisation a conclu &#224; l&#8217;atteinte. La d&#233;claration d&#233;crit les circonstances et la cause si elle est connue, la date ou la p&#233;riode, les renseignements vis&#233;s, le nombre de personnes touch&#233;es, les mesures prises pour r&#233;duire le pr&#233;judice, les avis pr&#233;vus et une personne-ressource. Elle peut &#234;tre mise &#224; jour &#224; mesure que les faits se pr&#233;cisent.'))
                , @((Lx 'Notify individuals' 'Avis aux personnes'), (Lx 'As soon as feasible, unless another law prohibits it. Directly (in person, by phone, mail or email, or similar); indirectly, for example by a prominent website notice, only if direct notice would cause further harm or undue hardship, or contact information is lacking. The notice explains the circumstances, the date or period, the information involved, the steps taken, the steps individuals can take and whom to contact.' 'D&#232;s que possible, sauf si une autre loi l&#8217;interdit. Directement (en personne, par t&#233;l&#233;phone, courrier, courriel ou moyen semblable); indirectement, par exemple par un avis bien visible sur le site Web, seulement si l&#8217;avis direct causerait un pr&#233;judice suppl&#233;mentaire ou une contrainte excessive, ou si les coordonn&#233;es manquent. L&#8217;avis explique les circonstances, la date ou la p&#233;riode, les renseignements vis&#233;s, les mesures prises, les mesures que la personne peut prendre et qui joindre.'))
                , @((Lx 'Notify others' 'Avis &#224; des tiers'), (Lx 'Any organization or government institution that may be able to reduce or mitigate the harm, for example law enforcement or a payment processor.' 'Toute organisation ou institution gouvernementale susceptible de r&#233;duire ou d&#8217;att&#233;nuer le pr&#233;judice, par exemple les forces de l&#8217;ordre ou un service de traitement des paiements.'))
                , @((Lx 'Records' 'Registre'), (Lx 'A record of every breach, whether or not it meets the threshold, kept at least 24 months and provided to the OPC on request.' 'Un registre de toutes les atteintes, qu&#8217;elles atteignent le seuil ou non, conserv&#233; au moins 24 mois et fourni au CPVP sur demande.'))
                , @((Lx 'Service providers' 'Fournisseurs de services'), (Lx 'The organization in control of the information generally remains responsible for the report, the notices and the record, even when a service provider holds the information.' 'L&#8217;organisation qui a le contr&#244;le des renseignements demeure g&#233;n&#233;ralement responsable de la d&#233;claration, des avis et du registre, m&#234;me lorsqu&#8217;un fournisseur de services d&#233;tient les renseignements.'))
                , @((Lx 'Penalties' 'Sanctions'), (Lx 'Knowingly failing to report, notify or keep records is an offence: a fine of up to $100,000 on indictment or $10,000 on summary conviction. The OPC does not impose fines; it can refer matters to the Attorney General of Canada.' 'Omettre d&#233;lib&#233;r&#233;ment de d&#233;clarer, d&#8217;aviser ou de tenir le registre est une infraction&#160;: amende maximale de 100&#160;000&#160;$ par mise en accusation ou de 10&#160;000&#160;$ par proc&#233;dure sommaire. Le CPVP n&#8217;impose pas d&#8217;amendes; il peut renvoyer le dossier au procureur g&#233;n&#233;ral du Canada.'))
            )))
    [void]$b.Append(('<p class="note">{0}</p>' -f (Lx 'PIPEDA, ss. 4, 10.1 to 10.3 and 28; Breach of Security Safeguards Regulations (SOR/2018-64); OPC guidance on mandatory breach reporting.' 'LPRPDE, art. 4, 10.1 &#224; 10.3 et 28; R&#232;glement sur les atteintes aux mesures de s&#233;curit&#233; (DORS/2018-64); lignes directrices du CPVP sur la d&#233;claration obligatoire des atteintes.')))

    # ---------- 5. Quebec
    [void]$b.Append((& $sec 'quebec' (Lx 'Quebec' 'Qu&#233;bec')))
    [void]$b.Append((& $kv @(
                , @((Lx 'Law' 'Loi'), (Lx 'Act respecting the protection of personal information in the private sector (CQLR, c. P-39.1), as amended by Law 25, and the Regulation respecting confidentiality incidents.' 'Loi sur la protection des renseignements personnels dans le secteur priv&#233; (RLRQ, c. P-39.1), modifi&#233;e par la Loi 25, et R&#232;glement sur les incidents de confidentialit&#233;.'))
                , @((Lx 'What counts' 'Ce qui est vis&#233;'), (Lx 'A <i>confidentiality incident</i>: access to, use or communication of personal information not authorized by law, loss of personal information, or any other breach of its protection.' 'Un <i>incident de confidentialit&#233;</i>&#160;: l&#8217;acc&#232;s, l&#8217;utilisation ou la communication non autoris&#233;s par la loi d&#8217;un renseignement personnel, sa perte ou toute autre atteinte &#224; sa protection.'))
                , @((Lx 'Always required' 'Toujours requis'), (Lx 'Take reasonable measures to reduce the risk of injury and to prevent new incidents of the same nature, and enter the incident in the register.' 'Prendre les mesures raisonnables pour diminuer les risques qu&#8217;un pr&#233;judice soit caus&#233; et &#233;viter que de nouveaux incidents de m&#234;me nature se produisent, et inscrire l&#8217;incident au registre.'))
                , @((Lx 'Threshold' 'Seuil'), (Lx 'A <i>risk of serious injury</i>. The assessment weighs the sensitivity of the information, the anticipated consequences of its use and the likelihood that it will be used for injurious purposes. The person in charge of the protection of personal information must be consulted.' 'Un <i>risque qu&#8217;un pr&#233;judice s&#233;rieux soit caus&#233;</i>. L&#8217;&#233;valuation tient compte de la sensibilit&#233; du renseignement, des cons&#233;quences appr&#233;hend&#233;es de son utilisation et de la probabilit&#233; qu&#8217;il soit utilis&#233; &#224; des fins pr&#233;judiciables. La personne responsable de la protection des renseignements personnels doit &#234;tre consult&#233;e.'))
                , @((Lx 'Person in charge' 'Personne responsable'), (Lx 'By default the person with the highest authority in the enterprise (for example the chief executive), who may delegate the function in writing.' 'Par d&#233;faut, la personne ayant la plus haute autorit&#233; au sein de l&#8217;entreprise (par exemple la pr&#233;sidence-direction g&#233;n&#233;rale), qui peut d&#233;l&#233;guer cette fonction par &#233;crit.'))
                , @((Lx 'Notify' 'Aviser'), (Lx 'The Commission d&#8217;acc&#232;s &#224; l&#8217;information (CAI) and the persons concerned, promptly. Notice to persons may be delayed for as long as it could hamper an investigation into a crime or statutory offence. The enterprise may also inform any person or body that could reduce the risk, sharing only the information necessary.' 'La Commission d&#8217;acc&#232;s &#224; l&#8217;information (CAI) et les personnes concern&#233;es, avec diligence. L&#8217;avis aux personnes peut &#234;tre report&#233; tant qu&#8217;il serait susceptible d&#8217;entraver une enqu&#234;te relative &#224; un crime ou &#224; une infraction. L&#8217;entreprise peut aussi aviser toute personne ou tout organisme susceptible de diminuer le risque, en ne communiquant que les renseignements n&#233;cessaires.'))
                , @((Lx 'Notice to the CAI' 'Avis &#224; la CAI'), (Lx 'Name and Quebec enterprise number, a contact person, the information involved, the circumstances and cause, when the incident occurred and when it was discovered, the number of persons concerned and how many live in Quebec, why there is a risk of serious injury, how persons will be notified, the measures taken, and whether other regulators were informed.' 'Nom et num&#233;ro d&#8217;entreprise du Qu&#233;bec, personne-ressource, renseignements vis&#233;s, circonstances et cause, date de l&#8217;incident et de sa d&#233;couverte, nombre de personnes concern&#233;es et nombre de r&#233;sidents du Qu&#233;bec, raisons du risque de pr&#233;judice s&#233;rieux, fa&#231;on dont les personnes seront avis&#233;es, mesures prises et, s&#8217;il y a lieu, autres autorit&#233;s avis&#233;es.'))
                , @((Lx 'Notice to persons' 'Avis aux personnes'), (Lx 'The information involved, the circumstances, the date, the measures taken, the measures they can take and a contact. A public notice is allowed when direct notice could increase the injury or cause undue hardship, or contact details are missing.' 'Les renseignements vis&#233;s, les circonstances, la date, les mesures prises, les mesures que la personne peut prendre et une personne-ressource. Un avis public est permis lorsque l&#8217;avis direct pourrait accro&#238;tre le pr&#233;judice ou repr&#233;senter une difficult&#233; excessive, ou lorsque les coordonn&#233;es manquent.'))
                , @((Lx 'Register' 'Registre'), (Lx 'Every confidentiality incident, whatever the risk: the information involved, the circumstances, the dates of the incident and of its discovery, the number of persons concerned, the risk assessment, the dates of any notices, and the measures taken. Kept 5 years after the enterprise became aware of the incident; a copy goes to the CAI on request.' 'Tout incident de confidentialit&#233;, quel que soit le risque&#160;: renseignements vis&#233;s, circonstances, dates de l&#8217;incident et de sa d&#233;couverte, nombre de personnes concern&#233;es, &#233;valuation du risque, dates des avis transmis et mesures prises. Conserv&#233; 5 ans apr&#232;s la prise de connaissance de l&#8217;incident; une copie est transmise &#224; la CAI sur demande.'))
                , @((Lx 'Penalties' 'Sanctions'), (Lx 'Failing to report is both a ground for an administrative monetary penalty (up to $10 million or 2% of worldwide turnover, whichever is greater) and a penal offence (fine of $15,000 to $25 million or 4% of worldwide turnover, whichever is greater). Courts must award punitive damages of at least $1,000 for an intentional infringement, or one resulting from gross fault, that causes injury.' 'L&#8217;omission de d&#233;clarer peut entra&#238;ner une sanction administrative p&#233;cuniaire (jusqu&#8217;&#224; 10&#160;M$ ou 2&#160;% du chiffre d&#8217;affaires mondial, selon le montant le plus &#233;lev&#233;) et constitue une infraction p&#233;nale (amende de 15&#160;000&#160;$ &#224; 25&#160;M$ ou 4&#160;% du chiffre d&#8217;affaires mondial, selon le montant le plus &#233;lev&#233;). Le tribunal accorde des dommages-int&#233;r&#234;ts punitifs d&#8217;au moins 1&#160;000&#160;$ lorsque l&#8217;atteinte est intentionnelle ou r&#233;sulte d&#8217;une faute lourde et cause un pr&#233;judice.'))
            )))
    [void]$b.Append(('<p class="note">{0}</p>' -f (Lx 'CQLR, c. P-39.1, ss. 3.1, 3.5 to 3.8, 90.1, 90.12, 91 and 93.1; Regulation respecting confidentiality incidents (CQLR, c. A-2.1, r. 3.1).' 'RLRQ, c. P-39.1, art. 3.1, 3.5 &#224; 3.8, 90.1, 90.12, 91 et 93.1; R&#232;glement sur les incidents de confidentialit&#233; (RLRQ, c. A-2.1, r. 3.1).')))

    # ---------- 6. Alberta
    [void]$b.Append((& $sec 'alberta' 'Alberta'))
    [void]$b.Append((& $kv @(
                , @((Lx 'Law' 'Loi'), (Lx 'Personal Information Protection Act (PIPA), ss. 34.1 and 37.1, and the Personal Information Protection Act Regulation, ss. 19 and 19.1.' 'Personal Information Protection Act (PIPA), art. 34.1 et 37.1, et son r&#232;glement d&#8217;application, art. 19 et 19.1.'))
                , @((Lx 'What counts' 'Ce qui est vis&#233;'), (Lx 'An incident involving the loss of, or unauthorized access to or disclosure of, personal information under the organization&#8217;s control.' 'Un incident comportant la perte de renseignements personnels sous le contr&#244;le de l&#8217;organisation, ou l&#8217;acc&#232;s &#224; ceux-ci ou leur communication non autoris&#233;s.'))
                , @((Lx 'Threshold' 'Seuil'), (Lx 'Where a reasonable person would consider that there exists a <i>real risk of significant harm</i> to an individual. The Commissioner&#8217;s office expects a reasoned assessment, not a label such as low or high.' 'Lorsqu&#8217;une personne raisonnable estimerait qu&#8217;il existe un <i>risque r&#233;el de pr&#233;judice grave</i> pour une personne. Le Commissariat s&#8217;attend &#224; une &#233;valuation motiv&#233;e, et non &#224; une simple cote comme faible ou &#233;lev&#233;.'))
                , @((Lx 'Notify the Commissioner' 'Aviser le commissaire'), (Lx 'Without unreasonable delay, in writing: the circumstances, the date or period, the information involved, the risk assessment, the estimated number of individuals at real risk of significant harm, steps taken to reduce the risk, steps taken to notify individuals, and a contact person. The office recommends notifying even before the internal investigation is complete.' 'Sans d&#233;lai d&#233;raisonnable, par &#233;crit&#160;: circonstances, date ou p&#233;riode, renseignements vis&#233;s, &#233;valuation du risque, estimation du nombre de personnes expos&#233;es &#224; un risque r&#233;el de pr&#233;judice grave, mesures prises pour r&#233;duire le risque, mesures prises pour aviser les personnes et personne-ressource. Le Commissariat recommande d&#8217;aviser m&#234;me avant la fin de l&#8217;enqu&#234;te interne.'))
                , @((Lx 'Notify individuals' 'Avis aux personnes'), (Lx 'The Commissioner may require the organization to notify them, directly unless the Commissioner authorizes indirect notice. Organizations may notify on their own initiative, and the office encourages it as soon as a real risk of significant harm is identified.' 'Le commissaire peut exiger que l&#8217;organisation les avise, directement &#224; moins qu&#8217;il n&#8217;autorise un avis indirect. L&#8217;organisation peut aviser de sa propre initiative, ce que le Commissariat encourage d&#232;s qu&#8217;un risque r&#233;el de pr&#233;judice grave est relev&#233;.'))
                , @((Lx 'Records' 'Registre'), (Lx 'PIPA does not prescribe a breach register.' 'La PIPA ne prescrit pas de registre des atteintes.'))
                , @((Lx 'Penalties' 'Sanctions'), (Lx 'Failing to notify the Commissioner is an offence: a fine of up to $100,000 for an organization ($10,000 for an individual).' 'L&#8217;omission d&#8217;aviser le commissaire est une infraction&#160;: amende maximale de 100&#160;000&#160;$ pour une organisation (10&#160;000&#160;$ pour un particulier).'))
            )))
    [void]$b.Append(('<p class="note">{0}</p>' -f (Lx 'PIPA, ss. 34.1, 37.1 and 59; Office of the Information and Privacy Commissioner of Alberta, guidance on notifying the office of a privacy breach under PIPA (April 2024).' 'PIPA, art. 34.1, 37.1 et 59; Commissariat &#224; l&#8217;information et &#224; la protection de la vie priv&#233;e de l&#8217;Alberta, lignes directrices sur la d&#233;claration d&#8217;une atteinte en vertu de la PIPA (avril 2024).')))

    # ---------- 7. British Columbia
    [void]$b.Append((& $sec 'bc' (Lx 'British Columbia' 'Colombie-Britannique')))
    [void]$b.Append((& $kv @(
                , @((Lx 'Law' 'Loi'), (Lx 'Personal Information Protection Act (PIPA).' 'Personal Information Protection Act (PIPA).'))
                , @((Lx 'Mandatory notice' 'Avis obligatoire'), (Lx 'None for private-sector organizations: no mandatory report to the Commissioner and no mandatory notice to individuals.' 'Aucun pour les organisations du secteur priv&#233;&#160;: ni d&#233;claration obligatoire au commissaire, ni avis obligatoire aux personnes.'))
                , @((Lx 'Commissioner&#8217;s position' 'Position du commissaire'), (Lx 'The Office of the Information and Privacy Commissioner for British Columbia strongly recommends reporting breaches as a best practice, and continues to call on government to amend PIPA to require reporting and notice where there is a risk of significant harm.' 'Le Commissariat &#224; l&#8217;information et &#224; la protection de la vie priv&#233;e de la Colombie-Britannique recommande fortement de d&#233;clarer les atteintes, &#224; titre de pratique exemplaire, et continue de demander au gouvernement de modifier la PIPA pour exiger la d&#233;claration et l&#8217;avis lorsqu&#8217;il existe un risque de pr&#233;judice grave.'))
                , @((Lx 'Still relevant' '&#192; consid&#233;rer quand m&#234;me'), (Lx 'PIPEDA can still apply (federally regulated businesses, information crossing borders), and contracts, insurance policies and other laws may require notice.' 'La LPRPDE peut tout de m&#234;me s&#8217;appliquer (entreprises sous r&#233;glementation f&#233;d&#233;rale, renseignements qui franchissent les fronti&#232;res), et des contrats, des polices d&#8217;assurance et d&#8217;autres lois peuvent exiger un avis.'))
                , @((Lx 'Public bodies' 'Organismes publics'), (Lx 'Public bodies under the Freedom of Information and Protection of Privacy Act (FIPPA) have mandatory notification; not covered here.' 'Les organismes publics assujettis &#224; la Freedom of Information and Protection of Privacy Act (FIPPA) ont une obligation d&#8217;avis; non couverte ici.'))
            )))

    # ---------- 8. Other obligations
    [void]$b.Append((& $sec 'other' (Lx 'Other obligations to raise with counsel' 'Autres obligations &#224; soulever avec vos conseillers juridiques')))
    [void]$b.Append(('<p class="note">{0}</p><ul class="tight">' -f (Lx 'Privacy laws are not the only source of notice duties. These often run on shorter clocks.' 'Les lois sur la protection des renseignements personnels ne sont pas la seule source d&#8217;obligations d&#8217;avis. Celles-ci courent souvent sur des d&#233;lais plus courts.')))
    foreach ($li in @(
            (Lx '<b>Payment cards.</b> If card data may be involved, merchant agreements and card brand rules typically require prompt notice to the acquirer or payment processor, and may require a forensic investigation by a PCI Forensic Investigator.' '<b>Cartes de paiement.</b> Si des donn&#233;es de cartes peuvent &#234;tre en cause, les contrats de commer&#231;ant et les r&#232;gles des marques de cartes exigent habituellement un avis rapide &#224; l&#8217;acqu&#233;reur ou au service de traitement des paiements, et peuvent exiger une enqu&#234;te par un enqu&#234;teur judiciaire PCI (PFI).')
            (Lx '<b>Insurance.</b> Cyber insurance policies usually set notice conditions and may require approved breach coaches and forensic firms. Late notice can affect coverage.' '<b>Assurance.</b> Les polices d&#8217;assurance cyberrisques fixent habituellement des conditions d&#8217;avis et peuvent exiger des conseillers en intervention et des firmes d&#8217;enqu&#234;te approuv&#233;s. Un avis tardif peut compromettre la couverture.')
            (Lx '<b>Contracts.</b> Client, partner and service-provider contracts often set their own notice periods, sometimes of a few days or hours.' '<b>Contrats.</b> Les contrats avec les clients, partenaires et fournisseurs pr&#233;voient souvent leurs propres d&#233;lais d&#8217;avis, parfois de quelques jours ou de quelques heures.')
            (Lx '<b>Securities.</b> Reporting issuers assess whether the incident is a material change or otherwise requires disclosure under securities law.' '<b>Valeurs mobili&#232;res.</b> Les &#233;metteurs assujettis &#233;valuent si l&#8217;incident constitue un changement important ou doit autrement &#234;tre divulgu&#233; en vertu du droit des valeurs mobili&#232;res.')
            (Lx '<b>Police and cyber authorities.</b> Reporting to police, the Canadian Centre for Cyber Security or the Canadian Anti-Fraud Centre is generally voluntary for private organizations, but can help reduce harm and is relevant to the notices above.' '<b>Police et autorit&#233;s en cybers&#233;curit&#233;.</b> Le signalement &#224; la police, au Centre canadien pour la cybers&#233;curit&#233; ou au Centre antifraude du Canada est g&#233;n&#233;ralement volontaire pour les organisations priv&#233;es, mais peut aider &#224; r&#233;duire le pr&#233;judice et concerne les avis ci-dessus.')
            (Lx '<b>Regulated sectors.</b> Federally regulated financial institutions report technology and cyber incidents to OSFI within 24 hours, and Quebec financial institutions report information security incidents to the Autorit&#233; des march&#233;s financiers within 24 hours. The federal Critical Cyber Systems Protection Act (enacted in June 2026 and not in force when this guide was reviewed) will require designated operators in federally regulated critical sectors to report cyber incidents to the Communications Security Establishment within a prescribed period of no more than 72 hours.' '<b>Secteurs r&#233;glement&#233;s.</b> Les institutions financi&#232;res f&#233;d&#233;rales d&#233;clarent les incidents technologiques et de cybers&#233;curit&#233; au BSIF dans les 24 heures, et les institutions financi&#232;res qu&#233;b&#233;coises d&#233;clarent les incidents de s&#233;curit&#233; de l&#8217;information &#224; l&#8217;Autorit&#233; des march&#233;s financiers dans les 24 heures. La Loi sur la protection des cybersyst&#232;mes essentiels (&#233;dict&#233;e en juin 2026 et non en vigueur &#224; la date de r&#233;vision de ce guide) obligera les exploitants d&#233;sign&#233;s des secteurs critiques sous r&#233;glementation f&#233;d&#233;rale &#224; d&#233;clarer les incidents de cybers&#233;curit&#233; au Centre de la s&#233;curit&#233; des t&#233;l&#233;communications dans un d&#233;lai r&#233;glementaire d&#8217;au plus 72 heures.')
            (Lx '<b>Outside Canada.</b> If affected people live outside Canada, foreign laws may apply, for example the EU General Data Protection Regulation (notice to the supervisory authority within 72 hours where feasible) or United States state breach laws.' '<b>Hors du Canada.</b> Si des personnes touch&#233;es r&#233;sident &#224; l&#8217;&#233;tranger, des lois &#233;trang&#232;res peuvent s&#8217;appliquer, par exemple le R&#232;glement g&#233;n&#233;ral sur la protection des donn&#233;es de l&#8217;Union europ&#233;enne (avis &#224; l&#8217;autorit&#233; de contr&#244;le dans les 72 heures si possible) ou les lois des &#201;tats am&#233;ricains sur les atteintes.')
            (Lx '<b>Escalation flags.</b> Copies of Certificates of Indian Status, any data about minors, and health information call for escalation and specific advice rather than routine handling.' '<b>Points &#224; faire remonter.</b> Les copies de certificats de statut d&#8217;Indien, toute donn&#233;e concernant des mineurs et les renseignements de sant&#233; exigent une remont&#233;e et un avis pr&#233;cis plut&#244;t qu&#8217;un traitement routinier.')
        )) { [void]$b.Append(('<li>{0}</li>' -f $li)) }
    [void]$b.Append('</ul>')

    # ---------- 9. What the findings report can and cannot tell counsel
    [void]$b.Append((& $sec 'report' (Lx 'What the findings report can and cannot tell counsel' 'Ce que le rapport de constats peut et ne peut pas indiquer aux conseillers juridiques')))
    $can = @(
        (Lx '<b>Sensitivity:</b> which kinds of sensitive information are stored where (government identifiers, financial information, health insurance numbers, payment card data).' '<b>Sensibilit&#233;&#160;:</b> quels types de renseignements sensibles sont stock&#233;s et o&#249; (identifiants gouvernementaux, renseignements financiers, num&#233;ros d&#8217;assurance maladie, donn&#233;es de cartes de paiement).')
        (Lx '<b>Concentration:</b> files that combine identifiers, such as a social insurance number with a name or an address.' '<b>Concentration&#160;:</b> les fichiers qui r&#233;unissent plusieurs identifiants, comme un num&#233;ro d&#8217;assurance sociale avec un nom ou une adresse.')
        (Lx '<b>Context:</b> official forms found (T4, RL-1, TD1, Records of Employment), which suggest whose information it is: employees, contractors or clients.' '<b>Contexte&#160;:</b> les formulaires officiels trouv&#233;s (T4, relev&#233; 1, TD1, relev&#233;s d&#8217;emploi), qui indiquent &#224; qui appartiennent probablement les renseignements&#160;: employ&#233;s, sous-traitants ou clients.')
        (Lx '<b>Where to look first</b>, and what could not be scanned.' '<b>O&#249; regarder en premier</b>, et ce qui n&#8217;a pas pu &#234;tre analys&#233;.')
    )
    $cannot = @(
        (Lx 'Whether anything was accessed, copied or taken, which drives the probability of misuse. That needs audit-log and forensic analysis.' 'Si quoi que ce soit a &#233;t&#233; consult&#233;, copi&#233; ou subtilis&#233;, ce qui d&#233;termine la probabilit&#233; d&#8217;un mauvais usage. Il faut pour cela une analyse des journaux d&#8217;audit et une enqu&#234;te judiciaire.')
        (Lx 'Who the affected people are, how many there are and where they live: counts are detections, not individuals. Exact Data Match or document review is needed.' 'Qui sont les personnes touch&#233;es, combien elles sont et o&#249; elles r&#233;sident&#160;: les d&#233;comptes sont des d&#233;tections, non des personnes. Il faut recourir &#224; la correspondance exacte des donn&#233;es (EDM) ou &#224; un examen des documents.')
        (Lx 'Whether the information was encrypted, recovered or otherwise protected.' 'Si les renseignements &#233;taient chiffr&#233;s, ont &#233;t&#233; r&#233;cup&#233;r&#233;s ou &#233;taient autrement prot&#233;g&#233;s.')
        (Lx 'Any legal conclusion.' 'Toute conclusion juridique.')
    )
    [void]$b.Append(('<div class="intent"><div><h3>{0}</h3><ul>{1}</ul></div><div><h3>{2}</h3><ul>{3}</ul></div></div>' -f (Lx 'It helps counsel with' 'Il aide les conseillers juridiques quant &#224;'), (($can | ForEach-Object { '<li>{0}</li>' -f $_ }) -join ''), (Lx 'It cannot establish' 'Il ne peut pas &#233;tablir'), (($cannot | ForEach-Object { '<li>{0}</li>' -f $_ }) -join '')))
    [void]$b.Append(('<h3>{0}</h3>' -f (Lx 'Information types and the harms regulators describe' 'Types de renseignements et pr&#233;judices d&#233;crits par les autorit&#233;s')))
    $hRows = @(
        , @((Lx 'Social insurance, passport and driver&#8217;s licence numbers' 'Num&#233;ros d&#8217;assurance sociale, de passeport et de permis de conduire'), (Lx 'Identity theft, financial loss, negative effects on the credit record' 'Vol d&#8217;identit&#233;, perte financi&#232;re, effet n&#233;gatif sur le dossier de cr&#233;dit'))
        , @((Lx 'Bank account and routing details, void cheques' 'Coordonn&#233;es bancaires et num&#233;ros de transit, ch&#232;ques annul&#233;s'), (Lx 'Financial loss through fraudulent debits or withdrawals, identity theft' 'Perte financi&#232;re par pr&#233;l&#232;vements ou retraits frauduleux, vol d&#8217;identit&#233;'))
        , @((Lx 'Payment card data' 'Donn&#233;es de cartes de paiement'), (Lx 'Financial loss; card brand and acquirer obligations (section 8)' 'Perte financi&#232;re; obligations envers les marques de cartes et l&#8217;acqu&#233;reur (section 8)'))
        , @((Lx 'Health insurance numbers' 'Num&#233;ros d&#8217;assurance maladie'), (Lx 'Identity theft; health-related information is generally considered sensitive' 'Vol d&#8217;identit&#233;; les renseignements li&#233;s &#224; la sant&#233; sont g&#233;n&#233;ralement consid&#233;r&#233;s comme sensibles'))
        , @((Lx 'Tax slips, payroll and hiring forms' 'Feuillets fiscaux, formulaires de paie et d&#8217;embauche'), (Lx 'Identity theft and financial loss, more likely when several identifiers appear together' 'Vol d&#8217;identit&#233; et perte financi&#232;re, plus probables lorsque plusieurs identifiants figurent ensemble'))
        , @((Lx 'Certificate of Indian Status copies' 'Copies de certificats de statut d&#8217;Indien'), (Lx 'Identity theft; escalate for specific advice' 'Vol d&#8217;identit&#233;; &#224; faire remonter pour un avis pr&#233;cis'))
    )
    [void]$b.Append((New-ScopeHtmlTable -Headers @((Lx 'Information found' 'Renseignements trouv&#233;s'), (Lx 'Harms commonly associated (from the significant harms listed in PIPEDA)' 'Pr&#233;judices souvent associ&#233;s (selon les pr&#233;judices graves &#233;num&#233;r&#233;s dans la LPRPDE)')) -Rows $hRows -Class 'harm'))
    [void]$b.Append(('<p class="note">{0}</p>' -f (Lx 'General information about how harm is described. Whether a real risk of significant harm, or a risk of serious injury, exists in this incident is a legal assessment for counsel.' 'Information g&#233;n&#233;rale sur la fa&#231;on dont le pr&#233;judice est d&#233;crit. L&#8217;existence d&#8217;un risque r&#233;el de pr&#233;judice grave, ou d&#8217;un risque de pr&#233;judice s&#233;rieux, dans cet incident rel&#232;ve d&#8217;une &#233;valuation juridique par vos conseillers.')))

    # ---------- 10. Questions to ask counsel
    [void]$b.Append((& $sec 'questions' (Lx 'Questions to ask counsel' 'Questions &#224; poser &#224; vos conseillers juridiques')))
    [void]$b.Append('<ol class="questions">')
    foreach ($q in @(
            (Lx 'Which laws apply to us and to the people affected? Are we a federally regulated business, a health information custodian or a reporting issuer?' 'Quelles lois s&#8217;appliquent &#224; nous et aux personnes touch&#233;es? Sommes-nous une entreprise sous r&#233;glementation f&#233;d&#233;rale, un d&#233;positaire de renseignements sur la sant&#233; ou un &#233;metteur assujetti?')
            (Lx 'Based on what we know now, has the incident reached a notification threshold? Which facts are still missing, and how do we get them?' 'D&#8217;apr&#232;s ce que nous savons maintenant, l&#8217;incident atteint-il un seuil de d&#233;claration? Quels faits manquent encore, et comment les obtenir?')
            (Lx 'Who is our person in charge of the protection of personal information (Quebec), and have they been involved in the risk assessment?' 'Qui est notre responsable de la protection des renseignements personnels (Qu&#233;bec), et a-t-il particip&#233; &#224; l&#8217;&#233;valuation du risque?')
            (Lx 'Have we opened the breach record and the incident register? Who maintains them, and what must they contain?' 'Avons-nous ouvert le registre des atteintes et le registre des incidents? Qui les tient &#224; jour, et que doivent-ils contenir?')
            (Lx 'What do our contracts, cyber insurance policy and card agreements require us to do, and by when?' 'Qu&#8217;exigent nos contrats, notre police d&#8217;assurance cyberrisques et nos ententes de cartes de paiement, et dans quels d&#233;lais?')
            (Lx 'Should we inform other organizations that can reduce the harm, such as police, banks or the payment processor?' 'Devons-nous informer d&#8217;autres organisations susceptibles de r&#233;duire le pr&#233;judice, comme la police, des banques ou le service de traitement des paiements?')
            (Lx 'Should notice to individuals wait for a law-enforcement investigation, where the law allows it?' 'L&#8217;avis aux personnes doit-il attendre la fin d&#8217;une enqu&#234;te polici&#232;re, lorsque la loi le permet?')
            (Lx 'What will we tell the people affected, by which channel (direct or public notice), and what help will we offer?' 'Que dirons-nous aux personnes touch&#233;es, par quel moyen (avis direct ou public), et quelle aide leur offrirons-nous?')
            (Lx 'Are people outside Canada, minors or First Nations individuals affected, and what does that change?' 'Des personnes r&#233;sidant hors du Canada, des mineurs ou des membres des Premi&#232;res Nations sont-ils touch&#233;s, et qu&#8217;est-ce que cela change?')
            (Lx 'How do we protect legal privilege over the investigation and its reports?' 'Comment prot&#233;ger le secret professionnel &#224; l&#8217;&#233;gard de l&#8217;enqu&#234;te et de ses rapports?')
            (Lx 'Who decides, who signs the notices, and who speaks to regulators and the media?' 'Qui d&#233;cide, qui signe les avis, et qui s&#8217;adresse aux autorit&#233;s et aux m&#233;dias?')
        )) { [void]$b.Append(('<li>{0}</li>' -f $q)) }
    [void]$b.Append('</ol>')

    # ---------- 11. Changes to watch
    [void]$b.Append((& $sec 'watch' (Lx 'Changes to watch' 'Changements &#224; surveiller')))
    [void]$b.Append(('<p class="note">{0}</p><ul class="tight">' -f ((Lx 'Status on {0}. Check each item before relying on this guide.' '&#201;tat au {0}. V&#233;rifiez chaque &#233;l&#233;ment avant de vous fier &#224; ce guide.') -f $asOf)))
    foreach ($li in @(
            (Lx '<b>Bill C-36 (federal).</b> Introduced on June 15, 2026, to replace Part 1 of PIPEDA with the Protecting Privacy and Consumer Data Act; it had completed first reading only. As introduced, it keeps the real-risk-of-significant-harm test and breach records, requires service providers to tell the organization in control about a breach, and adds administrative monetary penalties of up to $10 million or 3% of gross global revenue and fines of up to $25 million or 5%. It would come into force by order, tied to a new commission created by Bill C-34. Until then, PIPEDA applies.' '<b>Projet de loi C-36 (f&#233;d&#233;ral).</b> D&#233;pos&#233; le 15 juin 2026 pour remplacer la partie 1 de la LPRPDE par une nouvelle loi sur la protection de la vie priv&#233;e et des donn&#233;es des consommateurs; seule la premi&#232;re lecture &#233;tait termin&#233;e. Dans sa version d&#233;pos&#233;e, il maintient le crit&#232;re du risque r&#233;el de pr&#233;judice grave et le registre des atteintes, oblige les fournisseurs de services &#224; informer l&#8217;organisation qui a le contr&#244;le d&#8217;une atteinte, et ajoute des sanctions administratives p&#233;cuniaires jusqu&#8217;&#224; 10&#160;M$ ou 3&#160;% des revenus bruts mondiaux et des amendes jusqu&#8217;&#224; 25&#160;M$ ou 5&#160;%. Son entr&#233;e en vigueur se ferait par d&#233;cret, li&#233;e &#224; une nouvelle commission cr&#233;&#233;e par le projet de loi C-34. D&#8217;ici l&#224;, la LPRPDE s&#8217;applique.')
            (Lx '<b>Critical Cyber Systems Protection Act (federal).</b> Enacted in June 2026 (S.C. 2026, c. 9, s. 11) and not in force; it applies only to designated operators in federally regulated critical sectors.' '<b>Loi sur la protection des cybersyst&#232;mes essentiels (f&#233;d&#233;ral).</b> &#201;dict&#233;e en juin 2026 (L.C. 2026, ch. 9, art. 11) et non en vigueur; elle ne vise que les exploitants d&#233;sign&#233;s des secteurs critiques sous r&#233;glementation f&#233;d&#233;rale.')
            (Lx '<b>Alberta.</b> The government consulted the public on updates to PIPA in February 2026. Check for amendments.' '<b>Alberta.</b> Le gouvernement a consult&#233; la population sur la mise &#224; jour de la PIPA en f&#233;vrier 2026. V&#233;rifiez si des modifications ont &#233;t&#233; adopt&#233;es.')
            (Lx '<b>British Columbia.</b> The Commissioner continues to call for mandatory breach notification in PIPA.' '<b>Colombie-Britannique.</b> Le commissaire continue de r&#233;clamer l&#8217;ajout de la d&#233;claration obligatoire des atteintes dans la PIPA.')
        )) { [void]$b.Append(('<li>{0}</li>' -f $li)) }
    [void]$b.Append('</ul>')

    # ---------- 12. Sources
    [void]$b.Append((& $sec 'sources' 'Sources'))
    [void]$b.Append(('<p class="note">{0}</p><ul class="sources">' -f ((Lx 'Official sources consulted for the review of {0}. English and French versions of statutes are equally authoritative.' 'Sources officielles consult&#233;es pour la r&#233;vision du {0}. Les versions fran&#231;aise et anglaise des lois ont la m&#234;me valeur.') -f $asOf)))
    $srcList = @(
        , @((Lx 'Personal Information Protection and Electronic Documents Act, ss. 4, 10.1 to 10.3 and 28' 'Loi sur la protection des renseignements personnels et les documents &#233;lectroniques, art. 4, 10.1 &#224; 10.3 et 28'), (Lx 'https://laws-lois.justice.gc.ca/eng/acts/P-8.6/' 'https://laws-lois.justice.gc.ca/fra/lois/P-8.6/'))
        , @((Lx 'Breach of Security Safeguards Regulations (SOR/2018-64)' 'R&#232;glement sur les atteintes aux mesures de s&#233;curit&#233; (DORS/2018-64)'), (Lx 'https://laws-lois.justice.gc.ca/eng/regulations/SOR-2018-64/' 'https://laws-lois.justice.gc.ca/fra/reglements/DORS-2018-64/'))
        , @((Lx 'OPC: What you need to know about mandatory reporting of breaches of security safeguards' 'CPVP&#160;: Ce que vous devez savoir sur la d&#233;claration obligatoire des atteintes aux mesures de s&#233;curit&#233;'), (Lx 'https://www.priv.gc.ca/en/privacy-topics/business-privacy/breaches-and-safeguards/privacy-breaches/respond-to-a-privacy-breach-at-your-business/gd_pb_201810/' 'https://www.priv.gc.ca/fr/sujets-lies-a-la-protection-de-la-vie-privee/protection-des-renseignements-personnels-pour-les-entreprises/atteintes-et-mesures-de-securite/atteintes-a-la-vie-privee-dans-votre-entreprise/gd_pb_201810/'))
        , @((Lx 'Act respecting the protection of personal information in the private sector (CQLR, c. P-39.1)' 'Loi sur la protection des renseignements personnels dans le secteur priv&#233; (RLRQ, c. P-39.1)'), (Lx 'https://www.legisquebec.gouv.qc.ca/en/document/cs/P-39.1' 'https://www.legisquebec.gouv.qc.ca/fr/document/lc/P-39.1'))
        , @((Lx 'Regulation respecting confidentiality incidents (CQLR, c. A-2.1, r. 3.1)' 'R&#232;glement sur les incidents de confidentialit&#233; (RLRQ, c. A-2.1, r. 3.1)'), (Lx 'https://www.legisquebec.gouv.qc.ca/en/document/cr/A-2.1,%20r.%203.1' 'https://www.legisquebec.gouv.qc.ca/fr/document/rc/A-2.1,%20r.%203.1'))
        , @((Lx 'Commission d&#8217;acc&#232;s &#224; l&#8217;information du Qu&#233;bec' 'Commission d&#8217;acc&#232;s &#224; l&#8217;information du Qu&#233;bec'), 'https://www.cai.gouv.qc.ca/')
        , @((Lx 'OIPC Alberta: Guidance for notifying the OIPC about a privacy breach under PIPA (April 2024)' 'Commissariat de l&#8217;Alberta&#160;: guide sur la d&#233;claration d&#8217;une atteinte en vertu de la PIPA (avril 2024, en anglais)'), 'https://oipc.ab.ca/wp-content/uploads/2024/04/Guidance-for-Notifying-the-OIPC-about-a-Privacy-Breach-Under-PIPA-April-2024.pdf')
        , @((Lx 'Government of Alberta: Personal Information Protection Act engagement' 'Gouvernement de l&#8217;Alberta&#160;: consultation sur la Personal Information Protection Act (en anglais)'), 'https://www.alberta.ca/personal-information-protection-act-engagement')
        , @((Lx 'OIPC British Columbia: Report a privacy breach' 'Commissariat de la Colombie-Britannique&#160;: d&#233;clarer une atteinte (en anglais)'), 'https://oipc.bc.ca/resources/report-a-privacy-breach')
        , @((Lx 'IPC Ontario: Managing privacy breaches (PHIPA)' 'CIPVP de l&#8217;Ontario&#160;: gestion des atteintes &#224; la vie priv&#233;e (LPRPS)'), 'https://www.ipc.on.ca/privacy-organizations/managing-breaches/')
        , @((Lx 'LEGISinfo: Bill C-36 (45th Parliament, 1st session)' 'LEGISinfo&#160;: projet de loi C-36 (45e l&#233;gislature, 1re session)'), (Lx 'https://www.parl.ca/legisinfo/en/bill/45-1/c-36' 'https://www.parl.ca/legisinfo/fr/projet-de-loi/45-1/c-36'))
        , @((Lx 'Critical Cyber Systems Protection Act (S.C. 2026, c. 9, s. 11)' 'Loi sur la protection des cybersyst&#232;mes essentiels (L.C. 2026, ch. 9, art. 11)'), (Lx 'https://laws-lois.justice.gc.ca/eng/acts/C-47.4/' 'https://laws-lois.justice.gc.ca/fra/lois/C-47.4/'))
    )
    foreach ($s in $srcList) { [void]$b.Append(('<li>{0}<br><a class="url" href="{1}">{1}</a></li>' -f $s[0], $s[1])) }
    [void]$b.Append('</ul>')
    [void]$b.Append(('<div class="callout legal closing"><p>{0}</p></div>' -f (Lx '<b>Reminder: this guide is general information, not legal advice.</b> Decisions about reporting and notification belong to the organization, on the advice of a qualified, reputable lawyer.' '<b>Rappel&#160;: ce guide fournit de l&#8217;information g&#233;n&#233;rale et ne constitue pas un avis juridique.</b> Les d&#233;cisions de d&#233;claration et d&#8217;avis appartiennent &#224; l&#8217;organisation, sur l&#8217;avis d&#8217;une avocate ou d&#8217;un avocat qualifi&#233; et r&#233;put&#233;.')))
    $pt = Get-ScopeBreachGuidePageText
    [void]$b.Append(('<footer class="screen">{0}</footer>' -f (Lx $pt.Footer[0] $pt.Footer[1])))

    $tocSb = New-Object System.Text.StringBuilder
    [void]$tocSb.Append(('<nav class="toc @@TOCMODE@@" aria-label="{0}"><h2 class="toc-title">{0}</h2><ol>' -f (Lx 'Contents' 'Table des mati&#232;res')))
    foreach ($e in $toc) { [void]$tocSb.Append(('<li><a href="#{0}"><span class="tn">{1}</span><span class="tt">{2}</span><span class="tp">@@PG:{0}@@</span></a></li>' -f $e.Id, $e.Num, $e.Title)) }
    [void]$tocSb.Append('</ol></nav>')
    return ($coverHtml + $tocSb.ToString() + $b.ToString())
}
#endregion

#region ---------------------------------------------------------------- Page shell and file output (report and guide)
function Get-ScopeHtmlTemplate {
    # Self-contained page shell shared by the findings report and the breach obligations guide: inline
    # CSS and script, no network. Both languages are in the page; the toggle switches html[data-lang].
    # Placeholders: {{TITLE}}, {{LANG}}, {{PAGECSS}} (print page box), {{BODY_EN}}, {{BODY_FR}}.
    return @'
<!DOCTYPE html>
<html lang="{{LANG}}" data-lang="{{LANG}}">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>{{TITLE}}</title>
<script>
(function () {
  var d = document.documentElement;
  d.className += ' js';
  function set(l) {
    if (l !== 'en' && l !== 'fr') { return; }
    d.setAttribute('data-lang', l); d.setAttribute('lang', l);
    var b = document.querySelectorAll('[data-set-lang]');
    for (var i = 0; i < b.length; i++) { b[i].setAttribute('aria-pressed', b[i].getAttribute('data-set-lang') === l ? 'true' : 'false'); }
  }
  var m = /[?&#]lang=(en|fr)\b/.exec(location.search + location.hash);
  if (m) { set(m[1]); }
  document.addEventListener('click', function (e) {
    var t = e.target;
    while (t && t.getAttribute && !t.getAttribute('data-set-lang')) { t = t.parentNode; }
    if (t && t.getAttribute) { set(t.getAttribute('data-set-lang')); }
  });
  document.addEventListener('DOMContentLoaded', function () { set(d.getAttribute('data-lang')); });
})();
</script>
<style>
/* Evidence-dossier system: petrol identity colour, severity scale, Bahnschrift (Windows DIN) for figures
   and headings, Segoe UI for text. System fonts only: the report makes no network request. */
:root {
  --ink: #16232d; --ink-2: #34434f; --muted: #5f6c77; --line: #dde3e8; --line-2: #c3ccd3; --tint: #f2f5f7;
  --petrol: #0d4f5c; --petrol-bg: #e4eff1;
  --crit: #a3202c; --crit-bg: #f8e3e5; --high: #a65a0b; --high-bg: #fbeedd; --mod: #2f5f86; --mod-bg: #e3edf5; --low: #59646e; --low-bg: #eceff1;
  --ok: #1f6b3d; --ok-bg: #e5f2ea; --warn: #8f5207; --warn-bg: #fdf1df;
  --display: Bahnschrift, "DIN Alternate", "Avenir Next Condensed", "Segoe UI", "Helvetica Neue", Arial, sans-serif;
  --text: "Segoe UI", "Segoe UI Variable Text", -apple-system, "Helvetica Neue", Arial, sans-serif;
}
* { box-sizing: border-box; }
html, body { background: #ffffff; }
body { margin: 0; font-family: var(--text); color: var(--ink); font-size: 10pt; line-height: 1.5; }
html[data-lang="en"] .l-fr, html[data-lang="fr"] .l-en { display: none !important; }
a { color: var(--petrol); text-decoration-thickness: 1px; text-underline-offset: 2px; }
a:focus-visible, button:focus-visible { outline: 2px solid var(--petrol); outline-offset: 2px; }
.page { max-width: 1040px; margin: 0 auto; padding: 32px 32px 56px; }
p, li { max-width: 80ch; }

/* Language toggle (screen only) */
.langbar { display: none; position: fixed; top: 12px; right: 14px; z-index: 10; background: #ffffff; border: 1px solid var(--line-2); border-radius: 5px; padding: 2px; gap: 2px; }
html.js .langbar { display: flex; }
.langbar button { font: inherit; font-size: 8.5pt; border: 0; background: transparent; color: var(--ink-2); padding: 4px 10px; border-radius: 3px; cursor: pointer; }
.langbar button[aria-pressed="true"] { background: var(--petrol); color: #ffffff; }

/* Cover */
.cover { display: grid; grid-template-columns: 64px 1fr; min-height: 680px; border: 1px solid var(--line); margin-bottom: 44px; background: #ffffff; }
.cover-band { background: var(--petrol); color: #ffffff; display: flex; align-items: flex-end; justify-content: center; padding: 32px 0; }
.cover-band span { writing-mode: vertical-rl; transform: rotate(180deg); font-family: var(--display); font-weight: 600; font-size: 11pt; letter-spacing: .32em; }
.cover-body { padding: 56px 56px 36px; display: flex; flex-direction: column; }
.cover-product { margin: 0; font-family: var(--display); font-weight: 600; font-size: 13pt; color: var(--petrol); }
.cover-title { margin: 22px 0 14px; font-family: var(--display); font-weight: 600; font-size: 40pt; line-height: 1.04; letter-spacing: -.01em; max-width: 15ch; color: var(--ink); }
.cover-sub { margin: 0; font-size: 12pt; color: var(--ink-2); max-width: 48ch; }
.cover-facts { display: grid; grid-template-columns: 10em 1fr; gap: 6px 18px; margin: 38px 0 0; font-size: 9.4pt; }
.cover-facts dt { color: var(--muted); }
.cover-facts dd { margin: 0; }
.state { display: inline-block; padding: 0 8px; border-radius: 3px; font-weight: 600; margin-right: 4px; }
.state.ok { background: var(--ok-bg); color: var(--ok); }
.state.partial { background: var(--warn-bg); color: var(--warn); }
.sev { margin-top: 34px; max-width: 560px; }
.sev-title { margin: 0 0 8px; font-family: var(--display); font-weight: 600; font-size: 10.5pt; }
.sev-title span { font-family: var(--text); font-weight: 400; font-size: 8.5pt; color: var(--muted); }
.sevbar { display: flex; gap: 2px; height: 14px; }
.sevbar span { min-width: 3px; }
.sevlegend { display: flex; flex-wrap: wrap; gap: 4px 20px; margin-top: 8px; font-size: 8.6pt; color: var(--ink-2); }
.sevlegend i { display: inline-block; width: 9px; height: 9px; margin-right: 6px; vertical-align: 0; }
.b1 { background: var(--crit); } .b2 { background: #c97a1f; } .b3 { background: var(--mod); }
.cover-notice { margin: auto 0 0; padding-top: 30px; font-size: 7.8pt; line-height: 1.45; color: var(--muted); }
.synthetic { background: repeating-linear-gradient(45deg, #fde8e8, #fde8e8 10px, #ffffff 10px, #ffffff 20px); color: #7f1d1d; font-weight: 600; padding: 7px 12px; border: 1px solid #b91c1c; margin: 0 0 28px; font-size: 9pt; }

/* Table of contents */
.toc { margin-bottom: 40px; }
.toc-title { margin: 0 0 16px; font-family: var(--display); font-weight: 600; font-size: 22pt; color: var(--ink); }
.toc ol { list-style: none; margin: 0; padding: 0; max-width: 640px; }
.toc li { max-width: none; }
.toc a { display: flex; align-items: baseline; gap: 12px; padding: 6px 0; border-bottom: 1px solid var(--line); color: var(--ink); text-decoration: none; }
.toc a:hover .tt { text-decoration: underline; }
.toc .tn { width: 2em; flex: none; font-family: var(--display); font-weight: 600; color: var(--petrol); font-variant-numeric: tabular-nums; }
.toc .tt { flex: 1; }
.toc .tp { flex: none; min-width: 2em; text-align: right; color: var(--ink-2); font-variant-numeric: tabular-nums; }
.toc li.app-head { margin-top: 18px; padding-bottom: 4px; font-family: var(--display); font-weight: 600; font-size: 10pt; color: var(--muted); border-bottom: 1px solid var(--line-2); }

/* Headings */
h2.sec { display: flex; align-items: baseline; gap: 14px; margin: 40px 0 12px; padding-top: 10px; border-top: 2px solid var(--ink); font-family: var(--display); font-weight: 600; font-size: 16pt; line-height: 1.2; color: var(--ink); }
h2.sec .sn { flex: none; min-width: 1.4em; color: var(--petrol); font-variant-numeric: tabular-nums; }
h2.appendix .sn { min-width: 0; }
h3 { margin: 20px 0 6px; font-family: var(--display); font-weight: 600; font-size: 11pt; color: var(--ink); }
h4 { font-family: var(--display); font-weight: 600; }

/* Executive summary */
p.lead { font-size: 11.5pt; line-height: 1.55; max-width: 72ch; margin: 0 0 16px; }
.intent { display: grid; grid-template-columns: 1fr 1fr; gap: 28px; margin: 4px 0 8px; }
.intent h3 { margin-top: 0; }
.intent ul { margin: 0; padding-left: 18px; }
.intent li { margin: 3px 0; }
.callout { margin: 16px 0; padding: 10px 16px 10px 14px; border-left: 3px solid var(--line-2); background: var(--tint); }
.callout h3 { margin: 0 0 4px; font-size: 10.5pt; }
.callout p, .callout ul { margin: 4px 0; }
.callout ul { padding-left: 18px; }
.callout.ok { border-left-color: var(--ok); background: var(--ok-bg); }
.callout.partial { border-left-color: var(--warn); background: var(--warn-bg); }
.callout.disclaimer { border-left-color: var(--petrol); background: var(--petrol-bg); font-size: 8.9pt; }
.figures { display: grid; grid-template-columns: repeat(4, minmax(0, 1fr)); margin: 18px 0; border-top: 1px solid var(--line-2); border-bottom: 1px solid var(--line-2); }
.figures div { padding: 10px 14px 12px; border-left: 1px solid var(--line); }
.figures div:first-child { border-left: 0; padding-left: 0; }
.figures b { display: block; font-family: var(--display); font-weight: 600; font-size: 22pt; line-height: 1.15; color: var(--ink); font-variant-numeric: tabular-nums; }
.figures span { font-size: 8.4pt; color: var(--muted); }
ul.findings { margin: 4px 0 8px; padding-left: 18px; }
ul.findings li { margin: 5px 0; }
ul.findings li.flag::marker { color: var(--crit); }
ul.tight { margin: 4px 0 8px 18px; padding: 0; }
ul.tight li { margin: 3px 0; }

/* Tables */
table.data { width: 100%; border-collapse: collapse; margin: 8px 0 14px; font-size: 8.7pt; }
table.data th { text-align: left; font-weight: 600; color: var(--ink-2); background: var(--tint); padding: 6px 7px; border-bottom: 1px solid var(--line-2); font-size: 8.1pt; vertical-align: bottom; }
table.data td { padding: 5px 7px; border-bottom: 1px solid var(--line); vertical-align: top; overflow-wrap: anywhere; }
table.data tbody tr:last-child td { border-bottom-color: var(--line-2); }
.num { text-align: right; font-variant-numeric: tabular-nums; white-space: nowrap; }
.nw { white-space: nowrap; }
th.num { white-space: normal; }
table.toploc, table.sim, table.docs, table.docdefs, table.sitdefs { table-layout: fixed; }
table.toploc th:nth-child(1) { width: 24%; } table.toploc th:nth-child(2) { width: 10%; } table.toploc th:nth-child(3) { width: 9%; }
table.toploc th:nth-child(4), table.toploc th:nth-child(5), table.toploc th:nth-child(6), table.toploc th:nth-child(7) { width: 7.5%; }
table.toploc th:nth-child(8) { width: 27%; }
table.sim th:nth-child(1) { width: 21%; } table.sim th:nth-child(2) { width: 10%; } table.sim th:nth-child(3) { width: 9%; }
table.sim th:nth-child(4) { width: 10%; } table.sim th:nth-child(5) { width: 11%; } table.sim th:nth-child(6) { width: 28%; } table.sim th:nth-child(7) { width: 11%; }
table.docs th:nth-child(1) { width: 30%; } table.docs th:nth-child(2) { width: 9%; } table.docs th:nth-child(3) { width: 17%; }
table.docs th:nth-child(4), table.docs th:nth-child(5), table.docs th:nth-child(6), table.docs th:nth-child(7) { width: 11%; }
table.docdefs td, table.sitdefs td { font-size: 7.7pt; line-height: 1.35; }
table.docdefs th:nth-child(1) { width: 22%; } table.docdefs th:nth-child(2) { width: 24%; } table.docdefs th:nth-child(3) { width: 32%; } table.docdefs th:nth-child(4) { width: 22%; }
table.sitdefs th:nth-child(1) { width: 20%; } table.sitdefs th:nth-child(2) { width: 18%; } table.sitdefs th:nth-child(3) { width: 24%; } table.sitdefs th:nth-child(4) { width: 19%; } table.sitdefs th:nth-child(5) { width: 19%; }
table.hashes td { font-size: 7pt; padding: 2px 5px; }
table.hashes code { font-size: 6.4pt; }
.sitlist { font-size: 7.7pt; line-height: 1.35; }
.cat { color: var(--muted); font-size: 7.6pt; }
.note { color: var(--muted); font-size: 8.5pt; }
code { font-family: Consolas, Menlo, monospace; font-size: 7.6pt; }
.tier { display: inline-block; padding: 0 7px; border-radius: 3px; font-size: 7.6pt; font-weight: 600; white-space: nowrap; }
.t1 { background: var(--crit-bg); color: var(--crit); } .t2 { background: var(--high-bg); color: var(--high); } .t3 { background: var(--mod-bg); color: var(--mod); } .t4 { background: var(--low-bg); color: var(--low); }
.pill { display: inline-block; padding: 0 6px; border: 1px solid #c9a24d; color: #765410; border-radius: 3px; font-size: 7.4pt; white-space: nowrap; }

/* Charts: ruled, not boxed */
.charts, .cat-grid { display: grid; grid-template-columns: repeat(2, minmax(0, 1fr)); gap: 18px 32px; margin: 8px 0 14px; }
.chart-card { padding-top: 10px; border-top: 1px solid var(--line-2); }
.chart-card h4 { margin: 0 0 8px; font-size: 10pt; color: var(--ink); }
.chart-card h4 .note { font-family: var(--text); font-weight: 400; }
h4.cards-title { margin: 18px 0 6px; font-size: 11pt; color: var(--ink); }
.chart-row { display: flex; gap: 16px; align-items: center; }
.chart-row svg { flex: none; }
svg.donut text.dv { font-family: var(--display); font-size: 16px; font-weight: 600; fill: var(--ink); }
svg.donut text.dl { font-size: 8.5px; fill: var(--muted); }
.chart-card.small svg.donut text.dv { font-size: 14px; }
table.legend { border-collapse: collapse; font-size: 8.3pt; width: 100%; }
table.legend td { padding: 3px 4px; vertical-align: top; border-bottom: 1px solid var(--line); }
table.legend td.swc { width: 16px; padding-top: 5px; }
.sw { display: inline-block; width: 10px; height: 10px; border-radius: 2px; margin-right: 6px; vertical-align: -1px; }
table.legend .split { font-size: 7.3pt; color: var(--muted); }
table.legend .pct { color: var(--muted); }

/* Breach obligations guide (separate document: crimson band and notices mark it as general information) */
.cover.guide .cover-band { background: var(--crit); }
.cover.guide .cover-title { font-size: 34pt; max-width: 17ch; }
.cover-legal { margin-top: 34px; padding: 12px 16px; border: 1px solid var(--crit); border-left-width: 4px; background: var(--crit-bg); max-width: 600px; }
.cover-legal .cl-title { margin: 0 0 4px; font-family: var(--display); font-weight: 600; font-size: 11pt; color: var(--crit); }
.cover-legal p { margin: 0; font-size: 9pt; }
.cover-legal p.cover-stale { margin-top: 6px; font-weight: 600; color: var(--warn); }
.callout.legal { border-left: 4px solid var(--crit); background: var(--crit-bg); font-size: 9.6pt; }
.callout.legal p { margin: 6px 0; }
.callout.legal .legal-lead { font-family: var(--display); font-weight: 600; font-size: 12pt; line-height: 1.3; color: var(--crit); }
.callout.legal .legal-small { font-size: 8.4pt; color: var(--ink-2); }
.callout.legal.closing { margin-top: 24px; }
table.glance, table.kv, table.harm { table-layout: fixed; }
table.glance td, table.glance th { font-size: 7.9pt; line-height: 1.35; }
table.glance th:nth-child(1) { width: 13%; } table.glance th:nth-child(n+2) { width: 21.75%; }
table.glance td:first-child, table.kv td:first-child { font-weight: 600; color: var(--ink-2); }
table.kv th:nth-child(1) { width: 21%; }
table.harm th:nth-child(1) { width: 38%; }
ol.questions { margin: 4px 0 8px; padding-left: 24px; }
ol.questions li { margin: 5px 0; padding-left: 4px; }
ol.questions li::marker { font-family: var(--display); font-weight: 600; color: var(--petrol); }
ul.sources { margin: 4px 0 8px; padding-left: 18px; font-size: 8.8pt; }
ul.sources li { margin: 6px 0; }
a.url { font-size: 7.6pt; overflow-wrap: anywhere; }

footer.screen { margin-top: 32px; border-top: 1px solid var(--line); padding-top: 8px; font-size: 8.3pt; color: var(--muted); }

@media screen and (max-width: 760px) {
  .page { padding: 16px; }
  .cover { grid-template-columns: 36px 1fr; min-height: 0; }
  .cover-body { padding: 56px 20px 24px; }
  .cover-title { font-size: 28pt; }
  .cover-facts { grid-template-columns: 1fr; gap: 0; }
  .cover-facts dd { margin-bottom: 8px; }
  .intent, .charts, .cat-grid { grid-template-columns: 1fr; }
  .figures { grid-template-columns: 1fr 1fr; }
  .figures div:nth-child(3) { border-left: 0; padding-left: 0; }
  table.data { display: block; max-width: 100%; overflow-x: auto; }
  .chart-row { flex-direction: column; align-items: flex-start; }
}
@media print {
  body { font-size: 9pt; -webkit-print-color-adjust: exact; print-color-adjust: exact; }
  .langbar, footer.screen { display: none !important; }
  .page { max-width: none; padding: 0; }
  a { color: inherit; text-decoration: none; }
  .cover { height: 279mm; min-height: 0; margin: 0; border: 0; grid-template-columns: 21mm 1fr; overflow: hidden; page-break-after: always; break-after: page; }
  .cover-body { padding: 34mm 22mm 16mm 20mm; }
  .cover-title { font-size: 38pt; }
  .toc { page-break-after: always; break-after: page; margin: 0; }
  .toc-title { margin-top: 4mm; }
  h2.sec { margin-top: 26px; page-break-after: avoid; break-after: avoid; }
  h2.appendix { page-break-before: always; break-before: page; margin-top: 0; }
  #en-glance, #fr-glance, #en-sources, #fr-sources { page-break-before: always; break-before: page; margin-top: 0; }
  h3, h4 { page-break-after: avoid; break-after: avoid; }
  tr, .figures, .callout, .chart-card, .intent, .sev, .cover-legal { page-break-inside: avoid; break-inside: avoid; }
  .chart-row { flex-direction: column; align-items: stretch; gap: 6px; }
  .chart-row svg { align-self: center; }
  table.data thead { display: table-header-group; }
}
</style>
<style>
{{PAGECSS}}
</style>
</head>
<body>
<div class="langbar" role="group" aria-label="Language / Langue"><button type="button" data-set-lang="en" lang="en">English</button><button type="button" data-set-lang="fr" lang="fr">Fran&#231;ais</button></div>
<main class="page">
<div class="l-en" lang="en">
{{BODY_EN}}
</div>
<div class="l-fr" lang="fr">
{{BODY_FR}}
</div>
</main>
</body>
</html>
'@
}

function Write-ScopeHtmlAndPdf {
    # Writes report\<BaseName>.html (both languages, opens in DefaultLang) and, unless -SkipPdf,
    # report\<BaseName>.pdf in DefaultLang and report\<BaseName>.<other>.pdf. Each PDF is printed from a
    # temporary single-language copy inside the owner-only report folder, twice: the first rendering tells
    # which page each section starts on, the second prints those numbers in the contents.
    param([string]$Page, [string]$BaseName, [string]$DefaultLang, [hashtable]$PageCss, [switch]$SkipPdf)
    $finish = {
        # One concrete page: language, print page box, contents with or without page numbers.
        param([string]$Lang, [string]$TocMode, [hashtable]$Pages, [string]$Fill)
        $h = $Page.Replace('{{LANG}}', $Lang).Replace('{{PAGECSS}}', [string]$PageCss[$Lang]).Replace('@@TOCMODE@@', $TocMode)
        $done = @{}
        foreach ($mm in [regex]::Matches($h, '@@PG:([a-z]{2}-[a-z]+)@@')) {
            if ($done.ContainsKey($mm.Value)) { continue }
            $done[$mm.Value] = $true
            $v = $Fill; if ($Pages -and $Pages.ContainsKey($mm.Groups[1].Value)) { $v = [string]$Pages[$mm.Groups[1].Value] }
            $h = $h.Replace($mm.Value, $v)
        }
        return $h
    }
    $htmlPath = Get-ScopePath $script:RunFolder @('report', "$BaseName.html")
    Write-ScopeTextFile -Path $htmlPath -Content (& $finish $DefaultLang 'nopg' @{} '')
    Add-ScopeHash -Path $htmlPath
    Write-ScopeLog "Wrote $htmlPath (EN/FR toggle; opens in $($DefaultLang.ToUpperInvariant()))" OK
    $result = @{ PdfOk = $false; TocNumbered = $true; Detail = '' }
    foreach ($old in @("$BaseName.en.pdf", "$BaseName.fr.pdf")) { Remove-ScopeOutputFile -Path (Get-ScopePath $script:RunFolder @('report', $old)) }
    if ($SkipPdf) { $result.Detail = "$BaseName PDFs skipped: no working browser."; return $result }
    $result.PdfOk = $true
    foreach ($lg in @(@($DefaultLang) + @(@('en', 'fr') | Where-Object { $_ -ne $DefaultLang }))) {
        $pdfName = "$BaseName.pdf"; if ($lg -ne $DefaultLang) { $pdfName = "$BaseName.$lg.pdf" }
        $pdfPath = Get-ScopePath $script:RunFolder @('report', $pdfName)
        $printPath = Get-ScopePath $script:RunFolder @('report', ".print-$BaseName-$lg.html")
        try {
            Write-ScopeTextFile -Path $printPath -Content (& $finish $lg 'pg' @{} '00')
            $pdf = ConvertTo-ScopePdf -HtmlPath $printPath -PdfPath $pdfPath
            if ($pdf.Ok) {
                $pageMap = Get-ScopePdfDestPages -Path $pdfPath
                if ($pageMap.Count -eq 0) { $result.TocNumbered = $false }
                Write-ScopeTextFile -Path $printPath -Content (& $finish $lg 'pg' $pageMap '')
                $pdf = ConvertTo-ScopePdf -HtmlPath $printPath -PdfPath $pdfPath
            }
        }
        finally { if (Test-Path -LiteralPath $printPath) { Remove-Item -LiteralPath $printPath -Force } }
        if ($pdf.Ok) { Add-ScopeHash -Path $pdfPath; Write-ScopeLog "Wrote $pdfPath ($($pdf.Detail))" OK }
        else { $result.PdfOk = $false; $result.Detail = $pdf.Detail; break }
    }
    if ($result.PdfOk -and -not $result.TocNumbered) { Write-ScopeLog "Page numbers could not be read from the first $BaseName PDF rendering; its contents list sections without page numbers." WARN }
    return $result
}
#endregion

$script:TierLabels = @{
    1 = 'Tier 1 - Critical (combination / card track data)'
    2 = 'Tier 2 - High (government, health or financial identifier)'
    3 = 'Tier 3 - Moderate (business identifier)'
    4 = 'Tier 4 - Low (weak identifier, corroboration only)'
}

function Format-ScopeNumber {
    param($Value)
    if ($null -eq $Value -or [string]$Value -eq '') { return '-' }
    $nf = [Globalization.CultureInfo]::InvariantCulture.NumberFormat; if ($script:ReportLang -eq 'fr') { $nf = $script:FrNumberFormat }
    try { return ([int64]$Value).ToString('N0', $nf) } catch { return [string]$Value }
}

function Format-ScopeBytes {
    param($Bytes)
    if ($null -eq $Bytes -or [string]$Bytes -eq '') { return '-' }
    $b = [double]$Bytes
    $units = @('B', 'KB', 'MB', 'GB', 'TB'); $i = 0
    $nf = [Globalization.CultureInfo]::InvariantCulture.NumberFormat
    if ($script:ReportLang -eq 'fr') { $units = @('o', 'ko', 'Mo', 'Go', 'To'); $nf = $script:FrNumberFormat }
    while ($b -ge 1024 -and $i -lt 4) { $b /= 1024; $i++ }
    return ('{0} {1}' -f $b.ToString('0.#', $nf), $units[$i])
}

function Get-ScopeTierBadge {
    param($Tier)
    if (-not $Tier) { return '<span class="note">-</span>' }
    if ($script:ReportLang -eq 'fr') { return ('<span class="tier t{0}" title="{1}">Niveau {0}</span>' -f [int]$Tier, $script:TierLabelsFr[[int]$Tier]) }
    return ('<span class="tier t{0}" title="{1}">Tier {0}</span>' -f [int]$Tier, (ConvertTo-ScopeHtml $script:TierLabels[[int]$Tier] -NoMask))
}

function Format-ScopeUtc {
    param($Value, [switch]$Seconds)
    $d = ConvertTo-UtcDateTime $Value
    if (-not $d) { return '-' }
    if ($Seconds) { return $d.ToString('yyyy-MM-dd HH:mm:ss', [Globalization.CultureInfo]::InvariantCulture) }
    return $d.ToString('yyyy-MM-dd HH:mm', [Globalization.CultureInfo]::InvariantCulture)
}

function New-ScopeHtmlTable {
    # Cells are HTML already (callers encode). $Numeric = right-aligned columns, $NoWrap = no line breaks.
    param([string[]]$Headers, [object[]]$Rows, [int[]]$Numeric = @(), [int[]]$NoWrap = @(), [string]$Class = '', [string]$Empty = 'No data.')
    $sb = New-Object System.Text.StringBuilder
    [void]$sb.Append(('<table class="data {0}"><thead><tr>' -f $Class))
    for ($i = 0; $i -lt $Headers.Count; $i++) {
        $cls = ''; if ($Numeric -contains $i) { $cls = ' class="num"' }
        [void]$sb.Append(('<th{0}>{1}</th>' -f $cls, $Headers[$i]))
    }
    [void]$sb.Append('</tr></thead><tbody>')
    if (-not $Rows -or $Rows.Count -eq 0) {
        [void]$sb.Append(('<tr><td colspan="{0}" class="note">{1}</td></tr>' -f $Headers.Count, $Empty))
    }
    foreach ($r in $Rows) {
        [void]$sb.Append('<tr>')
        for ($i = 0; $i -lt $Headers.Count; $i++) {
            $classes = @()
            if ($Numeric -contains $i) { $classes += 'num' }
            if ($NoWrap -contains $i) { $classes += 'nw' }
            $cls = ''; if ($classes.Count -gt 0) { $cls = ' class="{0}"' -f ($classes -join ' ') }
            [void]$sb.Append(('<td{0}>{1}</td>' -f $cls, $r[$i]))
        }
        [void]$sb.Append('</tr>')
    }
    [void]$sb.Append('</tbody></table>')
    return $sb.ToString()
}

function Get-ScopeSiteFromUrl {
    # Aggregates item URLs to their site / OneDrive root; leaves mailboxes and other values unchanged.
    param([string]$Location)
    if ([string]::IsNullOrWhiteSpace($Location)) { return $null }
    $l = $Location.Trim()
    if ($l -match '^(https?://[^/]+/(?:sites|teams|personal)/[^/?#]+)') { return $Matches[1].TrimEnd('/') }
    if ($l -match '^(https?://[^/?#]+)') { return $Matches[1] }
    return $l.TrimEnd('/')
}

function Import-ScopeManualImports {
    $dir = Join-Path $script:RunFolder 'manual-imports'
    $accepted = New-ScopeList; $skipped = New-ScopeList; $rows = New-ScopeList
    if (-not (Test-Path -LiteralPath $dir)) { return @{ Accepted = $accepted; Skipped = $skipped; Rows = $rows } }
    $policyNames = @($script:State.Objects.AutoLabelPolicies | ForEach-Object { $_.Name })
    $pick = {
        param([string[]]$Headers, [string[]]$Aliases)
        foreach ($a in $Aliases) { foreach ($h in $Headers) { if ($h.Trim() -ieq $a) { return $h } } }
        return $null
    }
    foreach ($f in @(Get-ChildItem -LiteralPath $dir -File | Sort-Object Name)) {
        if ($f.Extension -ne '.csv') { $skipped.Add([ordered]@{ File = $f.Name; Reason = 'Not a .csv file' }); continue }
        $data = @()
        try { $data = @(Import-Csv -LiteralPath $f.FullName) } catch { $skipped.Add([ordered]@{ File = $f.Name; Reason = "Unreadable CSV: $($_.Exception.Message)" }); continue }
        if ($data.Count -eq 0) { $skipped.Add([ordered]@{ File = $f.Name; Reason = 'No data rows' }); continue }
        $headers = @($data[0].PSObject.Properties.Name)
        $locCol = & $pick $headers $script:ManualImportSchema.LocationColumns
        if (-not $locCol) {
            $skipped.Add([ordered]@{ File = $f.Name; Reason = ('No recognised location column. Expected one of: {0}. Found: {1}' -f ($script:ManualImportSchema.LocationColumns -join ', '), ($headers -join ', ')) })
            continue
        }
        $sitCol = & $pick $headers $script:ManualImportSchema.SitColumns
        $polCol = & $pick $headers $script:ManualImportSchema.PolicyColumns
        $wlCol = & $pick $headers $script:ManualImportSchema.WorkloadColumns
        $filePolicy = @($policyNames | Where-Object { $f.Name -like "*$_*" }) | Select-Object -First 1
        $n = 0
        foreach ($d in $data) {
            $loc = [string]$d.$locCol
            if ([string]::IsNullOrWhiteSpace($loc)) { continue }
            $pol = $filePolicy
            if ($polCol -and [string]$d.$polCol) { $pol = [string]$d.$polCol }
            if (-not $pol) { $pol = 'Unassigned' }
            $wl = if ($wlCol) { [string]$d.$wlCol } else { Get-ScopeWorkloadFromLocation $loc }
            $sits = if ($sitCol) { [string]$d.$sitCol } else { '' }
            $rows.Add([ordered]@{ File = $f.Name; Policy = $pol; Location = $loc; Workload = $wl; Sits = $sits })
            $n++
        }
        $accepted.Add([ordered]@{ File = $f.Name; Rows = $n; LocationColumn = $locCol; SitColumn = $sitCol; PolicyColumn = $polCol; Policy = $(if ($filePolicy) { $filePolicy } else { $null }) })
    }
    return @{ Accepted = $accepted; Skipped = $skipped; Rows = $rows }
}

function Get-ScopeBrowserPath {
    if ($env:SCOPE_BROWSER -and (Test-Path -LiteralPath $env:SCOPE_BROWSER)) { return $env:SCOPE_BROWSER }
    $platform = Get-ScopePlatform
    $candidates = @()
    if ($platform -eq 'Windows') {
        $candidates = @(
            "${env:ProgramFiles(x86)}\Microsoft\Edge\Application\msedge.exe", "$env:ProgramFiles\Microsoft\Edge\Application\msedge.exe",
            "$env:LOCALAPPDATA\Microsoft\Edge\Application\msedge.exe", "$env:ProgramFiles\Google\Chrome\Application\chrome.exe",
            "${env:ProgramFiles(x86)}\Google\Chrome\Application\chrome.exe", "$env:LOCALAPPDATA\Google\Chrome\Application\chrome.exe")
    }
    elseif ($platform -eq 'macOS') {
        $candidates = @('/Applications/Microsoft Edge.app/Contents/MacOS/Microsoft Edge', '/Applications/Google Chrome.app/Contents/MacOS/Google Chrome',
            "$HOME/Applications/Microsoft Edge.app/Contents/MacOS/Microsoft Edge", "$HOME/Applications/Google Chrome.app/Contents/MacOS/Google Chrome")
    }
    else {
        foreach ($n in @('microsoft-edge', 'microsoft-edge-stable', 'google-chrome', 'google-chrome-stable', 'chromium', 'chromium-browser')) {
            $c = Get-Command $n -ErrorAction SilentlyContinue
            if ($c) { $candidates += $c.Source }
        }
    }
    foreach ($c in $candidates) { if ($c -and (Test-Path -LiteralPath $c)) { return $c } }
    return $null
}

function ConvertTo-ScopePdf {
    param([string]$HtmlPath, [string]$PdfPath)
    $browser = Get-ScopeBrowserPath
    if (-not $browser) { return @{ Ok = $false; Detail = 'No Microsoft Edge or Google Chrome found; report.html only (open it and print to PDF manually).' } }
    $profileDir = Join-Path ([System.IO.Path]::GetTempPath()) ('scope-pdf-' + [guid]::NewGuid().ToString('N'))
    $uri = (New-Object System.Uri($HtmlPath)).AbsoluteUri
    # A throwaway profile forces a new headless instance instead of handing off to a running browser.
    # Background networking is disabled so rendering a confidential report makes no outbound calls.
    $browserArgs = @('--headless', '--disable-gpu', '--no-first-run', '--no-default-browser-check', '--disable-extensions',
        '--disable-background-networking', '--disable-component-update', '--disable-sync', '--disable-default-apps',
        '--no-pdf-header-footer', '--print-to-pdf-no-header', ('"--user-data-dir={0}"' -f $profileDir), ('"--print-to-pdf={0}"' -f $PdfPath), $uri)
    if ((Get-ScopePlatform) -eq 'Linux') { try { if ((& id -u) -eq '0') { $browserArgs = @('--no-sandbox') + $browserArgs } } catch { Write-Verbose 'id not available' } }
    if (Test-Path -LiteralPath $PdfPath) { Remove-Item -LiteralPath $PdfPath -Force }
    try {
        $proc = Start-Process -FilePath $browser -ArgumentList $browserArgs -PassThru
        # Some browser builds write the PDF but keep running: stop waiting once the file is complete.
        $deadline = [datetime]::UtcNow.AddSeconds(120)
        $lastLen = -1
        while (-not $proc.HasExited -and [datetime]::UtcNow -lt $deadline) {
            Start-Sleep -Milliseconds 750
            if (Test-Path -LiteralPath $PdfPath) {
                $len = (Get-Item -LiteralPath $PdfPath).Length
                if ($len -gt 0 -and $len -eq $lastLen) { break }
                $lastLen = $len
            }
        }
        if (-not $proc.HasExited) { try { $proc.Kill() } catch { Write-Verbose 'Browser already exited.' } }
    }
    catch { return @{ Ok = $false; Detail = "Browser failed to start ($browser): $($_.Exception.Message)" } }
    finally { try { Remove-Item -LiteralPath $profileDir -Recurse -Force -ErrorAction SilentlyContinue } catch { Write-Verbose 'Temp profile cleanup skipped.' } }
    if ((Test-Path -LiteralPath $PdfPath) -and (Get-Item -LiteralPath $PdfPath).Length -gt 0) { return @{ Ok = $true; Detail = "Rendered with $browser" } }
    return @{ Ok = $false; Detail = "The browser ($browser) did not produce a PDF; report.html only." }
}

function Get-ScopeCeItemKey {
    # Identity of one file or message across SITs: workload + location + item. $null when the export has
    # no recognised item column (then files can't be de-duplicated).
    param($Row)
    if ([string]::IsNullOrWhiteSpace([string]$Row.ScopeItem)) { return $null }
    return ('{0}|{1}|{2}' -f $Row.ScopeWorkload, ([string]$Row.ScopeLocation).Trim().ToLowerInvariant().TrimEnd('/'), ([string]$Row.ScopeItem).Trim().ToLowerInvariant())
}

function Get-ScopeSitClass {
    # Coarse classes for item-level bundles.
    param($Sit)
    if (-not $Sit) { return 'Other' }
    $n = [string]$Sit.Name
    $key = [string](Get-ScopeProp $Sit 'Key')
    if ((Get-ScopeProp $Sit 'CeOnly' $false) -and $n -match '(?i)full name') { return 'Name' }
    if ($n -match '(?i)social insurance' -or $key -in @('Sin9', 'IdentityBundle')) { return 'SIN' }
    if ($n -match '(?i)physical address') { return 'Address' }
    if ($key -in @('PanCombo', 'Track2', 'PadRouting') -or $n -match '(?i)credit card|bank account|IBAN|Banking Account') { return 'Financial' }
    if ([string]$Sit.Category -match '(?i)government|health') { return 'GovId' }
    return 'Other'
}

function Get-ScopeCeItemStats {
    # Item-level view of Content Explorer rows: unique files, and files where identifiers co-occur.
    param($Rows, [hashtable]$SitMeta)
    $items = @{}
    $noKey = 0
    foreach ($r in $Rows) {
        $k = Get-ScopeCeItemKey $r
        if (-not $k) { $noKey++; continue }
        if (-not $items.ContainsKey($k)) { $items[$k] = @{ Workload = $r.ScopeWorkload; Location = $r.ScopeLocation; Item = $r.ScopeItem; Sits = @{}; Classes = @{}; Tier = 9 } }
        $it = $items[$k]
        $it.Sits[[string]$r.ScopeSit] = $true
        $meta = $SitMeta[[string]$r.ScopeSit]
        $it.Classes[(Get-ScopeSitClass $meta)] = $true
        if ($meta -and $meta.Tier -and [int]$meta.Tier -lt $it.Tier) { $it.Tier = [int]$meta.Tier }
    }
    $hasNames = @($SitMeta.Values | Where-Object { Get-ScopeProp $_ 'CeOnly' $false }).Count -gt 0
    $counts = [ordered]@{ UniqueFiles = $items.Count; Tier12Files = 0; MultiStrong = 0; SinWithAddressOrName = 0; SinAddressName = 0; GovIdWithFinancial = 0; RowsWithoutItem = $noKey; HasNames = $hasNames }
    $bundles = [System.Collections.Generic.List[object]]::new()
    foreach ($k in $items.Keys) {
        $it = $items[$k]
        $c = $it.Classes
        if ($it.Tier -le 2) { $counts.Tier12Files++ }
        $strong = @($it.Sits.Keys | Where-Object { $m = $SitMeta[$_]; $m -and $m.Tier -and [int]$m.Tier -le 2 })
        $types = [System.Collections.Generic.List[string]]::new()
        if ($strong.Count -ge 2) { $counts.MultiStrong++; $types.Add('Two or more strong identifiers') }
        if ($c.ContainsKey('SIN') -and ($c.ContainsKey('Address') -or $c.ContainsKey('Name'))) { $counts.SinWithAddressOrName++; $types.Add('SIN with address or name') }
        if ($c.ContainsKey('SIN') -and $c.ContainsKey('Address') -and $c.ContainsKey('Name')) { $counts.SinAddressName++; $types.Add('SIN, address and name') }
        if ($c.ContainsKey('Financial') -and ($c.ContainsKey('SIN') -or $c.ContainsKey('GovId'))) { $counts.GovIdWithFinancial++; $types.Add('Government ID with financial data') }
        if ($types.Count -gt 0) {
            $bundles.Add([ordered]@{ Workload = (@{ SPO = 'SharePoint'; ODB = 'OneDrive'; EXO = 'Exchange' })[[string]$it.Workload]; Location = $it.Location; Item = $it.Item; HighestTier = $it.Tier; Bundles = ($types -join '; '); Sits = ((@($it.Sits.Keys) | Sort-Object) -join '; ') })
        }
    }
    return @{ Counts = $counts; Bundles = $bundles; Items = $items }
}

function Get-ScopeReconciliation {
    # Compares Content Explorer and compliance search counts per location and SIT, where both ran.
    param($CeRows, $SearchRows, [string[]]$CeSits, [string[]]$SearchSits, [int]$MinItems = $script:Cfg.ReconcileMinItems, [double]$Ratio = $script:Cfg.ReconcileRatio)
    $wl = @{ SPO = 'SharePoint'; ODB = 'OneDrive'; EXO = 'Exchange' }
    $agg = @{}
    $add = {
        param([string]$Loc, [string]$Workload, [string]$Sit, [string]$Source, [int64]$N)
        $site = Get-ScopeSiteFromUrl $Loc
        if (-not $site -or -not $Sit) { return }
        $k = $site.ToLowerInvariant() + '|' + $Sit
        if (-not $agg.ContainsKey($k)) { $agg[$k] = @{ Location = $site; Workload = $Workload; Sit = $Sit; Ce = [int64]0; Search = [int64]0 } }
        $agg[$k][$Source] += $N
    }
    foreach ($r in $CeRows) { & $add $r.ScopeLocation $wl[[string]$r.ScopeWorkload] $r.ScopeSit 'Ce' 1 }
    foreach ($r in $SearchRows) { & $add $r.Location $r.Workload $r.Sit 'Search' ([int64]$r.Items) }
    $out = [System.Collections.Generic.List[object]]::new()
    foreach ($a in $agg.Values) {
        if ($CeSits -notcontains $a.Sit -or $SearchSits -notcontains $a.Sit) { continue }
        $ce = [int64]$a.Ce; $se = [int64]$a.Search
        if ([Math]::Max($ce, $se) -lt $MinItems) { continue }
        $flag = $null; $why = $null
        if ($se -eq 0) {
            $flag = 'Search found none'
            if ($a.Workload -eq 'Exchange') { $why = 'Exchange: Microsoft Learn contradicts itself on SensitiveType for mailbox content at rest; trust Content Explorer here.' }
            else { $why = 'Content Explorer also counts Low (65) matches that searches (75+) exclude; or the items are partially indexed.' }
        }
        elseif ($ce -eq 0) { $flag = 'Content Explorer found none'; $why = 'Content Explorer counts lag the search index (up to 7 days, longer for SharePoint), or the export for this location is incomplete.' }
        elseif ($ce -ge ($se * $Ratio)) { $flag = 'Content Explorer much higher'; $why = 'Content Explorer counts every confidence level (searches use 75+), and searches skip partially indexed items.' }
        elseif ($se -ge ($ce * $Ratio)) { $flag = 'Search much higher'; $why = 'Content Explorer lags the search index, or its export is incomplete.' }
        if ($flag) { $out.Add([ordered]@{ Location = $a.Location; Workload = $a.Workload; Sit = $a.Sit; ContentExplorer = $ce; Search = $se; Flag = $flag; LikelyReason = $why }) }
    }
    return , $out
}

function ConvertTo-ScopeSafeCsvValue {
    # Masks sensitive values and neutralises spreadsheet formulas (=, +, -, @ at the start of a cell).
    param($Value, [switch]$NoMask)
    $s = [string]$Value
    if (-not $NoMask) { $s = Protect-ScopeText $s }
    if ($s -match '^[=+\-@\t\r]') { $s = "'" + $s }
    return $s
}

function New-ScopeFindingsRows {
    # One masked row per location and detector / document type / coverage check, for counsel and privacy.
    param($CeRows, $LocRows, [hashtable]$SitMeta, $DocDefs)
    $wl = @{ SPO = 'SharePoint'; ODB = 'OneDrive'; EXO = 'Exchange' }
    $docMeta = @{}
    foreach ($d in @($DocDefs)) { $docMeta[[string]$d.Name] = $d }
    $rows = [System.Collections.Generic.List[object]]::new()
    $ce = @{}
    foreach ($r in $CeRows) {
        $site = Get-ScopeSiteFromUrl $r.ScopeLocation
        if (-not $site) { continue }
        $k = $site.ToLowerInvariant() + '|' + $r.ScopeSit
        if (-not $ce.ContainsKey($k)) { $ce[$k] = @{ Location = $site; Workload = $wl[[string]$r.ScopeWorkload]; Sit = [string]$r.ScopeSit; Items = [int64]0; Keys = @{} } }
        $ce[$k].Items++
        $ik = Get-ScopeCeItemKey $r
        if ($ik) { $ce[$k].Keys[$ik] = $true }
    }
    foreach ($a in ($ce.Values | Sort-Object { $_.Location }, { $_.Sit })) {
        $m = $SitMeta[$a.Sit]
        $uf = $null; if ($a.Keys.Count -gt 0) { $uf = $a.Keys.Count }
        $rows.Add([ordered]@{ Source = 'Content Explorer'; Workload = $a.Workload; Location = (ConvertTo-ScopeSafeCsvValue $a.Location); Category = 'Sensitive info type'; Name = (ConvertTo-ScopeSafeCsvValue $a.Sit -NoMask); Variant = ''; Tier = $(if ($m) { $m.Tier } else { '' }); Items = $a.Items; UniqueFiles = $uf; Escalate = '' })
    }
    foreach ($r in @($LocRows | Where-Object { [int64]$_.Items -gt 0 } | Sort-Object { $_.Kind }, { $_.Location })) {
        switch ([string]$r.Kind) {
            'Sit' {
                $m = $SitMeta[[string]$r.Sit]
                $rows.Add([ordered]@{ Source = 'Compliance search'; Workload = $r.Workload; Location = (ConvertTo-ScopeSafeCsvValue $r.Location); Category = 'Sensitive info type'; Name = (ConvertTo-ScopeSafeCsvValue $r.Sit -NoMask); Variant = 'Medium/High confidence'; Tier = $(if ($m) { $m.Tier } else { '' }); Items = [int64]$r.Items; UniqueFiles = $null; Escalate = '' })
            }
            'DocType' {
                $d = $docMeta[[string]$r.DocType]
                $esc = ''; if ($d -and (Get-ScopeProp $d 'Escalate' $false)) { $esc = 'Yes' }
                $var = 'Form text'; if ([string]$r.Variant -eq 'Validated') { $var = 'With valid SIN' }
                $rows.Add([ordered]@{ Source = 'Compliance search'; Workload = $r.Workload; Location = (ConvertTo-ScopeSafeCsvValue $r.Location); Category = 'Document type'; Name = (ConvertTo-ScopeSafeCsvValue $r.DocType -NoMask); Variant = $var; Tier = $(if ($d) { $d.Tier } else { '' }); Items = [int64]$r.Items; UniqueFiles = $null; Escalate = $esc })
            }
            'Coverage' {
                $rows.Add([ordered]@{ Source = 'Compliance search'; Workload = $r.Workload; Location = (ConvertTo-ScopeSafeCsvValue $r.Location); Category = 'Coverage gap'; Name = 'Image files (not searchable without OCR)'; Variant = ''; Tier = ''; Items = [int64]$r.Items; UniqueFiles = $null; Escalate = '' })
            }
        }
    }
    return , $rows
}

function Get-ScopeCoverageStats {
    # Per search batch: items the index could not evaluate, and image files (coverage search).
    param($State, [hashtable]$Snaps)
    $out = [System.Collections.Generic.List[object]]::new()
    foreach ($b in @($State.Batches)) {
        $es = @($State.Objects.ComplianceSearches | Where-Object { $_.Batch -eq $b.Index -and $_.Kind -in $script:SearchKinds })
        $unItems = $null; $unBytes = $null; $images = $null; $imagesDone = $false; $hasImages = $false
        foreach ($e in $es) {
            if (-not $Snaps.ContainsKey($e.Name)) { continue }
            $s = $Snaps[$e.Name]
            $ui = Get-ScopeProp $s 'UnindexedItems'
            if ($null -ne $ui -and [string]$ui -ne '') { $unItems = [Math]::Max([int64]$unItems, [int64]$ui) }
            $ub = ConvertTo-ScopeBytes (Get-ScopeProp $s 'UnindexedSize')
            if ($null -ne $ub) { $unBytes = [Math]::Max([int64]$unBytes, [int64]$ub) }
            if ($e.Kind -eq 'Coverage') { $hasImages = $true; $images = [int64](Get-ScopeProp $s 'Items' 0); $imagesDone = ([string](Get-ScopeProp $s 'Status') -eq 'Completed') }
        }
        if (-not $hasImages -and @($es | Where-Object { $_.Kind -eq 'Coverage' }).Count -gt 0) { $hasImages = $true }
        $out.Add([ordered]@{ Batch = $b.Index; Workload = $b.Workload; Locations = @($b.Locations).Count; UnindexedItems = $unItems; UnindexedBytes = $unBytes; ImageFiles = $images; ImageSearch = $hasImages; ImageDone = $imagesDone })
    }
    return , $out
}

function Invoke-ScopeReport {
    $st = $script:State
    $inv = [Globalization.CultureInfo]::InvariantCulture
    $nowUtc = [datetime]::UtcNow
    Write-ScopeLog 'Report: reading saved files only (no connection to Microsoft 365).' STEP
    $defaultLang = 'en'; if ($ReportLanguage) { $defaultLang = ([string]$ReportLanguage).ToLowerInvariant() }

    # ---------- Load saved data
    $sitMeta = @{}
    foreach ($s in @($st.Sits)) { $sitMeta[$s.Name] = $s }
    $pages = Get-ScopeCePages
    $ceRows = ConvertTo-ScopeCeRows -Pages $pages
    $ceColumns = [System.Collections.Generic.List[string]]::new()
    foreach ($p in $pages) { foreach ($r in @($p.Records)) { if ($r -is [System.Collections.IDictionary]) { foreach ($k in $r.Keys) { if (-not $ceColumns.Contains([string]$k)) { $ceColumns.Add([string]$k) } } } } }
    $searchDir = Get-ScopePath $script:RunFolder @('data', 'searches')
    $snaps = @{}
    $locRows = New-ScopeList
    foreach ($e in @($st.Objects.ComplianceSearches)) {
        $jf = Join-Path $searchDir ($e.Name + '.json')
        if (Test-Path -LiteralPath $jf) {
            $snaps[$e.Name] = Read-ScopeJson -Path $jf
            foreach ($r in (ConvertFrom-ScopeSuccessResults -Text ([string]$snaps[$e.Name].SuccessResults))) {
                $r['Search'] = $e.Name; $r['Kind'] = $e.Kind; $r['Sit'] = $e.Sit; $r['DocType'] = $e.DocType
                $r['Variant'] = [string](Get-ScopeProp $e 'Variant' 'Structure')   # runs before this version had Structure only
                $locRows.Add($r)
            }
        }
    }
    $simDir = Get-ScopePath $script:RunFolder @('data', 'simulation')
    $simLatest = @{}
    if (Test-Path -LiteralPath $simDir) {
        foreach ($f in @(Get-ChildItem -LiteralPath $simDir -Filter '*.json' -File | Sort-Object Name)) {
            try { $j = Read-ScopeJson -Path $f.FullName; if ($j.Policy) { $simLatest[$j.Policy] = $j } } catch { Write-ScopeLog "Unreadable simulation snapshot $($f.Name)" WARN }
        }
    }
    $manual = Import-ScopeManualImports
    $hashLog = Get-ScopePath $script:RunFolder @('logs', 'hashes.csv')

    $usable = Get-ScopeUsableSits
    $customDefs = @($st.CustomSits.Definitions)

    # ---------- Status (COMPLETE / PARTIAL). Each pending item is HTML in both languages.
    $pending = [System.Collections.Generic.List[object]]::new()
    $addPending = { param([string]$En, [string]$Fr) $pending.Add([ordered]@{ En = $En; Fr = $Fr }) }
    $ceJobs = @($st.ContentExplorerJobs | Where-Object { $_.Status -ne 'Replaced' })   # replaced by per-target jobs
    $ceOpen = @($ceJobs | Where-Object { $_.Status -ne 'Complete' })
    if ($ceOpen.Count -gt 0) { & $addPending ('Content Explorer: {0} of {1} export job(s) incomplete' -f $ceOpen.Count, $ceJobs.Count) ('Explorateur de contenu&#160;: {0} t&#226;che(s) d&#8217;exportation sur {1} non termin&#233;e(s)' -f $ceOpen.Count, $ceJobs.Count) }
    $srch = @($st.Objects.ComplianceSearches | Where-Object { $_.Kind -in $script:SearchKinds })
    $srchOpen = @($srch | Where-Object { $_.Status -in @('Planned', 'Created', 'Started') -and $_.LastStatus -ne 'Completed' })
    if ($srchOpen.Count -gt 0) { & $addPending ('Compliance searches: {0} of {1} not completed' -f $srchOpen.Count, $srch.Count) ('Recherches de conformit&#233;&#160;: {0} sur {1} non termin&#233;e(s)' -f $srchOpen.Count, $srch.Count) }
    $srchFailed = @($srch | Where-Object { $_.Status -eq 'CreateFailed' -or $_.LastStatus -in @('Failed', 'Stopped') })
    if ($srchFailed.Count -gt 0) { & $addPending ('Compliance searches: {0} failed or stopped (see scan status)' -f $srchFailed.Count) ('Recherches de conformit&#233;&#160;: {0} en &#233;chec ou arr&#234;t&#233;e(s) (voir l&#8217;&#233;tat des analyses)' -f $srchFailed.Count) }
    foreach ($pol in @($st.Objects.AutoLabelPolicies)) {
        $pn = ConvertTo-ScopeHtml $pol.Name -NoMask
        if ($pol.Error -and -not $pol.CreatedUtc) { & $addPending "Simulation ${pn}: creation failed" "Simulation ${pn}&#160;: &#233;chec de la cr&#233;ation"; continue }
        if (-not $simLatest.ContainsKey($pol.Name)) { & $addPending "Simulation ${pn}: no status snapshot yet (run Collect)" "Simulation ${pn}&#160;: aucun instantan&#233; d&#8217;&#233;tat (ex&#233;cutez Collect)" }
        if (@($manual.Rows | Where-Object { $_.Policy -eq $pol.Name }).Count -eq 0 -and @($manual.Accepted | Where-Object { $_.Policy -eq $pol.Name }).Count -eq 0) {
            & $addPending "Simulation ${pn}: item-level matches not imported (export from the Purview portal into manual-imports\)" "Simulation ${pn}&#160;: correspondances par &#233;l&#233;ment non import&#233;es (exportez-les du portail Purview vers manual-imports\)"
        }
    }
    $customPending = @($customDefs | Where-Object { $_.Status -eq 'TestPending' })
    if ($customPending.Count -gt 0) { & $addPending ('Custom SITs: {0} awaiting a successful service test' -f $customPending.Count) ('Types personnalis&#233;s&#160;: {0} en attente d&#8217;un test de service r&#233;ussi' -f $customPending.Count) }
    if (@($st.CollectRuns).Count -eq 0) { & $addPending 'Collect mode has never run for this folder' 'Le mode Collect n&#8217;a jamais &#233;t&#233; ex&#233;cut&#233; pour ce dossier' }
    $isComplete = ($pending.Count -eq 0)

    # ---------- Aggregations
    $wlNames = @{ SPO = 'SharePoint'; ODB = 'OneDrive'; EXO = 'Exchange' }
    $ceMatrix = @{}
    foreach ($j in $ceJobs) {
        $k = $j.Sit
        if (-not $ceMatrix.ContainsKey($k)) { $ceMatrix[$k] = @{ SharePoint = [int64]0; OneDrive = [int64]0; Exchange = [int64]0; Incomplete = $false } }
        $n = $j.TotalCount; if ($null -eq $n) { $n = $j.RecordsSaved }
        $ceMatrix[$k][$wlNames[$j.Workload]] += [int64]$n
        if ($j.Status -ne 'Complete') { $ceMatrix[$k].Incomplete = $true }
    }
    $searchMatrix = @{}
    foreach ($e in @($srch | Where-Object { $_.Kind -eq 'Sit' })) {
        if (-not $searchMatrix.ContainsKey($e.Sit)) { $searchMatrix[$e.Sit] = @{ Exchange = [int64]0; SharePoint = [int64]0; OneDrive = [int64]0; Total = [int64]0; Size = [int64]0; Done = 0; All = 0 } }
        $m = $searchMatrix[$e.Sit]
        $m.All++
        if ($e.LastStatus -eq 'Completed') { $m.Done++ }
        if ($snaps.ContainsKey($e.Name)) {
            $m.Total += [int64](Get-ScopeProp $snaps[$e.Name] 'Items' 0)
            $sb = Get-ScopeProp $snaps[$e.Name] 'SizeBytes'; if ($sb) { $m.Size += [int64]$sb }
        }
    }
    foreach ($r in @($locRows | Where-Object { $_.Kind -eq 'Sit' })) {
        if ($searchMatrix.ContainsKey($r.Sit) -and $r.Workload -in @('Exchange', 'SharePoint', 'OneDrive')) { $searchMatrix[$r.Sit][$r.Workload] += [int64]$r.Items }
    }

    # Top locations across sources.
    $locAgg = @{}
    $touch = {
        param([string]$Loc, [string]$Workload, [string]$Sit, [string]$Source, [int64]$Items)
        $site = Get-ScopeSiteFromUrl $Loc
        if (-not $site) { return }
        $key = $site.ToLowerInvariant()
        if (-not $locAgg.ContainsKey($key)) { $locAgg[$key] = @{ Location = $site; Workload = $Workload; Ce = [int64]0; Search = [int64]0; Sim = [int64]0; Sits = @{} } }
        $a = $locAgg[$key]
        $a[$Source] += $Items
        if ($Sit) { foreach ($one in ($Sit -split '[;,]')) { $t = $one.Trim(); if ($t) { $a.Sits[$t] = $true } } }
        if (-not $a.Workload -or $a.Workload -eq 'Unknown') { $a.Workload = $Workload }
    }
    $ceOnlySits = @($st.Sits | Where-Object { Get-ScopeProp $_ 'CeOnly' $false } | ForEach-Object { $_.Name })
    foreach ($r in $ceRows) { if ($ceOnlySits -contains $r.ScopeSit) { continue }; & $touch $r.ScopeLocation $wlNames[$r.ScopeWorkload] $r.ScopeSit 'Ce' 1 }
    foreach ($r in @($locRows | Where-Object { $_.Kind -eq 'Sit' -and $_.Items -gt 0 })) { & $touch $r.Location $r.Workload $r.Sit 'Search' $r.Items }
    foreach ($r in $manual.Rows) { & $touch $r.Location $r.Workload $r.Sits 'Sim' 1 }
    $topRows = [System.Collections.Generic.List[object]]::new()
    foreach ($a in $locAgg.Values) {
        $tiers = @($a.Sits.Keys | ForEach-Object { if ($sitMeta.ContainsKey($_)) { [int]$sitMeta[$_].Tier } } | Where-Object { $_ })
        $best = $null; if ($tiers.Count -gt 0) { $best = ($tiers | Measure-Object -Minimum).Minimum }
        $topRows.Add([pscustomobject]@{ Location = $a.Location; Workload = $a.Workload; Ce = $a.Ce; Search = $a.Search; Sim = $a.Sim; Distinct = $a.Sits.Count; Tier = $best; Sits = (@($a.Sits.Keys | Sort-Object) -join '; '); SitList = @($a.Sits.Keys | Sort-Object) })
    }
    $topSorted = @($topRows | Sort-Object @{ Expression = { if ($_.Tier) { $_.Tier } else { 9 } } }, @{ Expression = 'Distinct'; Descending = $true }, @{ Expression = { $_.Ce + $_.Search + $_.Sim }; Descending = $true })

    $tiersSeen = @{}
    foreach ($k in $ceMatrix.Keys) { $tot = $ceMatrix[$k].SharePoint + $ceMatrix[$k].OneDrive + $ceMatrix[$k].Exchange; if ($tot -gt 0 -and $sitMeta.ContainsKey($k)) { $tiersSeen[[int]$sitMeta[$k].Tier] = $true } }
    foreach ($k in $searchMatrix.Keys) { if ($searchMatrix[$k].Total -gt 0 -and $sitMeta.ContainsKey($k)) { $tiersSeen[[int]$sitMeta[$k].Tier] = $true } }
    $highestTier = $null; if ($tiersSeen.Count -gt 0) { $highestTier = (@($tiersSeen.Keys) | Measure-Object -Minimum).Minimum }
    $cardSits = @($usable | Where-Object { $_.Name -match '(?i)credit card' -or $_.Key -in @('PanCombo', 'Track2') } | ForEach-Object { $_.Name })
    $cardHits = [int64]0
    foreach ($c in $cardSits) {
        if ($ceMatrix.ContainsKey($c)) { $cardHits += $ceMatrix[$c].SharePoint + $ceMatrix[$c].OneDrive + $ceMatrix[$c].Exchange }
        if ($searchMatrix.ContainsKey($c)) { $cardHits += $searchMatrix[$c].Total }
    }

    # Item level (Content Explorer): unique files and co-occurrence bundles.
    $itemStats = Get-ScopeCeItemStats -Rows $ceRows -SitMeta $sitMeta
    $ic = $itemStats.Counts
    $itemLevel = ($ic.UniqueFiles -gt 0)
    # Reconciliation: Content Explorer vs compliance searches, only for SITs where both completed.
    $ceSitsDone = @($ceJobs | Group-Object { $_.Sit } | Where-Object { @($_.Group | Where-Object { $_.Status -ne 'Complete' }).Count -eq 0 } | ForEach-Object { $_.Name })
    $searchSitsDone = @($srch | Where-Object { $_.Kind -eq 'Sit' } | Group-Object { $_.Sit } | Where-Object { @($_.Group | Where-Object { $_.LastStatus -ne 'Completed' }).Count -eq 0 } | ForEach-Object { $_.Name })
    $recon = Get-ScopeReconciliation -CeRows $ceRows -SearchRows @($locRows | Where-Object { $_.Kind -eq 'Sit' }) -CeSits $ceSitsDone -SearchSits $searchSitsDone
    # Coverage: unindexed items and image files per batch.
    $coverage = Get-ScopeCoverageStats -State $st -Snaps $snaps
    $unindexedTotal = [int64]0; $imagesTotal = [int64]0; $unindexedKnown = $false
    foreach ($cv in $coverage) {
        if ($null -ne $cv.UnindexedItems) { $unindexedKnown = $true; $unindexedTotal += [int64]$cv.UnindexedItems }
        if ($null -ne $cv.ImageFiles) { $imagesTotal += [int64]$cv.ImageFiles }
    }

    # ---------- Document-type statistics (used by the executive summary and the supporting layer)
    $docDefs = @($st.DocTypes)
    if ($docDefs.Count -eq 0) {
        # Runs created before document-type definitions were recorded in state.json.
        $docDefs = @($srch | Where-Object { $_.Kind -eq 'DocType' } | ForEach-Object { $_.DocType } | Select-Object -Unique | ForEach-Object { [ordered]@{ Key = $_; Name = $_; Category = ''; Tier = $null; HasValidated = $false; Carries = ''; FalsePositives = ''; Source = ''; Anchors = '' } })
    }
    $docByName = @{}; foreach ($dd in $docDefs) { $docByName[[string]$dd.Name] = $dd }
    $docStats = [System.Collections.Generic.List[object]]::new()
    foreach ($dd in $docDefs) {
        $es = @($srch | Where-Object { $_.Kind -eq 'DocType' -and ($_.DocType -eq $dd.Name -or (Get-ScopeProp $_ 'DocTypeKey') -eq $dd.Key) })
        if ($es.Count -eq 0) { continue }
        $sum = @{ Structure = $null; Validated = $null }
        $doneBy = @{ Structure = $true; Validated = $true }
        foreach ($e in $es) {
            $v = [string](Get-ScopeProp $e 'Variant' 'Structure')
            if ($e.LastStatus -ne 'Completed') { $doneBy[$v] = $false }
            if ($snaps.ContainsKey($e.Name)) { $sum[$v] = [int64]$sum[$v] + [int64](Get-ScopeProp $snaps[$e.Name] 'Items' 0) }
        }
        $byWl = @{ Exchange = [int64]0; SharePoint = [int64]0; OneDrive = [int64]0 }
        $esNames = @($es | ForEach-Object { $_.Name })
        foreach ($r in @($locRows | Where-Object { $_.Kind -eq 'DocType' -and $_.Variant -eq 'Structure' -and $esNames -contains $_.Search })) { if ($byWl.ContainsKey($r.Workload)) { $byWl[$r.Workload] += [int64]$r.Items } }
        $hasVal = @($es | Where-Object { (Get-ScopeProp $_ 'Variant') -eq 'Validated' }).Count -gt 0
        $docStats.Add([ordered]@{ Def = $dd; Name = $dd.Name; Category = $dd.Category; Tier = $dd.Tier; Escalate = [bool](Get-ScopeProp $dd 'Escalate' $false); HasValidated = $hasVal; Structure = $sum.Structure; Validated = $sum.Validated
                StructureDone = $doneBy.Structure; ValidatedDone = $doneBy.Validated; ByWl = $byWl; Done = @($es | Where-Object { $_.LastStatus -eq 'Completed' }).Count; Searches = $es.Count })
    }
    $docValidatedTotal = [int64]0; $docCompleted = [System.Collections.Generic.List[object]]::new()
    foreach ($ds in $docStats) { if ($ds.HasValidated -and $ds.Validated -gt 0) { $docValidatedTotal += $ds.Validated; $docCompleted.Add($ds) } }
    $escalateHits = [int64]0
    foreach ($ds in @($docStats | Where-Object { $_.Escalate })) { if ($ds.Structure) { $escalateHits += [int64]$ds.Structure } }

    $ceTotal = [int64]0; foreach ($k in $ceMatrix.Keys) { $ceTotal += $ceMatrix[$k].SharePoint + $ceMatrix[$k].OneDrive + $ceMatrix[$k].Exchange }
    $srTotal = [int64]0; foreach ($k in $searchMatrix.Keys) { $srTotal += $searchMatrix[$k].Total }
    $hiLocs = @($topRows | Where-Object { $_.Tier -and $_.Tier -le 2 }).Count
    $builtInCount = @($st.Sits | Where-Object { $_.BuiltIn }).Count
    $customUsable = @($st.Sits | Where-Object { -not $_.BuiltIn -and $_.Status -in @('Passed', 'Reused') }).Count
    $chartUseCe = ($ceTotal -gt 0)
    $chartRows = Get-ScopeChartRows -Usable $usable -CeMatrix $ceMatrix -SearchMatrix $searchMatrix -UseCe $chartUseCe

    # ---------- Masked CSV exports (language-neutral; written before the bodies so the hash appendix lists them)
    $findings = New-ScopeFindingsRows -CeRows $ceRows -LocRows $locRows -SitMeta $sitMeta -DocDefs $docDefs
    Write-ScopeCsv -Rows @($findings) -Path (Get-ScopePath $script:RunFolder @('report', 'findings.csv'))
    $bundleRows = @($itemStats.Bundles | Sort-Object { $_.HighestTier }, { $_.Location } | ForEach-Object { [ordered]@{ Workload = $_.Workload; Location = (ConvertTo-ScopeSafeCsvValue $_.Location); Item = (ConvertTo-ScopeSafeCsvValue $_.Item); HighestTier = $_.HighestTier; Bundles = $_.Bundles; SensitiveInfoTypes = (ConvertTo-ScopeSafeCsvValue $_.Sits -NoMask) } })
    Write-ScopeCsv -Rows $bundleRows -Path (Get-ScopePath $script:RunFolder @('report', 'bundles.csv'))
    $reconRows = @($recon | ForEach-Object { [ordered]@{ Location = (ConvertTo-ScopeSafeCsvValue $_.Location); Workload = $_.Workload; SensitiveInfoType = $_.Sit; ContentExplorer = $_.ContentExplorer; Search = $_.Search; Gap = $_.Flag; LikelyReason = $_.LikelyReason } })
    Write-ScopeCsv -Rows $reconRows -Path (Get-ScopePath $script:RunFolder @('report', 'reconciliation.csv'))
    $hashRows = @(); if (Test-Path -LiteralPath $hashLog) { $hashRows = @(Import-Csv -LiteralPath $hashLog) }

    # ---------- Header facts
    $targets = @($st.Scope.Targets)
    $reporter = Get-ScopeLocalIdentity
    $toolNow = Get-ScopeToolIdentity
    $reconFr = @{
        'Content Explorer found none' = 'L&#8217;Explorateur de contenu n&#8217;a rien trouv&#233;'
        'Search found none' = 'La recherche n&#8217;a rien trouv&#233;'
        'Content Explorer much higher' = 'Explorateur de contenu nettement plus &#233;lev&#233;'
        'Search much higher' = 'Recherche nettement plus &#233;lev&#233;e'
        'Content Explorer also counts Low (65) matches that searches (75+) exclude; or the items are partially indexed.' = 'L&#8217;Explorateur de contenu compte aussi les correspondances de confiance faible (65) que les recherches (75 et plus) excluent; ou les &#233;l&#233;ments sont partiellement index&#233;s.'
        'Content Explorer counts every confidence level (searches use 75+), and searches skip partially indexed items.' = 'L&#8217;Explorateur de contenu compte tous les niveaux de confiance (les recherches utilisent 75 et plus), et les recherches ignorent les &#233;l&#233;ments partiellement index&#233;s.'
        'Content Explorer counts lag the search index (up to 7 days, longer for SharePoint), or the export for this location is incomplete.' = 'Les d&#233;comptes de l&#8217;Explorateur de contenu accusent un retard sur l&#8217;index de recherche (jusqu&#8217;&#224; 7 jours, davantage pour SharePoint), ou l&#8217;exportation de cet emplacement est incompl&#232;te.'
        'Content Explorer lags the search index, or its export is incomplete.' = 'L&#8217;Explorateur de contenu accuse un retard sur l&#8217;index de recherche, ou son exportation est incompl&#232;te.'
        'Exchange: Microsoft Learn contradicts itself on SensitiveType for mailbox content at rest; trust Content Explorer here.' = 'Exchange&#160;: Microsoft Learn se contredit sur SensitiveType pour le contenu des bo&#238;tes aux lettres au repos; fiez-vous ici &#224; l&#8217;Explorateur de contenu.'
    }
    $rt = { param([string]$Text) if ($script:ReportLang -eq 'fr' -and $reconFr.ContainsKey($Text)) { return $reconFr[$Text] }; return (ConvertTo-ScopeHtml $Text -NoMask) }
    $variantLabel = { param([string]$V) if ($V -eq 'Validated') { return (Lx 'With valid SIN' 'Avec NAS valide') }; return (Lx 'Form text' 'Texte du formulaire') }
    $sitByName = { param([string]$N) if ($sitMeta.ContainsKey($N)) { return $sitMeta[$N] }; return [ordered]@{ Name = $N } }

    # ---------- Body, rendered once per language (Lx / Get-ScopeSitLabel / Format-* follow $script:ReportLang)
    $renderBody = {
        $body = New-Object System.Text.StringBuilder
        # Numbered sections: each heading registers itself for the table of contents (sections are a real sequence).
        $toc = [System.Collections.Generic.List[object]]::new()
        $secNo = @{ N = 0 }
        $lang = $script:ReportLang
        $sec = {
            param([string]$Key, [string]$Title, [string]$Letter)
            $id = '{0}-{1}' -f $lang, $Key
            if ($Letter) {
                $toc.Add([ordered]@{ Id = $id; Num = $Letter; Title = $Title; Appendix = $true })
                return ('<h2 class="sec appendix" id="{0}"><span class="sn">{1} {2}</span><span class="st">{3}</span></h2>' -f $id, (Lx 'Appendix' 'Annexe'), $Letter, $Title)
            }
            $secNo.N++
            $toc.Add([ordered]@{ Id = $id; Num = [string]$secNo.N; Title = $Title; Appendix = $false })
            return ('<h2 class="sec" id="{0}"><span class="sn">{1}</span><span class="st">{2}</span></h2>' -f $id, $secNo.N, $Title)
        }
        $ref = { param([string]$Key, [string]$Title) return ('<a href="#{0}-{1}">{2}</a>' -f $lang, $Key, $Title) }

        if ($st.Scope.Mode -eq 'TenantWide') { $scopeSummary = Lx 'Tenant-wide (all SharePoint sites, OneDrive accounts and mailboxes)' '&#192; l&#8217;&#233;chelle du locataire (tous les sites SharePoint, comptes OneDrive et bo&#238;tes aux lettres)' }
        else {
            $scopeSummary = (Lx '{0} target(s): {1} SharePoint site(s), {2} OneDrive account(s), {3} mailbox(es)' '{0} cible(s)&#160;: {1} site(s) SharePoint, {2} compte(s) OneDrive, {3} bo&#238;te(s) aux lettres') -f $targets.Count,
                @($targets | Where-Object { $_.Type -eq 'Site' }).Count, @($targets | Where-Object { $_.Type -eq 'OneDrive' }).Count, @($targets | Where-Object { $_.Type -eq 'Mailbox' }).Count
        }
        $lastCollect = Lx 'Never' 'Jamais'; if (@($st.CollectRuns).Count -gt 0) { $lastCollect = (Format-ScopeUtc @($st.CollectRuns)[-1].EndedUtc) + ' UTC' }
        $disclaimer = Lx (ConvertTo-ScopeHtml $script:DisclaimerLong -NoMask) $script:DisclaimerLongFr
        $srchDone = @($srch | Where-Object { $_.LastStatus -eq 'Completed' }).Count
        $ceDone = @($ceJobs | Where-Object { $_.Status -eq 'Complete' }).Count

        # ---------- Cover (print: full-bleed first page)
        $statusCell = '<span class="state ok">{0}</span> {1}' -f (Lx 'Complete' 'Complet'), (Lx 'every planned scan has saved results' 'chaque analyse pr&#233;vue a des r&#233;sultats enregistr&#233;s')
        if (-not $isComplete) { $statusCell = '<span class="state partial">{0}</span> {1}' -f (Lx 'Partial' 'Partiel'), ((Lx '{0} item(s) pending, listed in section 1' '{0} &#233;l&#233;ment(s) en attente, pr&#233;cis&#233;s &#224; la section 1') -f $pending.Count) }
        $facts = @(
            , @((Lx 'Status' '&#201;tat'), $statusCell)
            , @((Lx 'Scope' 'Port&#233;e'), $scopeSummary)
            , @((Lx 'Tenant' 'Locataire'), (ConvertTo-ScopeHtml (Protect-ScopeTenantId $st.Tenant.TenantId) -NoMask))
            , @((Lx 'Scans started' 'D&#233;but des analyses'), ((Format-ScopeUtc $st.CreatedUtc) + ' UTC'))
            , @((Lx 'Last collection' 'Derni&#232;re collecte'), $lastCollect)
            , @((Lx 'Report generated' 'Rapport produit'), ('{0} UTC, {1} {2}' -f $nowUtc.ToString('yyyy-MM-dd HH:mm', $inv), (Lx 'offline, by' 'hors ligne, par'), (ConvertTo-ScopeHtml $reporter.Name -NoMask)))
            , @((Lx 'Operator' 'Op&#233;rateur'), (ConvertTo-ScopeHtml $st.Operator.Name -NoMask))
            , @((Lx 'Run' 'Ex&#233;cution'), (ConvertTo-ScopeHtml $st.RunId -NoMask))
            , @((Lx 'Tool' 'Outil'), ('{0} {1}, SHA256 {2}' -f (ConvertTo-ScopeHtml $st.Tool -NoMask), (ConvertTo-ScopeHtml $script:Cfg.ToolVersion -NoMask), (ConvertTo-ScopeHtml $toolNow.ScriptSha256.Substring(0, [Math]::Min(12, $toolNow.ScriptSha256.Length)) -NoMask)))
        )
        $factsHtml = ($facts | ForEach-Object { '<dt>{0}</dt><dd>{1}</dd>' -f $_[0], $_[1] }) -join ''
        # Severity strip: detections by tier (same counting basis as the charts; Tier 4 never counted alone).
        $tierSum = @{ 1 = [int64]0; 2 = [int64]0; 3 = [int64]0 }
        foreach ($r in $chartRows) { $tv = [int]$r.Sit.Tier; if ($tierSum.ContainsKey($tv)) { $tierSum[$tv] += $r.Value } }
        $tierTotal = $tierSum[1] + $tierSum[2] + $tierSum[3]
        $sevHtml = ''
        if ($tierTotal -gt 0) {
            $tierNames = @{ 1 = (Lx 'Tier 1, critical' 'Niveau 1, critique'); 2 = (Lx 'Tier 2, high' 'Niveau 2, &#233;lev&#233;'); 3 = (Lx 'Tier 3, moderate' 'Niveau 3, mod&#233;r&#233;') }
            $segs = ''; $legend = ''
            foreach ($tv in 1, 2, 3) {
                if ($tierSum[$tv] -le 0) { continue }
                $segs += ('<span class="b{0}" style="flex-grow:{1}" title="{2}: {3}"></span>' -f $tv, $tierSum[$tv], $tierNames[$tv], (Format-ScopeNumber $tierSum[$tv]))
                $legend += ('<span><i class="b{0}"></i>{1} <b>{2}</b> ({3})</span>' -f $tv, $tierNames[$tv], (Format-ScopeNumber $tierSum[$tv]), (Format-ScopePercent $tierSum[$tv] $tierTotal))
            }
            $basis = Lx 'Content Explorer detections' 'D&#233;tections de l&#8217;Explorateur de contenu'; if (-not $chartUseCe) { $basis = Lx 'compliance search item hits' '&#233;l&#233;ments correspondants des recherches de conformit&#233;' }
            $sevHtml = ('<div class="sev"><p class="sev-title">{0} <span>({1})</span></p><div class="sevbar">{2}</div><div class="sevlegend">{3}</div></div>' -f (Lx 'What was found, by severity' 'Ce qui a &#233;t&#233; trouv&#233;, par gravit&#233;'), $basis, $segs, $legend)
        }
        $synthNote = ''
        if ($st.Synthetic) { $synthNote = ('<div class="synthetic">{0}</div>' -f (Lx 'Synthetic test data generated by tests/New-SyntheticRun.ps1. Not an investigation result.' 'Donn&#233;es de test synth&#233;tiques produites par tests/New-SyntheticRun.ps1. Ce n&#8217;est pas un r&#233;sultat d&#8217;enqu&#234;te.')) }
        $coverHtml = ('<section class="cover"><div class="cover-band"><span>{0}</span></div><div class="cover-body">{1}<p class="cover-product">Project S.C.O.P.E.</p><h1 class="cover-title">{2}</h1><p class="cover-sub">{3}</p><dl class="cover-facts">{4}</dl>{5}<p class="cover-notice">{6} {7}</p></div></section>' -f
            (Lx 'CONFIDENTIAL' 'CONFIDENTIEL'), $synthNote, (Lx 'Sensitive data location report' 'Rapport sur l&#8217;emplacement des donn&#233;es sensibles'),
            (Lx 'Where Canadian sensitive information is stored in SharePoint, OneDrive and Exchange, from Microsoft Purview classification.' 'O&#249; sont stock&#233;s les renseignements sensibles canadiens dans SharePoint, OneDrive et Exchange, selon la classification de Microsoft Purview.'),
            $factsHtml, $sevHtml, (Lx (ConvertTo-ScopeHtml $script:DisclaimerShort -NoMask) $script:DisclaimerShortFr), (Lx 'The full disclaimer is in section 1.' 'L&#8217;avis complet figure &#224; la section 1.'))

        # ---------- 1. Executive summary: intent, status, headline figures, disclaimer
        [void]$body.Append((& $sec 'summary' (Lx 'Executive summary' 'Synth&#232;se pour la direction')))
        [void]$body.Append(('<p class="lead">{0}</p>' -f (Lx 'Project S.C.O.P.E. supports the response to a suspected data exfiltration. It maps where Canadian sensitive information is stored in the Microsoft 365 locations in scope, using Microsoft Purview&#8217;s built-in detectors, so that legal, privacy and incident-response teams know which data and which locations to review first.' 'Project S.C.O.P.E. appuie l&#8217;intervention &#224; la suite d&#8217;une exfiltration de donn&#233;es pr&#233;sum&#233;e. Il rep&#232;re o&#249; des renseignements sensibles canadiens sont stock&#233;s dans les emplacements Microsoft 365 vis&#233;s, &#224; l&#8217;aide des d&#233;tecteurs int&#233;gr&#233;s de Microsoft Purview, afin que les &#233;quipes juridiques, de protection des renseignements personnels et d&#8217;intervention sachent quelles donn&#233;es et quels emplacements examiner en premier.')))
        $shows = @(
            (Lx 'Where identifiers such as social insurance, passport, health and bank account numbers and payment card data are stored, by site, OneDrive and mailbox.' 'O&#249; sont stock&#233;s des identifiants comme les num&#233;ros d&#8217;assurance sociale, de passeport, d&#8217;assurance maladie et de compte bancaire, ainsi que les donn&#233;es de cartes de paiement, par site, OneDrive et bo&#238;te aux lettres.')
            (Lx 'How severe each finding is, from Tier 1 (critical) to Tier 4 (low), and which files combine several identifiers.' 'La gravit&#233; de chaque constat, du niveau 1 (critique) au niveau 4 (faible), et les fichiers qui r&#233;unissent plusieurs identifiants.')
            (Lx 'Which official forms (T4, RL-1, TD1 and others) are present, and what could not be scanned.' 'Les formulaires officiels pr&#233;sents (T4, relev&#233; 1, TD1 et autres) et ce qui n&#8217;a pas pu &#234;tre analys&#233;.')
        )
        $notShows = @(
            (Lx 'Whether the data was accessed, copied or exfiltrated: no audit-log analysis was performed.' 'Si les donn&#233;es ont &#233;t&#233; consult&#233;es, copi&#233;es ou exfiltr&#233;es&#160;: aucune analyse du journal d&#8217;audit n&#8217;a &#233;t&#233; effectu&#233;e.')
            (Lx 'Whose data it is: counts are detections, not individuals.' '&#192; qui appartiennent les donn&#233;es&#160;: les d&#233;comptes sont des d&#233;tections, non des personnes.')
            (Lx 'A legal determination of breach, risk of harm or notification obligations. The separate guide <a href="breach-guide.html">breach-guide.html</a> gives general information on those obligations.' 'Une d&#233;termination juridique d&#8217;atteinte, de risque de pr&#233;judice ou d&#8217;obligations de notification. Le guide distinct <a href="breach-guide.html?lang=fr">breach-guide.html</a> donne de l&#8217;information g&#233;n&#233;rale sur ces obligations.')
        )
        [void]$body.Append(('<div class="intent"><div><h3>{0}</h3><ul>{1}</ul></div><div><h3>{2}</h3><ul>{3}</ul></div></div>' -f (Lx 'What this report shows' 'Ce que montre ce rapport'), (($shows | ForEach-Object { "<li>$_</li>" }) -join ''), (Lx 'What it does not show' 'Ce qu&#8217;il ne montre pas'), (($notShows | ForEach-Object { "<li>$_</li>" }) -join '')))
        [void]$body.Append(('<p class="note">{0}</p>' -f (Lx 'No file or message was modified: searches are statistics only and auto-labeling ran in simulation, so no label was applied.' 'Aucun fichier ni message n&#8217;a &#233;t&#233; modifi&#233;&#160;: les recherches sont statistiques seulement et l&#8217;&#233;tiquetage automatique a fonctionn&#233; en simulation; aucune &#233;tiquette n&#8217;a &#233;t&#233; appliqu&#233;e.')))
        $progress = (Lx 'Searches completed: {0} of {1}. Content Explorer exports complete: {2} of {3}.' 'Recherches termin&#233;es&#160;: {0} sur {1}. Exportations de l&#8217;Explorateur de contenu termin&#233;es&#160;: {2} sur {3}.') -f $srchDone, $srch.Count, $ceDone, $ceJobs.Count
        if ($isComplete) {
            [void]$body.Append(('<div class="callout ok"><h3>{0}</h3><p>{1} {2}</p></div>' -f (Lx 'Scan status: complete' '&#201;tat des analyses&#160;: complet'), (Lx 'Every planned scan has saved results in this folder.' 'Chaque analyse pr&#233;vue a des r&#233;sultats enregistr&#233;s dans ce dossier.'), $progress))
        }
        else {
            [void]$body.Append(('<div class="callout partial"><h3>{0}</h3><p>{1}</p><ul>' -f (Lx 'Scan status: partial' '&#201;tat des analyses&#160;: partiel'), (Lx 'The results below are incomplete until these items finish:' 'Les r&#233;sultats ci-dessous sont incomplets tant que ces &#233;l&#233;ments ne sont pas termin&#233;s&#160;:')))
            foreach ($p in $pending) { [void]$body.Append(('<li>{0}</li>' -f (Lx $p.En $p.Fr))) }
            [void]$body.Append(('</ul><p>{0}</p></div>' -f $progress))
        }
        $tierText = Lx 'None' 'Aucune'; if ($highestTier) { $tierText = (Lx 'Tier {0}' 'Niveau {0}') -f $highestTier }
        $fig1 = '<div><b>{0}</b><span>{1}</span></div>' -f (Format-ScopeNumber $ceTotal), (Lx 'Content Explorer detections' 'D&#233;tections de l&#8217;Explorateur de contenu')
        if ($itemLevel) { $fig1 = '<div><b>{0}</b><span>{1}</span></div>' -f (Format-ScopeNumber $ic.Tier12Files), (Lx 'files with Tier 1 or 2 detections' 'fichiers avec d&#233;tections de niveau 1 ou 2') }
        [void]$body.Append(('<div class="figures">{0}<div><b>{1}</b><span>{2}</span></div><div><b>{3}</b><span>{4}</span></div><div><b>{5}</b><span>{6}</span></div></div>' -f $fig1,
                (Format-ScopeNumber $hiLocs), (Lx 'locations with Tier 1 or 2 detections' 'emplacements avec d&#233;tections de niveau 1 ou 2'),
                (Format-ScopeNumber $srTotal), (Lx 'items found by compliance searches' '&#233;l&#233;ments trouv&#233;s par les recherches de conformit&#233;'),
                $tierText, (Lx 'highest severity observed' 'gravit&#233; la plus &#233;lev&#233;e observ&#233;e')))
        [void]$body.Append(('<div class="callout disclaimer"><h3>{0}</h3><p>{1}</p></div>' -f (Lx 'Disclaimer' 'Avis de non-responsabilit&#233;'), $disclaimer))

        # ---------- 2. Key findings and executive charts
        [void]$body.Append((& $sec 'findings' (Lx 'Key findings' 'Constats principaux')))
        [void]$body.Append('<ul class="findings">')
        if ($escalateHits -gt 0) { [void]$body.Append(('<li class="flag">{0}</li>' -f ((Lx '<b>Escalate:</b> {0} item(s) match Certificate of Indian Status text. Do not handle routinely; escalate per the engagement plan and review each hit (policy text also matches).' '<b>Signalement prioritaire&#160;:</b> {0} &#233;l&#233;ment(s) correspondent au texte du certificat de statut d&#8217;Indien. Ne pas traiter de fa&#231;on routini&#232;re; faire remonter selon le plan de mission et examiner chaque correspondance (les textes de politiques correspondent aussi).') -f (Format-ScopeNumber $escalateHits)))) }
        if ($cardHits -gt 0) { [void]$body.Append(('<li class="flag">{0}</li>' -f ((Lx '<b>Payment card data indicated</b> by card-related detectors: engage the PCI DSS and card-brand incident review (see {0}).' '<b>Donn&#233;es de cartes de paiement signal&#233;es</b> par les d&#233;tecteurs li&#233;s aux cartes&#160;: amorcer l&#8217;examen d&#8217;incident PCI DSS et des marques de cartes (voir {0}).') -f (& $ref 'counsel' (Lx 'Handling and flags for counsel' 'Traitement et points &#224; signaler aux conseillers juridiques'))))) }
        if ($itemLevel) {
            $orName = ''; if ($ic.HasNames) { $orName = Lx ' or name' ' ou un nom' }
            [void]$body.Append(('<li>{0}</li>' -f ((Lx '<b>{1} files</b> hold {0} detections; {2} of them combine two or more strong identifiers and {3} hold a SIN with an address{4} (masked list: report\bundles.csv).' '<b>{1} fichiers</b> contiennent {0} d&#233;tections; {2} d&#8217;entre eux r&#233;unissent au moins deux identifiants forts et {3} contiennent un NAS avec une adresse{4} (liste masqu&#233;e&#160;: report\bundles.csv).') -f (Format-ScopeNumber $ceTotal), (Format-ScopeNumber $ic.UniqueFiles), (Format-ScopeNumber $ic.MultiStrong), (Format-ScopeNumber $ic.SinWithAddressOrName), $orName)))
        }
        if ($docCompleted.Count -gt 0) {
            $byCount = @($docCompleted | Sort-Object { [int64]$_.Validated } -Descending)
            $topDocs = @($byCount | Select-Object -First 3 | ForEach-Object { '{0} ({1})' -f (Get-ScopeDocTypeField $_.Def 'Name'), (Format-ScopeNumber $_.Validated) }) -join '; '
            $more = ''; if ($byCount.Count -gt 3) { $more = (Lx ', and {0} other form type(s)' ', et {0} autre(s) type(s) de formulaire') -f ($byCount.Count - 3) }
            [void]$body.Append(('<li>{0}</li>' -f ((Lx '<b>{0} completed tax or hiring forms with a valid SIN</b>, mostly {1}{2}. Completed TD1 and TP-1015.3 forms combine name, date of birth and SIN (see {3}).' '<b>{0} formulaires fiscaux ou d&#8217;embauche remplis avec un NAS valide</b>, surtout {1}{2}. Les formulaires TD1 et TP-1015.3 remplis r&#233;unissent le nom, la date de naissance et le NAS (voir {3}).') -f (Format-ScopeNumber $docValidatedTotal), $topDocs, $more, (& $ref 'docs' (Lx 'Document types and coverage' 'Types de documents et couverture')))))
        }
        if ($topSorted.Count -gt 0) {
            $top3 = @($topSorted | Select-Object -First 3 | ForEach-Object { ConvertTo-ScopeHtml $_.Location })
            [void]$body.Append(('<li>{0}</li>' -f ((Lx '<b>Review first:</b> {0} (see {1}).' '<b>&#192; examiner en premier&#160;:</b> {0} (voir {1}).') -f ($top3 -join '; '), (& $ref 'top' (Lx 'Top locations' 'Principaux emplacements')))))
        }
        if ($unindexedTotal -gt 0 -or $imagesTotal -gt 0) {
            $un = Lx 'an unknown number of' 'un nombre inconnu d&#8217;'; if ($unindexedKnown) { $un = Format-ScopeNumber $unindexedTotal }
            [void]$body.Append(('<li>{0}</li>' -f ((Lx '<b>Not evaluated:</b> {0} partially indexed item(s) and {1} image file(s) are invisible to both detectors and keyword searches (see {2}).' '<b>Non &#233;valu&#233;s&#160;:</b> {0} &#233;l&#233;ment(s) partiellement index&#233;(s) et {1} fichier(s) image &#233;chappent aux d&#233;tecteurs comme aux recherches par mots cl&#233;s (voir {2}).') -f $un, (Format-ScopeNumber $imagesTotal), (& $ref 'docs' (Lx 'Document types and coverage' 'Types de documents et couverture')))))
        }
        [void]$body.Append(('<li>{0}</li></ul>' -f ((Lx 'Detectors: {0} Microsoft built-in type(s) and {1} custom type(s); custom results stay pending until existing content is re-indexed (see {2}).' 'D&#233;tecteurs&#160;: {0} type(s) int&#233;gr&#233;(s) de Microsoft et {1} type(s) personnalis&#233;(s); les r&#233;sultats personnalis&#233;s restent en attente jusqu&#8217;&#224; la r&#233;indexation du contenu existant (voir {2}).') -f $builtInCount, $customUsable, (& $ref 'ids' (Lx 'Identifiers evaluated' 'Identifiants &#233;valu&#233;s')))))
        [void]$body.Append(('<p class="note">{0}</p>' -f (Lx 'Counts overlap: one item can count under several sensitive info types and in several sources. Detection totals are not unique items; unique-file figures come from Content Explorer item records.' 'Les d&#233;comptes se chevauchent&#160;: un &#233;l&#233;ment peut compter sous plusieurs types d&#8217;information sensible et dans plusieurs sources. Les totaux de d&#233;tections ne sont pas des &#233;l&#233;ments distincts; les nombres de fichiers distincts proviennent des enregistrements de l&#8217;Explorateur de contenu.')))
        [void]$body.Append(('<h3>{0}</h3>' -f (Lx 'Sensitive information at a glance' 'Aper&#231;u des informations sensibles')))
        [void]$body.Append((New-ScopeChartSection -Rows $chartRows -UseCe $chartUseCe))

        # ---------- SIT by location (Content Explorer)
        $hSit = Lx 'Sensitive info type' 'Type d&#8217;information sensible'
        $hTier = Lx 'Tier' 'Niveau'
        [void]$body.Append(('{0}<p class="note">{1}</p>' -f (& $sec 'ce' (Lx 'Sensitive information by location: Content Explorer' 'Informations sensibles par emplacement&#160;: Explorateur de contenu')), (Lx 'Item counts per workload from Content Explorer (indexed classification; counts can lag up to 7 days). * = export not complete.' 'Nombre d&#8217;&#233;l&#233;ments par charge de travail selon l&#8217;Explorateur de contenu (classification index&#233;e; les d&#233;comptes peuvent accuser jusqu&#8217;&#224; 7 jours de retard). * = exportation non termin&#233;e.')))
        $rowsA = [System.Collections.Generic.List[object]]::new()
        foreach ($s in @($usable | Sort-Object { [int]$_.Tier }, { [string]$_.Name })) {
            $m = $ceMatrix[$s.Name]
            $flag = ''; if ($m -and $m.Incomplete) { $flag = ' *' }
            $sp = $null; $od = $null; $ex = $null; $tt = $null
            if ($m) { $sp = $m.SharePoint; $od = $m.OneDrive; $ex = $m.Exchange; $tt = $sp + $od + $ex }
            $label = Get-ScopeSitLabel -Sit $s -WithOriginal
            if (-not $s.BuiltIn) { $label += (' <span class="pill">{0}</span>' -f (Lx 'custom - pending' 'personnalis&#233; &#8211; en attente')) }
            $rowsA.Add(@($label, (Get-ScopeTierBadge $s.Tier), (Format-ScopeNumber $sp), (Format-ScopeNumber $od), (Format-ScopeNumber $ex), ((Format-ScopeNumber $tt) + $flag)))
        }
        [void]$body.Append((New-ScopeHtmlTable -Headers @($hSit, $hTier, 'SharePoint', 'OneDrive', 'Exchange', 'Total') -Rows $rowsA -Numeric @(2, 3, 4, 5) -Empty (Lx 'Content Explorer was not run.' 'L&#8217;Explorateur de contenu n&#8217;a pas &#233;t&#233; ex&#233;cut&#233;.')))

        # ---------- Unique files and co-occurrence (Content Explorer item level)
        [void]$body.Append(('<h3>{0}</h3>' -f (Lx 'Unique files and co-occurrence (Content Explorer, item level)' 'Fichiers distincts et cooccurrences (Explorateur de contenu, niveau des fichiers)')))
        if (-not $itemLevel) {
            $why = Lx 'Content Explorer was not run or returned no records.' 'L&#8217;Explorateur de contenu n&#8217;a pas &#233;t&#233; ex&#233;cut&#233; ou n&#8217;a renvoy&#233; aucun enregistrement.'
            if ($ic.RowsWithoutItem -gt 0) { $why = (Lx '{0} Content Explorer record(s) have no recognised item column, so files cannot be de-duplicated. Run Probe to see the real column names and add them to $script:CeItemColumns.' '{0} enregistrement(s) de l&#8217;Explorateur de contenu n&#8217;ont pas de colonne d&#8217;&#233;l&#233;ment reconnue; les fichiers ne peuvent donc pas &#234;tre d&#233;doublonn&#233;s. Ex&#233;cutez Probe pour voir les vrais noms de colonnes et ajoutez-les &#224; $script:CeItemColumns.') -f (Format-ScopeNumber $ic.RowsWithoutItem) }
            [void]$body.Append(('<p class="note">{0} {1}</p>' -f (Lx 'Not available:' 'Non disponible&#160;:'), $why))
        }
        else {
            # Keys match the bundle names written by Get-ScopeCeItemStats (English, also used in bundles.csv).
            $bundleTypes = @(
                @{ Key = 'Two or more strong identifiers'; Fr = 'Au moins deux identifiants forts'; N = $ic.MultiStrong; Note = (Lx 'Tier 1-2 SITs of different types in the same file' 'Types de niveau 1 ou 2 diff&#233;rents dans le m&#234;me fichier') }
                @{ Key = 'SIN with address or name'; Fr = 'NAS avec adresse ou nom'; N = $ic.SinWithAddressOrName; Note = $(if ($ic.HasNames) { Lx 'Canada SIN plus a physical address or a full name (All full names)' 'NAS du Canada plus une adresse ou un nom complet (Tous les noms complets)' } else { Lx 'Canada SIN plus a physical address (names not exported; Kickoff -IncludeNames)' 'NAS du Canada plus une adresse (noms non export&#233;s; Kickoff -IncludeNames)' }) }
                @{ Key = 'SIN, address and name'; Fr = 'NAS, adresse et nom'; N = $(if ($ic.HasNames) { $ic.SinAddressName } else { $null }); Note = $(if ($ic.HasNames) { Lx 'Identity bundle from built-in detectors only' 'Ensemble d&#8217;identit&#233; issu des seuls d&#233;tecteurs int&#233;gr&#233;s' } else { Lx 'Not evaluated: run Kickoff with -IncludeNames (Selected scope)' 'Non &#233;valu&#233;&#160;: ex&#233;cutez Kickoff avec -IncludeNames (port&#233;e S&#233;lection)' }) }
                @{ Key = 'Government ID with financial data'; Fr = 'Identifiant gouvernemental avec donn&#233;es financi&#232;res'; N = $ic.GovIdWithFinancial; Note = (Lx 'SIN, passport, licence or health number plus bank, card or IBAN' 'NAS, passeport, permis ou num&#233;ro d&#8217;assurance maladie plus un num&#233;ro bancaire, de carte ou IBAN') }
            )
            $rowsU = [System.Collections.Generic.List[object]]::new()
            $rowsU.Add(@(('<b>{0}</b>' -f (Lx 'Unique files with any detection' 'Fichiers distincts avec au moins une d&#233;tection')), (Format-ScopeNumber $ic.UniqueFiles), '', (Lx 'De-duplicated across SITs by workload, location and item' 'D&#233;doublonn&#233;s entre les types selon la charge de travail, l&#8217;emplacement et l&#8217;&#233;l&#233;ment')))
            $rowsU.Add(@(('<b>{0}</b>' -f (Lx 'Unique files with Tier 1-2 detections' 'Fichiers distincts avec d&#233;tections de niveau 1 ou 2')), (Format-ScopeNumber $ic.Tier12Files), '', ''))
            foreach ($bt in $bundleTypes) {
                $locs = @($itemStats.Bundles | Where-Object { $_.Bundles -like ('*' + $bt.Key + '*') } | Group-Object { Get-ScopeSiteFromUrl $_.Location } | Sort-Object Count -Descending | Select-Object -First 3 | ForEach-Object { ('{0} ({1})' -f (ConvertTo-ScopeHtml $_.Name), (Format-ScopeNumber $_.Count)) })
                $rowsU.Add(@((Lx (ConvertTo-ScopeHtml $bt.Key -NoMask) $bt.Fr), (Format-ScopeNumber $bt.N), ($locs -join '<br>'), $bt.Note))
            }
            [void]$body.Append((New-ScopeHtmlTable -Headers @((Lx 'Measure' 'Mesure'), (Lx 'Files' 'Fichiers'), (Lx 'Top locations (files)' 'Principaux emplacements (fichiers)'), (Lx 'Definition' 'D&#233;finition')) -Rows $rowsU -Numeric @(1)))
            $partial = ''; if ($ic.RowsWithoutItem -gt 0) { $partial = (Lx ' {0} record(s) had no item column and are excluded.' ' {0} enregistrement(s) sans colonne d&#8217;&#233;l&#233;ment sont exclus.') -f (Format-ScopeNumber $ic.RowsWithoutItem) }
            [void]$body.Append(('<p class="note">{0}{1}</p>' -f (Lx 'Content Explorer only. A file counts once however many SITs it holds. Bundles show which files to review first; the masked file list is in report\bundles.csv.' 'Explorateur de contenu seulement. Un fichier compte une seule fois, quel que soit le nombre de types qu&#8217;il contient. Les ensembles indiquent les fichiers &#224; examiner en premier; la liste masqu&#233;e des fichiers se trouve dans report\bundles.csv.'), $partial))
        }

        # ---------- Compliance search statistics
        [void]$body.Append(('{0}<p class="note">{1}</p>' -f (& $sec 'search' (Lx 'Sensitive information by location: compliance searches' 'Informations sensibles par emplacement&#160;: recherches de conformit&#233;')), (Lx 'Statistics-only searches (no preview, no export) using SensitiveType at Medium/High confidence. Partially indexed items are not evaluated.' 'Recherches statistiques seulement (sans aper&#231;u ni exportation) avec SensitiveType &#224; confiance moyenne ou &#233;lev&#233;e. Les &#233;l&#233;ments partiellement index&#233;s ne sont pas &#233;valu&#233;s.')))
        $rowsB = [System.Collections.Generic.List[object]]::new()
        foreach ($s in @($usable | Sort-Object { [int]$_.Tier }, { [string]$_.Name })) {
            if (-not $searchMatrix.ContainsKey($s.Name)) { continue }
            $m = $searchMatrix[$s.Name]
            $rowsB.Add(@((Get-ScopeSitLabel -Sit $s -WithOriginal), (Format-ScopeNumber $m.Exchange), (Format-ScopeNumber $m.SharePoint), (Format-ScopeNumber $m.OneDrive), (Format-ScopeNumber $m.Total), (Format-ScopeBytes $m.Size), ('{0}/{1}' -f $m.Done, $m.All)))
        }
        [void]$body.Append((New-ScopeHtmlTable -Headers @($hSit, (Lx 'Exchange items' '&#201;l&#233;ments Exchange'), (Lx 'SharePoint items' '&#201;l&#233;ments SharePoint'), (Lx 'OneDrive items' '&#201;l&#233;ments OneDrive'), (Lx 'Total items' 'Total des &#233;l&#233;ments'), (Lx 'Size' 'Taille'), (Lx 'Searches done' 'Recherches termin&#233;es')) -Rows $rowsB -Numeric @(1, 2, 3, 4, 5) -NoWrap @(6) -Empty (Lx 'No compliance search results saved.' 'Aucun r&#233;sultat de recherche de conformit&#233; enregistr&#233;.')))

        # ---------- Reconciliation between Content Explorer and searches
        [void]$body.Append(('<h3>{0}</h3>' -f (Lx 'Source reconciliation (Content Explorer vs compliance search)' 'Rapprochement des sources (Explorateur de contenu et recherche de conformit&#233;)')))
        if (@($recon).Count -eq 0) {
            [void]$body.Append(('<p class="note">{0}</p>' -f (Lx 'No large gaps between the two sources for SITs where both completed (or one source was not run).' 'Aucun &#233;cart important entre les deux sources pour les types o&#249; les deux sont termin&#233;es (ou une source n&#8217;a pas &#233;t&#233; ex&#233;cut&#233;e).')))
        }
        else {
            $rowsR = @($recon | Sort-Object { [Math]::Abs([int64]$_.ContentExplorer - [int64]$_.Search) } -Descending | Select-Object -First 25 | ForEach-Object {
                    , @((ConvertTo-ScopeHtml $_.Location), (Get-ScopeSitLabel -Sit (& $sitByName $_.Sit)), (Format-ScopeNumber $_.ContentExplorer), (Format-ScopeNumber $_.Search), (& $rt $_.Flag), (& $rt $_.LikelyReason)) })
            [void]$body.Append((New-ScopeHtmlTable -Headers @((Lx 'Location' 'Emplacement'), $hSit, (Lx 'CE items' '&#201;l&#233;ments EC'), (Lx 'Search items' '&#201;l&#233;ments recherche'), (Lx 'Gap' '&#201;cart'), (Lx 'Likely reason' 'Cause probable')) -Rows $rowsR -Numeric @(2, 3)))
            [void]$body.Append(('<p class="note">{0}</p>' -f ((Lx '{0} location / SIT pair(s) differ by a factor of {1} or more, or one source found nothing (minimum {2} items). Full list: report\reconciliation.csv.' '{0} paire(s) emplacement / type diff&#232;rent d&#8217;un facteur de {1} ou plus, ou une source n&#8217;a rien trouv&#233; (minimum de {2} &#233;l&#233;ments). Liste compl&#232;te&#160;: report\reconciliation.csv.') -f @($recon).Count, $script:Cfg.ReconcileRatio, $script:Cfg.ReconcileMinItems)))
        }

        # ---------- Top locations
        [void]$body.Append(('{0}<p class="note">{1}</p>' -f (& $sec 'top' (Lx 'Top locations' 'Principaux emplacements')), (Lx 'Ranked by highest tier, then number of distinct sensitive info types, then items. Item URLs are rolled up to their site or OneDrive root.' 'Class&#233;s par niveau le plus &#233;lev&#233;, puis par nombre de types distincts, puis par nombre d&#8217;&#233;l&#233;ments. Les URL des &#233;l&#233;ments sont regroup&#233;es au niveau du site ou de la racine OneDrive.')))
        $rowsD = [System.Collections.Generic.List[object]]::new()
        foreach ($t in @($topSorted | Select-Object -First 25)) {
            $sitCell = @($t.SitList | ForEach-Object { Get-ScopeSitLabel -Sit (& $sitByName $_) }) -join '; '
            $rowsD.Add(@((ConvertTo-ScopeHtml $t.Location), (ConvertTo-ScopeHtml $t.Workload -NoMask), (Get-ScopeTierBadge $t.Tier), (Format-ScopeNumber $t.Distinct), (Format-ScopeNumber $t.Ce), (Format-ScopeNumber $t.Search), (Format-ScopeNumber $t.Sim), ('<span class="sitlist">{0}</span>' -f $sitCell)))
        }
        [void]$body.Append((New-ScopeHtmlTable -Headers @((Lx 'Location' 'Emplacement'), (Lx 'Workload' 'Charge de travail'), (Lx 'Highest tier' 'Niveau le plus &#233;lev&#233;'), (Lx 'Distinct SITs' 'Types distincts'), (Lx 'CE items' '&#201;l&#233;ments EC'), (Lx 'Search items' '&#201;l&#233;ments recherche'), (Lx 'Simulation items' '&#201;l&#233;ments simulation'), (Lx 'Sensitive info types' 'Types d&#8217;information sensible')) -Rows $rowsD -Numeric @(3, 4, 5, 6) -Class 'toploc' -Empty (Lx 'No location-level data saved yet.' 'Aucune donn&#233;e par emplacement enregistr&#233;e pour l&#8217;instant.')))

        # ---------- Combination findings
        [void]$body.Append(('{0}' -f (& $sec 'combo' (Lx 'Combination findings' 'Constatations de combinaison'))))
        $combos = @($customDefs | Where-Object { $_.Combination })
        if ($combos.Count -eq 0) {
            [void]$body.Append(('<p>{0}</p>' -f (Lx '<b>Not evaluated.</b> The combination SITs (PAN + expiry + CVV; SIN + date of birth + postal code) were not requested for this run (Kickoff -IncludeCustomSits).' '<b>Non &#233;valu&#233;.</b> Les types de combinaison (num&#233;ro de carte + expiration + CVV; NAS + date de naissance + code postal) n&#8217;ont pas &#233;t&#233; demand&#233;s pour cette ex&#233;cution (Kickoff -IncludeCustomSits).')))
        }
        else {
            $rowsE = [System.Collections.Generic.List[object]]::new()
            foreach ($c in $combos) {
                if ($c.Status -notin @('Passed', 'Reused')) {
                    $rowsE.Add(@((Get-ScopeSitLabel -Sit $c -WithOriginal), ('{0} {1}' -f (Lx '<b>Not evaluated</b> - status' '<b>Non &#233;valu&#233;</b> &#8211; &#233;tat'), (ConvertTo-ScopeHtml $c.Status -NoMask)), '-', '-', '-'))
                    continue
                }
                $ce = $ceMatrix[$c.Name]; $se = $searchMatrix[$c.Name]
                $ceN = $null; if ($ce) { $ceN = $ce.SharePoint + $ce.OneDrive + $ce.Exchange }
                $seN = $null; if ($se) { $seN = $se.Total }
                $locs = @($topRows | Where-Object { $_.Sits -like ('*' + $c.Name + '*') } | Sort-Object { $_.Ce + $_.Search } -Descending | Select-Object -First 5 | ForEach-Object { ConvertTo-ScopeHtml $_.Location })
                $rowsE.Add(@((Get-ScopeSitLabel -Sit $c -WithOriginal), (Lx 'Evaluated - <span class="pill">pending re-indexing</span>' '&#201;valu&#233; &#8211; <span class="pill">r&#233;indexation en attente</span>'), (Format-ScopeNumber $ceN), (Format-ScopeNumber $seN), ($locs -join '<br>')))
            }
            [void]$body.Append((New-ScopeHtmlTable -Headers @((Lx 'Combination SIT' 'Type de combinaison'), (Lx 'Status' '&#201;tat'), (Lx 'CE items' '&#201;l&#233;ments EC'), (Lx 'Search items' '&#201;l&#233;ments recherche'), (Lx 'Top locations' 'Principaux emplacements')) -Rows $rowsE -Numeric @(2, 3)))
            [void]$body.Append(('<p class="note">{0}</p>' -f (Lx 'Names cannot be required inside a custom SIT; corroborate names during review. A zero count is not evidence of absence: existing content is only classified with custom SITs after re-indexing or on-demand classification.' 'Les noms ne peuvent pas &#234;tre exig&#233;s dans un type personnalis&#233;; corroborez-les lors de l&#8217;examen. Un d&#233;compte nul ne prouve pas l&#8217;absence&#160;: le contenu existant n&#8217;est class&#233; avec les types personnalis&#233;s qu&#8217;apr&#232;s une r&#233;indexation ou une classification &#224; la demande.')))
        }

        # ---------- Supporting layers
        [void]$body.Append(('{0}<h3>{1}</h3>' -f (& $sec 'docs' (Lx 'Document types and coverage' 'Types de documents et couverture')), (Lx 'Document types (official forms and statements)' 'Types de documents (formulaires et relev&#233;s officiels)')))
        [void]$body.Append(('<p class="note">{0}</p>' -f (Lx '<b>Form text</b> = items whose text matches the form title AND its printed box or section labels (blank templates and guides included). <b>With valid SIN</b> = the same query AND the built-in Canada SIN SIT at Medium confidence or higher: completed forms. <b>Form text only</b> = the difference: mostly blank templates, guides and copies without a SIN. Workloads: Exchange / SharePoint / OneDrive. Definitions and sources are in the appendix.' '<b>Texte du formulaire</b> = &#233;l&#233;ments dont le texte correspond au titre du formulaire ET &#224; ses libell&#233;s imprim&#233;s de cases ou de sections (mod&#232;les vierges et guides compris). <b>Avec NAS valide</b> = la m&#234;me requ&#234;te ET le type int&#233;gr&#233; NAS du Canada &#224; confiance moyenne ou plus&#160;: formulaires remplis. <b>Texte seulement</b> = la diff&#233;rence&#160;: surtout des mod&#232;les vierges, des guides et des copies sans NAS. Charges de travail&#160;: Exchange / SharePoint / OneDrive. Les d&#233;finitions et les sources figurent en annexe.')))
        $rowsF = [System.Collections.Generic.List[object]]::new()
        foreach ($ds in $docStats) {
            $wl = '{0} / {1} / {2}' -f (Format-ScopeNumber $ds.ByWl.Exchange), (Format-ScopeNumber $ds.ByWl.SharePoint), (Format-ScopeNumber $ds.ByWl.OneDrive)
            $val = Lx 'n/a' 's.&#160;o.'; if ($ds.HasValidated) { $val = Format-ScopeNumber $ds.Validated }
            $only = '-'; if ($ds.HasValidated -and $ds.StructureDone -and $ds.ValidatedDone -and $null -ne $ds.Structure -and $null -ne $ds.Validated) { $only = Format-ScopeNumber ([Math]::Max([int64]0, $ds.Structure - $ds.Validated)) }
            $nameCell = '{0}<br><span class="cat">{1}</span>' -f (Get-ScopeDocTypeField $ds.Def 'Name'), (Get-ScopeDocTypeField $ds.Def 'Category')
            $rowsF.Add(@($nameCell, (Get-ScopeTierBadge $ds.Tier), $wl, (Format-ScopeNumber $ds.Structure), $val, $only, ('{0}/{1}' -f $ds.Done, $ds.Searches)))
        }
        [void]$body.Append((New-ScopeHtmlTable -Headers @((Lx 'Document type' 'Type de document'), $hTier, (Lx 'Form text (EXO / SPO / ODB)' 'Texte du formulaire (EXO / SPO / ODB)'), (Lx 'Form text' 'Texte du formulaire'), (Lx 'With valid SIN' 'Avec NAS valide'), (Lx 'Form text only' 'Texte seulement'), (Lx 'Searches done' 'Recherches termin&#233;es')) -Rows $rowsF -Numeric @(3, 4, 5) -NoWrap @(2, 6) -Class 'docs' -Empty (Lx 'Document-type searches were not run.' 'Les recherches de types de documents n&#8217;ont pas &#233;t&#233; ex&#233;cut&#233;es.')))
        [void]$body.Append(('<p class="note">{0}</p>' -f (Lx 'Document-type hits are supporting evidence, not identifier detections, and they overlap with the SIT counts above. Exchange: Microsoft Learn contradicts itself on whether SensitiveType matches mailbox content at rest, so treat a zero <i>With valid SIN</i> count for mailboxes as not evaluated. Keyword matching is case-insensitive; telecom statements exclude business-branded carrier invoices but still include employee expense claims. Weak identifiers (postal code, phone number, VIN, physical address) are used only as corroboration inside combination SITs and are never reported on their own.' 'Les correspondances de types de documents sont des &#233;l&#233;ments de preuve d&#8217;appui, non des d&#233;tections d&#8217;identifiants, et elles chevauchent les d&#233;comptes de types ci-dessus. Exchange&#160;: Microsoft Learn se contredit sur la capacit&#233; de SensitiveType &#224; trouver le contenu des bo&#238;tes aux lettres au repos; consid&#233;rez donc un d&#233;compte <i>Avec NAS valide</i> nul pour les bo&#238;tes aux lettres comme non &#233;valu&#233;. La recherche par mots cl&#233;s ne tient pas compte de la casse; les relev&#233;s de t&#233;l&#233;communications excluent les factures au nom d&#8217;entreprises, mais incluent les demandes de remboursement de d&#233;penses d&#8217;employ&#233;s. Les identifiants faibles (code postal, num&#233;ro de t&#233;l&#233;phone, NIV, adresse) servent seulement de corroboration dans les types de combinaison et ne sont jamais rapport&#233;s seuls.')))

        # ---------- Coverage: what was not evaluated
        [void]$body.Append(('<h3>{0}</h3>' -f (Lx 'Coverage: what was not evaluated' 'Couverture&#160;: ce qui n&#8217;a pas &#233;t&#233; &#233;valu&#233;')))
        $rowsV = [System.Collections.Generic.List[object]]::new()
        foreach ($cv in $coverage) {
            $img = Lx 'n/a' 's.&#160;o.'
            if ($cv.ImageSearch) { $img = Format-ScopeNumber $cv.ImageFiles; if (-not $cv.ImageDone -and $null -ne $cv.ImageFiles) { $img += ' *' } }
            $un = Lx 'not reported' 'non communiqu&#233;'; if ($null -ne $cv.UnindexedItems) { $un = Format-ScopeNumber $cv.UnindexedItems }
            $rowsV.Add(@(('B{0:D2}' -f [int]$cv.Batch), (ConvertTo-ScopeHtml $cv.Workload -NoMask), (Format-ScopeNumber $cv.Locations), $un, (Format-ScopeBytes $cv.UnindexedBytes), $img))
        }
        [void]$body.Append((New-ScopeHtmlTable -Headers @((Lx 'Batch' 'Lot'), (Lx 'Workload' 'Charge de travail'), (Lx 'Locations' 'Emplacements'), (Lx 'Partially indexed items' '&#201;l&#233;ments partiellement index&#233;s'), (Lx 'Their size' 'Leur taille'), (Lx 'Image files' 'Fichiers image')) -Rows $rowsV -Numeric @(2, 3, 4, 5) -Empty (Lx 'Compliance searches were not run.' 'Les recherches de conformit&#233; n&#8217;ont pas &#233;t&#233; ex&#233;cut&#233;es.')))
        $imgLocs = @($locRows | Where-Object { $_.Kind -eq 'Coverage' -and [int64]$_.Items -gt 0 } | Sort-Object { [int64]$_.Items } -Descending | Select-Object -First 10 | ForEach-Object { ('{0} ({1})' -f (ConvertTo-ScopeHtml $_.Location), (Format-ScopeNumber $_.Items)) })
        if ($imgLocs.Count -gt 0) { [void]$body.Append(('<p class="note"><b>{0}</b> {1}</p>' -f (Lx 'Most image files:' 'Emplacements comptant le plus de fichiers image&#160;:'), ($imgLocs -join '; '))) }
        [void]$body.Append(('<p class="note">{0}</p>' -f (Lx 'Partially indexed items (encrypted, password-protected, oversized or unsupported files) are skipped by SensitiveType and keyword searches; the figure is the largest reported by any search in the batch. Image files (photos, scans saved as images) hold no searchable text unless Purview OCR is enabled; scanned PDFs are not counted separately and have the same problem. Signed forms such as TD1s are often scanned. Purview OCR is billed per image or PDF page through pay-as-you-go; confirm whether it reprocesses files already stored before relying on it. * = search not completed.' 'Les &#233;l&#233;ments partiellement index&#233;s (fichiers chiffr&#233;s, prot&#233;g&#233;s par mot de passe, trop volumineux ou non pris en charge) sont ignor&#233;s par SensitiveType et par les recherches par mots cl&#233;s; le chiffre indiqu&#233; est le plus &#233;lev&#233; rapport&#233; par une recherche du lot. Les fichiers image (photos, num&#233;risations enregistr&#233;es comme images) ne contiennent aucun texte consultable sans la ROC de Purview; les PDF num&#233;ris&#233;s ne sont pas compt&#233;s s&#233;par&#233;ment et posent le m&#234;me probl&#232;me. Les formulaires sign&#233;s comme les TD1 sont souvent num&#233;ris&#233;s. La ROC de Purview est factur&#233;e par image ou par page de PDF selon le mod&#232;le de paiement &#224; l&#8217;utilisation; v&#233;rifiez si elle retraite les fichiers d&#233;j&#224; stock&#233;s avant de vous y fier. * = recherche non termin&#233;e.')))

        # ---------- Simulation
        [void]$body.Append(('{0}<p class="note">{1}</p>' -f (& $sec 'sim' (Lx 'Auto-labeling simulation (never enforced)' 'Simulation d&#8217;&#233;tiquetage automatique (jamais appliqu&#233;e)')), (Lx 'Policies ran in TestWithoutNotifications mode only. Item-level matches are not exposed by PowerShell; they come from portal exports placed in manual-imports\.' 'Les strat&#233;gies ont fonctionn&#233; uniquement en mode TestWithoutNotifications. PowerShell n&#8217;expose pas les correspondances par &#233;l&#233;ment; elles proviennent d&#8217;exportations du portail plac&#233;es dans manual-imports\.')))
        $rowsC = [System.Collections.Generic.List[object]]::new()
        foreach ($pol in @($st.Objects.AutoLabelPolicies)) {
            $snap = $simLatest[$pol.Name]
            $fields = @()
            if ($snap) {
                $po = $snap.PolicyObject
                if ($po -is [System.Collections.IDictionary]) {
                    foreach ($k in @($po.Keys)) {
                        if ($k -match '(?i)simulation|testmode|distribution|^mode$') {
                            $v = $po[$k]; if ($v -isnot [string]) { $v = ConvertTo-Json -InputObject $v -Depth 3 -Compress }
                            if ([string]$v -and $v.Length -gt 140) { $v = $v.Substring(0, 140) + '...' }
                            if ([string]$v) { $fields += ('{0}: {1}' -f $k, $v) }
                        }
                    }
                }
            }
            $matchedRows = @($manual.Rows | Where-Object { $_.Policy -eq $pol.Name })
            $matched = '-'; if ($matchedRows.Count -gt 0) { $matched = Format-ScopeNumber $matchedRows.Count }
            $loc = Lx 'All' 'Tous'; if ($pol.Selected) { $loc = (Lx '{0} selected' '{0} s&#233;lectionn&#233;(s)') -f $pol.LocationCount }
            $status = (ConvertTo-ScopeHtml ($fields -join ' | ')); if (-not $status) { $status = ('<span class="note">{0}</span>' -f (Lx 'no snapshot' 'aucun instantan&#233;')) }
            if ($pol.Error) { $status += ('<br><span class="note">{0} {1}</span>' -f (Lx 'Error:' 'Erreur&#160;:'), (ConvertTo-ScopeHtml $pol.Error)) }
            $wlLabel = [string]$pol.Workload; if ($wlLabel -eq 'OneDriveForBusiness') { $wlLabel = 'OneDrive' }
            $rowsC.Add(@((ConvertTo-ScopeHtml $pol.Name -NoMask), (ConvertTo-ScopeHtml $wlLabel -NoMask), $loc, (ConvertTo-ScopeHtml $pol.SimulationStart -NoMask), (Format-ScopeUtc $pol.LastSnapshotUtc), $status, $matched))
        }
        [void]$body.Append((New-ScopeHtmlTable -Headers @((Lx 'Policy' 'Strat&#233;gie'), (Lx 'Workload' 'Charge de travail'), (Lx 'Locations' 'Emplacements'), (Lx 'Simulation start' 'D&#233;but de la simulation'), (Lx 'Last snapshot (UTC)' 'Dernier instantan&#233; (UTC)'), (Lx 'Status fields' 'Champs d&#8217;&#233;tat'), (Lx 'Items matched (imported)' '&#201;l&#233;ments correspondants (import&#233;s)')) -Rows $rowsC -Numeric @(6) -Class 'sim' -Empty (Lx 'Simulation was not run.' 'La simulation n&#8217;a pas &#233;t&#233; ex&#233;cut&#233;e.')))

        # ---------- Scan status
        [void]$body.Append(('{0}' -f (& $sec 'status' (Lx 'Scan status' '&#201;tat des analyses'))))
        $rowsG = [System.Collections.Generic.List[object]]::new()
        foreach ($g in @($ceJobs | Group-Object { $_.Sit })) {
            $done = @($g.Group | Where-Object { $_.Status -eq 'Complete' }).Count
            $err = @($g.Group | Where-Object { $_.Status -eq 'Error' })
            $last = @($g.Group | ForEach-Object { $_.LastUpdatedUtc } | Where-Object { $_ } | Sort-Object)[-1]
            $note = ''; if ($err.Count -gt 0) { $note = ConvertTo-ScopeHtml ($err[0].Error) }
            $rowsG.Add(@((Lx 'Content Explorer' 'Explorateur de contenu'), (Get-ScopeSitLabel -Sit (& $sitByName $g.Name)), ((Lx '{0}/{1} complete' '{0}/{1} termin&#233;e(s)') -f $done, $g.Count), (Format-ScopeUtc $last), $note))
        }
        foreach ($g in @($srch | Group-Object { if ($_.Kind -eq 'Sit') { 'S|' + $_.Sit } elseif ($_.Kind -eq 'Coverage') { 'C|' } else { 'D|' + $_.DocType + '|' + [string](Get-ScopeProp $_ 'Variant' 'Structure') } })) {
            $parts = $g.Name -split '\|'
            if ($parts[0] -eq 'S') { $item = Get-ScopeSitLabel -Sit (& $sitByName $parts[1]) }
            elseif ($parts[0] -eq 'C') { $item = Lx 'Coverage: image files' 'Couverture&#160;: fichiers image' }
            else {
                $dn = ConvertTo-ScopeHtml $parts[1] -NoMask; if ($docByName.ContainsKey($parts[1])) { $dn = Get-ScopeDocTypeField $docByName[$parts[1]] 'Name' }
                $item = '{0} {1} ({2})' -f (Lx 'Doc type:' 'Type de document&#160;:'), $dn, (& $variantLabel $parts[2])
            }
            $done = @($g.Group | Where-Object { $_.LastStatus -eq 'Completed' }).Count
            $last = @($g.Group | ForEach-Object { $_.LastCollectedUtc } | Where-Object { $_ } | Sort-Object)[-1]
            $errs = @($g.Group | Where-Object { $_.Error } | ForEach-Object { $_.Error }) | Select-Object -First 1
            $rowsG.Add(@((Lx 'Compliance search' 'Recherche de conformit&#233;'), $item, ((Lx '{0}/{1} completed' '{0}/{1} termin&#233;e(s)') -f $done, $g.Count), (Format-ScopeUtc $last), (ConvertTo-ScopeHtml $errs)))
        }
        foreach ($pol in @($st.Objects.AutoLabelPolicies)) {
            $rowsG.Add(@('Simulation', (ConvertTo-ScopeHtml $pol.Name -NoMask), ((Lx 'start {0}; mode {1}' 'd&#233;but {0}; mode {1}') -f (ConvertTo-ScopeHtml $pol.SimulationStart -NoMask), (ConvertTo-ScopeHtml $pol.LastMode -NoMask)), (Format-ScopeUtc $pol.LastSnapshotUtc), (ConvertTo-ScopeHtml $pol.Error)))
        }
        foreach ($d in $customDefs) {
            $rowsG.Add(@((Lx 'Custom SIT' 'Type personnalis&#233;'), (Get-ScopeSitLabel -Sit $d), (ConvertTo-ScopeHtml $d.Status -NoMask), (Format-ScopeUtc $d.LastTestUtc), (ConvertTo-ScopeHtml $d.TestResult)))
        }
        foreach ($cr in @($st.CollectRuns)) {
            $rowsG.Add(@((Lx 'Collect run' 'Ex&#233;cution Collect'), (ConvertTo-ScopeHtml $cr.Operator -NoMask), (ConvertTo-ScopeHtml $cr.Summary -NoMask), (Format-ScopeUtc $cr.EndedUtc), ''))
        }
        [void]$body.Append((New-ScopeHtmlTable -Headers @((Lx 'Component' 'Composant'), (Lx 'Item' '&#201;l&#233;ment'), (Lx 'Status' '&#201;tat'), (Lx 'Last update (UTC)' 'Derni&#232;re mise &#224; jour (UTC)'), (Lx 'Notes' 'Remarques')) -Rows $rowsG -NoWrap @(3)))

        # ---------- Identifiers evaluated (what each one detects is in the appendix)
        [void]$body.Append(('{0}<p class="note">{1}</p>' -f (& $sec 'ids' (Lx 'Identifiers evaluated' 'Identifiants &#233;valu&#233;s')), (Lx 'What each type detects, how a match is validated, where it is usually found and its false positives are in the appendix.' 'Ce que d&#233;tecte chaque type, la validation d&#8217;une correspondance, o&#249; on le trouve habituellement et ses faux positifs figurent en annexe.')))
        $whyFor = {
            param($s)
            $key = [string](Get-ScopeProp $s 'Key')
            $def = $null; if ($key) { $def = @($customDefs | Where-Object { $_.Key -eq $key })[0] }
            if (-not $s.BuiltIn -or $def) {
                $info = Get-ScopeSitInfo $s
                $whyEn = ''; if ($def) { $whyEn = ConvertTo-ScopeHtml ([string]$def.WhyCustom) -NoMask }
                $whyFr = $null; if ($info -and $info.WhyFr) { $whyFr = $info.WhyFr }
                return (Lx ('Custom: ' + $whyEn) $(if ($whyFr) { 'Personnalis&#233;&#160;: ' + $whyFr } else { $null }))
            }
            $reason = [string](Get-ScopeProp $s 'Reason')
            if ($script:ReportLang -eq 'fr') {
                if (Get-ScopeProp $s 'CeOnly' $false) { return 'Entit&#233; nomm&#233;e int&#233;gr&#233;e, demand&#233;e avec -IncludeNames; sert seulement &#224; corroborer les ensembles au niveau des fichiers.' }
                if ($reason -match 'Selected because: (.+?)\.?$' -and $script:SelectorWhyFr.ContainsKey($Matches[1])) { return ('Int&#233;gr&#233; (&#233;diteur&#160;: Microsoft Corporation). Retenu parce que&#160;: {0}.' -f $script:SelectorWhyFr[$Matches[1]]) }
            }
            return (ConvertTo-ScopeHtml $reason -NoMask)
        }
        $rowsH = [System.Collections.Generic.List[object]]::new()
        foreach ($s in @($st.Sits | Sort-Object { [int]$_.Tier }, { [string]$_.Name })) {
            $type = Lx 'Built-in' 'Int&#233;gr&#233;'; if (-not $s.BuiltIn) { $type = '{0} ({1})' -f (Lx 'Custom' 'Personnalis&#233;'), (ConvertTo-ScopeHtml $s.Status -NoMask) }
            $rowsH.Add(@((Get-ScopeSitLabel -Sit $s -WithOriginal), $type, (Get-ScopeTierBadge $s.Tier), (Get-ScopeCategoryLabel $s.Category), (& $whyFor $s)))
        }
        foreach ($d in @($customDefs | Where-Object { $_.Status -notin @('Passed', 'Reused') })) {
            $rowsH.Add(@((Get-ScopeSitLabel -Sit $d -WithOriginal), ('{0} ({1}) &#8211; {2}' -f (Lx 'Custom' 'Personnalis&#233;'), (ConvertTo-ScopeHtml $d.Status -NoMask), (Lx 'not used' 'non utilis&#233;')), (Get-ScopeTierBadge $d.Tier), (Get-ScopeCategoryLabel $d.Category), (& $whyFor ([ordered]@{ Name = $d.Name; Key = $d.Key; BuiltIn = $false }))))
        }
        [void]$body.Append((New-ScopeHtmlTable -Headers @($hSit, 'Type', $hTier, (Lx 'Category' 'Cat&#233;gorie'), (Lx 'Why' 'Raison')) -Rows $rowsH))
        if (@($st.TenantCustomSitsIgnored).Count -gt 0) {
            [void]$body.Append(('<p class="note">{0} {1}.</p>' -f (Lx 'Tenant custom SITs matching the selection patterns were not used:' 'Les types personnalis&#233;s du locataire qui correspondent aux motifs de s&#233;lection n&#8217;ont pas &#233;t&#233; utilis&#233;s&#160;:'), (ConvertTo-ScopeHtml ((@($st.TenantCustomSitsIgnored) | ForEach-Object { $_.Name }) -join '; ') -NoMask)))
        }

        # ---------- Methodology and limitations
        [void]$body.Append(('{0}<ul class="tight">' -f (& $sec 'method' (Lx 'Methodology and limitations' 'M&#233;thodologie et limites'))))
        $method = @(
            , @('Sources: Content Explorer export (classification already indexed by Purview), statistics-only compliance searches (KQL SensitiveType, count 1+, confidence 75+), and an auto-labeling simulation (point in time, typically 12 hours or more, never enforced).', 'Sources&#160;: exportation de l&#8217;Explorateur de contenu (classification d&#233;j&#224; index&#233;e par Purview), recherches de conformit&#233; statistiques seulement (KQL SensitiveType, nombre 1 et plus, confiance 75 et plus) et une simulation d&#8217;&#233;tiquetage automatique (ponctuelle, g&#233;n&#233;ralement 12 heures ou plus, jamais appliqu&#233;e).')
            , @('Document types are found with statistics-only keyword searches on the existing full-text index: the form title AND its printed labels (Form text), plus, for forms that carry a SIN, the same query AND the built-in SIN SIT (With valid SIN). Keyword search works on content already indexed, so these counts do not wait for re-indexing.', 'Les types de documents sont rep&#233;r&#233;s par des recherches par mots cl&#233;s statistiques seulement sur l&#8217;index plein texte existant&#160;: le titre du formulaire ET ses libell&#233;s imprim&#233;s (Texte du formulaire), plus, pour les formulaires qui comportent un NAS, la m&#234;me requ&#234;te ET le type int&#233;gr&#233; NAS (Avec NAS valide). La recherche par mots cl&#233;s porte sur le contenu d&#233;j&#224; index&#233;; ces d&#233;comptes n&#8217;attendent donc pas de r&#233;indexation.')
            , @('Confidence follows Purview levels: Low = 65, Medium = 75, High = 85. Simulation rules and searches use Medium and High only.', 'La confiance suit les niveaux de Purview&#160;: faible = 65, moyenne = 75, &#233;lev&#233;e = 85. Les r&#232;gles de simulation et les recherches utilisent seulement les niveaux moyen et &#233;lev&#233;.')
            , @('Built-in SIT names were resolved from the tenant (Get-DlpSensitiveInformationType), never assumed. Custom gap SITs classify new or modified content after propagation; existing content is only reclassified after re-indexing or on-demand classification (billed separately), so their counts stay pending.', 'Les noms des types int&#233;gr&#233;s ont &#233;t&#233; r&#233;solus dans le locataire (Get-DlpSensitiveInformationType), jamais pr&#233;sum&#233;s. Les types personnalis&#233;s classent le contenu nouveau ou modifi&#233; apr&#232;s leur propagation; le contenu existant n&#8217;est reclass&#233; qu&#8217;apr&#232;s une r&#233;indexation ou une classification &#224; la demande (factur&#233;e s&#233;par&#233;ment), d&#8217;o&#249; des d&#233;comptes en attente.')
            , @('Cloud locations only: SharePoint Online, OneDrive and Exchange Online. Devices and endpoints are out of scope. Teams chats are stored in Exchange mailboxes and are not exported as a separate workload.', 'Emplacements infonuagiques seulement&#160;: SharePoint Online, OneDrive et Exchange Online. Les appareils et les postes de travail sont hors port&#233;e. Les conversations Teams sont stock&#233;es dans les bo&#238;tes aux lettres Exchange et ne sont pas export&#233;es comme charge de travail distincte.')
            , @('Exchange auto-labeling evaluates mail in transit during the simulation window, not mailbox contents at rest; Exchange at rest is covered by Content Explorer and searches.', 'L&#8217;&#233;tiquetage automatique d&#8217;Exchange &#233;value les courriels en transit pendant la fen&#234;tre de simulation, et non le contenu des bo&#238;tes aux lettres au repos; Exchange au repos est couvert par l&#8217;Explorateur de contenu et les recherches.')
            , @('Item hits overlap across sensitive info types and across sources. Totals are detections, not unique items or unique individuals.', 'Les correspondances se chevauchent entre types d&#8217;information sensible et entre sources. Les totaux sont des d&#233;tections, non des &#233;l&#233;ments ou des personnes distincts.')
            , @('Values are masked in this report (card numbers first 6 / last 4 at most, SIN fully masked); only counts and locations are shown.', 'Les valeurs sont masqu&#233;es dans ce rapport (num&#233;ros de carte&#160;: 6 premiers et 4 derniers chiffres au plus; NAS enti&#232;rement masqu&#233;); seuls les d&#233;comptes et les emplacements sont affich&#233;s.')
            , @('Results show where sensitive data is stored, not whether it was accessed, copied or exfiltrated. No audit-log analysis was performed.', 'Les r&#233;sultats indiquent o&#249; les donn&#233;es sensibles sont stock&#233;es, et non si elles ont &#233;t&#233; consult&#233;es, copi&#233;es ou exfiltr&#233;es. Aucune analyse du journal d&#8217;audit n&#8217;a &#233;t&#233; effectu&#233;e.')
            , @('The French version of this report is the tool&#8217;s own translation. Sensitive info type names are Microsoft Purview identifiers and are shown under each French label as they appear in the portal; document-type anchors are literal search terms in the language of each form.', 'La version fran&#231;aise de ce rapport est une traduction de l&#8217;outil. Les noms des types d&#8217;information sensible sont des identifiants de Microsoft Purview et figurent sous chaque libell&#233; fran&#231;ais tels qu&#8217;ils apparaissent dans le portail; les ancres des types de documents sont des termes de recherche litt&#233;raux dans la langue de chaque formulaire.')
        )
        foreach ($mx in $method) { [void]$body.Append(('<li>{0}</li>' -f (Lx $mx[0] $mx[1]))) }
        if (-not $st.OutputFolder.EncryptionConfirmed) { [void]$body.Append(('<li><b>{0}</b> {1}</li>' -f (Lx 'Disk encryption was not confirmed for the run folder:' 'Le chiffrement du disque n&#8217;a pas &#233;t&#233; confirm&#233; pour le dossier d&#8217;ex&#233;cution&#160;:'), (ConvertTo-ScopeHtml $st.OutputFolder.EncryptionDetail -NoMask))) }
        if ($st.Prechecks.Licensing -and -not $st.Prechecks.Licensing.Checked) { [void]$body.Append(('<li>{0}</li>' -f (ConvertTo-ScopeHtml $st.Prechecks.Licensing.Detail -NoMask))) }
        if ($st.Scope.Validation -and $st.Scope.Validation.Unconfirmed -gt 0) { [void]$body.Append(('<li>{0}</li>' -f ((Lx '{0} target(s) could not be confirmed to exist by the validation search.' '{0} cible(s) n&#8217;ont pas pu &#234;tre confirm&#233;es par la recherche de validation.') -f $st.Scope.Validation.Unconfirmed))) }
        [void]$body.Append(('<li>{0}</li>' -f (Lx (ConvertTo-ScopeHtml $st.Prechecks.AuditingNote -NoMask) 'La simulation exige que l&#8217;audit de Microsoft 365 soit activ&#233;. Ce param&#232;tre ne peut pas &#234;tre lu de fa&#231;on fiable dans Security &amp; Compliance PowerShell; confirmez-le dans Exchange Online PowerShell (Get-AdminAuditLogConfig) ou dans le portail Purview (Audit).')))
        if ($ceColumns.Count -gt 0) { [void]$body.Append(('<li>{0} {1}.</li>' -f (Lx 'Content Explorer record columns seen:' 'Colonnes d&#8217;enregistrement de l&#8217;Explorateur de contenu observ&#233;es&#160;:'), (ConvertTo-ScopeHtml ($ceColumns -join ', ') -NoMask))) }
        [void]$body.Append('</ul>')
        $alerts = @($st.Alerts)
        if ($alerts.Count -gt 0) {
            [void]$body.Append(('<h3>{0}</h3>' -f (Lx 'Run alerts' 'Alertes d&#8217;ex&#233;cution')))
            $rowsI = @($alerts | Select-Object -Last 25 | ForEach-Object { , @((Format-ScopeUtc $_.Utc), (ConvertTo-ScopeHtml $_.Mode -NoMask), (ConvertTo-ScopeHtml $_.Level -NoMask), (ConvertTo-ScopeHtml $_.Message)) })
            [void]$body.Append((New-ScopeHtmlTable -Headers @('UTC', 'Mode', (Lx 'Level' 'Gravit&#233;'), 'Message') -Rows $rowsI -NoWrap @(0, 1, 2)))
        }

        # ---------- Legal and handling flags
        [void]$body.Append(('{0}<ul class="tight">' -f (& $sec 'counsel' (Lx 'Handling and flags for counsel' 'Traitement et points &#224; signaler aux conseillers juridiques'))))
        [void]$body.Append((Lx '<li><b>Breach obligations guide:</b> a separate executive guide to federal and provincial notification requirements is written next to this report (<a href="breach-guide.html">breach-guide.html</a>, with a PDF in each language). It is general information, not legal advice, and contains no finding from this run.</li>' '<li><b>Guide des obligations en cas d&#8217;atteinte&#160;:</b> un guide distinct, destin&#233; &#224; la direction, sur les exigences f&#233;d&#233;rales et provinciales de d&#233;claration est produit &#224; c&#244;t&#233; de ce rapport (<a href="breach-guide.html?lang=fr">breach-guide.html</a>, avec un PDF dans chaque langue). Il s&#8217;agit d&#8217;information g&#233;n&#233;rale, et non d&#8217;un avis juridique; il ne contient aucun constat de cette ex&#233;cution.</li>'))
        [void]$body.Append((Lx '<li><b>PIPEDA:</b> assess whether the breach of security safeguards creates a <i>real risk of significant harm</i>; record-keeping applies to every breach, reporting to the OPC and notification of individuals where that threshold is met.</li>' '<li><b>LPRPDE&#160;:</b> &#233;valuer si l&#8217;atteinte aux mesures de s&#233;curit&#233; pr&#233;sente un <i>risque r&#233;el de pr&#233;judice grave</i>; la tenue d&#8217;un registre s&#8217;applique &#224; toute atteinte, et la d&#233;claration au Commissariat &#224; la protection de la vie priv&#233;e du Canada ainsi que l&#8217;avis aux personnes concern&#233;es s&#8217;appliquent lorsque ce seuil est atteint.</li>'))
        [void]$body.Append((Lx '<li><b>Quebec Law 25:</b> record the confidentiality incident in the incident register; notify the Commission d&#8217;acc&#232;s &#224; l&#8217;information and the persons concerned where there is a <i>risk of serious injury</i>.</li>' '<li><b>Loi 25 (Qu&#233;bec)&#160;:</b> consigner l&#8217;incident de confidentialit&#233; au registre des incidents; aviser la Commission d&#8217;acc&#232;s &#224; l&#8217;information et les personnes concern&#233;es lorsque l&#8217;incident pr&#233;sente un <i>risque qu&#8217;un pr&#233;judice s&#233;rieux soit caus&#233;</i>.</li>'))
        if ($cardHits -gt 0) { [void]$body.Append((Lx '<li><b>PCI DSS and card brands:</b> card data is indicated. Review acquirer and card-brand incident clauses before confirming; a PCI Forensic Investigator may be required by contract.</li>' '<li><b>PCI DSS et marques de cartes&#160;:</b> des donn&#233;es de cartes sont signal&#233;es. Examinez les clauses d&#8217;incident de l&#8217;acqu&#233;reur et des marques de cartes avant de confirmer; un enqu&#234;teur judiciaire PCI (PFI) peut &#234;tre exig&#233; par contrat.</li>')) }
        else { [void]$body.Append((Lx '<li><b>PCI DSS and card brands:</b> applies only where card data is confirmed; none is indicated by the saved results.</li>' '<li><b>PCI DSS et marques de cartes&#160;:</b> s&#8217;applique seulement lorsque des donn&#233;es de cartes sont confirm&#233;es; les r&#233;sultats enregistr&#233;s n&#8217;en signalent aucune.</li>')) }
        [void]$body.Append((Lx '<li><b>Escalate, do not handle routinely:</b> Indian Status card numbers (Secure Certificate of Indian Status) and any data about minors. No sensitive info type detects them; the Certificate of Indian Status document type finds card text only (see Supporting layers). Escalate any seen during review.</li>' '<li><b>&#192; faire remonter, ne pas traiter de fa&#231;on routini&#232;re&#160;:</b> num&#233;ros de cartes de statut d&#8217;Indien (certificat s&#233;curis&#233; de statut d&#8217;Indien) et toute donn&#233;e concernant des mineurs. Aucun type d&#8217;information sensible ne les d&#233;tecte; le type de document Certificat de statut d&#8217;Indien rep&#232;re seulement le texte des cartes (voir Couches d&#8217;appui). Faites remonter tout cas observ&#233; pendant l&#8217;examen.</li>'))
        [void]$body.Append((Lx '<li><b>Exact Data Match (optional):</b> where an authoritative source exists (HR system, customer table), EDM SITs identify <i>whose</i> data is affected and cut false positives. Plan for schema creation, hashed upload and indexing delays before results appear.</li>' '<li><b>Correspondance exacte des donn&#233;es (EDM, facultatif)&#160;:</b> lorsqu&#8217;une source faisant autorit&#233; existe (syst&#232;me RH, table de clients), les types EDM indiquent <i>&#224; qui</i> appartiennent les donn&#233;es touch&#233;es et r&#233;duisent les faux positifs. Pr&#233;voyez les d&#233;lais de cr&#233;ation du sch&#233;ma, de t&#233;l&#233;versement hach&#233; et d&#8217;indexation avant l&#8217;obtention des r&#233;sultats.</li>'))
        [void]$body.Append((Lx '<li>Treat this report and the run folder as confidential: restricted access, encryption at rest, hashes recorded in logs/hashes.csv. Do not copy exports elsewhere.</li></ul>' '<li>Traitez ce rapport et le dossier d&#8217;ex&#233;cution comme confidentiels&#160;: acc&#232;s restreint, chiffrement au repos, empreintes enregistr&#233;es dans logs/hashes.csv. Ne copiez pas les exportations ailleurs.</li></ul>'))

        # ---------- Manual imports
        [void]$body.Append(('{0}' -f (& $sec 'imports' (Lx 'Manual imports' 'Importations manuelles'))))
        $rowsJ = @($manual.Accepted | ForEach-Object {
                $polText = Lx 'Unassigned' 'non attribu&#233;e'
                if ($_.Policy) { $polText = ConvertTo-ScopeHtml $_.Policy -NoMask } elseif ($_.PolicyColumn) { $polText = '{0} {1}' -f (Lx 'from column' 'd&#8217;apr&#232;s la colonne'), (ConvertTo-ScopeHtml $_.PolicyColumn -NoMask) }
                , @((ConvertTo-ScopeHtml $_.File -NoMask), (Lx 'Accepted' 'Accept&#233;'), ((Lx '{0} row(s); location column "{1}"; policy {2}' '{0} ligne(s); colonne d&#8217;emplacement &#171;&#160;{1}&#160;&#187;; strat&#233;gie {2}') -f $_.Rows, (ConvertTo-ScopeHtml $_.LocationColumn -NoMask), $polText)) })
        $rowsJ += @($manual.Skipped | ForEach-Object { , @((ConvertTo-ScopeHtml $_.File -NoMask), (Lx '<b>Skipped</b>' '<b>Ignor&#233;</b>'), (ConvertTo-ScopeHtml $_.Reason -NoMask)) })
        [void]$body.Append((New-ScopeHtmlTable -Headers @((Lx 'File' 'Fichier'), (Lx 'Result' 'R&#233;sultat'), (Lx 'Detail' 'D&#233;tail')) -Rows $rowsJ -NoWrap @(1) -Empty (Lx 'No files in manual-imports\. Export simulation matched items from the Purview portal (Information Protection &gt; Policies &gt; Auto-labeling policies &gt; policy &gt; Items to review / Export) and save them there, ideally with the policy name in the file name.' 'Aucun fichier dans manual-imports\. Exportez du portail Purview les &#233;l&#233;ments correspondants de la simulation (Protection des informations &gt; Strat&#233;gies &gt; Strat&#233;gies d&#8217;&#233;tiquetage automatique &gt; strat&#233;gie &gt; &#201;l&#233;ments &#224; examiner / Exporter) et enregistrez-les dans ce dossier, id&#233;alement avec le nom de la strat&#233;gie dans le nom du fichier.')))

        # ---------- Appendix: sensitive information type definitions
        [void]$body.Append(('{0}<p class="note">{1}</p>' -f (& $sec 'sitdefs' (Lx 'Sensitive information type definitions' 'D&#233;finitions des types d&#8217;information sensible') 'A'), (Lx 'What each sensitive info type in this report detects, how Purview validates a match, where it is usually found, and its known false positives and gaps. Built-in definitions summarize the Microsoft Learn entity definitions (Source); custom definitions are this tool&#8217;s rule package. Confidence: Low 65, Medium 75, High 85; supporting evidence must sit within 300 characters.' 'Ce que d&#233;tecte chaque type d&#8217;information sensible de ce rapport, comment Purview valide une correspondance, o&#249; on le trouve habituellement, ainsi que ses faux positifs et lacunes connus. Les d&#233;finitions des types int&#233;gr&#233;s r&#233;sument les d&#233;finitions d&#8217;entit&#233;s de Microsoft Learn (Source); les d&#233;finitions personnalis&#233;es proviennent du paquet de r&#232;gles de cet outil. Confiance&#160;: faible 65, moyenne 75, &#233;lev&#233;e 85; les &#233;l&#233;ments d&#8217;appui doivent se trouver dans un rayon de 300 caract&#232;res.')))
        $defRows = [System.Collections.Generic.List[object]]::new()
        $seenNames = @{}
        $sitDefsSrc = @(@($st.Sits) + @($customDefs | Where-Object { $_.Status -notin @('Passed', 'Reused') } | ForEach-Object { [ordered]@{ Name = $_.Name; Key = $_.Key; BuiltIn = $false; Tier = $_.Tier; Category = $_.Category; Status = $_.Status } }))
        foreach ($s in @($sitDefsSrc | Sort-Object { [int]$_.Tier }, { [string]$_.Name })) {
            if ($seenNames.ContainsKey([string]$s.Name)) { continue }
            $seenNames[[string]$s.Name] = $true
            $info = Get-ScopeSitInfo $s
            $key = [string](Get-ScopeProp $s 'Key')
            $def = $null; if ($key) { $def = @($customDefs | Where-Object { $_.Key -eq $key })[0] }
            $type = Lx 'Built-in' 'Int&#233;gr&#233;'; if (-not $s.BuiltIn) { $type = '{0} ({1})' -f (Lx 'Custom' 'Personnalis&#233;'), (ConvertTo-ScopeHtml ([string]$s.Status) -NoMask) }
            $src = ''
            if ($s.BuiltIn -and $info -and $info.Source) { $src = ('<br>Source&#160;: learn.microsoft.com/purview/{0}' -f $info.Source) }
            elseif (-not $s.BuiltIn) { $src = ('<br>{0}' -f (Lx 'Source: this tool&#8217;s rule package (data\custom-sits\)' 'Source&#160;: paquet de r&#232;gles de cet outil (data\custom-sits\)')) }
            $c1 = '<b>{0}</b><br><span class="cat">{1}<br>{2} &#183; {3}{4}</span>' -f (Get-ScopeSitLabel -Sit $s -WithOriginal), (Get-ScopeCategoryLabel ([string]$s.Category)), $type, (Get-ScopeTierBadge $s.Tier), $src
            if (-not $info) {
                $defRows.Add(@($c1, (Lx 'Microsoft built-in type: see its Microsoft Learn entity definition.' 'Type int&#233;gr&#233; de Microsoft&#160;: voir sa d&#233;finition d&#8217;entit&#233; sur Microsoft Learn.'), '-', '-', '-'))
                continue
            }
            if ($s.BuiltIn) {
                $defRows.Add(@($c1, (Lx $info.Detects $info.DetectsFr), (Lx $info.Validation $info.ValidationFr), (Lx $info.Documents $info.DocumentsFr), (Lx $info.FalsePositives $info.FalsePositivesFr)))
            }
            else {
                $leverEn = ''; $whyEn = ''
                if ($def) { $leverEn = ConvertTo-ScopeHtml ([string]$def.Lever) -NoMask; $whyEn = ConvertTo-ScopeHtml ([string]$def.WhyCustom) -NoMask }
                $valCell = Lx ('{0}<br><span class="cat">Why custom: {1}</span>' -f $leverEn, $whyEn) ('{0}<br><span class="cat">Pourquoi un type personnalis&#233;&#160;: {1}</span>' -f $info.LeverFr, $info.WhyFr)
                $defRows.Add(@($c1, (Lx $info.Description $info.DescriptionFr), $valCell, (Lx $info.Documents $info.DocumentsFr), (Lx $info.FalsePositives $info.FalsePositivesFr)))
            }
        }
        [void]$body.Append((New-ScopeHtmlTable -Headers @($hSit, (Lx 'What it detects' 'Ce qu&#8217;il d&#233;tecte'), (Lx 'How a match is validated' 'Validation d&#8217;une correspondance'), (Lx 'Where it is usually found' 'O&#249; on le trouve habituellement'), (Lx 'False positives and gaps' 'Faux positifs et lacunes')) -Rows $defRows -Class 'sitdefs' -Empty (Lx 'No sensitive info types recorded.' 'Aucun type d&#8217;information sensible enregistr&#233;.')))

        # ---------- Appendix: document-type definitions
        if (@($st.DocTypes).Count -gt 0) {
            [void]$body.Append(('{0}<p class="note">{1}</p>' -f (& $sec 'docdefs' (Lx 'Document-type definitions' 'D&#233;finitions des types de documents') 'B'), (Lx 'Every group must match (AND); terms inside a group are alternatives (|). Accented phrases also run without accents. Validated adds the built-in Canada SIN SIT (count 1+, confidence 75+). Anchors were taken from the official blank forms and issued samples listed under Source; verify them against the issuer before relying on a zero count.' 'Chaque groupe doit correspondre (ET); les termes d&#8217;un groupe sont des solutions de rechange (|). Les expressions accentu&#233;es sont aussi recherch&#233;es sans accents. La variante avec NAS valide ajoute le type int&#233;gr&#233; NAS du Canada (nombre 1 et plus, confiance 75 et plus). Les ancres proviennent des formulaires vierges officiels et des exemples publi&#233;s indiqu&#233;s sous Source; v&#233;rifiez-les aupr&#232;s de l&#8217;&#233;metteur avant de vous fier &#224; un d&#233;compte nul.')))
            $rowsK = [System.Collections.Generic.List[object]]::new()
            foreach ($dd in @($st.DocTypes)) {
                $v = Lx 'Structure only' 'Texte du formulaire seulement'; if ($dd.HasValidated) { $v = Lx 'Structure + Validated (SIN)' 'Texte du formulaire + NAS valide' }
                $c1 = '<b>{0}</b><br><span class="cat">{1}<br>{2}<br>{3} {4}</span>' -f (Get-ScopeDocTypeField $dd 'Name'), (Get-ScopeDocTypeField $dd 'Category'), $v, (Lx 'Source:' 'Source&#160;:'), (ConvertTo-ScopeHtml $dd.Source -NoMask)
                $rowsK.Add(@($c1, (Get-ScopeDocTypeField $dd 'Carries'), (ConvertTo-ScopeHtml $dd.Anchors -NoMask), (Get-ScopeDocTypeField $dd 'FalsePositives')))
            }
            [void]$body.Append((New-ScopeHtmlTable -Headers @((Lx 'Document type' 'Type de document'), (Lx 'A completed form holds' 'Un formulaire rempli contient'), (Lx 'Anchors (all groups must match)' 'Ancres (tous les groupes doivent correspondre)'), (Lx 'Expected false positives' 'Faux positifs attendus')) -Rows $rowsK -Class 'docdefs'))
        }

        # ---------- Appendix: tool versions and file hashes
        [void]$body.Append(('{0}' -f (& $sec 'hashes' (Lx 'Tool versions and file hashes (SHA256)' 'Versions de l&#8217;outil et empreintes des fichiers (SHA256)') 'C')))
        [void]$body.Append(('<p class="note">{0}</p>' -f (Lx 'SHA256 of Invoke-Scope.ps1 at every mode run on this folder. More than one hash means results come from more than one version of the tool.' 'Empreinte SHA256 d&#8217;Invoke-Scope.ps1 &#224; chaque ex&#233;cution d&#8217;un mode sur ce dossier. Plus d&#8217;une empreinte signifie que les r&#233;sultats proviennent de plusieurs versions de l&#8217;outil.')))
        $rowsT = @(@($st.ToolRuns) | ForEach-Object { , @((Format-ScopeUtc $_.Utc), (ConvertTo-ScopeHtml $_.Mode -NoMask), (ConvertTo-ScopeHtml $_.ToolVersion -NoMask), ('<code>{0}</code>' -f (ConvertTo-ScopeHtml $_.ScriptSha256 -NoMask)), ((Lx 'PowerShell {0} on {1}' 'PowerShell {0} sur {1}') -f (ConvertTo-ScopeHtml $_.PSVersion -NoMask), (ConvertTo-ScopeHtml $_.Platform -NoMask))) })
        [void]$body.Append((New-ScopeHtmlTable -Headers @('UTC', 'Mode', 'Version', 'Invoke-Scope.ps1 SHA256', (Lx 'Environment' 'Environnement')) -Rows $rowsT -NoWrap @(0, 1, 2, 3) -Class 'hashes' -Empty (Lx 'No tool runs recorded (folder created before version 1.2.0).' 'Aucune ex&#233;cution d&#8217;outil enregistr&#233;e (dossier cr&#233;&#233; avant la version 1.2.0).')))
        [void]$body.Append(('<p class="note">{0}</p>' -f (Lx 'Latest hash per file from logs/hashes.csv at report time. report.html and the PDFs are hashed into the log after they are written.' 'Derni&#232;re empreinte par fichier selon logs/hashes.csv au moment du rapport. report.html et les PDF sont hach&#233;s dans le journal apr&#232;s leur &#233;criture.')))
        $latest = @{}
        foreach ($h in $hashRows) { $latest[$h.RelativePath] = $h }
        $hashList = @($latest.Values | Sort-Object RelativePath)
        $rowsK2 = @($hashList | Select-Object -First 400 | ForEach-Object { , @((ConvertTo-ScopeHtml $_.RelativePath -NoMask), ('<code>{0}</code>' -f (ConvertTo-ScopeHtml $_.SHA256 -NoMask)), (Format-ScopeNumber $_.Bytes), (Format-ScopeUtc $_.UtcTime)) })
        [void]$body.Append((New-ScopeHtmlTable -Headers @((Lx 'File' 'Fichier'), 'SHA256', (Lx 'Bytes' 'Octets'), (Lx 'Hashed (UTC)' 'Hach&#233; (UTC)')) -Rows $rowsK2 -Numeric @(2) -NoWrap @(1, 3) -Class 'hashes' -Empty (Lx 'Hash log not found.' 'Journal des empreintes introuvable.')))
        if ($hashList.Count -gt 400) { [void]$body.Append(('<p class="note">{0}</p>' -f ((Lx '{0} more file(s) are listed in logs/hashes.csv.' '{0} autre(s) fichier(s) figurent dans logs/hashes.csv.') -f ($hashList.Count - 400)))) }
        [void]$body.Append(('<footer class="screen">{0}</footer>' -f (Lx (ConvertTo-ScopeHtml $script:DisclaimerShort -NoMask) $script:DisclaimerShortFr)))
        $tocSb = New-Object System.Text.StringBuilder
        [void]$tocSb.Append(('<nav class="toc @@TOCMODE@@" aria-label="{0}"><h2 class="toc-title">{0}</h2><ol>' -f (Lx 'Contents' 'Table des mati&#232;res')))
        $appHead = $false
        foreach ($e in $toc) {
            if ($e.Appendix -and -not $appHead) { [void]$tocSb.Append(('<li class="app-head">{0}</li>' -f (Lx 'Appendices' 'Annexes'))); $appHead = $true }
            [void]$tocSb.Append(('<li><a href="#{0}"><span class="tn">{1}</span><span class="tt">{2}</span><span class="tp">@@PG:{0}@@</span></a></li>' -f $e.Id, $e.Num, $e.Title))
        }
        [void]$tocSb.Append('</ol></nav>')
        return ($coverHtml + $tocSb.ToString() + $body.ToString())
    }

    $bodies = @{}
    try {
        foreach ($lg in @('en', 'fr')) { $script:ReportLang = $lg; $bodies[$lg] = & $renderBody }
    }
    finally { $script:ReportLang = 'en' }

    $template = Get-ScopeHtmlTemplate
    $page = $template.Replace('{{TITLE}}', ('Project S.C.O.P.E. report ' + (ConvertTo-ScopeHtml $st.RunId -NoMask))).Replace('{{BODY_EN}}', $bodies['en']).Replace('{{BODY_FR}}', $bodies['fr'])
    $reportCss = @{ en = (Get-ScopePageCss -Lang 'en' -RunId ([string]$st.RunId)); fr = (Get-ScopePageCss -Lang 'fr' -RunId ([string]$st.RunId)) }
    $out = Write-ScopeHtmlAndPdf -Page $page -BaseName 'report' -DefaultLang $defaultLang -PageCss $reportCss
    $pdfOk = $out.PdfOk
    if (-not $pdfOk) { Add-ScopeAlert $out.Detail }

    # ---------- Breach obligations guide: a separate document of general information (not legal advice).
    # It holds no finding from this run, so it can circulate more widely than the report.
    $guideBodies = @{}
    try {
        foreach ($lg in @('en', 'fr')) { $script:ReportLang = $lg; $guideBodies[$lg] = Get-ScopeBreachGuideBody -RunId ([string]$st.RunId) -GeneratedUtc $nowUtc -ToolVersion ([string]$script:Cfg.ToolVersion) }
    }
    finally { $script:ReportLang = 'en' }
    $guidePage = $template.Replace('{{TITLE}}', 'Data breach obligations in Canada: general information, not legal advice').Replace('{{BODY_EN}}', $guideBodies['en']).Replace('{{BODY_FR}}', $guideBodies['fr'])
    $guideText = Get-ScopeBreachGuidePageText
    $guideCss = @{ en = (Get-ScopePageCss -Lang 'en' -Text $guideText); fr = (Get-ScopePageCss -Lang 'fr' -Text $guideText) }
    $guideOut = Write-ScopeHtmlAndPdf -Page $guidePage -BaseName 'breach-guide' -DefaultLang $defaultLang -PageCss $guideCss -SkipPdf:(-not $pdfOk)
    $guideAge = Get-ScopeBreachGuideAge -GeneratedUtc $nowUtc
    $guideReviewed = $script:BreachGuideReviewed.ToString('yyyy-MM-dd', $inv)
    if ($guideAge.Stale) { Write-ScopeLog ("Breach obligations guide: legal content last reviewed {0}, {1} days ago (limit {2}). The guide carries an out-of-date warning; update it before relying on it." -f $guideReviewed, $guideAge.Days, $script:BreachGuideMaxAgeDays) WARN }
    else { Write-ScopeLog ("Breach obligations guide: legal content reviewed {0} ({1} day(s) ago). General information, not legal advice." -f $guideReviewed, $guideAge.Days) INFO }
    $st.ReportRuns.Add([ordered]@{ Utc = (Get-UtcNow); By = $reporter.Name; Status = $(if ($isComplete) { 'COMPLETE' } else { 'PARTIAL' }); Pending = @($pending | ForEach-Object { ConvertFrom-ScopeEntity $_.En }); Pdf = $pdfOk; Language = $defaultLang; BreachGuide = [ordered]@{ Reviewed = $guideReviewed; AgeDays = $guideAge.Days; Stale = $guideAge.Stale; Pdf = $guideOut.PdfOk }; ManualImportsAccepted = @($manual.Accepted).Count; ManualImportsSkipped = @($manual.Skipped).Count })
    Save-ScopeState
    foreach ($s in $manual.Skipped) { Write-ScopeLog ("manual-imports: skipped {0} - {1}" -f $s.File, $s.Reason) WARN }
    $statusWord = 'PARTIAL'; if ($isComplete) { $statusWord = 'COMPLETE' }
    Write-ScopeLog ("Report status: {0}. {1} pending item(s)." -f $statusWord, $pending.Count) $(if ($isComplete) { 'OK' } else { 'WARN' })
}
#endregion

#region ---------------------------------------------------------------- Modes
function Write-ScopeNextSteps {
    $f = $script:RunFolder
    Write-Host ''
    Write-ScopeLog 'Next steps' STEP
    Write-Host '  1. Wait. Searches take minutes to hours; simulations about 12 hours or more; Content Explorer counts can lag up to 7 days.'
    Write-Host ("  2. Collect (repeat until nothing is pending):  .\Invoke-Scope.ps1 -Mode Collect -OutputPath '{0}'" -f $f)
    Write-Host ("  3. Purview portal > Information Protection > Policies > Auto-labeling policies > <policy> > Items to review > Export.")
    Write-Host ("     Save each CSV in '{0}' with the policy name in the file name." -f (Join-Path $f 'manual-imports'))
    Write-Host ("  4. Report (offline, any time):                  .\Invoke-Scope.ps1 -Mode Report -OutputPath '{0}'" -f $f)
    Write-Host ("  5. Cleanup (after the report is retained):      .\Invoke-Scope.ps1 -Mode Cleanup -OutputPath '{0}'" -f $f)
    Write-Host ''
}

function Assert-ScopeSameTenant {
    $tenant = [string](Get-ScopeProp $script:ScopeConnection 'TenantID')
    if ($script:State.Tenant.TenantId -and $tenant -and $tenant -ne $script:State.Tenant.TenantId) {
        throw ('Signed in to tenant {0}, but this run folder belongs to tenant {1}. Sign in to the correct tenant.' -f (Protect-ScopeTenantId $tenant), (Protect-ScopeTenantId $script:State.Tenant.TenantId))
    }
}

function Invoke-ScopeKickoff {
    Assert-ScopeOnlinePlatform
    if ($Scope -eq 'Selected' -and -not $TargetsCsv) { throw '-Scope Selected needs -TargetsCsv (columns Type, Identifier and optional OwnerUpn). See samples\targets.sample.csv.' }
    if ($Scope -eq 'TenantWide') {
        if (-not $ConfirmTenantWide) {
            throw 'TenantWide scans every mailbox, SharePoint site and OneDrive account: expect hours to days, very large Content Explorer exports, and eDiscovery limits (5 concurrent tenant-wide searches per user, 500 jobs per day per organization). Re-run with -ConfirmTenantWide to proceed.'
        }
        if ($TargetsCsv) { Write-ScopeLog '-TargetsCsv is ignored with -Scope TenantWide.' WARN }
        if ($IncludeNames) { throw '-IncludeNames is limited to -Scope Selected: a tenant-wide "All full names" export would list almost every document in the tenant.' }
    }
    $targets = $null
    if ($Scope -eq 'Selected') { $targets = Import-ScopeTargets -Path $TargetsCsv }   # syntax check before anything is created

    $runId = [datetime]::UtcNow.ToString('yyyyMMdd-HHmmss')
    $folder = New-ScopeRunFolder -RunId $runId
    $script:RunFolder = $folder.Path
    Start-ScopeTranscript
    Write-ScopeLog "Run folder: $($folder.Path)  [location source: $($folder.Source); $($folder.Acl)]" OK
    if ($Scope -eq 'TenantWide') { Write-ScopeLog 'TENANT-WIDE scope confirmed with -ConfirmTenantWide.' WARN }
    $script:State = New-ScopeState -RunId $runId -Folder $folder
    Add-ScopeToolRun
    if ($targets) {
        $script:State.Scope.Targets = $targets
        $script:State.Scope.TargetsCsvName = Split-Path -Leaf $TargetsCsv
        $script:State.Scope.TargetsCsvSha256 = (Get-FileHash -LiteralPath $TargetsCsv -Algorithm SHA256).Hash
        $copy = Get-ScopePath $script:RunFolder @('data', 'targets.csv')
        Copy-Item -LiteralPath $TargetsCsv -Destination $copy
        Add-ScopeHash -Path $copy
    }
    Save-ScopeState

    # Phase 0: module, connection, operator, roles, licensing.
    $script:State.Environment.ExoModuleVersion = Assert-ScopeModule
    Connect-ScopeSession | Out-Null
    $script:State.Operator = Get-ScopeOperator
    $script:State.Tenant.TenantId = [string](Get-ScopeProp $script:ScopeConnection 'TenantID')
    Write-ScopeLog "Operator: $($script:State.Operator.Name)  [source: $($script:State.Operator.Source)]" OK
    $features = @('Core')
    if (-not $SkipContentExplorer) { $features += 'ContentExplorer' }
    if (-not $SkipSearches) { $features += 'Searches' }
    if (-not $SkipSimulation) { $features += 'Simulation' }
    if ($IncludeCustomSits) { $features += 'CustomSits' }
    $script:State.Prechecks.Capabilities = Test-ScopeCapabilities -Features $features
    Write-ScopeLog ('Role check passed for: ' + ($features -join ', ')) OK
    $script:State.Prechecks.Licensing = Test-ScopeLicensing -NeedAutoLabel (-not $SkipSimulation) -NeedContentExplorer (-not $SkipContentExplorer)
    if (-not $SkipSimulation) {
        Write-ScopeLog $script:State.Prechecks.AuditingNote WARN
        Write-ScopeLog $script:Cfg.SpoLabelsNote WARN
        Write-ScopeLog $script:Cfg.SimulationAlertNote WARN
    }
    Save-ScopeState

    if ($Scope -eq 'Selected') {
        if ($SkipSearches) { Add-ScopeAlert 'Target existence was not validated (-SkipSearches): syntax check only.' }
        else { Invoke-ScopeTargetValidation }
    }

    # Phases 1 and 2.
    Invoke-ScopeSitDiscovery
    if ($IncludeCustomSits) { Invoke-ScopeCustomSitDeployment }
    else { Write-ScopeLog 'Phase 2 skipped (no -IncludeCustomSits): combination findings will be reported as "not evaluated".' }
    $usable = Get-ScopeUsableSits

    # Phase 3c first (fast to create, runs in the background while Content Explorer exports).
    if (-not $SkipSearches) {
        $script:State.Batches = New-ScopeSearchBatches
        foreach ($s in (Get-ScopeUsableSits -ForSearches)) { Add-ScopeSearchesForSit -Sit $s -SitIndex ($script:State.Sits.IndexOf($s) + 1) }
        Add-ScopeDocTypeSearches
        Add-ScopeCoverageSearches
        $planned = @($script:State.Objects.ComplianceSearches).Count
        Write-ScopeLog ("Compliance searches planned: {0} ({1} batch(es))." -f $planned, @($script:State.Batches).Count) STEP
        if ($planned -gt $script:Cfg.SearchDailyJobWarn) { Add-ScopeAlert ("{0} searches planned; the organization limit is 500 jobs per day. Excess searches stay queued for later Collect runs." -f $planned) }
        New-ScopePlannedSearches
        Start-ScopeQueuedSearches
    }

    # Phase 3b.
    if (-not $SkipSimulation) {
        Write-ScopeLog 'Phase 3b: temporary label and auto-labeling SIMULATION (never enforced)...' STEP
        New-ScopeSimulation
    }

    # Phase 3a.
    if (-not $SkipContentExplorer) {
        foreach ($s in $usable) { Add-ScopeCeJobsForSit -Sit $s }
        Save-ScopeState
        Invoke-ScopeCeExport
    }

    if (-not $SkipSearches) { Update-ScopeSearches }
    Write-ScopeLog ('Kickoff complete. Searches: {0}; simulation policies: {1}; Content Explorer jobs: {2} ({3} complete).' -f
        @($script:State.Objects.ComplianceSearches).Count, @($script:State.Objects.AutoLabelPolicies).Count,
        @($script:State.ContentExplorerJobs).Count, @($script:State.ContentExplorerJobs | Where-Object { $_.Status -eq 'Complete' }).Count) OK
    Write-ScopeNextSteps
}

function Invoke-ScopeCollect {
    Assert-ScopeOnlinePlatform
    $script:RunFolder = Resolve-ScopeExistingRunFolder
    Start-ScopeTranscript
    $script:State = Read-ScopeState
    if ($script:State.Synthetic) { throw 'This run folder holds synthetic test data; Collect is not allowed.' }
    Add-ScopeToolRun
    $run = [ordered]@{ StartedUtc = (Get-UtcNow); EndedUtc = $null; Operator = $null; OperatorSource = $null; Completed = (New-ScopeList); Pending = (New-ScopeList); Summary = 'interrupted' }
    $script:State.CollectRuns.Add($run)
    Save-ScopeState

    Assert-ScopeModule | Out-Null
    Connect-ScopeSession | Out-Null
    Assert-ScopeSameTenant
    $op = Get-ScopeOperator
    $run.Operator = $op.Name; $run.OperatorSource = $op.Source
    if ($op.Name -ne $script:State.Operator.Name) { Add-ScopeAlert ("Collect operator {0} differs from the Kickoff operator {1}." -f $op.Name, $script:State.Operator.Name) }
    Save-ScopeState

    # Custom SITs: retest the pending ones, then add searches / exports for SITs that became usable.
    if (@($script:State.CustomSits.Definitions | Where-Object { $_.Status -in @('Deployed', 'TestPending') }).Count -gt 0) { Update-ScopeCustomSitTests -Attempts 2 }
    $usable = Get-ScopeUsableSits
    if (-not $script:State.Options.SkipSearches -and @($script:State.Batches).Count -gt 0) {
        foreach ($s in (Get-ScopeUsableSits -ForSearches)) { Add-ScopeSearchesForSit -Sit $s -SitIndex ($script:State.Sits.IndexOf($s) + 1) }
        Add-ScopeCoverageSearches   # adds the coverage search to folders created before version 1.2.0
        New-ScopePlannedSearches
    }
    if (-not $script:State.Options.SkipContentExplorer) { foreach ($s in $usable) { Add-ScopeCeJobsForSit -Sit $s } }
    Save-ScopeState

    if (@($script:State.Objects.ComplianceSearches).Count -gt 0) { Write-ScopeLog 'Collecting compliance search statistics...' STEP; Update-ScopeSearches }
    if (@($script:State.Objects.AutoLabelPolicies).Count -gt 0) { Write-ScopeLog 'Saving simulation policy snapshots...' STEP; Save-ScopeSimulationSnapshots }
    Invoke-ScopeCeExport
    if ($PollMinutes -gt 0 -and (Get-ScopeSearchPendingCount) -gt 0) { Wait-ScopeSearches -Minutes $PollMinutes }
    if (@($script:State.Objects.AutoLabelPolicies).Count -gt 0 -and $PollMinutes -ge 5) { Save-ScopeSimulationSnapshots }
    Update-ScopeCeCsv

    # Record what completed and what is pending.
    $srch = @($script:State.Objects.ComplianceSearches | Where-Object { $_.Kind -in $script:SearchKinds })
    $ce = @($script:State.ContentExplorerJobs | Where-Object { $_.Status -ne 'Replaced' })
    $doneS = @($srch | Where-Object { $_.LastStatus -eq 'Completed' }).Count
    $doneC = @($ce | Where-Object { $_.Status -eq 'Complete' }).Count
    $run.Completed.Add(('Searches completed: {0}/{1}' -f $doneS, $srch.Count))
    $run.Completed.Add(('Content Explorer jobs complete: {0}/{1}' -f $doneC, $ce.Count))
    if ($doneS -lt $srch.Count) { $run.Pending.Add(('{0} search(es) not completed' -f ($srch.Count - $doneS))) }
    if ($doneC -lt $ce.Count) { $run.Pending.Add(('{0} Content Explorer job(s) incomplete' -f ($ce.Count - $doneC))) }
    foreach ($p in @($script:State.Objects.AutoLabelPolicies)) { $run.Pending.Add(("Simulation {0}: export matched items from the portal into manual-imports\ when the simulation completes" -f $p.Name)) }
    foreach ($d in @($script:State.CustomSits.Definitions | Where-Object { $_.Status -eq 'TestPending' })) { $run.Pending.Add(("Custom SIT {0}: service test pending" -f $d.Name)) }
    $run.EndedUtc = Get-UtcNow
    $run.Summary = ('searches {0}/{1}; CE {2}/{3}' -f $doneS, $srch.Count, $doneC, $ce.Count)
    Save-ScopeState
    Write-ScopeLog ("Collect finished: {0}." -f $run.Summary) OK
    foreach ($p in $run.Pending) { Write-ScopeLog "Pending: $p" WARN }
    Write-ScopeNextSteps
}

function Test-ScopeCleanupGate {
    $problems = [System.Collections.Generic.List[string]]::new()
    $warnings = [System.Collections.Generic.List[string]]::new()
    $reportHtml = Get-ScopePath $script:RunFolder @('report', 'report.html')
    $hashLog = Get-ScopePath $script:RunFolder @('logs', 'hashes.csv')
    if (-not (Test-Path -LiteralPath $reportHtml)) { $problems.Add('report\report.html is missing: run Report first.') }
    if (-not (Test-Path -LiteralPath $hashLog)) { $problems.Add('logs\hashes.csv is missing.') }
    foreach ($e in @($script:State.Objects.ComplianceSearches | Where-Object { $_.Kind -in $script:SearchKinds -and $_.Status -in @('Created', 'Started') -and -not $_.RemovedUtc })) {
        $jf = Get-ScopePath $script:RunFolder @('data', 'searches', ($e.Name + '.json'))
        if (-not (Test-Path -LiteralPath $jf)) { $problems.Add("No saved statistics for search $($e.Name): run Collect.") }
        elseif ($e.LastStatus -notin @('Completed', 'Failed', 'Stopped')) { $problems.Add("Search $($e.Name) was last saved while '$($e.LastStatus)': wait and run Collect so its final statistics are saved.") }
    }
    foreach ($p in @($script:State.Objects.AutoLabelPolicies | Where-Object { $_.CreatedUtc -and -not $_.RemovedUtc })) {
        $snaps = @(Get-ChildItem -LiteralPath (Get-ScopePath $script:RunFolder @('data', 'simulation')) -Filter ($p.Name + '_*.json') -File -ErrorAction SilentlyContinue)
        if ($snaps.Count -eq 0) { $problems.Add("No saved snapshot for simulation policy $($p.Name): run Collect.") }
        $imports = @(Get-ChildItem -LiteralPath (Join-Path $script:RunFolder 'manual-imports') -Filter ('*' + $p.Name + '*') -File -ErrorAction SilentlyContinue)
        if ($imports.Count -eq 0) { $warnings.Add("No manual import for $($p.Name): its item-level simulation matches are deleted with the policy.") }
    }
    if (Test-Path -LiteralPath $reportHtml) {
        $reportTime = (Get-Item -LiteralPath $reportHtml).LastWriteTimeUtc
        $newer = @(Get-ChildItem -LiteralPath (Join-Path $script:RunFolder 'data'), (Join-Path $script:RunFolder 'manual-imports') -Recurse -File -ErrorAction SilentlyContinue | Where-Object { $_.LastWriteTimeUtc -gt $reportTime })
        if ($newer.Count -gt 0) { $problems.Add(("{0} data file(s) changed after report.html was generated: re-run Report." -f $newer.Count)) }
    }
    if (Test-Path -LiteralPath $hashLog) {
        $latest = @{}
        foreach ($h in @(Import-Csv -LiteralPath $hashLog)) { $latest[$h.RelativePath] = $h }
        $bad = 0
        foreach ($k in $latest.Keys) {
            if ($k -notmatch '^(data|report)[\\/]') { continue }
            if ($latest[$k].SHA256 -eq 'REMOVED') { continue }
            $full = Join-Path $script:RunFolder $k
            if (-not (Test-Path -LiteralPath $full)) { $problems.Add("Hashed file missing: $k"); continue }
            if ((Get-FileHash -LiteralPath $full -Algorithm SHA256).Hash -ne $latest[$k].SHA256) { $bad++; $problems.Add("Hash mismatch (file changed after it was logged): $k") }
        }
    }
    return @{ Problems = $problems; Warnings = $warnings }
}

function Remove-ScopeObject {
    # Runs a removal; "not found" counts as already removed so Cleanup can be re-run safely.
    param([string]$What, [scriptblock]$Action)
    try { & $Action; Write-ScopeLog "Removed $What" OK; return 'Removed' }
    catch {
        if ($_.Exception.Message -match "(?i)couldn't be found|could not be found|not found|doesn't exist|does not exist|isn't found") { Write-ScopeLog "$What was already gone." WARN; return 'AlreadyGone' }
        Add-ScopeAlert "Could not remove ${What}: $($_.Exception.Message)" 'ERROR'
        return 'Failed'
    }
}

function Invoke-ScopeCleanup {
    Assert-ScopeOnlinePlatform
    $script:RunFolder = Resolve-ScopeExistingRunFolder
    Start-ScopeTranscript
    $script:State = Read-ScopeState
    if ($script:State.Synthetic) { throw 'This run folder holds synthetic test data; Cleanup is not allowed.' }
    Add-ScopeToolRun

    $gate = Test-ScopeCleanupGate
    if ($gate.Problems.Count -gt 0) {
        throw ("Cleanup refused. Purview deletes search and simulation results together with the objects, so everything must be saved first:`n  " + ($gate.Problems -join "`n  "))
    }
    foreach ($w in $gate.Warnings) { Write-ScopeLog $w WARN }

    $searches = @($script:State.Objects.ComplianceSearches | Where-Object { $_.Status -in @('Created', 'Started') -and -not $_.RemovedUtc })
    $policies = @($script:State.Objects.AutoLabelPolicies | Where-Object { $_.CreatedUtc -and -not $_.RemovedUtc })
    $label = $script:State.Objects.Label; $lp = $script:State.Objects.LabelPolicy
    $what = ('{0} compliance search(es), {1} auto-labeling policy(ies) and their rules, label policy {2}, label {3}{4}' -f $searches.Count, $policies.Count,
        $(if ($lp -and -not $lp.RemovedUtc) { $lp.Name } else { '(none)' }), $(if ($label -and -not $label.RemovedUtc) { $label.Name } else { '(none)' }),
        $(if ($RemoveCustomSits) { ', plus the custom SIT rule package and keyword dictionary created by this run' } else { '' }))
    if (-not $script:ScopeCmdlet.ShouldProcess($what, 'Permanently delete from Microsoft Purview')) { Write-ScopeLog 'Cleanup cancelled; nothing was deleted.' WARN; return }

    Assert-ScopeModule | Out-Null
    Connect-ScopeSession | Out-Null
    Assert-ScopeSameTenant
    $log = New-ScopeList

    foreach ($e in $searches) {
        $r = Remove-ScopeObject -What "search $($e.Name)" -Action { Remove-ComplianceSearch -Identity $e.Name -Confirm:$false -ErrorAction Stop }
        if ($r -ne 'Failed') { $e.RemovedUtc = Get-UtcNow; $e.Status = 'Removed' }
        $log.Add([ordered]@{ Object = $e.Name; Result = $r })
    }
    Save-ScopeState
    foreach ($p in $policies) {
        try { foreach ($rule in @(Get-AutoSensitivityLabelRule -Policy $p.Name -ErrorAction Stop)) { Remove-ScopeObject -What "rule $($rule.Name)" -Action { Remove-AutoSensitivityLabelRule -Identity $rule.Name -Confirm:$false -ErrorAction Stop } | Out-Null } }
        catch { Write-ScopeLog "Rules for $($p.Name) not listed ($($_.Exception.Message)); removing the policy directly." WARN }
        $r = Remove-ScopeObject -What "auto-labeling policy $($p.Name)" -Action { Remove-AutoSensitivityLabelPolicy -Identity $p.Name -Confirm:$false -ErrorAction Stop }
        if ($r -ne 'Failed') { $p.RemovedUtc = Get-UtcNow }
        $log.Add([ordered]@{ Object = $p.Name; Result = $r })
    }
    Save-ScopeState
    if ($lp -and -not $lp.RemovedUtc) {
        $r = Remove-ScopeObject -What "label policy $($lp.Name)" -Action { Remove-LabelPolicy -Identity $lp.Name -Confirm:$false -ErrorAction Stop }
        if ($r -ne 'Failed') { $lp.RemovedUtc = Get-UtcNow }
        $log.Add([ordered]@{ Object = $lp.Name; Result = $r })
    }
    if ($label -and -not $label.RemovedUtc) {
        # A label can't be deleted while a policy still references it; deletions propagate asynchronously.
        $r = Remove-ScopeObject -What "label $($label.Name)" -Action { Remove-Label -Identity $label.Name -Confirm:$false -ErrorAction Stop }
        if ($r -ne 'Failed') { $label.RemovedUtc = Get-UtcNow }
        else { Add-ScopeAlert "Label $($label.Name) is still referenced while policy deletions propagate. Re-run Cleanup in an hour or two to remove it." }
        $log.Add([ordered]@{ Object = $label.Name; Result = $r })
    }
    if ($RemoveCustomSits) { Undo-ScopeCustomSits -Reason 'Cleanup -RemoveCustomSits' }
    elseif ($script:State.CustomSits.PackageCreatedByThisRun) { Write-ScopeLog 'Custom SITs were kept (use -RemoveCustomSits to remove the rule package and keyword dictionary).' WARN }
    $failed = @($log | Where-Object { $_.Result -eq 'Failed' }).Count
    $script:State.CleanupRuns.Add([ordered]@{ Utc = (Get-UtcNow); Operator = (Get-ScopeOperator).Name; Results = $log; Failed = $failed; RemovedCustomSits = [bool]$RemoveCustomSits })
    Save-ScopeState
    if ($failed -gt 0) { Write-ScopeLog "$failed removal(s) failed; re-run Cleanup later (it is idempotent)." WARN }
    else { Write-ScopeLog 'Cleanup complete. The run folder remains the only copy of the results: keep it encrypted and access-restricted.' OK }
}
function New-ScopeProbeSampleText {
    # Synthetic bilingual T4 for Probe. The SIN is random and checksum-valid; nothing in it is real.
    $sin = New-ScopeLuhnNumber -Prefix ([string]$script:Rng.Next(1, 8)) -Length 9
    $sinF = '{0} {1} {2}' -f $sin.Substring(0, 3), $sin.Substring(3, 3), $sin.Substring(6, 3)
    $lines = @(
        'SYNTHETIC TEST DOCUMENT - Project S.C.O.P.E. probe. Not a real slip. Delete it after the probe.',
        'Protected B when completed / Prot&#233;g&#233; B une fois rempli',
        'T4 Statement of Remuneration Paid / &#201;tat de la r&#233;mun&#233;ration pay&#233;e    Year / Ann&#233;e 2025',
        "Employer's name / Nom de l'employeur: SCOPE PROBE TEST EMPLOYER",
        "54 Employer's account number / Num&#233;ro de compte de l'employeur: 100000009RP0001",
        "12 Social insurance number / Num&#233;ro d'assurance sociale: $sinF",
        "14 Employment income / Revenus d'emploi: 52000.00",
        '22 Income tax deducted / Imp&#244;t sur le revenu retenu: 9100.00',
        "24 EI insurable earnings / Gains assurables d'AE: 52000.00",
        '26 CPP/QPP pensionable earnings / Gains ouvrant droit &#224; pension - RPC/RRQ: 52000.00',
        'T4 (25)'
    )
    return (ConvertFrom-ScopeEntity ($lines -join "`r`n"))
}

function Get-ScopeValueShape {
    # Describes a value without recording it (Probe saves column shapes, never data).
    param($Value)
    if ($null -eq $Value) { return 'empty' }
    if ($Value -is [System.Collections.IDictionary] -or ($Value -is [System.Collections.IEnumerable] -and $Value -isnot [string])) { return 'object' }
    $s = [string]$Value
    if ($s -eq '') { return 'empty' }
    if ($s -match '^https?://') { return 'url' }
    if ($s -match '^[^@\s]+@[^@\s]+\.[^@\s]+$') { return 'email' }
    if ($s -match '^\d+$') { return 'number' }
    if ($s -match '^\d{4}-\d{2}-\d{2}') { return 'date' }
    return 'text'
}

function Add-ScopeProbeCheck {
    param([string]$Area, [string]$Check, [ValidateSet('Pass', 'Warn', 'Fail', 'Info', 'Skipped')][string]$Result, [string]$Detail, [string]$Action, $Data)
    $script:ProbeChecks.Add([ordered]@{ Area = $Area; Check = $Check; Result = $Result; Detail = $Detail; Action = $Action; Data = (ConvertTo-ScopeData -InputObject $Data -MaxDepth 6) })
    $lvl = @{ Pass = 'OK'; Warn = 'WARN'; Fail = 'ERROR'; Info = 'INFO'; Skipped = 'INFO' }[$Result]
    Write-ScopeLog ('[{0}] {1}: {2}' -f $Result.ToUpperInvariant(), $Check, $Detail) $lvl
}

function Invoke-ScopeProbeSearches {
    # Statistics-only searches against the probe location. Always removed afterwards.
    param([string]$Location, [string]$SinName, [string]$RunId)
    $isMailbox = ($Location -match '@' -and $Location -notmatch '^https?://')
    $t4 = @($script:DocTypes | Where-Object { $_.Key -eq 'T4' })[0]
    $queries = [ordered]@{ 'T4 form text' = (ConvertTo-ScopeDocTypeQuery -Definition $t4) }
    if ($SinName) {
        $queries['T4 with valid SIN'] = ConvertTo-ScopeDocTypeQuery -Definition $t4 -SinSitName $SinName
        $queries['SIN detector'] = $script:Cfg.SearchQueryBuiltIn -f $SinName
    }
    $queries['Accented phrase'] = ConvertFrom-ScopeEntity '"Imp&#244;t sur le revenu retenu"'
    $queries['Unaccented phrase'] = '"Impot sur le revenu retenu"'
    if (-not $isMailbox) { $queries['Image files'] = Get-ScopeCoverageQuery }
    $made = [ordered]@{}
    $i = 0
    try {
        foreach ($label in $queries.Keys) {
            $i++
            $name = '{0}-PROBE-{1}-P{2}' -f $script:Cfg.ObjectPrefix, $RunId, $i
            $p = @{ Name = $name; ContentMatchQuery = $queries[$label]; Description = 'Project S.C.O.P.E. probe (statistics only). Removed automatically.'; ErrorAction = 'Stop' }
            if ($isMailbox) { $p.ExchangeLocation = @($Location) } else { $p.SharePointLocation = @($Location) }
            try {
                New-ComplianceSearch @p | Out-Null
                Start-ComplianceSearch -Identity $name -ErrorAction Stop
                $made[$label] = @{ Name = $name; Query = $queries[$label]; Error = $null }
            }
            catch { $made[$label] = @{ Name = $name; Query = $queries[$label]; Error = $_.Exception.Message } }
        }
        $deadline = [datetime]::UtcNow.AddMinutes($ProbeMinutes)
        do {
            Start-Sleep -Seconds 20
            $open = 0
            foreach ($label in $made.Keys) {
                $m = $made[$label]
                if ($m.Error -or $m.Done) { continue }
                try {
                    $s = Get-ComplianceSearch -Identity $m.Name -ErrorAction Stop
                    $m.Status = [string]$s.Status
                    $m.Items = [int64](Get-ScopeProp $s 'Items' 0)
                    $m.HasUnindexedProperty = ($null -ne $s.PSObject.Properties['UnindexedItems'])
                    $m.UnindexedItems = Get-ScopeProp $s 'UnindexedItems'
                    $m.SuccessResults = [string](Get-ScopeProp $s 'SuccessResults')
                    $m.Errors = [string](Get-ScopeProp $s 'Errors')
                    if ($m.Status -in @('Completed', 'Failed', 'Stopped')) { $m.Done = $true } else { $open++ }
                }
                catch { $m.Error = $_.Exception.Message }
            }
            Write-ScopeLog ("Probe searches still running: {0}" -f $open)
        } while ($open -gt 0 -and [datetime]::UtcNow -lt $deadline)
    }
    finally {
        foreach ($label in $made.Keys) {
            try { Remove-ComplianceSearch -Identity $made[$label].Name -Confirm:$false -ErrorAction Stop } catch { Write-ScopeLog "Could not remove probe search $($made[$label].Name): $($_.Exception.Message). Remove it manually." WARN }
        }
    }
    return $made
}

function Invoke-ScopeProbePrerequisites {
    # Prerequisites that block a feature or silently narrow its results. Reads licensing (Graph) and search
    # permissions filters; lists the settings this session cannot read, with the command that reads them.
    param([string]$OperatorUpn)
    $area = 'Prerequisites'

    # Licensing (tenant-level service plans, the same verdict Kickoff enforces).
    if ($SkipLicenseCheck) { Add-ScopeProbeCheck $area 'Licensing' 'Skipped' '-SkipLicenseCheck was given.' }
    elseif (-not (Test-ScopeGraphAvailable)) {
        Add-ScopeProbeCheck $area 'Licensing' 'Skipped' 'Microsoft.Graph.Authentication is not installed, so service plans were not read.' 'Install-Module Microsoft.Graph.Authentication -Scope CurrentUser and run Probe again, or confirm E5-tier licensing in the Microsoft 365 admin center.'
    }
    else {
        try {
            $v = Get-ScopeLicenseVerdict -Plans (Get-ScopeServicePlans)
            if ($v.AutoLabel -eq 'Licensed') { Add-ScopeProbeCheck $area 'Licence: auto-labeling simulation' 'Pass' 'MIP_S_CLP2 (Information Protection for Office 365 - Premium) is enabled.' '' $v }
            else { Add-ScopeProbeCheck $area 'Licence: auto-labeling simulation' 'Fail' 'MIP_S_CLP2 not found.' 'Needs Microsoft 365 E5, Microsoft Purview Suite (formerly E5 Compliance) or E5 Information Protection and Governance. Without it, run Kickoff with -SkipSimulation.' $v }
            switch ($v.ContentExplorer) {
                'Licensed' { Add-ScopeProbeCheck $area 'Licence: Content Explorer export' 'Pass' 'Content_Explorer (Information Protection and Governance Analytics - Premium) is enabled.' '' $v }
                'AggregationOnly' { Add-ScopeProbeCheck $area 'Licence: Content Explorer export' 'Fail' 'Only ContentExplorer_Standard found: the E3-tier data aggregation, not the Content Explorer interfaces.' 'Content Explorer needs an E5-tier plan. Without it, run Kickoff with -SkipContentExplorer: compliance searches still work on E3.' $v }
                default { Add-ScopeProbeCheck $area 'Licence: Content Explorer export' 'Fail' 'Content_Explorer not found.' 'Content Explorer needs an E5-tier plan. Without it, run Kickoff with -SkipContentExplorer.' $v }
            }
        }
        catch { Add-ScopeProbeCheck $area 'Licensing' 'Warn' ('Graph check failed: ' + $_.Exception.Message) 'LicenseAssignment.Read.All may need admin consent for Microsoft Graph Command Line Tools. Otherwise confirm licensing in the Microsoft 365 admin center.' }
    }

    # Search permissions filters are ANDed into every compliance search the assigned users run.
    $filterAction = 'Ask a member of Organization Management with the eDiscovery Administrator role to run Get-ComplianceSecurityFilter and confirm no filter applies to the operator.'
    if (Get-Command -Name Get-ComplianceSecurityFilter -ErrorAction SilentlyContinue) {
        try {
            $filters = @(Get-ComplianceSecurityFilter -ErrorAction Stop)
            if ($filters.Count -eq 0) { Add-ScopeProbeCheck $area 'Search permissions filters' 'Pass' 'None exist: compliance searches are not narrowed by a permissions filter.' }
            else {
                $rows = [System.Collections.Generic.List[object]]::new()
                $direct = 0
                foreach ($f in $filters) {
                    $users = @(@(Get-ScopeProp $f 'Users' @()) | ForEach-Object { [string]$_ })
                    $hit = ($users -contains 'All') -or ($OperatorUpn -and ($users -contains $OperatorUpn))
                    if ($hit) { $direct++ }
                    $rows.Add([ordered]@{ FilterName = [string](Get-ScopeProp $f 'FilterName'); Users = ($users -join ', '); Action = [string](Get-ScopeProp $f 'Action'); NamesOperatorOrAll = [bool]$hit })
                }
                Add-ScopeProbeCheck $area 'Search permissions filters' 'Warn' ('{0} filter(s) exist; {1} name the operator or All. Others may still apply through a role group.' -f $filters.Count, $direct) 'Search counts can be silently narrowed. Run the tool as an account no filter applies to, or have the filter adjusted for the investigation.' @{ Filters = $rows }
            }
        }
        catch { Add-ScopeProbeCheck $area 'Search permissions filters' 'Info' ('Could not list them: ' + $_.Exception.Message) $filterAction }
    }
    else { Add-ScopeProbeCheck $area 'Search permissions filters' 'Info' 'Get-ComplianceSecurityFilter is not available to this account, so filters were not listed.' $filterAction }

    # Settings this session cannot read: listed so the summary is a complete checklist.
    Add-ScopeProbeCheck $area 'Auditing (needed for simulation)' 'Info' 'Not readable here: UnifiedAuditLogIngestionEnabled is always False in Security & Compliance PowerShell.' 'In Exchange Online PowerShell: Get-AdminAuditLogConfig | Format-List UnifiedAuditLogIngestionEnabled (must be True).'
    Add-ScopeProbeCheck $area 'Sensitivity labels for SharePoint and OneDrive files' 'Info' $script:Cfg.SpoLabelsNote 'In the SharePoint Online Management Shell: Get-SPOTenant | Format-List EnableAIPIntegration, EnableSensitivityLabelforPDF.'
    Add-ScopeProbeCheck $area 'Administrative units' 'Info' 'If the operator is a restricted administrator (role-group membership limited to administrative units), Content Explorer and auto-labeling cover only those units.' 'Purview portal > Settings > Roles and scopes > Role groups: assign the operator without administrative units.'
    Add-ScopeProbeCheck $area 'Alert policies during simulation' 'Info' $script:Cfg.SimulationAlertNote 'Review alert policies in the Purview portal before Kickoff.'
}

function Invoke-ScopeProbe {
    # Checks, in a test tenant, the output shapes this tool depends on but Microsoft does not document.
    Assert-ScopeOnlinePlatform
    $runId = [datetime]::UtcNow.ToString('yyyyMMdd-HHmmss')
    $folder = New-ScopeRunFolder -RunId $runId -Prefix $script:Cfg.ProbeFolderPrefix -SubFolders @('logs')
    $script:RunFolder = $folder.Path
    Start-ScopeTranscript
    Write-ScopeLog "Probe folder: $($folder.Path)" OK
    $script:ProbeChecks = [System.Collections.Generic.List[object]]::new()
    $probe = [ordered]@{ Tool = $script:Cfg.ToolName; ToolVersion = $script:Cfg.ToolVersion; ToolRun = (Get-ScopeToolIdentity); StartedUtc = (Get-UtcNow); EndedUtc = $null
        Operator = $null; Tenant = $null; ProbeLocation = $ProbeLocation; ExoModuleVersion = $null; Checks = $script:ProbeChecks; Actions = $null }
    $samplePath = Join-Path $folder.Path 'probe-sample-T4-SYNTHETIC.txt'
    Write-ScopeTextFile -Path $samplePath -Content (New-ScopeProbeSampleText) -Bom
    Add-ScopeHash -Path $samplePath
    $sinName = $null
    try {
        # 1. Module, connection, operator.
        $probe.ExoModuleVersion = Assert-ScopeModule
        $conn = Connect-ScopeSession
        $want = @('UserPrincipalName', 'TenantID', 'TokenExpiryTimeUTC', 'IsEopSession', 'State', 'ConnectionId')
        $missing = @($want | Where-Object { $null -eq $conn.PSObject.Properties[$_] })
        if ($missing.Count -eq 0) { Add-ScopeProbeCheck 'Connection' 'Get-ConnectionInformation properties' 'Pass' 'All properties the script reads are present.' }
        else { Add-ScopeProbeCheck 'Connection' 'Get-ConnectionInformation properties' 'Fail' ('Missing: ' + ($missing -join ', ')) 'Update Get-ScopeOperator / Assert-ScopeSession to the property names this module version uses.' }
        $op = Get-ScopeOperator
        $probe.Operator = $op
        $probe.Tenant = Protect-ScopeTenantId ([string](Get-ScopeProp $conn 'TenantID'))
        if ($op.Source -like 'Get-ConnectionInformation*') { Add-ScopeProbeCheck 'Connection' 'Operator from signed-in UPN' 'Pass' $op.Name }
        else { Add-ScopeProbeCheck 'Connection' 'Operator from signed-in UPN' 'Warn' ('Fell back to ' + $op.Source) 'Check that UserPrincipalName is populated for this sign-in method.' }

        # 1b. Licensing, search permissions filters and settings that silently narrow results.
        Invoke-ScopeProbePrerequisites -OperatorUpn ([string]$op.Name)

        # 2. Roles (RBAC exposes only the cmdlets the account may run).
        foreach ($f in $script:CapabilityMap.Keys) {
            try { Test-ScopeCapabilities -Features @($f) | Out-Null; Add-ScopeProbeCheck 'Roles' "Cmdlets for $f" 'Pass' 'Available.' }
            catch { Add-ScopeProbeCheck 'Roles' "Cmdlets for $f" 'Fail' (($_.Exception.Message -split "`n")[-1].Trim()) 'Add the role group named in the detail before Kickoff.' }
        }

        # 3. SIT resolution.
        $all = @(Get-DlpSensitiveInformationType -ErrorAction Stop)
        $picked = @($all | Where-Object { $n = [string]$_.Name; [string]$_.Publisher -eq 'Microsoft Corporation' -and @($script:SitSelectors | Where-Object { $n -match $_.Pattern }).Count -gt 0 } | ForEach-Object { [string]$_.Name })
        if ($picked.Count -gt 0) { Add-ScopeProbeCheck 'SITs' 'Built-in SITs resolved' 'Pass' ('{0}: {1}' -f $picked.Count, ($picked -join '; ')) }
        else { Add-ScopeProbeCheck 'SITs' 'Built-in SITs resolved' 'Fail' 'No built-in SIT matched $script:SitSelectors.' 'Check the SIT names in this tenant and adjust $script:SitSelectors.' }
        $sinName = @($picked | Where-Object { $_ -match $script:Cfg.DocTypeSinSitPattern })[0]
        if ($sinName) { Add-ScopeProbeCheck 'SITs' 'Canada SIN SIT (used by the Validated variant)' 'Pass' $sinName }
        else { Add-ScopeProbeCheck 'SITs' 'Canada SIN SIT (used by the Validated variant)' 'Fail' 'Not found.' 'Adjust DocTypeSinSitPattern in the configuration.' }
        $names = @($all | Where-Object { [string]$_.Name -match $script:Cfg.NamesSitPattern })[0]
        if ($names) { Add-ScopeProbeCheck 'SITs' 'All full names (for -IncludeNames)' 'Info' ('Present: ' + $names.Name + '. Content Explorer only lists it if advanced classification is on.') }
        else { Add-ScopeProbeCheck 'SITs' 'All full names (for -IncludeNames)' 'Info' 'Not present in this tenant; -IncludeNames will be skipped.' }

        # 4. Test-DataClassification output shape (used to test custom SITs).
        if ($sinName) {
            try {
                $r = Test-DataClassification -TextToClassify (New-ScopeProbeSampleText) -ClassificationNames @($sinName) -ErrorAction Stop
                $results = @($r.ClassificationResults)
                $props = @(); if ($results.Count -gt 0) { $props = @($results[0].PSObject.Properties.Name) }
                $conf = 0
                foreach ($x in $results) { $conf = [Math]::Max($conf, (Get-ScopeTestConfidence $x)) }
                $data = [ordered]@{ ResultProperties = @($r.PSObject.Properties.Name); ClassificationResultProperties = $props; MaxConfidence = $conf }
                if ($conf -ge 75) { Add-ScopeProbeCheck 'Custom SIT testing' 'Test-DataClassification output' 'Pass' ("SIN found at confidence $conf.") '' $data }
                else { Add-ScopeProbeCheck 'Custom SIT testing' 'Test-DataClassification output' 'Warn' ("No confidence of 75+ read back (got $conf).") 'Compare ClassificationResultProperties in probe.json with Get-ScopeTestConfidence.' $data }
            }
            catch { Add-ScopeProbeCheck 'Custom SIT testing' 'Test-DataClassification output' 'Fail' $_.Exception.Message 'Custom SIT service tests will fail the same way.' }
        }

        # 5. Content Explorer record shape (column names and value shapes only, never values).
        if ($sinName) {
            $ce = @{ TagType = 'SensitiveInformationType'; TagName = $sinName; PageSize = 5; ErrorAction = 'Stop' }
            $wl = 'SPO'
            if ($ProbeLocation) {
                if ($ProbeLocation -match '@' -and $ProbeLocation -notmatch '^https?://') { $wl = 'EXO'; $ce.UserPrincipalName = $ProbeLocation }
                elseif ($ProbeLocation -match '^https?://[^/]+-my\.') { $wl = 'ODB'; $ce.SiteUrl = $ProbeLocation }
                else { $ce.SiteUrl = $ProbeLocation }
            }
            $ce.Workload = $wl
            try {
                $res = @(Export-ContentExplorerData @ce)
                $meta = $null; if ($res.Count -gt 0) { $meta = $res[0] }
                $metaProps = @(); if ($meta) { $metaProps = @($meta.PSObject.Properties.Name) }
                $needMeta = @('TotalCount', 'MorePagesAvailable', 'RecordsReturned', 'PageCookie')
                $missingMeta = @($needMeta | Where-Object { $metaProps -notcontains $_ })
                if ($missingMeta.Count -eq 0) { Add-ScopeProbeCheck 'Content Explorer' 'Page metadata' 'Pass' ('Workload {0}: {1}' -f $wl, ($needMeta -join ', ')) }
                else { Add-ScopeProbeCheck 'Content Explorer' 'Page metadata' 'Fail' ('Missing: ' + ($missingMeta -join ', ')) 'Update Invoke-ScopeCeJob to the real metadata names.' @{ MetadataProperties = $metaProps } }
                $returned = [int](Get-ScopeProp $meta 'RecordsReturned' 0)
                $records = @(); if ($returned -gt 0 -and $res.Count -gt 1) { $records = @($res[1..([Math]::Min($returned, $res.Count - 1))]) }
                if ($records.Count -eq 0) {
                    Add-ScopeProbeCheck 'Content Explorer' 'Record columns' 'Warn' 'No records returned for the SIN SIT here.' 'Content Explorer can lag up to 7 days: re-run Probe later, or point -ProbeLocation at a location known to hold SIN detections.'
                }
                else {
                    $shapes = [ordered]@{}
                    foreach ($rec in $records) {
                        $d = ConvertTo-ScopeData -InputObject $rec -MaxDepth 3
                        if ($d -isnot [System.Collections.IDictionary]) { continue }
                        # Keep the first non-empty shape, so a column is 'empty' only if it is empty in every record.
                        foreach ($k in $d.Keys) { if (-not $shapes.Contains([string]$k) -or $shapes[[string]$k] -eq 'empty') { $shapes[[string]$k] = Get-ScopeValueShape $d[$k] } }
                    }
                    $cols = @($shapes.Keys)
                    $locCol = @($script:CeLocationColumns | Where-Object { $cols -contains $_ })[0]
                    $itemCol = @($script:CeItemColumns | Where-Object { $cols -contains $_ })[0]
                    $urlish = @($cols | Where-Object { $shapes[$_] -in @('url', 'email') })
                    $confCols = @($cols | Where-Object { $_ -match '(?i)confidence' })
                    $data = [ordered]@{ Workload = $wl; Columns = $shapes; LocationColumnUsed = $locCol; ItemColumnUsed = $itemCol }
                    if ($locCol) { Add-ScopeProbeCheck 'Content Explorer' 'Location column' 'Pass' ("'$locCol' (one of `$script:CeLocationColumns).") '' $data }
                    else { Add-ScopeProbeCheck 'Content Explorer' 'Location column' 'Fail' ('None of $script:CeLocationColumns is present. URL or address columns seen: ' + ($urlish -join ', ')) 'Add the right column name to $script:CeLocationColumns (needed for locations, filtering and reconciliation).' $data }
                    if ($itemCol -and $shapes[$itemCol] -eq 'empty') { Add-ScopeProbeCheck 'Content Explorer' 'Item column' 'Warn' ("'$itemCol' is present but empty in every record returned.") 'Microsoft Learn says the Content Explorer Content Viewer role is also needed to see item names in list view. Without names, unique-file counts and bundles show as not evaluated. Adding the role also lets the operator open item contents in the portal: decide with counsel.' }
                    elseif ($itemCol) { Add-ScopeProbeCheck 'Content Explorer' 'Item column' 'Pass' ("'$itemCol' (one of `$script:CeItemColumns). Unique-file counts and bundles will work.") }
                    else { Add-ScopeProbeCheck 'Content Explorer' 'Item column' 'Fail' ('None of $script:CeItemColumns is present. Columns seen: ' + ($cols -join ', ')) 'Add the item URL or name column to $script:CeItemColumns (needed for unique files and bundles).' }
                    if ($confCols.Count -gt 0) { Add-ScopeProbeCheck 'Content Explorer' 'Confidence column' 'Info' ('Present: ' + ($confCols -join ', ') + '. Reconciliation could then compare like with like.') }
                    else { Add-ScopeProbeCheck 'Content Explorer' 'Confidence column' 'Info' 'Not present: Content Explorer counts include every confidence level.' }
                }
            }
            catch { Add-ScopeProbeCheck 'Content Explorer' 'Export-ContentExplorerData' 'Fail' $_.Exception.Message 'Check the Content Explorer List Viewer role and licensing.' }
        }

        # 6. Searches against the synthetic sample.
        if (-not $ProbeLocation) {
            Add-ScopeProbeCheck 'Search' 'Search checks' 'Skipped' 'No -ProbeLocation given.' ("Upload '{0}' to a test SharePoint site (or send it as an e-mail body to a test mailbox), wait until it is indexed, then run Probe again with -ProbeLocation." -f $samplePath)
        }
        else {
            $made = Invoke-ScopeProbeSearches -Location $ProbeLocation -SinName $sinName -RunId $runId
            $probe.Searches = $made
            $get = { param($l) if ($made.Contains($l) -and -not $made[$l].Error -and $null -ne $made[$l].Items) { return [int64]$made[$l].Items } return $null }
            foreach ($l in $made.Keys) { if ($made[$l].Error) { Add-ScopeProbeCheck 'Search' "Query '$l'" 'Fail' $made[$l].Error 'The service rejected this query shape.' } }
            $withHits = @($made.Values | Where-Object { -not $_.Error -and $_.Items -gt 0 })
            if ($withHits.Count -eq 0) { Add-ScopeProbeCheck 'Search' 'Search statistics format' 'Warn' 'No search returned hits.' 'Check that the sample is in the probe location and indexed (it can take a few hours), then re-run.' }
            else {
                $bad = @($withHits | Where-Object { $rows = ConvertFrom-ScopeSuccessResults -Text $_.SuccessResults; $sum = [int64]0; foreach ($x in $rows) { $sum += [int64]$x.Items }; $rows.Count -eq 0 -or $sum -ne [int64]$_.Items })
                if ($bad.Count -eq 0) { Add-ScopeProbeCheck 'Search' 'Search statistics format (SuccessResults)' 'Pass' 'Per-location lines parse and add up to the item total.' }
                else { Add-ScopeProbeCheck 'Search' 'Search statistics format (SuccessResults)' 'Fail' 'Per-location lines did not parse or did not add up.' 'Compare the raw SuccessResults saved in probe.json with ConvertFrom-ScopeSuccessResults.' @{ Raw = @($bad | ForEach-Object { $_.SuccessResults }) } }
            }
            if (@($made.Values | Where-Object { $_.HasUnindexedProperty }).Count -gt 0) { Add-ScopeProbeCheck 'Search' 'Partially indexed count (UnindexedItems)' 'Pass' 'Reported by Get-ComplianceSearch: the Coverage section will show it.' }
            else { Add-ScopeProbeCheck 'Search' 'Partially indexed count (UnindexedItems)' 'Warn' 'Not reported by Get-ComplianceSearch.' 'The Coverage section will show "not reported"; use the portal statistics for partially indexed items.' }
            $s = & $get 'T4 form text'; $v = & $get 'T4 with valid SIN'
            if ($null -ne $s -and $null -ne $v) {
                if ($v -gt $s) { Add-ScopeProbeCheck 'Search' 'Validated is a subset of form text' 'Fail' ("With SIN $v > form text $s.") 'Do not rely on the With valid SIN counts until this is understood.' }
                elseif ($s -gt 0 -and $v -gt 0) { Add-ScopeProbeCheck 'Search' 'Validated is a subset of form text' 'Pass' ("Form text $s, with valid SIN $v.") }
                elseif ($s -gt 0) { Add-ScopeProbeCheck 'Search' 'Validated is a subset of form text' 'Warn' 'The form text matched but the SIN variant did not.' 'SensitiveType may not evaluate this workload or item yet (see the SIN detector check).' }
                else { Add-ScopeProbeCheck 'Search' 'Validated is a subset of form text' 'Warn' 'The T4 form text did not match the sample.' 'Check indexing, then compare the sample text with the T4 anchors.' }
            }
            $a = & $get 'Accented phrase'; $u = & $get 'Unaccented phrase'
            if ($null -ne $a -and $null -ne $u) {
                if ($a -gt 0 -and $u -gt 0) { Add-ScopeProbeCheck 'Search' 'Accent handling' 'Info' 'Accent-insensitive here: the unaccented twins are redundant but harmless.' }
                elseif ($a -gt 0) { Add-ScopeProbeCheck 'Search' 'Accent handling' 'Info' 'Accent-sensitive here: keep the unaccented twins.' }
                else { Add-ScopeProbeCheck 'Search' 'Accent handling' 'Warn' 'The accented phrase did not match the sample.' 'Check that the sample file kept its accents (UTF-8) and is indexed.' }
            }
            $sd = & $get 'SIN detector'
            if ($null -ne $sd) {
                $isMbx = ($ProbeLocation -match '@' -and $ProbeLocation -notmatch '^https?://')
                if ($sd -gt 0) { Add-ScopeProbeCheck 'Search' 'SensitiveType on this workload' 'Pass' ("The SIN SIT matched $sd item(s).") }
                elseif ($isMbx) { Add-ScopeProbeCheck 'Search' 'SensitiveType on this workload' 'Warn' 'No SIN SIT match in the mailbox.' 'Consistent with Microsoft Learn saying SensitiveType does not search mailboxes at rest: treat Exchange search counts as not evaluated and rely on Content Explorer.' }
                else { Add-ScopeProbeCheck 'Search' 'SensitiveType on this workload' 'Warn' 'No SIN SIT match.' 'Items classified before a SIT change, or not yet classified, do not match; wait and re-run.' }
            }
            $img = & $get 'Image files'
            if ($made.Contains('Image files')) {
                if ($null -ne $img) { Add-ScopeProbeCheck 'Search' 'Image-file coverage query' 'Pass' ("Ran; $img image file(s) at the probe location.") }
                elseif (-not $made['Image files'].Error) { Add-ScopeProbeCheck 'Search' 'Image-file coverage query' 'Warn' 'Did not finish in time.' "Increase -ProbeMinutes." }
            }
        }

        # 7. Simulation status properties (read-only; nothing is created).
        try {
            $pols = @(Get-AutoSensitivityLabelPolicy -ErrorAction Stop)
            if ($pols.Count -eq 0) { Add-ScopeProbeCheck 'Simulation' 'Status properties' 'Skipped' 'No auto-labeling policy exists to read.' }
            else {
                $pp = Get-AutoSensitivityLabelPolicy -Identity $pols[0].Name -IncludeTestModeResults $true -ErrorAction Stop
                $simProps = @($pp.PSObject.Properties.Name | Where-Object { $_ -match '(?i)simulation|testmode|distribution|^mode$' })
                Add-ScopeProbeCheck 'Simulation' 'Status properties' 'Info' ('Read from an existing policy: ' + ($simProps -join ', ')) '' @{ Properties = $simProps }
            }
        }
        catch { Add-ScopeProbeCheck 'Simulation' 'Status properties' 'Warn' $_.Exception.Message 'Collect reads the same properties; check the role and the IncludeTestModeResults parameter.' }
    }
    catch { Add-ScopeProbeCheck 'Probe' 'Unexpected error' 'Fail' $_.Exception.Message 'Fix the error and run Probe again.' }
    finally {
        $probe.EndedUtc = Get-UtcNow
        $actions = @($script:ProbeChecks | Where-Object { $_.Result -in @('Fail', 'Warn', 'Skipped') -and $_.Action } | ForEach-Object { '{0} - {1}: {2}' -f $_.Result.ToUpperInvariant(), $_.Check, $_.Action })
        $probe.Actions = $actions
        Save-ScopeJson -Object $probe -Path (Join-Path $folder.Path 'probe.json')
        $lines = [System.Collections.Generic.List[string]]::new()
        $lines.Add(('Project S.C.O.P.E. {0} probe - {1} UTC' -f $script:Cfg.ToolVersion, [datetime]::UtcNow.ToString('yyyy-MM-dd HH:mm')))
        $lines.Add(('Operator: {0}   Tenant: {1}   Probe location: {2}' -f $probe.Operator.Name, $probe.Tenant, $(if ($ProbeLocation) { $ProbeLocation } else { '(none)' })))
        $lines.Add('')
        foreach ($c in $script:ProbeChecks) { $lines.Add(('{0,-8} {1,-18} {2}: {3}' -f $c.Result.ToUpperInvariant(), $c.Area, $c.Check, $c.Detail)) }
        $lines.Add('')
        if ($actions.Count -gt 0) { $lines.Add('Actions:'); foreach ($x in $actions) { $lines.Add('  ' + $x) } }
        else { $lines.Add('No action needed: the checked behaviours match what this script expects.') }
        $manual = @($script:ProbeChecks | Where-Object { $_.Result -eq 'Info' -and $_.Area -eq 'Prerequisites' -and $_.Action })
        if ($manual.Count -gt 0) {
            $lines.Add(''); $lines.Add('Manual checks (this session cannot read these settings):')
            foreach ($c in $manual) { $lines.Add(('  {0}: {1}' -f $c.Check, $c.Action)) }
        }
        if ($ProbeLocation) { $lines.Add(''); $lines.Add("Delete the synthetic sample from $ProbeLocation when you are done.") }
        $summaryPath = Join-Path $folder.Path 'probe-summary.txt'
        Write-ScopeTextFile -Path $summaryPath -Content (($lines -join "`r`n") + "`r`n") -Bom
        Add-ScopeHash -Path $summaryPath
        Write-Host ''
        foreach ($ln in $lines) { Write-Host $ln }
        Write-ScopeLog ("Probe results: {0}" -f (Join-Path $folder.Path 'probe.json')) OK
    }
}

#endregion

#region ---------------------------------------------------------------- Main
$script:ScopeCmdlet = $PSCmdlet
$script:ScopeScriptPath = $PSCommandPath   # hashed into state.json for every mode run (Get-ScopeToolIdentity)
# -WhatIf / -Confirm apply only to Cleanup's Purview deletions (via $script:ScopeCmdlet.ShouldProcess),
# never to the script's own local file writes, transcript or state saves.
$WhatIfPreference = $false
$ConfirmPreference = 'High'
$exitCode = 0
try {
    switch ($Mode) {
        'Kickoff' { Invoke-ScopeKickoff }
        'Collect' { Invoke-ScopeCollect }
        'Report' {
            $script:RunFolder = Resolve-ScopeExistingRunFolder
            Start-ScopeTranscript
            $script:State = Read-ScopeState
            Add-ScopeToolRun
            Invoke-ScopeReport
        }
        'Cleanup' { Invoke-ScopeCleanup }
        'Probe' { Invoke-ScopeProbe }
    }
}
catch {
    $exitCode = 1
    Write-ScopeLog $_.Exception.Message ERROR
    if ($script:State) {
        try { $script:State.Errors.Add([ordered]@{ Utc = (Get-UtcNow); Mode = $Mode; Message = $_.Exception.Message; At = [string]$_.InvocationInfo.PositionMessage }) } catch { Write-Verbose 'Could not record error.' }
    }
}
finally {
    if ($script:ScopeConnectionId) { try { Disconnect-ExchangeOnline -ConnectionId $script:ScopeConnectionId -Confirm:$false -ErrorAction SilentlyContinue } catch { Write-Verbose 'Disconnect skipped.' } }
    if ($script:State -and $script:RunFolder) { try { Save-ScopeState -Hash } catch { Write-Host "Could not save state.json: $($_.Exception.Message)" -ForegroundColor Red } }
    Stop-ScopeTranscript
}
if ($exitCode -ne 0) { exit $exitCode }
#endregion
