#Requires -Version 5.1
<#
.SYNOPSIS
    Builds a SYNTHETIC run folder so Report mode can be tested offline, without a tenant.

.DESCRIPTION
    Every value is fabricated and marked synthetic (state.json Synthetic = true, fictitious contoso.com
    locations, random numbers). Report shows a "SYNTHETIC TEST DATA" banner; Collect and Cleanup refuse
    to run on this folder. Use it to check the report layout, masking, manual-import validation and PDF
    rendering on a new workstation.

.EXAMPLE
    .\tests\New-SyntheticRun.ps1 -Path "$env:TEMP\CSDC-Report_SYNTHETIC"
    .\Invoke-Scope.ps1 -Mode Report -OutputPath "$env:TEMP\CSDC-Report_SYNTHETIC"
#>
param([Parameter(Mandatory = $true)][string]$Path)
$ErrorActionPreference = 'Stop'
# Document-type definitions and query builders come from Invoke-Scope.ps1 itself (functions only; its
# Main block is not run), so the synthetic report shows the real anchors and queries.
$mainText = [System.IO.File]::ReadAllText((Join-Path (Split-Path -Parent $PSScriptRoot) 'Invoke-Scope.ps1'))
$mainCut = [regex]::Match($mainText, '(?m)^#region -+ Main\s*$')
if (-not $mainCut.Success) { throw 'Could not find the Main region marker in Invoke-Scope.ps1.' }
. ([scriptblock]::Create($mainText.Substring(0, $mainCut.Index))) -Mode Report
$ErrorActionPreference = 'Stop'
$rng = New-Object System.Random 42
$root = [System.IO.Path]::GetFullPath($Path)
if ((Test-Path -LiteralPath $root) -and @(Get-ChildItem -LiteralPath $root -Force).Count -gt 0) { throw "Folder exists and is not empty: $root" }
foreach ($sub in @('data/content-explorer/pages', 'data/searches', 'data/simulation', 'data/custom-sits', 'manual-imports', 'report', 'logs')) {
    New-Item -ItemType Directory -Force -Path (Join-Path $root $sub) | Out-Null
}
function Now([int]$MinutesAgo = 0) { [datetime]::UtcNow.AddMinutes(-$MinutesAgo).ToString('o') }
function Save([object]$Obj, [string]$Rel) {
    $p = Join-Path $root $Rel
    [System.IO.File]::WriteAllText($p, (ConvertTo-Json -InputObject $Obj -Depth 30), (New-Object System.Text.UTF8Encoding $false))
}
function Luhn([string]$Prefix, [int]$Len) {
    $d = [System.Collections.Generic.List[int]]::new()
    foreach ($c in $Prefix.ToCharArray()) { $d.Add([int][string]$c) }
    while ($d.Count -lt $Len - 1) { $d.Add($rng.Next(0, 10)) }
    $sum = 0; $dbl = $true
    for ($i = $d.Count - 1; $i -ge 0; $i--) { $n = $d[$i]; if ($dbl) { $n *= 2; if ($n -gt 9) { $n -= 9 } }; $sum += $n; $dbl = -not $dbl }
    $d.Add((10 - ($sum % 10)) % 10)
    return (-join $d)
}

$runId = 'SYNTH-' + [datetime]::UtcNow.ToString('yyyyMMdd-HHmmss')
$sites = @('https://contoso.sharepoint.com/sites/Finance', 'https://contoso.sharepoint.com/sites/HR', 'https://contoso.sharepoint.com/sites/Payroll')
$ods = @('https://contoso-my.sharepoint.com/personal/jdoe_contoso_com')
$mbx = @('payroll@contoso.com', 'jdoe@contoso.com')
$targets = @()
foreach ($s in $sites) { $targets += [ordered]@{ Type = 'Site'; Identifier = $s; OwnerUpn = ''; Validation = 'Exists'; ValidationDetail = 'synthetic' } }
foreach ($s in $ods) { $targets += [ordered]@{ Type = 'OneDrive'; Identifier = $s; OwnerUpn = 'jdoe@contoso.com'; Validation = 'Exists'; ValidationDetail = 'synthetic' } }
foreach ($s in $mbx) { $targets += [ordered]@{ Type = 'Mailbox'; Identifier = $s; OwnerUpn = ''; Validation = 'Unconfirmed'; ValidationDetail = 'synthetic' } }

$builtIns = @(
    @('Canada social insurance number', 2, 'Government / health identifier'), @('Canada bank account number', 2, 'Financial identifier'),
    @('Canada passport number', 2, 'Government / health identifier'), @("Canada driver's license number", 2, 'Government / health identifier'),
    @('Canada health service number', 2, 'Government / health identifier'), @('Canada personal health identification number (PHIN)', 2, 'Government / health identifier'),
    @('Canada physical addresses', 4, 'Weak identifier (corroboration only)'), @('Credit card number', 2, 'Financial identifier')
)
$sits = @()
foreach ($b in $builtIns) {
    $sits += [ordered]@{ Name = $b[0]; Id = [guid]::NewGuid().ToString(); Publisher = 'Microsoft Corporation'; BuiltIn = $true; Key = $null; Tier = $b[1]; Category = $b[2]; InRules = ($b[1] -le 3); Status = 'Available'; Lever = 'Microsoft definition (see Microsoft Learn entity definition)'; Reason = 'Built-in: Publisher = Microsoft Corporation. Selected because: synthetic.' }
}
$sits += [ordered]@{ Name = 'All full names'; Id = [guid]::NewGuid().ToString(); Publisher = 'Microsoft Corporation'; BuiltIn = $true; Key = 'Names'; Tier = 4; Category = 'Corroboration only (named entity)'; InRules = $false; CeOnly = $true; Status = 'Available'; Lever = 'Microsoft named entity'; Reason = 'Built-in named entity, requested with -IncludeNames (synthetic).' }
$sits += [ordered]@{ Name = 'SCOPE Card PAN with expiry and CVV'; Id = [guid]::NewGuid().ToString(); Publisher = 'Project SCOPE'; BuiltIn = $false; Key = 'PanCombo'; Tier = 1; Category = 'Combination: PAN + expiry + CVV'; InRules = $true; Status = 'Passed'; Lever = 'Luhn via Func_credit_card + expiry + CVV'; Reason = 'Custom: synthetic'; Combination = $true }
$sits += [ordered]@{ Name = 'SCOPE QC RAMQ health insurance number'; Id = [guid]::NewGuid().ToString(); Publisher = 'Project SCOPE'; BuiltIn = $false; Key = 'Ramq'; Tier = 2; Category = 'Government / health identifier'; InRules = $true; Status = 'Passed'; Lever = 'Embedded date of birth'; Reason = 'Custom: synthetic'; Combination = $false }
$defs = @(
    [ordered]@{ Key = 'PanCombo'; Name = 'SCOPE Card PAN with expiry and CVV'; Tier = 1; Category = 'Combination'; Combination = $true; Lever = 'Luhn'; WhyCustom = 'synthetic'; Status = 'Passed'; SitId = $sits[9].Id; EntityId = $sits[9].Id; TestResult = 'positive max confidence 85; negative max confidence 0'; LastTestUtc = (Now 600) }
    [ordered]@{ Key = 'IdentityBundle'; Name = 'SCOPE CA identity bundle SIN DOB postal code'; Tier = 1; Category = 'Combination'; Combination = $true; Lever = 'Luhn + date + postal code'; WhyCustom = 'synthetic'; Status = 'TestPending'; SitId = [guid]::NewGuid().ToString(); EntityId = [guid]::NewGuid().ToString(); TestResult = 'positive max confidence 0; negative max confidence 0'; LastTestUtc = (Now 590) }
    [ordered]@{ Key = 'Ramq'; Name = 'SCOPE QC RAMQ health insurance number'; Tier = 2; Category = 'Government / health identifier'; Combination = $false; Lever = 'Embedded date'; WhyCustom = 'synthetic'; Status = 'Passed'; SitId = $sits[10].Id; EntityId = $sits[10].Id; TestResult = 'positive max confidence 85; negative max confidence 0'; LastTestUtc = (Now 600) }
    [ordered]@{ Key = 'Track2'; Name = 'SCOPE Card magnetic stripe Track 2 data'; Tier = 1; Category = 'Payment card track data'; Combination = $false; Lever = 'Structure'; WhyCustom = 'synthetic'; Status = 'Failed'; SitId = $null; EntityId = [guid]::NewGuid().ToString(); TestResult = 'positive max confidence 0; negative max confidence 75'; LastTestUtc = (Now 600) }
)
$batches = @([ordered]@{ Index = 1; Workload = 'Exchange'; Locations = $mbx }, [ordered]@{ Index = 2; Workload = 'SharePoint'; Locations = @($sites + $ods) })
$usable = @($sits | Where-Object { $_.BuiltIn -or $_.Status -eq 'Passed' })

# Searches with saved statistics (corroboration-only SITs are never searched).
$searches = @()
$unidx = @{ 1 = 12; 2 = 37 }
$si = 0
foreach ($s in @($usable | Where-Object { -not $_.CeOnly })) {
    $si++
    foreach ($b in $batches) {
        $name = 'SCOPE-{0}-S{1:D2}-B{2:D2}' -f $runId, $si, $b.Index
        $status = 'Completed'; if ($si -eq 3 -and $b.Index -eq 2) { $status = 'InProgress' }
        $lines = @(); $total = 0; $size = 0
        foreach ($loc in $b.Locations) {
            $n = 0; if ($rng.Next(0, 3) -gt 0) { $n = $rng.Next(1, 40) }
            if ($s.Tier -eq 4) { $n = $n * 5 }
            $sz = $n * $rng.Next(20000, 90000); $total += $n; $size += $sz
            $lines += ('{{Location: {0}, Item count: {1}, Total size: {2}}}' -f $loc, $n, $sz)
        }
        $searches += [ordered]@{ Name = $name; Kind = 'Sit'; Sit = $s.Name; SitKey = $s.Key; DocType = $null; Batch = $b.Index; Workload = $b.Workload; LocationCount = $b.Locations.Count; Query = ('SensitiveType:"{0}|1..|75.."' -f $s.Name); Status = 'Started'; CreatedUtc = (Now 700); StartedUtc = (Now 699); LastStatus = $status; Items = $total; SizeBytes = $size; LastCollectedUtc = (Now 30); Error = $null }
        Save ([ordered]@{ Name = $name; Kind = 'Sit'; Sit = $s.Name; DocType = $null; Batch = $b.Index; Workload = $b.Workload; CollectedUtc = (Now 30); Status = $status; Items = $total; Size = ('{0} B ({0} bytes)' -f $size); SizeBytes = $size; UnindexedItems = $unidx[$b.Index]; UnindexedSize = ('{0} B ({0} bytes)' -f ($unidx[$b.Index] * 2400000)); JobStartTime = (Now 699); JobEndTime = (Now 680); ContentMatchQuery = 'synthetic'; Errors = ''; SuccessResults = ($lines -join "`r`n") }) ("data/searches/$name.json")
    }
}
$synthDocTypes = @()
$di = 0
foreach ($d in $script:DocTypes) {
    $di++
    $dName = ConvertFrom-ScopeEntity $d.Name
    $structure = ConvertTo-ScopeDocTypeQuery -Definition $d
    $validated = $null
    if ($d.Validated) { $validated = ConvertTo-ScopeDocTypeQuery -Definition $d -SinSitName 'Canada social insurance number' }
    $synthDocTypes += [ordered]@{ Key = $d.Key; Name = $dName; Category = (ConvertFrom-ScopeEntity $d.Category); Tier = $d.Tier; HasValidated = [bool]$d.Validated; Escalate = ($d.Contains('Escalate') -and [bool]$d.Escalate)
        Carries = (ConvertFrom-ScopeEntity $d.Carries); FalsePositives = (ConvertFrom-ScopeEntity $d.FalsePositives); Source = (ConvertFrom-ScopeEntity $d.Source)
        Anchors = (Get-ScopeDocTypeAnchorText $d); StructureQuery = $structure; ValidatedQuery = $validated; Issues = @() }
    foreach ($b in $batches) {
        # Structure counts first; Validated (form text AND a valid SIN) is always a subset of them.
        $counts = @{}
        $variants = [ordered]@{ Structure = $structure }
        if ($validated) { $variants['Validated'] = $validated }
        foreach ($v in $variants.Keys) {
            $name = 'SCOPE-{0}-D{1:D2}{2}-B{3:D2}' -f $runId, $di, $v.Substring(0, 1), $b.Index
            $lines = @(); $total = 0
            foreach ($loc in $b.Locations) {
                if ($v -eq 'Structure') { $n = $rng.Next(0, 25); $counts[$loc] = $n } else { $n = [int][Math]::Floor($counts[$loc] * $rng.NextDouble() * 0.6) }
                $total += $n; $lines += ('{{Location: {0}, Item count: {1}, Total size: {2}}}' -f $loc, $n, ($n * 50000))
            }
            $searches += [ordered]@{ Name = $name; Kind = 'DocType'; Sit = $null; SitKey = $null; DocType = $dName; DocTypeKey = $d.Key; Variant = $v; Batch = $b.Index; Workload = $b.Workload; LocationCount = $b.Locations.Count; Query = $variants[$v]; Status = 'Started'; CreatedUtc = (Now 700); StartedUtc = (Now 699); LastStatus = 'Completed'; Items = $total; SizeBytes = ($total * 50000); LastCollectedUtc = (Now 30); Error = $null }
            Save ([ordered]@{ Name = $name; Kind = 'DocType'; Sit = $null; DocType = $dName; Variant = $v; Batch = $b.Index; Workload = $b.Workload; CollectedUtc = (Now 30); Status = 'Completed'; Items = $total; SizeBytes = ($total * 50000); ContentMatchQuery = $variants[$v]; SuccessResults = ($lines -join "`r`n") }) ("data/searches/$name.json")
        }
    }
}

# Coverage search: image files in the SharePoint / OneDrive batch.
foreach ($b in @($batches | Where-Object { $_.Workload -eq 'SharePoint' })) {
    $name = 'SCOPE-{0}-C01-B{1:D2}' -f $runId, $b.Index
    $lines = @(); $total = 0
    foreach ($loc in $b.Locations) { $n = $rng.Next(0, 300); $total += $n; $lines += ('{{Location: {0}, Item count: {1}, Total size: {2}}}' -f $loc, $n, ($n * 900000)) }
    $searches += [ordered]@{ Name = $name; Kind = 'Coverage'; Sit = $null; SitKey = $null; DocType = 'Image files'; DocTypeKey = 'Images'; Variant = $null; Batch = $b.Index; Workload = $b.Workload; LocationCount = $b.Locations.Count; Query = (Get-ScopeCoverageQuery); Status = 'Started'; CreatedUtc = (Now 700); StartedUtc = (Now 699); LastStatus = 'Completed'; Items = $total; SizeBytes = ($total * 900000); LastCollectedUtc = (Now 30); Error = $null }
    Save ([ordered]@{ Name = $name; Kind = 'Coverage'; Sit = $null; DocType = 'Image files'; Batch = $b.Index; Workload = $b.Workload; CollectedUtc = (Now 30); Status = 'Completed'; Items = $total; SizeBytes = ($total * 900000); UnindexedItems = $unidx[$b.Index]; ContentMatchQuery = (Get-ScopeCoverageQuery); SuccessResults = ($lines -join "`r`n") }) ("data/searches/$name.json")
}

# Content Explorer jobs and pages (one page per job). Some file names carry fake numbers to exercise masking.
$jobs = @(); $j = 0
foreach ($s in $usable) {
    foreach ($t in $targets) {
        $j++
        $wl = switch ($t.Type) { 'Site' { 'SPO' } 'OneDrive' { 'ODB' } 'Mailbox' { 'EXO' } }
        $n = 0; if ($rng.Next(0, 4) -gt 0) { $n = $rng.Next(0, 12) }
        $records = @()
        for ($k = 1; $k -le $n; $k++) {
            $fname = 'Document_{0:D3}.docx' -f $k
            if ($k -eq 1 -and $s.Name -match 'social insurance') { $fname = ('Employee_SIN_{0}.xlsx' -f (Luhn '1' 9)) }
            if ($k -eq 1 -and $s.Name -match 'Credit card') { $fname = ('Card_{0}.pdf' -f (Luhn '45' 16)) }
            if ($wl -eq 'EXO') { $records += [ordered]@{ UserPrincipalName = $t.Identifier; Subject = ('Message {0}' -f $k); SensitiveInfoTypeCount = $rng.Next(1, 5) } }
            else { $records += [ordered]@{ SiteUrl = $t.Identifier; FileUrl = ($t.Identifier + '/Shared Documents/' + $fname); FileName = $fname; SensitiveInfoTypeCount = $rng.Next(1, 5) } }
        }
        $status = 'Complete'; if ($j -eq 5) { $status = 'Error' }
        $id = 'CE{0:D4}' -f $j
        $jobs += [ordered]@{ Id = $id; Sit = $s.Name; SitKey = $s.Key; Workload = $wl; SiteUrl = $(if ($wl -ne 'EXO') { $t.Identifier } else { $null }); Upn = $(if ($wl -eq 'EXO') { $t.Identifier } else { $null }); Target = $t.Identifier; Status = $status; PageCookie = $null; Pages = 1; RecordsSaved = $n; TotalCount = $n; Attempts = 1; LastUpdatedUtc = (Now 300); Error = $(if ($status -eq 'Error') { 'synthetic: token expired' } else { $null }) }
        Save ([ordered]@{ JobId = $id; Sit = $s.Name; Workload = $wl; Target = $t.Identifier; Page = 1; RetrievedUtc = (Now 300); TotalCount = $n; MorePagesAvailable = $false; RecordsReturned = $n; Records = $records }) ("data/content-explorer/pages/{0}_p00001.json" -f $id)
    }
}

# A workload-level job replaced by per-target jobs: its page must be ignored by Report.
$jobs += [ordered]@{ Id = 'CE9001'; Sit = 'Canada social insurance number'; SitKey = $null; Workload = 'SPO'; SiteUrl = $null; Upn = $null; Target = '3 selected target(s), filtered locally'; Filtered = $true; Status = 'Replaced'; PageCookie = $null; Pages = 1; RecordsSaved = 500; RecordsSeen = 500; TotalCount = $null; WorkloadTotalCount = 250000; Attempts = 1; LastUpdatedUtc = (Now 650); Error = $null }
Save ([ordered]@{ JobId = 'CE9001'; Sit = 'Canada social insurance number'; Workload = 'SPO'; Target = 'filtered'; Page = 1; RetrievedUtc = (Now 650); TotalCount = 250000; MorePagesAvailable = $true; RecordsReturned = 1; Filtered = $true; RecordsSeen = 1; Records = @([ordered]@{ SiteUrl = 'https://contoso.sharepoint.com/sites/Finance'; FileUrl = 'https://contoso.sharepoint.com/sites/Finance/Shared Documents/REPLACED-JOB-MUST-NOT-APPEAR.docx'; FileName = 'REPLACED-JOB-MUST-NOT-APPEAR.docx' }) }) 'data/content-explorer/pages/CE9001_p00001.json'

# Simulation policies, snapshots and one valid + two invalid manual imports.
$policies = @(
    [ordered]@{ Name = "SCOPE-AL-SPO-$runId-01"; Workload = 'SharePoint'; LocationCount = 3; Selected = $true; Rules = @(); CreatedUtc = (Now 700); SimulationStartUtc = (Now 699); SimulationStart = 'Requested'; LastMode = 'TestWithoutNotifications'; LastSnapshotUtc = (Now 30); RemovedUtc = $null; Error = $null }
    [ordered]@{ Name = "SCOPE-AL-ODB-$runId-02"; Workload = 'OneDriveForBusiness'; LocationCount = 1; Selected = $true; Rules = @(); CreatedUtc = (Now 700); SimulationStartUtc = (Now 699); SimulationStart = 'Requested'; LastMode = 'TestWithoutNotifications'; LastSnapshotUtc = (Now 30); RemovedUtc = $null; Error = $null }
)
foreach ($p in $policies) {
    Save ([ordered]@{ Policy = $p.Name; Workload = $p.Workload; CollectedUtc = (Now 30); PolicyObject = [ordered]@{ Name = $p.Name; Mode = 'TestWithoutNotifications'; DistributionStatus = 'Success'; SimulationStatus = 'Completed (synthetic)' }; Rules = @() }) ("data/simulation/{0}_{1}.json" -f $p.Name, [datetime]::UtcNow.ToString('yyyyMMdd-HHmmss'))
}
$csv = @('"Item URL","Sensitive info types","Workload"')
foreach ($s in $sites) { for ($k = 1; $k -le 4; $k++) { $csv += ('"{0}/Shared Documents/File{1}.docx","Canada social insurance number; Credit card number","SharePoint"' -f $s, $k) } }
[System.IO.File]::WriteAllLines((Join-Path $root ("manual-imports/{0}_items.csv" -f $policies[0].Name)), $csv)
[System.IO.File]::WriteAllLines((Join-Path $root 'manual-imports/wrong_columns.csv'), @('"Foo","Bar"', '"1","2"'))
[System.IO.File]::WriteAllText((Join-Path $root 'manual-imports/notes.txt'), 'not a csv')

$state = [ordered]@{
    SchemaVersion = 1; Tool = 'Project S.C.O.P.E.'; ToolVersion = '1.6.1'; RunId = $runId; Synthetic = $true; CreatedUtc = (Now 720); LastSavedUtc = (Now 30)
    Scope = [ordered]@{ Mode = 'Selected'; TargetsCsvName = 'targets.synthetic.csv'; TargetsCsvSha256 = ('0' * 64); Targets = $targets; Validation = [ordered]@{ Utc = (Now 715); Batches = @(); NotFound = 0; Unconfirmed = 2 } }
    Operator = [ordered]@{ Name = 'synthetic.operator@contoso.com'; Source = 'SYNTHETIC'; RecordedUtc = (Now 720) }
    Tenant = [ordered]@{ TenantId = [guid]::NewGuid().ToString() }
    Environment = [ordered]@{ Platform = 'Synthetic'; PSVersion = $PSVersionTable.PSVersion.ToString(); PSEdition = [string]$PSVersionTable.PSEdition; ExoModuleVersion = 'n/a' }
    OutputFolder = [ordered]@{ Path = $root; Source = 'synthetic'; Acl = 'synthetic'; EncryptionConfirmed = $false; EncryptionDetail = 'synthetic test folder'; SyncedReasons = @() }
    Options = [ordered]@{ IncludeCustomSits = $true; IncludeExchangeSimulation = $false; SkipContentExplorer = $false; SkipSimulation = $false; SkipSearches = $false; DocTypeSearches = 'Both'; IncludeNames = $true; CeExportMode = 'Auto' }
    Prechecks = [ordered]@{ Capabilities = $null; Licensing = [ordered]@{ Checked = $false; Detail = 'Licensing NOT verified (synthetic).' }; AuditingNote = 'Simulation requires Microsoft 365 auditing to be on (synthetic note).' }
    Sits = $sits; TenantCustomSitsIgnored = @()
    CustomSits = [ordered]@{ Requested = $true; Status = 'Deployed'; PublisherName = 'Project SCOPE'; RulePackageId = [guid]::NewGuid().ToString(); RulePackageFile = $null; DictionaryName = 'SCOPE-CA-FinancialInstitutions'; DictionaryId = [guid]::NewGuid().ToString(); DictionaryCreatedByThisRun = $true; PackageCreatedByThisRun = $true; Definitions = $defs }
    Batches = $batches
    DocTypes = $synthDocTypes
    Objects = [ordered]@{ Label = [ordered]@{ Name = "SCOPE-IR-Temp-$runId"; CreatedUtc = (Now 700); RemovedUtc = $null }; LabelPolicy = [ordered]@{ Name = "SCOPE-IR-LabelPolicy-$runId"; PublishedTo = 'synthetic.operator@contoso.com'; CreatedUtc = (Now 700); RemovedUtc = $null }; AutoLabelPolicies = $policies; ComplianceSearches = $searches }
    ContentExplorerJobs = $jobs
    ToolRuns = @(
        [ordered]@{ Utc = (Now 720); Mode = 'Kickoff'; ToolVersion = '1.6.1'; Script = 'Invoke-Scope.ps1'; ScriptSha256 = ('5' * 64); PSVersion = '7.4.6'; Platform = 'Windows' }
        [ordered]@{ Utc = (Now 40); Mode = 'Collect'; ToolVersion = '1.6.1'; Script = 'Invoke-Scope.ps1'; ScriptSha256 = ('5' * 64); PSVersion = '7.4.6'; Platform = 'Windows' }
    )
    CollectRuns = @([ordered]@{ StartedUtc = (Now 40); EndedUtc = (Now 30); Operator = 'synthetic.operator@contoso.com'; OperatorSource = 'SYNTHETIC'; Completed = @(); Pending = @(); Summary = 'synthetic collect' })
    ReportRuns = @(); CleanupRuns = @()
    Alerts = @([ordered]@{ Utc = (Now 300); Mode = 'Collect'; Level = 'WARN'; Message = 'Content Explorer job CE0005 stopped: synthetic token expiry. Collect resumes from the last page cookie.' })
    Errors = @()
}
Save $state 'state.json'

# Hash log for every generated data file (Report shows it in the appendix; Cleanup verifies it).
$log = Join-Path $root 'logs/hashes.csv'
$lines = @('UtcTime,Mode,RelativePath,SHA256,Bytes')
foreach ($f in @(Get-ChildItem -LiteralPath (Join-Path $root 'data') -Recurse -File)) {
    $rel = $f.FullName.Substring($root.Length).TrimStart('\', '/')
    $lines += ('"{0}","Synthetic","{1}","{2}","{3}"' -f (Now), $rel, (Get-FileHash -LiteralPath $f.FullName -Algorithm SHA256).Hash, $f.Length)
}
[System.IO.File]::WriteAllLines($log, $lines)
Write-Host "Synthetic run folder created: $root" -ForegroundColor Green
Write-Host "Next: .\Invoke-Scope.ps1 -Mode Report -OutputPath '$root'"
