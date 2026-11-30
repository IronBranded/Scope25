#Requires -Version 5.1
<#
.SYNOPSIS
    Offline unit checks for Invoke-Scope.ps1. No tenant, no network, no module required.

.DESCRIPTION
    Loads the functions of Invoke-Scope.ps1 without running its Main block, then checks:
      1. Custom SIT rule package: generation, lint, size, dictionary handling
      2. Local regex behaviour of every custom SIT against synthetic samples
      3. Keyword variant expansion (accent x apostrophe)
      4. Masking of card numbers, SINs, RAMQ numbers and long digit runs
      5. Parsing of compliance search SuccessResults
      6. Location batching against the location-count and query-length limits
      7. Targets CSV validation
      8. state.json round-trip

    Run it on every workstation before first use (Windows PowerShell 5.1 and PowerShell 7),
    and after any edit to Invoke-Scope.ps1. Samples are synthetic and generated at run time.

.EXAMPLE
    .\tests\Test-ScopeOffline.ps1

.EXAMPLE
    .\tests\Test-ScopeOffline.ps1 -KeepOutput    # keep the generated rule package XML for inspection
#>
[CmdletBinding()]
param(
    # Script under test. Defaults to the repository copy.
    [string]$ScriptPath = (Join-Path (Split-Path -Parent $PSScriptRoot) 'Invoke-Scope.ps1'),
    # Working folder for generated files. Defaults to a new temporary folder.
    [string]$OutDir,
    # Keep the working folder after the run (it holds only synthetic data).
    [switch]$KeepOutput
)

$ErrorActionPreference = 'Stop'
if (-not (Test-Path -LiteralPath $ScriptPath)) { throw "Script not found: $ScriptPath" }
if (-not $OutDir) { $OutDir = Join-Path ([IO.Path]::GetTempPath()) ('scope-offline-' + [guid]::NewGuid().ToString('N').Substring(0, 8)) }
New-Item -ItemType Directory -Force -Path $OutDir | Out-Null

# Load every function, but stop before the Main region so nothing connects or writes a run folder.
$text = [IO.File]::ReadAllText((Resolve-Path -LiteralPath $ScriptPath).ProviderPath)
$m = [regex]::Match($text, '(?m)^#region -+ Main\s*$')
if (-not $m.Success) { throw 'Could not find the Main region marker in the script.' }
$sb = [scriptblock]::Create($text.Substring(0, $m.Index))
. $sb -Mode Report
$ErrorActionPreference = 'Stop'

$script:fail = 0
$script:pass = 0
function Check([string]$Name, [bool]$Condition) {
    if ($Condition) { Write-Host "PASS  $Name" -ForegroundColor Green; $script:pass++ }
    else { Write-Host "FAIL  $Name" -ForegroundColor Red; $script:fail++ }
}

Write-Host "Testing $ScriptPath on PowerShell $($PSVersionTable.PSVersion) ($($PSVersionTable.PSEdition))"
Write-Host ''

# ---------------------------------------------------------------- 1. Rule package
$defs = Get-ScopeCustomSitDefinitions
foreach ($d in $defs) {
    $d.EntityId = [guid]::NewGuid().ToString()
    $s = & $d.Sample
    $d.TestPositive = $s.Positive
    $d.TestNegative = $s.Negative
    $d.NegativeBreaksStructure = $s.NegativeBreaksStructure
}
$dict = [guid]::NewGuid().ToString()
$xml = Build-ScopeRulePackageXml -Definitions $defs -DictionaryId $dict -RulePackId ([guid]::NewGuid()) -PublisherId ([guid]::NewGuid())
$issues = Test-ScopeRulePackageXml -Xml $xml -Definitions $defs -DictionaryId $dict
Check ("Rule package lint ({0} SITs){1}" -f $defs.Count, $(if ($issues.Count) { ': ' + ($issues -join ' | ') } else { '' })) ($issues.Count -eq 0)
if ($KeepOutput) { [IO.File]::WriteAllText((Join-Path $OutDir 'rulepack.xml'), $xml, [Text.Encoding]::Unicode) }

$xmlNoDict = Build-ScopeRulePackageXml -Definitions $defs -DictionaryId $null -RulePackId ([guid]::NewGuid()) -PublisherId ([guid]::NewGuid())
$issues2 = Test-ScopeRulePackageXml -Xml $xmlNoDict -Definitions $defs -DictionaryId $null
Check 'Rule package lint without keyword dictionary' ($issues2.Count -eq 0)
Check 'Dictionary referenced only when present; no empty <Any>' (($xml.Contains($dict)) -and -not ($xmlNoDict -match 'Any minMatches="1">\s*</Any>'))
$size = [Text.Encoding]::Unicode.GetByteCount($xml)
Check ("Rule package under 770 KB ({0:N1} KB as UTF-16)" -f ($size / 1KB)) ($size -lt 770KB)

# ---------------------------------------------------------------- 2. Local regex behaviour
# Samples whose negative keeps the structure (Luhn-based) still match locally: the validator runs in the service.
$doc = [xml]$xml
$ns = New-Object Xml.XmlNamespaceManager($doc.NameTable)
$ns.AddNamespace('m', 'http://schemas.microsoft.com/office/2011/mce')
foreach ($d in $defs) {
    $posOk = $false; $negMatch = $false
    foreach ($idm in @($d.Patterns | ForEach-Object { $_.IdMatch } | Select-Object -Unique)) {
        $rx = $doc.SelectSingleNode("//m:Regex[@id='$idm']", $ns).InnerText
        if ([regex]::IsMatch($d.TestPositive, $rx)) { $posOk = $true }
        if ([regex]::IsMatch($d.TestNegative, $rx)) { $negMatch = $true }
    }
    $negText = if ($d.NegativeBreaksStructure) { 'rejected' } else { 'structurally valid (checksum is checked by the service)' }
    Check ("Regex {0}: positive matches; negative {1}" -f $d.Key, $negText) ($posOk -and ($negMatch -ne $d.NegativeBreaksStructure))
}

# ---------------------------------------------------------------- 3. Keyword variants
$v = Expand-ScopeKeywordVariants -Terms @('num&#233;ro d''assurance sociale')
Check ("Keyword variants: accent x apostrophe = 4 ({0} found)" -f $v.Count) ($v.Count -eq 4)

# ---------------------------------------------------------------- 4. Masking
$pan = New-ScopeLuhnNumber -Prefix '45' -Length 16
$m1 = Protect-ScopeText "file_$pan.pdf"
Check 'Card number masked to first 6 / last 4' ($m1 -eq ('file_' + $pan.Substring(0, 6) + '******' + $pan.Substring(12) + '.pdf'))
$m2 = Protect-ScopeText 'SIN 046 454 286 here'
Check "SIN fully masked ($m2)" ($m2 -eq 'SIN ***-***-*** here')
$m3 = Protect-ScopeText 'Invoice_20240115.pdf'
Check "8-digit dates left readable ($m3)" ($m3 -eq 'Invoice_20240115.pdf')
$m4 = Protect-ScopeText 'RAMQ ABCD 8501 1512'
Check "RAMQ number masked ($m4)" ($m4 -eq 'RAMQ XXXX **** ****')
$m5 = Protect-ScopeText 'health 1234567890 x'
Check "Long digit run masked ($m5)" ($m5 -eq 'health ########## x')

# ---------------------------------------------------------------- 5. SuccessResults parsing
$sr = "{Location: user1@contoso.com, Item count: 12, Total size: 34567}`r`n" +
      "{Location: https://contoso.sharepoint.com/sites/HR, Item count: 3, Total size: 999}`r`n" +
      "{Location: https://contoso-my.sharepoint.com/personal/a_contoso_com, Item count: 0, Total size: 0}"
$rows = ConvertFrom-ScopeSuccessResults -Text $sr
Check 'SuccessResults parsed into 3 rows with workloads' ($rows.Count -eq 3 -and $rows[0].Workload -eq 'Exchange' -and $rows[1].Workload -eq 'SharePoint' -and $rows[2].Workload -eq 'OneDrive' -and $rows[0].Items -eq 12 -and $rows[1].SizeBytes -eq 999)

# ---------------------------------------------------------------- 6. Batching
$urls = 1..2500 | ForEach-Object { "https://contoso.sharepoint.com/sites/site$_" }
$b = Split-ScopeBatches -Items $urls -MaxCount 1000 -MaxChars 8000
$maxChars = ($b | ForEach-Object { ($_ | Measure-Object -Property Length -Sum).Sum + $_.Count } | Measure-Object -Maximum).Maximum
$kept = ($b | ForEach-Object { $_.Count } | Measure-Object -Sum).Sum
Check ("Batching 2,500 URLs: {0} batches, longest {1} characters, all items kept" -f $b.Count, $maxChars) ($kept -eq 2500 -and $maxChars -le 8000)

# ---------------------------------------------------------------- 7. Targets CSV
$good = Join-Path $OutDir 'targets_good.csv'
@('Type,Identifier,OwnerUpn',
  'Site,https://contoso.sharepoint.com/sites/Finance,',
  'OneDrive,https://contoso-my.sharepoint.com/personal/jdoe_contoso_com,jdoe@contoso.com',
  'Mailbox,payroll@contoso.com,') | Set-Content -Path $good -Encoding ASCII
$t = Import-ScopeTargets -Path $good
Check 'Valid targets CSV accepted (3 targets)' ($t.Count -eq 3)
$bad = Join-Path $OutDir 'targets_bad.csv'
@('Type,Identifier',
  'Site,https://contoso-my.sharepoint.com/personal/x',
  'Mailbox,not-an-address',
  'Teams,whatever',
  'Site,https://contoso.sharepoint.com/sites/A',
  'Site,https://contoso.sharepoint.com/sites/A/') | Set-Content -Path $bad -Encoding ASCII
$err = $null
try { Import-ScopeTargets -Path $bad | Out-Null } catch { $err = $_.Exception.Message }
Check 'Invalid targets CSV rejected with 4 line-level problems' ($err -and ([regex]::Matches($err, 'Line \d+').Count -eq 4))
$samplePath = Join-Path (Join-Path (Split-Path -Parent $PSScriptRoot) 'samples') 'targets.sample.csv'
if (Test-Path -LiteralPath $samplePath) {
    $st = Import-ScopeTargets -Path $samplePath
    Check ("samples\targets.sample.csv is valid ({0} targets)" -f $st.Count) ($st.Count -gt 0)
}

# ---------------------------------------------------------------- 8. state.json round-trip
$folder = @{ Path = $OutDir; Source = 'test'; Acl = 'test'; Encryption = @{ Confirmed = $false; Detail = 'test' }; Synced = @() }
$script:RunFolder = $OutDir
New-Item -ItemType Directory -Force -Path (Join-Path $OutDir 'logs') | Out-Null
$script:State = New-ScopeState -RunId 'T1' -Folder $folder
$script:State.Sits.Add([ordered]@{ Name = 'X'; Tier = 2 })
Save-ScopeState
$back = Read-ScopeState
Check 'state.json round-trip keeps lists and dictionaries' ($back.Sits -is [System.Collections.Generic.List[object]] -and $back.Sits[0].Name -eq 'X' -and $back.Objects.ComplianceSearches -is [System.Collections.Generic.List[object]])
$back.Alerts.Add([ordered]@{ Message = 'm' })
Check 'Lists stay appendable after reload' ($back.Alerts.Count -eq 1)

# ---------------------------------------------------------------- 9. Document-type queries
# A minimal evaluator for the query shapes Invoke-Scope.ps1 generates (phrases, bare words, AND / OR /
# NOT, parentheses, SensitiveType). Punctuation is a word break, as in the search index. It checks the
# query logic against synthetic texts built from the printed labels of the official forms; it does not
# reproduce Microsoft's word breaker, so tenant results can still differ.
function ConvertTo-NormText([string]$s) { return ' ' + ([regex]::Replace($s.ToLowerInvariant(), '[^\p{L}\p{Nd}]+', ' ')).Trim() + ' ' }
function Read-KqlUnary {
    $t = $script:kq[$script:kp]; $script:kp++
    if ($t -eq '(') { $v = Read-KqlOr; if ($script:kq[$script:kp] -ne ')') { throw 'Missing closing parenthesis' }; $script:kp++; return $v }
    if ($t -like 'SensitiveType:*') { return $script:ksin }
    return $script:ktext.Contains((ConvertTo-NormText $t.Trim('"')))
}
function Read-KqlAnd {
    $v = Read-KqlUnary
    while ($script:kp -lt $script:kq.Count -and ($script:kq[$script:kp] -ceq 'AND' -or $script:kq[$script:kp] -ceq 'NOT')) {
        $op = $script:kq[$script:kp]; $script:kp++
        $r = Read-KqlUnary
        if ($op -ceq 'AND') { $v = ($v -and $r) } else { $v = ($v -and (-not $r)) }
    }
    return $v
}
function Read-KqlOr {
    $v = Read-KqlAnd
    while ($script:kp -lt $script:kq.Count -and $script:kq[$script:kp] -ceq 'OR') { $script:kp++; $r = Read-KqlAnd; $v = ($v -or $r) }
    return $v
}
function Test-KqlMatch([string]$Query, [string]$Text, [bool]$Sin) {
    $script:kq = @([regex]::Matches($Query, 'SensitiveType:"[^"]*"|"[^"]*"|\(|\)|[^\s()"]+') | ForEach-Object { $_.Value })
    $script:kp = 0; $script:ktext = ConvertTo-NormText $Text; $script:ksin = $Sin
    $r = Read-KqlOr
    if ($script:kp -ne $script:kq.Count) { throw "Unparsed query tokens from position $($script:kp)" }
    return [bool]$r
}

# Synthetic samples from the printed labels of the official forms (sources in docs\IDENTIFIERS.md).
# Structure = expected form-text match; Sin = whether the built-in SIN SIT would fire on the text.
$sinSample = '046 454 286'
$docSamples = @(
    @{ Key = 'T4'; Label = 'T4 completed (bilingual)'; Structure = $true; Sin = $true; Text = "Protected B when completed / Prot&#233;g&#233; B une fois rempli. T4 &#201;tat de la r&#233;mun&#233;ration pay&#233;e / Statement of Remuneration Paid. Year / Ann&#233;e 2025. Employer's name / Nom de l'employeur CONTOSO LTD. 54 Employer's account number / Num&#233;ro de compte de l'employeur 123456782RP0001. 12 Social insurance number / Num&#233;ro d'assurance sociale $sinSample. 14 Employment income - line 10100 / Revenus d'emploi - ligne 10100 52000.00. 22 Income tax deducted - line 43700 / Imp&#244;t sur le revenu retenu - ligne 43700 9100.00. 24 EI insurable earnings / Gains assurables d'AE 52000.00. 26 CPP/QPP pensionable earnings / Gains ouvrant droit &#224; pension - RPC/RRQ 52000.00. T4 (25)" }
    @{ Key = 'T4'; Label = 'T4 blank template'; Structure = $true; Sin = $false; Text = 'Protected B when completed. T4 Statement of Remuneration Paid. 54 Employer''s account number. 12 Social insurance number. 14 Employment income. 22 Income tax deducted. 24 EI insurable earnings. 26 CPP/QPP pensionable earnings.' }
    @{ Key = 'T4'; Label = 'T4 Summary (not a slip)'; Structure = $false; Sin = $false; Text = 'T4 Summary of Remuneration Paid / Sommaire de la r&#233;mun&#233;ration pay&#233;e. Total number of T4 slips filed. 14 Employment income. 22 Income tax deducted. 16 Employees CPP contributions.' }
    @{ Key = 'T4'; Label = 'Payroll guide sentence'; Structure = $false; Sin = $false; Text = 'Give each employee a T4 slip, Statement of Remuneration Paid, by the end of February and report employment income in box 14.' }
    @{ Key = 'RL1'; Label = 'RL-1 completed (French)'; Structure = $true; Sin = $true; Text = "RL-1 (2025-10) RELEV&#201; 1 Revenus d'emploi et revenus divers. Relev&#233; officiel - Revenu Qu&#233;bec. A Revenus d'emploi avant les retenues &#224; la source 52000,00. E Imp&#244;t du Qu&#233;bec retenu &#224; la source 7800,00. G Salaire admissible au RRQ 52000,00. I Salaire admissible au RQAP 52000,00. Num&#233;ro d'assurance sociale du particulier $sinSample" }
    @{ Key = 'RL1'; Label = 'RL-1 English labels, blank'; Structure = $true; Sin = $false; Text = 'RL-1 slip Employment and Other Income. Box E Qu&#233;bec income tax withheld at source. Box G Pensionable salary or wages under the QPP.' }
    @{ Key = 'RL1'; Label = 'RL-1 filing reminder'; Structure = $false; Sin = $false; Text = 'Quebec employers must file RL-1 slips with Revenu Qu&#233;bec by the last day of February.' }
    @{ Key = 'ROE'; Label = 'ROE completed'; Structure = $true; Sin = $true; Text = "Record of Employment (ROE). 1 Serial number. 5 CRA business number 123456782RP0001. 8 Social Insurance Number $sinSample. 10 First day worked. 11 Last day for which paid. 15A Total insurable hours 1820. 15B Total insurable earnings 52000.00. 16 Reason for issuing this ROE: A - Shortage of work." }
    @{ Key = 'ROE'; Label = 'ROE mention'; Structure = $false; Sin = $false; Text = 'Service Canada uses the Record of Employment to decide whether a person qualifies for EI.' }
    @{ Key = 'PayStub'; Label = 'Earnings statement (English)'; Structure = $true; Sin = $false; Text = 'Earnings statement. Pay period 2025-10-01 to 2025-10-15. Gross pay 2,000.00. Net pay 1,512.34. Year to date gross 40,000.00.' }
    @{ Key = 'PayStub'; Label = 'Talon de paie (French)'; Structure = $true; Sin = $false; Text = 'Talon de paie. Salaire brut 2 000,00. Salaire net 1 512,34. Cumul annuel 40 000,00.' }
    @{ Key = 'PayStub'; Label = 'HR request'; Structure = $false; Sin = $false; Text = 'Please upload your latest pay stub to the HR portal.' }
    @{ Key = 'T4A'; Label = 'T4A completed'; Structure = $true; Sin = $true; Text = "Protected B when completed. T4A Statement of Pension, Retirement, Annuity, and Other Income / &#201;tat du revenu de pension, de retraite, de rente ou d'autres sources. 061 Payer's program account number 123456782RP0001. 012 Social insurance number $sinSample. 016 Pension or superannuation - line 11500. 022 Income tax deducted - line 43700. 048 Fees for services 12000.00." }
    @{ Key = 'T4A'; Label = 'Contractor FAQ'; Structure = $false; Sin = $false; Text = 'If you received fees for services as a contractor, the payer may issue a T4A slip.' }
    @{ Key = 'T5018'; Label = 'T5018 individual subcontractor'; Structure = $true; Sin = $true; Text = "Protected B when completed. T5018 Statement of Contract Payments / &#201;tat des paiements contractuels. 20 For the period ending / Pour la p&#233;riode se terminant le 2025-12-31. 22 Construction subcontractor payments / Paiements &#224; un sous-traitant de la construction 18500.00. Social insurance number (SIN) / Num&#233;ro d'assurance sociale (NAS) $sinSample. Payer's program account number 123456782RZ0001." }
    @{ Key = 'T5018'; Label = 'T5018 filing note'; Structure = $false; Sin = $false; Text = 'Construction businesses report contract payments on the T5018 information return.' }
    @{ Key = 'T4RSP'; Label = 'T4RSP completed'; Structure = $true; Sin = $true; Text = "Protected B when completed. T4RSP Statement of RRSP Income / &#201;tat du revenu provenant d'un REER. 12 Social insurance number $sinSample. 14 Contract number / Num&#233;ro de contrat RS-123456. 22 Withdrawal and commutation payments / Retrait et paiements de conversion 10000.00. 30 Income tax deducted / Imp&#244;t sur le revenu retenu 3000.00." }
    @{ Key = 'T4RSP'; Label = 'RRSP explainer'; Structure = $false; Sin = $false; Text = 'An RRSP withdrawal is taxable income and the issuer withholds income tax.' }
    @{ Key = 'T4RIF'; Label = 'T4RIF completed'; Structure = $true; Sin = $true; Text = "T4RIF Statement of Income from a Registered Retirement Income Fund / &#201;tat du revenu provenant d'un fonds enregistr&#233; de revenu de retraite. 16 Taxable amounts / Montants imposables 8000.00. 28 Income tax deducted / Imp&#244;t sur le revenu retenu 800.00. 12 Social insurance number $sinSample. 14 Contract number / Num&#233;ro de contrat RF-9988." }
    @{ Key = 'T4RIF'; Label = 'RRIF planning note'; Structure = $false; Sin = $false; Text = 'A registered retirement income fund pays a minimum amount each year; income tax is deducted on amounts above the minimum.' }
    @{ Key = 'RL2'; Label = 'RL-2 completed'; Structure = $true; Sin = $true; Text = "RL-2 (2025-10) Relev&#233; 2 Revenus de retraite et rentes. A Prestations d'un RPA 15000,00. J Imp&#244;t du Qu&#233;bec retenu &#224; la source 1500,00. Num&#233;ro d'assurance sociale du b&#233;n&#233;ficiaire $sinSample." }
    @{ Key = 'RL2'; Label = 'RL-2 mention'; Structure = $false; Sin = $false; Text = 'Les institutions financi&#232;res produisent le relev&#233; 2 pour les revenus de retraite.' }
    @{ Key = 'T5'; Label = 'T5 completed'; Structure = $true; Sin = $true; Text = "Protected B when completed. T5 Statement of Investment Income / &#201;tat des revenus de placement. 13 Interest from Canadian sources / Int&#233;r&#234;ts de source canadienne 250.00. 22 Recipient identification number / Num&#233;ro d'identification du b&#233;n&#233;ficiaire $sinSample. 24 Actual amount of eligible dividends 100.00." }
    @{ Key = 'T5'; Label = 'Bank FAQ'; Structure = $false; Sin = $false; Text = 'Your bank sends a T5 slip if you earned more than 50 dollars of interest from Canadian sources.' }
    @{ Key = 'TD1'; Label = 'TD1 completed (English)'; Structure = $true; Sin = $true; Text = "Protected B when completed. 2025 Personal Tax Credits Return TD1. Last name DOE. First name and initial(s) JANE. Date of birth (YYYY/MM/DD) 1985/04/12. Employee number 4471. Address 123 Main St. Postal code H2X 1Y4. Social insurance number $sinSample. 1. Basic personal amount 16,129. 13. TOTAL CLAIM AMOUNT 16,129. TD1 E (25)" }
    @{ Key = 'TD1'; Label = 'TD1 blank, French typed without accents'; Structure = $true; Sin = $false; Text = 'TD1 Declaration des credits d''impot personnels pour 2025. Protege B une fois rempli. Nom de famille. Numero d''assurance sociale. 1. Montant personnel de base. 13. MONTANT TOTAL DE LA DEMANDE. TD1 F (25)' }
    @{ Key = 'TD1'; Label = 'Onboarding instruction'; Structure = $false; Sin = $false; Text = 'New employees must complete the TD1 Personal Tax Credits Return before their first pay.' }
    @{ Key = 'TD1Prov'; Label = 'TD1ON completed'; Structure = $true; Sin = $true; Text = "Protected B when completed. 2025 Ontario Personal Tax Credits Return TD1ON. Last name. First name and initial(s). Date of birth. Social insurance number $sinSample. Basic personal amount 12,747. TOTAL CLAIM AMOUNT 12,747. TD1ON E (25)" }
    @{ Key = 'TD1Prov'; Label = 'Federal TD1 is not provincial'; Structure = $false; Sin = $true; Text = "Protected B when completed. 2025 Personal Tax Credits Return TD1. Social insurance number $sinSample. 1. Basic personal amount 16,129. 13. TOTAL CLAIM AMOUNT 16,129. TD1 E (25)" }
    @{ Key = 'TP1015'; Label = 'TP-1015.3-V completed'; Structure = $true; Sin = $true; Text = "Source Deductions Return 2026. TP-1015.3-V (2026-01) Prescribed form. 1 Last name. First name. Employee or beneficiary number. Date of birth. Social insurance number $sinSample. 2 Personal tax credits. Basic personal amount 18,952. 3 Additional income tax to be withheld." }
    @{ Key = 'TP1015'; Label = 'TP-1015.3 blank (French)'; Structure = $true; Sin = $false; Text = 'D&#233;claration pour la retenue d''imp&#244;t 2026. TP-1015.3 (2026-01). Num&#233;ro d''assurance sociale. Montant personnel de base. Retenue suppl&#233;mentaire d''imp&#244;t.' }
    @{ Key = 'TP1015'; Label = 'TP-1015.3 mention'; Structure = $false; Sin = $false; Text = 'Quebec employees fill out form TP-1015.3 to claim personal tax credits.' }
    @{ Key = 'NOA'; Label = 'CRA notice (SIN masked)'; Structure = $true; Sin = $false; Text = 'Notice of assessment. Tax year 2024. Date issued 2025-05-02. Social insurance number XXX XXX XXX. Total income 60,000. Net income 55,000. Taxable income 55,000. Total income tax deducted 9,000. Balance from this assessment 0.00.' }
    @{ Key = 'NOA'; Label = 'Professional dues notice'; Structure = $false; Sin = $false; Text = 'Avis de cotisation - Ordre des ing&#233;nieurs du Qu&#233;bec: votre cotisation annuelle 2026 est de 450 dollars.' }
    @{ Key = 'Telecom'; Label = 'Rogers bill'; Structure = $true; Sin = $false; Text = 'Rogers Communications. Invoice summary. Account number 123456789. Invoice date 2025-10-01. Monthly charges 85.00. Total amount due 95.00. Due date 2025-10-21.' }
    @{ Key = 'Telecom'; Label = 'Videotron bill typed without accents'; Structure = $true; Sin = $false; Text = 'Videotron. Numero de compte 987654321. Frais mensuels 70,00. Montant du 80,48. Date limite de paiement 2025-11-05.' }
    @{ Key = 'Telecom'; Label = 'Corporate carrier invoice'; Structure = $false; Sin = $false; Text = 'TELUS Business. Account number 55555555. Monthly charges 1,200.00. Total due 1,380.00.' }
    @{ Key = 'Telecom'; Label = 'News article'; Structure = $false; Sin = $false; Text = 'TELUS and Bell Canada reported higher wireless revenue this quarter.' }
    @{ Key = 'IndianStatus'; Label = 'Status card copy'; Structure = $true; Sin = $false; Text = 'Secure Certificate of Indian Status / Certificat s&#233;curis&#233; de statut d''Indien. Registration Number 1234567801. Renewal date 2030-01-01. Indigenous Services Canada.' }
    @{ Key = 'IndianStatus'; Label = 'Tax exemption note without card name'; Structure = $false; Sin = $false; Text = 'Members of First Nations may be exempt from sales tax under the Indian Act when they show proof of registration.' }
)
$docByKey = @{}
foreach ($d in $script:DocTypes) { $docByKey[$d.Key] = $d }
$allQueriesOk = $true; $lintNotes = @()
foreach ($d in $script:DocTypes) {
    $qs = @(ConvertTo-ScopeDocTypeQuery -Definition $d)
    if ($d.Validated) { $qs += ConvertTo-ScopeDocTypeQuery -Definition $d -SinSitName 'Canada social insurance number' }
    foreach ($q in $qs) { $li = Test-ScopeKqlQuery -Query $q; if ($li.Count -gt 0) { $allQueriesOk = $false; $lintNotes += ($d.Key + ': ' + ($li -join ' ')) } }
}
Check ("Document-type queries ({0} types) within eDiscovery limits and lint-clean{1}" -f $script:DocTypes.Count, $(if ($lintNotes) { ': ' + ($lintNotes -join ' | ') } else { '' })) $allQueriesOk
$badHyphen = Test-ScopeKqlQuery -Query '("Lump-sum payments") AND ("Income tax deducted")'
$badCurly = Test-ScopeKqlQuery -Query ('("Employer' + [char]0x2019 + 's account number")')
$badOps = Test-ScopeKqlQuery -Query ((1..95 | ForEach-Object { "w$_" }) -join ' OR ')
$badParen = Test-ScopeKqlQuery -Query '(("Statement of Remuneration Paid") AND ("Income tax deducted")'
Check 'Query lint flags hyphens, curly apostrophes, too many operators and unbalanced parentheses' ($badHyphen.Count -gt 0 -and $badCurly.Count -gt 0 -and $badOps.Count -gt 0 -and $badParen.Count -gt 0)
$missing = @($script:DocTypes | Where-Object { $k = $_.Key; -not (@($docSamples | Where-Object { $_.Key -eq $k -and $_.Structure }).Count -gt 0 -and @($docSamples | Where-Object { $_.Key -eq $k -and -not $_.Structure }).Count -gt 0) } | ForEach-Object { $_.Key })
Check ('Every document type has positive and negative samples' + $(if ($missing) { ' (missing: ' + ($missing -join ', ') + ')' } else { '' })) ($missing.Count -eq 0)
foreach ($s in $docSamples) {
    $d = $docByKey[$s.Key]
    $text = ConvertFrom-ScopeEntity $s.Text
    $gotS = Test-KqlMatch -Query (ConvertTo-ScopeDocTypeQuery -Definition $d) -Text $text -Sin $s.Sin
    $ok = ($gotS -eq $s.Structure)
    $detail = 'form text ' + $(if ($gotS) { 'matches' } else { 'no match' })
    if ($d.Validated) {
        $gotV = Test-KqlMatch -Query (ConvertTo-ScopeDocTypeQuery -Definition $d -SinSitName 'Canada social insurance number') -Text $text -Sin $s.Sin
        $ok = $ok -and ($gotV -eq ($s.Structure -and $s.Sin))
        $detail += '; with SIN ' + $(if ($gotV) { 'matches' } else { 'no match' })
    }
    Check ("Doc type {0} - {1}: {2}" -f $s.Key, $s.Label, $detail) $ok
}
# Specificity: a positive sample must not match another document type (TD1Prov is a declared subset of TD1).
$allowedOverlap = @{ 'TD1Prov' = @('TD1') }
$cross = @()
foreach ($s in @($docSamples | Where-Object { $_.Structure })) {
    foreach ($d in $script:DocTypes) {
        if ($d.Key -eq $s.Key) { continue }
        if ($allowedOverlap.ContainsKey($s.Key) -and $allowedOverlap[$s.Key] -contains $d.Key) { continue }
        if (Test-KqlMatch -Query (ConvertTo-ScopeDocTypeQuery -Definition $d) -Text (ConvertFrom-ScopeEntity $s.Text) -Sin $s.Sin) { $cross += ('{0} sample "{1}" also matches {2}' -f $s.Key, $s.Label, $d.Key) }
    }
}
Check ('No cross-matches between document types' + $(if ($cross) { ': ' + ($cross -join '; ') } else { '' })) ($cross.Count -eq 0)

# ---------------------------------------------------------------- 10. Coverage query
$cq = Get-ScopeCoverageQuery
$cqIssues = Test-ScopeKqlQuery -Query $cq
Check ("Image coverage query is lint-clean ({0} operators)" -f (Get-ScopeKqlOperatorCount $cq)) ($cqIssues.Count -eq 0 -and $cq -match 'FileExtension:heic')

# ---------------------------------------------------------------- 11. Target scope matching (workload-level exports)
$script:State.Scope.Targets = [System.Collections.Generic.List[object]]::new()
foreach ($t in @(
        @{ Type = 'Site'; Identifier = 'https://contoso.sharepoint.com/sites/HR' },
        @{ Type = 'Site'; Identifier = 'https://contoso.sharepoint.com/sites/Finance/Payroll/' },
        @{ Type = 'OneDrive'; Identifier = 'https://contoso-my.sharepoint.com/personal/jdoe_contoso_com' },
        @{ Type = 'Mailbox'; Identifier = 'Payroll@Contoso.com' })) { $script:State.Scope.Targets.Add([ordered]@{ Type = $t.Type; Identifier = $t.Identifier; OwnerUpn = '' }) }
$idx = Get-ScopeTargetIndex
$scopeCases = @(
    @('https://contoso.sharepoint.com/sites/HR', 'SPO', $true),
    @('https://contoso.sharepoint.com/sites/HR/Shared Documents/x.docx', 'SPO', $true),
    @('https://contoso.sharepoint.com/sites/HR2', 'SPO', $false),
    @('https://contoso.sharepoint.com/sites/Finance', 'SPO', $false),
    @('https://contoso.sharepoint.com/sites/Finance/Payroll/Docs/a.pdf', 'SPO', $true),
    @('https://contoso-my.sharepoint.com/personal/jdoe_contoso_com/Documents/b.xlsx', 'ODB', $true),
    @('https://contoso-my.sharepoint.com/personal/asmith_contoso_com', 'ODB', $false),
    @('payroll@contoso.com', 'EXO', $true),
    @('other@contoso.com', 'EXO', $false),
    @('https://contoso.sharepoint.com/sites/HR', 'ODB', $false))
$scopeBad = @($scopeCases | Where-Object { (Test-ScopeLocationInScope -Location $_[0] -Workload $_[1] -Index $idx) -ne $_[2] } | ForEach-Object { $_[0] + ' (' + $_[1] + ')' })
Check ('Target scope matching: subfolders in, look-alike sites out, mailboxes case-insensitive' + $(if ($scopeBad) { ': wrong for ' + ($scopeBad -join '; ') } else { '' })) ($scopeBad.Count -eq 0)
$recLoc1 = Get-ScopeCeRecordLocation ([ordered]@{ FileUrl = 'https://contoso.sharepoint.com/sites/HR/a.docx'; FileName = 'a.docx' })
$recLoc2 = Get-ScopeCeRecordLocation ([ordered]@{ FileName = 'a.docx' })
Check 'Record location falls back to an item URL, never to a bare file name' ($recLoc1 -eq 'https://contoso.sharepoint.com/sites/HR/a.docx' -and -not $recLoc2)
$script:State.Options.CeExportMode = 'Auto'
Check ('Auto export mode: per target up to {0} targets, per workload above' -f $script:Cfg.CeTargetsPerWorkloadMax) ((Get-ScopeCeWorkloadMode -TargetCount $script:Cfg.CeTargetsPerWorkloadMax) -eq 'PerTarget' -and (Get-ScopeCeWorkloadMode -TargetCount ($script:Cfg.CeTargetsPerWorkloadMax + 1)) -eq 'Workload')

# ---------------------------------------------------------------- 12. Workload-level export with a mocked service
# Export-ContentExplorerData and the session check are replaced by local functions; nothing leaves the machine.
function Assert-ScopeSession { }
$script:MockCe = $null
function Export-ContentExplorerData {
    param($TagType, $TagName, $PageSize, $Workload, $SiteUrl, $UserPrincipalName, $PageCookie)
    $meta = [pscustomobject]@{ TotalCount = $script:MockCe.Total; MorePagesAvailable = 'False'; RecordsReturned = $script:MockCe.Records.Count; PageCookie = '' }
    return @($meta) + @($script:MockCe.Records)
}
New-Item -ItemType Directory -Force -Path (Join-Path $OutDir 'data/content-explorer/pages') | Out-Null
$script:State.ContentExplorerJobs = [System.Collections.Generic.List[object]]::new()
New-ScopeCeJob -SitName 'Canada social insurance number' -SitKey $null -Workload 'SPO' -SiteUrl $null -Upn $null -Target 'filtered' -Filtered $true
$jobA = $script:State.ContentExplorerJobs[0]
$script:MockCe = @{ Total = 40; Records = @(
        [pscustomobject]@{ SiteUrl = 'https://contoso.sharepoint.com/sites/HR'; FileUrl = 'https://contoso.sharepoint.com/sites/HR/a.docx' },
        [pscustomobject]@{ SiteUrl = 'https://contoso.sharepoint.com/sites/HR2'; FileUrl = 'https://contoso.sharepoint.com/sites/HR2/out-of-scope.docx' },
        [pscustomobject]@{ SiteUrl = 'https://contoso.sharepoint.com/sites/Finance/Payroll'; FileUrl = 'https://contoso.sharepoint.com/sites/Finance/Payroll/b.docx' }) }
Invoke-ScopeCeJob -Job $jobA
$pageA = Read-ScopeJson -Path (Join-Path $OutDir ('data/content-explorer/pages/{0}_p00001.json' -f $jobA.Id))
$pageText = [IO.File]::ReadAllText((Join-Path $OutDir ('data/content-explorer/pages/{0}_p00001.json' -f $jobA.Id)))
Check ('Workload export keeps in-scope records only and never writes the others (kept {0} of {1})' -f $pageA.RecordsReturned, $pageA.RecordsSeen) ($jobA.Status -eq 'Complete' -and $pageA.RecordsReturned -eq 2 -and $pageA.RecordsSeen -eq 3 -and $pageText -notmatch 'out-of-scope' -and $jobA.RecordsSaved -eq 2 -and $null -eq $jobA.TotalCount)
New-ScopeCeJob -SitName 'Credit card number' -SitKey $null -Workload 'SPO' -SiteUrl $null -Upn $null -Target 'filtered' -Filtered $true
$jobB = $script:State.ContentExplorerJobs[1]
$script:MockCe = @{ Total = ($script:Cfg.CeWorkloadExportMaxRecords + 1); Records = @([pscustomobject]@{ SiteUrl = 'https://contoso.sharepoint.com/sites/HR'; FileUrl = 'https://contoso.sharepoint.com/sites/HR/c.docx' }) }
Invoke-ScopeCeJob -Job $jobB
$perTargetB = @($script:State.ContentExplorerJobs | Where-Object { $_.Sit -eq 'Credit card number' -and -not $_.Filtered })
Check ('Oversized workload export falls back to {0} per-target job(s) and saves nothing' -f $perTargetB.Count) ($jobB.Status -eq 'Replaced' -and $perTargetB.Count -eq 2 -and -not (Test-Path (Join-Path $OutDir ('data/content-explorer/pages/{0}_p00001.json' -f $jobB.Id))))
New-ScopeCeJob -SitName 'Canada passport number' -SitKey $null -Workload 'EXO' -SiteUrl $null -Upn $null -Target 'filtered' -Filtered $true
$jobC = $script:State.ContentExplorerJobs[@($script:State.ContentExplorerJobs).Count - 1]
$script:MockCe = @{ Total = 5; Records = @([pscustomobject]@{ Subject = 'no location column' }) }
Invoke-ScopeCeJob -Job $jobC
$perTargetC = @($script:State.ContentExplorerJobs | Where-Object { $_.Sit -eq 'Canada passport number' -and -not $_.Filtered })
Check 'Records without a location column are never written; per-target jobs take over' ($jobC.Status -eq 'Replaced' -and $perTargetC.Count -eq 1 -and $perTargetC[0].Upn -eq 'Payroll@Contoso.com' -and -not (Test-Path (Join-Path $OutDir ('data/content-explorer/pages/{0}_p00001.json' -f $jobC.Id))))
$keptPages = Get-ScopeCePages
Check 'Pages of replaced jobs are ignored when reading' (@($keptPages | Where-Object { $_.JobId -in @($jobB.Id, $jobC.Id) }).Count -eq 0 -and @($keptPages).Count -eq 1)

# ---------------------------------------------------------------- 13. Unique files and bundles
$meta = @{
    'Canada social insurance number' = [ordered]@{ Name = 'Canada social insurance number'; Tier = 2; Category = 'Government / health identifier' }
    'Canada physical addresses'      = [ordered]@{ Name = 'Canada physical addresses'; Tier = 4; Category = 'Weak identifier (corroboration only)' }
    'All full names'                 = [ordered]@{ Name = 'All full names'; Tier = 4; Category = 'Corroboration only (named entity)'; CeOnly = $true }
    'Credit card number'             = [ordered]@{ Name = 'Credit card number'; Tier = 2; Category = 'Financial identifier' }
    'Canada passport number'         = [ordered]@{ Name = 'Canada passport number'; Tier = 2; Category = 'Government / health identifier' }
}
function New-TestCeRow([string]$Sit, [string]$Item, [string]$Loc = 'https://contoso.sharepoint.com/sites/HR', [string]$Wl = 'SPO') { return [ordered]@{ ScopeSit = $Sit; ScopeWorkload = $Wl; ScopeLocation = $Loc; ScopeItem = $Item } }
$rowsU = @(
    (New-TestCeRow 'Canada social insurance number' 'https://x/HR/a.docx'), (New-TestCeRow 'Canada physical addresses' 'https://x/HR/a.docx'), (New-TestCeRow 'All full names' 'https://x/HR/a.docx'),
    (New-TestCeRow 'Canada social insurance number' 'https://x/HR/b.docx'), (New-TestCeRow 'Credit card number' 'https://x/HR/b.docx'),
    (New-TestCeRow 'Canada passport number' 'https://x/HR/c.docx'),
    (New-TestCeRow 'Canada physical addresses' 'https://x/HR/d.docx'),
    (New-TestCeRow 'Canada social insurance number' 'https://X/HR/A.DOCX'),
    (New-TestCeRow 'Canada social insurance number' ''))
$stats = Get-ScopeCeItemStats -Rows $rowsU -SitMeta $meta
$c = $stats.Counts
Check ('Unique files: 4 files from 8 keyed rows, 1 row without an item column ({0} / {1})' -f $c.UniqueFiles, $c.RowsWithoutItem) ($c.UniqueFiles -eq 4 -and $c.RowsWithoutItem -eq 1 -and $c.Tier12Files -eq 3)
Check ('Bundles: SIN+address+name 1, SIN with address or name 1, two strong identifiers 1, ID with financial 1') ($c.SinAddressName -eq 1 -and $c.SinWithAddressOrName -eq 1 -and $c.MultiStrong -eq 1 -and $c.GovIdWithFinancial -eq 1 -and $stats.Bundles.Count -eq 2)

# ---------------------------------------------------------------- 14. Reconciliation
$ceR = @()
1..10 | ForEach-Object { $ceR += (New-TestCeRow 'Canada social insurance number' "https://contoso.sharepoint.com/sites/HR/f$_.docx") }
1..6 | ForEach-Object { $ceR += (New-TestCeRow 'Canada social insurance number' "m$_" 'payroll@contoso.com' 'EXO') }
1..4 | ForEach-Object { $ceR += (New-TestCeRow 'Credit card number' "https://contoso.sharepoint.com/sites/HR/g$_.docx") }
$seR = @(
    [ordered]@{ Location = 'https://contoso.sharepoint.com/sites/HR'; Workload = 'SharePoint'; Sit = 'Canada social insurance number'; Items = 11 },
    [ordered]@{ Location = 'payroll@contoso.com'; Workload = 'Exchange'; Sit = 'Canada social insurance number'; Items = 0 },
    [ordered]@{ Location = 'https://contoso.sharepoint.com/sites/HR'; Workload = 'SharePoint'; Sit = 'Credit card number'; Items = 40 },
    [ordered]@{ Location = 'https://contoso.sharepoint.com/sites/Finance'; Workload = 'SharePoint'; Sit = 'Canada passport number'; Items = 50 })
$recon = Get-ScopeReconciliation -CeRows $ceR -SearchRows $seR -CeSits @('Canada social insurance number', 'Credit card number') -SearchSits @('Canada social insurance number', 'Credit card number', 'Canada passport number')
$flags = @{}; foreach ($x in $recon) { $flags[$x.Location + '|' + $x.Sit] = $x.Flag }
Check ('Reconciliation: agreeing counts pass; Exchange zero and 10x gap flagged; SITs missing from one source skipped ({0} flag(s))' -f $recon.Count) ($recon.Count -eq 2 -and $flags['payroll@contoso.com|Canada social insurance number'] -eq 'Search found none' -and $flags['https://contoso.sharepoint.com/sites/HR|Credit card number'] -eq 'Search much higher')
Check 'Exchange gap names the SensitiveType contradiction' (@($recon | Where-Object { $_.Workload -eq 'Exchange' -and $_.LikelyReason -match 'contradicts' }).Count -eq 1)

# ---------------------------------------------------------------- 15. CSV exports for counsel
$sinDigits = New-ScopeLuhnNumber -Prefix '1' -Length 9
$csvA = ConvertTo-ScopeSafeCsvValue ("=HYPERLINK(""x"") SIN $sinDigits")
$csvB = ConvertTo-ScopeSafeCsvValue '@SUM(1)' -NoMask
Check ('CSV cells: formulas neutralised and SINs masked ({0})' -f $csvA) ($csvA.StartsWith("'=") -and $csvA -notmatch $sinDigits -and $csvB -eq "'@SUM(1)")
$fRows = New-ScopeFindingsRows -CeRows @((New-TestCeRow 'Canada social insurance number' ('https://contoso.sharepoint.com/sites/HR/Emp_' + $sinDigits + '.xlsx'))) -LocRows @(
    [ordered]@{ Kind = 'DocType'; Location = 'https://contoso.sharepoint.com/sites/HR'; Workload = 'SharePoint'; DocType = 'TD1 - Personal Tax Credits Return (federal or provincial)'; Variant = 'Validated'; Items = 3 },
    [ordered]@{ Kind = 'Coverage'; Location = 'https://contoso.sharepoint.com/sites/HR'; Workload = 'SharePoint'; Items = 12 },
    [ordered]@{ Kind = 'Sit'; Location = 'https://contoso.sharepoint.com/sites/HR'; Workload = 'SharePoint'; Sit = 'Canada social insurance number'; Items = 0 }) -SitMeta $meta -DocDefs @([ordered]@{ Name = 'TD1 - Personal Tax Credits Return (federal or provincial)'; Tier = 1; Escalate = $false })
Check ('findings.csv rows: CE, document type (with valid SIN) and coverage; zero-count rows dropped ({0} rows)' -f $fRows.Count) ($fRows.Count -eq 3 -and @($fRows | Where-Object { $_.Variant -eq 'With valid SIN' -and $_.Tier -eq 1 }).Count -eq 1 -and @($fRows | Where-Object { $_.Category -eq 'Coverage gap' }).Count -eq 1)

# ---------------------------------------------------------------- 16. Tool identity (script hash per run)
$script:ScopeScriptPath = (Resolve-Path -LiteralPath $ScriptPath).ProviderPath
$script:State.ToolRuns = [System.Collections.Generic.List[object]]::new()
$script:State.ToolRuns.Add([ordered]@{ Utc = (Get-UtcNow); Mode = 'Kickoff'; ToolVersion = '0.0.0'; Script = 'Invoke-Scope.ps1'; ScriptSha256 = ('A' * 64) })
$alertsBefore = @($script:State.Alerts).Count
Add-ScopeToolRun
$last = @($script:State.ToolRuns)[-1]
Check 'Script SHA256 recorded per run; a changed script raises an alert' ($last.ScriptSha256 -eq (Get-FileHash -LiteralPath $script:ScopeScriptPath -Algorithm SHA256).Hash -and @($script:State.Alerts).Count -eq ($alertsBefore + 1))

# ---------------------------------------------------------------- 17. Probe mode with every Purview cmdlet mocked
# Runs Invoke-ScopeProbe end to end against local stand-ins, to catch logic errors without a tenant.
function Assert-ScopeOnlinePlatform { }
function Assert-ScopeModule { return '3.10.1' }
function Start-ScopeTranscript { }
function Start-Sleep { param($Seconds) }
function Connect-ScopeSession {
    param([switch]$Reconnect)
    $script:ScopeConnection = [pscustomobject]@{ UserPrincipalName = 'probe.operator@contoso.com'; TenantID = '00000000-0000-0000-0000-00000000abcd'; TokenExpiryTimeUTC = [datetime]::UtcNow.AddHours(1); IsEopSession = $true; State = 'Connected'; ConnectionId = 'c1' }
    return $script:ScopeConnection
}
function Get-DlpSensitiveInformationType { return @([pscustomobject]@{ Name = 'Canada social insurance number'; Publisher = 'Microsoft Corporation'; Id = 'g1' }, [pscustomobject]@{ Name = 'Credit card number'; Publisher = 'Microsoft Corporation'; Id = 'g2' }, [pscustomobject]@{ Name = 'All full names'; Publisher = 'Microsoft Corporation'; Id = 'g3' }) }
function Test-DataClassification { param($TextToClassify, $ClassificationNames) return [pscustomobject]@{ ClassificationResults = @([pscustomobject]@{ ClassificationName = 'Canada social insurance number'; ConfidenceLevel = 'High'; Count = 1 }) } }
function Get-AutoSensitivityLabelPolicy { param($Identity, $IncludeTestModeResults) return [pscustomobject]@{ Name = 'Existing policy'; Mode = 'TestWithoutNotifications'; SimulationStatus = 'Completed' } }
$script:MockSearches = @{}
function New-ComplianceSearch { param($Name, $ContentMatchQuery, $SharePointLocation, $ExchangeLocation, $Description) $script:MockSearches[$Name] = $ContentMatchQuery }
function Start-ComplianceSearch { param($Identity) }
function Remove-ComplianceSearch { param($Identity, [switch]$Confirm) [void]$script:MockSearches.Remove($Identity) }
function Get-ComplianceSearch {
    param($Identity)
    $q = $script:MockSearches[$Identity]
    $n = 1; if ($q -match 'FileExtension') { $n = 3 }
    return [pscustomobject]@{ Name = $Identity; Status = 'Completed'; Items = $n; UnindexedItems = 0; Errors = ''; SuccessResults = ('{{Location: https://contoso.sharepoint.com/sites/ScopeTest, Item count: {0}, Total size: 1234}}' -f $n) }
}
$script:MockCe = @{ Total = 1; Records = @([pscustomobject]@{ SiteUrl = 'https://contoso.sharepoint.com/sites/ScopeTest'; FileUrl = 'https://contoso.sharepoint.com/sites/ScopeTest/Shared Documents/probe.txt'; FileName = 'probe.txt'; SensitiveInfoTypeCount = 1 }) }
function Test-ScopeGraphAvailable { return $true }
$script:MockPlans = @('MIP_S_CLP1', 'MIP_S_CLP2', 'Content_Explorer', 'ContentExplorer_Standard')
function Get-ScopeServicePlans { return , ([System.Collections.Generic.List[string]]$script:MockPlans) }
$script:MockFilters = @()
function Get-ComplianceSecurityFilter { return $script:MockFilters }
$probeOut = Join-Path $OutDir 'probe-run'
$OutputPath = $probeOut
$ProbeLocation = 'https://contoso.sharepoint.com/sites/ScopeTest'
$script:RunFolder = $null; $script:State = $null
Invoke-ScopeProbe *> $null
$probeJson = Join-Path $probeOut 'probe.json'
$pj = $null; if (Test-Path -LiteralPath $probeJson) { $pj = Read-ScopeJson -Path $probeJson }
$pc = @{}; if ($pj) { foreach ($x in @($pj.Checks)) { $pc[$x.Check] = $x.Result } }
$sampleOk = (Test-Path -LiteralPath (Join-Path $probeOut 'probe-sample-T4-SYNTHETIC.txt')) -and ([IO.File]::ReadAllText((Join-Path $probeOut 'probe-sample-T4-SYNTHETIC.txt')) -match ('R' + [char]0x00E9 + 'mun' + [char]0x00E9 + 'ration'))
Check 'Probe writes probe.json, summary and an accented synthetic sample' ($pj -and $sampleOk -and (Test-Path -LiteralPath (Join-Path $probeOut 'probe-summary.txt')))
Check 'Probe ran without an unexpected error' ($pj -and -not $pc.ContainsKey('Unexpected error'))
$expect = [ordered]@{ 'Get-ConnectionInformation properties' = 'Pass'; 'Canada SIN SIT (used by the Validated variant)' = 'Pass'; 'Test-DataClassification output' = 'Pass'; 'Page metadata' = 'Pass'; 'Location column' = 'Pass'; 'Item column' = 'Pass'; 'Search statistics format (SuccessResults)' = 'Pass'; 'Validated is a subset of form text' = 'Pass'; 'Accent handling' = 'Info'; 'SensitiveType on this workload' = 'Pass'; 'Image-file coverage query' = 'Pass'; 'Partially indexed count (UnindexedItems)' = 'Pass'; 'Status properties' = 'Info'
    'Licence: auto-labeling simulation' = 'Pass'; 'Licence: Content Explorer export' = 'Pass'; 'Search permissions filters' = 'Pass'; 'Auditing (needed for simulation)' = 'Info'; 'Administrative units' = 'Info'; 'Alert policies during simulation' = 'Info' }
$wrong = @($expect.Keys | Where-Object { $pc[$_] -ne $expect[$_] } | ForEach-Object { '{0}={1}' -f $_, $pc[$_] })
Check ('Probe checks give the expected results with well-behaved mocks' + $(if ($wrong) { ': ' + ($wrong -join '; ') } else { '' })) ($wrong.Count -eq 0)
Check 'Probe removes every search it creates' ($script:MockSearches.Count -eq 0)

# ---------------------------------------------------------------- 18. Licensing verdict and Probe prerequisites
# ContentExplorer_Standard ships with Office 365 E3 / Microsoft 365 E3 (data aggregation only): it must not pass.
$vE3 = Get-ScopeLicenseVerdict -Plans @('MIP_S_CLP1', 'ContentExplorer_Standard')
$pE3 = Get-ScopeLicenseProblems -Verdict $vE3 -NeedAutoLabel $true -NeedContentExplorer $true
Check 'E3 service plans: Content Explorer is aggregation-only and both features are flagged' ($vE3.ContentExplorer -eq 'AggregationOnly' -and $vE3.AutoLabel -eq 'Missing' -and $pE3.Count -eq 2 -and ($pE3 -join ' ') -match 'E3-tier')
$vE5 = Get-ScopeLicenseVerdict -Plans @('mip_s_clp2', 'Content_Explorer', 'ContentExplorer_Standard')
$pE5 = Get-ScopeLicenseProblems -Verdict $vE5 -NeedAutoLabel $true -NeedContentExplorer $true
Check 'E5 service plans pass (plan names compared case-insensitively)' ($vE5.AutoLabel -eq 'Licensed' -and $vE5.ContentExplorer -eq 'Licensed' -and $pE5.Count -eq 0)
$pSkip = Get-ScopeLicenseProblems -Verdict $vE3 -NeedAutoLabel $false -NeedContentExplorer $false
Check 'No licensing problem when the features are skipped' ($pSkip.Count -eq 0)
$script:MockPlans = @('MIP_S_CLP1', 'MIP_S_CLP2', 'ContentExplorer_Standard')
$licMsg = ''
try { Test-ScopeLicensing -NeedAutoLabel $true -NeedContentExplorer $true *> $null } catch { $licMsg = $_.Exception.Message }
Check 'Kickoff licensing check stops on an E3-only Content Explorer plan' ($licMsg -like 'Licensing check failed*E3-tier*' -and $licMsg -notmatch 'auto-labeling')

# Probe with an E3-only Content Explorer plan, a search permissions filter on the operator and hidden item names.
$script:MockFilters = @([pscustomobject]@{ FilterName = 'OttawaOnly'; Users = @('probe.operator@contoso.com'); Action = 'All' }, [pscustomobject]@{ FilterName = 'ExecsExcluded'; Users = @('eDiscoveryManager'); Action = 'All' })
$script:MockCe = @{ Total = 1; Records = @([pscustomobject]@{ SiteUrl = 'https://contoso.sharepoint.com/sites/ScopeTest'; FileUrl = ''; FileName = ''; SensitiveInfoTypeCount = 1 }) }
$OutputPath = Join-Path $OutDir 'probe-run-degraded'
$script:RunFolder = $null; $script:State = $null
Invoke-ScopeProbe *> $null
$pj2 = $null; $pj2Path = Join-Path $OutputPath 'probe.json'; if (Test-Path -LiteralPath $pj2Path) { $pj2 = Read-ScopeJson -Path $pj2Path }
$pc2 = @{}; $filterData = $null
if ($pj2) { foreach ($x in @($pj2.Checks)) { $pc2[$x.Check] = $x.Result; if ($x.Check -eq 'Search permissions filters') { $filterData = $x.Data } } }
$expect2 = [ordered]@{ 'Licence: auto-labeling simulation' = 'Pass'; 'Licence: Content Explorer export' = 'Fail'; 'Search permissions filters' = 'Warn'; 'Item column' = 'Warn'; 'Location column' = 'Pass' }
$wrong2 = @($expect2.Keys | Where-Object { $pc2[$_] -ne $expect2[$_] } | ForEach-Object { '{0}={1}' -f $_, $pc2[$_] })
Check ('Probe flags E3-only Content Explorer, a permissions filter and hidden item names' + $(if ($wrong2) { ': ' + ($wrong2 -join '; ') } else { '' })) ($wrong2.Count -eq 0)
$fRowsP = @(); if ($filterData) { $fRowsP = @($filterData.Filters) }
Check 'Probe records which filters name the operator, without the filter text' ($fRowsP.Count -eq 2 -and @($fRowsP | Where-Object { $_.NamesOperatorOrAll }).Count -eq 1 -and $null -eq (Get-ScopeProp $fRowsP[0] 'Filters'))

# ---------------------------------------------------------------- 19. Report language, identifier descriptions and charts
$script:ReportLang = 'fr'
$lxFr = (Lx 'a' 'b'); $lxFallback = (Lx 'a' ''); $frNum = Format-ScopeNumber 1234567; $frBytes = Format-ScopeBytes 1536; $frTier = Get-ScopeTierBadge 2
$script:ReportLang = 'en'
$nb = [string][char]0x00A0
Check 'Lx picks French, falls back to English when a French string is missing' ($lxFr -eq 'b' -and $lxFallback -eq 'a' -and (Lx 'a' 'b') -eq 'a')
Check ('French numbers use a no-break space and a decimal comma; English stays invariant ({0} / {1})' -f $frNum, $frBytes) ($frNum -eq ('1' + $nb + '234' + $nb + '567') -and $frBytes -eq '1,5 ko' -and (Format-ScopeNumber 1234567) -eq '1,234,567' -and $frTier -match '>Niveau 2<')
$builtInNames = @('Canada social insurance number', 'Canada bank account number', 'Canada passport number', "Canada driver's license number", 'Canada health service number', 'Canada personal health identification number (PHIN)', 'Canada physical addresses', 'Credit card number', 'International banking account number (IBAN)', 'All full names')
$infoFields = @('NameFr', 'Detects', 'DetectsFr', 'Validation', 'ValidationFr', 'Documents', 'DocumentsFr', 'FalsePositives', 'FalsePositivesFr', 'Source')
$missingInfo = @(foreach ($n in $builtInNames) { $i = Get-ScopeSitInfo ([ordered]@{ Name = $n }); if (-not $i) { $n } else { foreach ($f in $infoFields) { if (-not $i[$f]) { "$n.$f" } } } })
Check ('Every Canadian built-in SIT has an English and French description' + $(if ($missingInfo) { ': ' + ($missingInfo -join '; ') } else { '' })) ($missingInfo.Count -eq 0)
$customFields = @('NameFr', 'Description', 'DescriptionFr', 'LeverFr', 'WhyFr', 'Documents', 'DocumentsFr', 'FalsePositives', 'FalsePositivesFr')
$missingCustom = @(foreach ($d in $defs) { $i = Get-ScopeSitInfo ([ordered]@{ Name = $d.Name; Key = $d.Key }); if (-not $i) { $d.Key } else { foreach ($f in $customFields) { if (-not $i[$f]) { "$($d.Key).$f" } } } })
Check ('Every custom SIT has an English and French description' + $(if ($missingCustom) { ': ' + ($missingCustom -join '; ') } else { '' })) ($missingCustom.Count -eq 0)
$missingDoc = @(foreach ($dt in $script:DocTypes) { if (-not $script:DocTypesFr.ContainsKey($dt.Key)) { $dt.Key } else { foreach ($f in @('Name', 'Category', 'Carries', 'FalsePositives')) { if (-not $script:DocTypesFr[$dt.Key][$f]) { "$($dt.Key).$f" } } } })
Check ('Every document type has a French name, category, contents and false positives' + $(if ($missingDoc) { ': ' + ($missingDoc -join '; ') } else { '' })) ($missingDoc.Count -eq 0)
$cats = @(@('Government / health identifier', 'Financial identifier', 'Other identifier', 'Weak identifier (corroboration only)', 'Corroboration only (named entity)') + @($defs | ForEach-Object { $_.Category })) | Select-Object -Unique
$missingCat = @($cats | Where-Object { -not $script:CategoryFr.ContainsKey($_) })
Check ('Every SIT category has a French label' + $(if ($missingCat) { ': ' + ($missingCat -join '; ') } else { '' })) ($missingCat.Count -eq 0)
$groupCases = [ordered]@{ 'Canada social insurance number' = 'GovId'; 'Canada passport number' = 'GovId'; 'Canada health service number' = 'Health'; 'Canada personal health identification number (PHIN)' = 'Health'; 'Canada bank account number' = 'Financial'; 'International banking account number (IBAN)' = 'Financial'; 'Credit card number' = 'Card' }
$badGroup = @($groupCases.Keys | Where-Object { $p = Get-ScopeSitProfile $_; (Get-ScopeChartGroup ([ordered]@{ Name = $_; Category = $p.Category })) -ne $groupCases[$_] })
$badGroup += @(@{ PanCombo = 'Card'; Track2 = 'Card'; Ramq = 'Health'; IdentityBundle = 'Bundle'; BnProgram = 'Business'; PadRouting = 'Financial'; Sin9 = 'GovId' }.GetEnumerator() | Where-Object { $d = @($defs | Where-Object Key -eq $_.Key)[0]; (Get-ScopeChartGroup ([ordered]@{ Name = $d.Name; Key = $d.Key; Category = $d.Category })) -ne $_.Value } | ForEach-Object { $_.Key })
Check ('Chart categories: SITs fall in the expected group' + $(if ($badGroup) { ': ' + ($badGroup -join '; ') } else { '' })) ($badGroup.Count -eq 0)
$svg = New-ScopeDonutSvg -Slices @([pscustomobject]@{ Label = 'A'; Value = 3; Color = '#2a78d6' }, [pscustomobject]@{ Label = 'B'; Value = 1; Color = '#eb6834' }, [pscustomobject]@{ Label = 'C'; Value = 0; Color = '#1baf7a' }) -CenterValue '4' -CenterLabel 'x' -Title 't'
$dashes = @([regex]::Matches($svg, 'stroke-dasharray="([0-9.]+) ([0-9.]+)"') | ForEach-Object { [double]::Parse($_.Groups[1].Value, [Globalization.CultureInfo]::InvariantCulture) })
$circ = 2 * [Math]::PI * 69.5
Check ('Donut: zero slices are skipped, slice length is proportional with a 2px gap ({0})' -f (($dashes | ForEach-Object { $_.ToString('0.0') }) -join ', ')) ($dashes.Count -eq 2 -and [Math]::Abs($dashes[0] - (0.75 * $circ - 2)) -lt 0.01 -and [Math]::Abs($dashes[1] - (0.25 * $circ - 2)) -lt 0.01 -and $svg -match '<title>A: 3 \(75%\)</title>')
$chartRows = Get-ScopeChartRows -Usable @([ordered]@{ Name = 'Canada passport number'; Tier = 2; Category = 'Government / health identifier' }, [ordered]@{ Name = 'Canada physical addresses'; Tier = 4; Category = 'Weak identifier (corroboration only)' }, [ordered]@{ Name = 'All full names'; Tier = 4; CeOnly = $true }) -CeMatrix @{ 'Canada passport number' = @{ SharePoint = 2; OneDrive = 1; Exchange = 0 }; 'Canada physical addresses' = @{ SharePoint = 50; OneDrive = 0; Exchange = 0 } } -SearchMatrix @{} -UseCe $true
Check 'Charts exclude Tier 4 and corroboration-only types' ($chartRows.Count -eq 1 -and $chartRows[0].Value -eq 3 -and $chartRows[0].Group -eq 'GovId')

# End to end: synthetic run folder, Report in French, bilingual HTML (PDF only if Edge or Chrome is installed).
$selfExe = (Get-Process -Id $PID).Path
$synthDir = Join-Path $OutDir 'CSDC-Report_SYNTHETIC'
$genScript = Join-Path (Split-Path -Parent $ScriptPath) 'tests/New-SyntheticRun.ps1'
& $selfExe -NoProfile -File $genScript -Path $synthDir *> $null
& $selfExe -NoProfile -File $ScriptPath -Mode Report -OutputPath $synthDir -ReportLanguage FR *> $null
$htmlFile = Join-Path $synthDir 'report/report.html'
$html = ''; if (Test-Path -LiteralPath $htmlFile) { $html = [IO.File]::ReadAllText($htmlFile) }
Check 'Report writes one bilingual report.html that opens in the requested language' ($html -match '<html lang="fr" data-lang="fr">' -and ([regex]::Matches($html, 'class="l-en"')).Count -eq 1 -and ([regex]::Matches($html, 'class="l-fr"')).Count -eq 1 -and $html -match 'data-set-lang="fr"')
Check 'Each language has a cover, a table of contents and numbered sections' (([regex]::Matches($html, '<section class="cover">')).Count -eq 2 -and ([regex]::Matches($html, '<nav class="toc nopg"')).Count -eq 2 -and $html.Contains('id="en-summary"') -and $html.Contains('id="fr-summary"') -and $html.Contains('href="#fr-sitdefs"') -and $html -match '<h2 class="sec appendix" id="en-hashes">')
Check 'Both languages carry the charts, the SIT appendix, the disclaimer and translated headings' (([regex]::Matches($html, '<svg class="donut"')).Count -ge 4 -and $html.Contains('Synth&#232;se pour la direction') -and $html.Contains('Executive summary') -and $html.Contains('Sensitive information type definitions') -and $html.Contains('Num&#233;ro de passeport canadien') -and $html.Contains('class="callout disclaimer"') -and $html.Contains('Project S.C.O.P.E. supports the response'))
Check 'No double-encoded entities, leftover placeholders, page tokens or format tokens in the report' ($html.Length -gt 0 -and $html -notmatch '&amp;#\d+;' -and $html -notmatch '\{\{[A-Z_]+\}\}' -and $html -notmatch '@@[A-Z]+' -and $html -notmatch '\{\d\}')
# Page numbers for the contents come from the PDF's named destinations; Chromium nests the page tree in long documents.
$fakePdf = Join-Path $OutDir 'dests.pdf'
$fakeText = "%PDF-1.4`n1 0 obj`n<</Type /Catalog`n/Pages 2 0 R`n/Dests 9 0 R>>`nendobj`n2 0 obj`n<</Type /Pages`n/Count 3`n/Kids [3 0 R 4 0 R]>>`nendobj`n3 0 obj`n<</Type /Pages`n/Count 2`n/Kids [5 0 R 6 0 R]>>`nendobj`n4 0 obj`n<</Type /Pages`n/Count 1`n/Kids [7 0 R]>>`nendobj`n5 0 obj`n<</Type /Page>>`nendobj`n6 0 obj`n<</Type /Page>>`nendobj`n7 0 obj`n<</Type /Page>>`nendobj`n9 0 obj`n<</en-summary [6 0 R /XYZ 6 700 0]`n/en-hashes [7 0 R /XYZ 6 700 0]`n/en#2Dtop [5 0 R /XYZ 6 700 0]>>`nendobj`ntrailer`n<</Root 1 0 R>>`n%%EOF`n"
[IO.File]::WriteAllText($fakePdf, $fakeText, [Text.Encoding]::ASCII)
$dp = Get-ScopePdfDestPages -Path $fakePdf
$dpEmpty = Get-ScopePdfDestPages -Path $ScriptPath
Check ('PDF destinations map to page numbers through a nested page tree ({0})' -f (($dp.Keys | Sort-Object | ForEach-Object { '{0}={1}' -f $_, $dp[$_] }) -join ', ')) ($dp['en-summary'] -eq 2 -and $dp['en-hashes'] -eq 3 -and $dp['en-top'] -eq 1 -and $dpEmpty.Count -eq 0)
$cssStr = ConvertTo-ScopeCssString 'Ex&#233;cution "A" \ B'
$pageCssFr = Get-ScopePageCss -Lang 'fr' -RunId 'RUN-1'
Check ('Print page box: ASCII-safe CSS strings, French running header, page counter, no boxes on the cover ({0})' -f $cssStr) ($cssStr -eq '"Ex\0000e9cution \"A\" \\ B"' -and $pageCssFr -match 'ex\\0000e9cution RUN-1' -and $pageCssFr -match 'counter\(page\) " / " counter\(pages\)' -and $pageCssFr -match '@page :first \{ margin: 0;' -and $script:ReportLang -eq 'en')
Check 'Temporary single-language print copies are removed' (@(Get-ChildItem -LiteralPath (Join-Path $synthDir 'report') -Filter '.print-*' -Force -ErrorAction SilentlyContinue).Count -eq 0)

# ---------------------------------------------------------------- 20. Breach obligations guide (separate document)
$guideFile = Join-Path $synthDir 'report/breach-guide.html'
$guide = ''; if (Test-Path -LiteralPath $guideFile) { $guide = [IO.File]::ReadAllText($guideFile) }
Check 'Report writes a separate bilingual breach-guide.html that opens in the requested language' ($guide -match '<html lang="fr" data-lang="fr">' -and ([regex]::Matches($guide, 'class="l-en"')).Count -eq 1 -and ([regex]::Matches($guide, 'class="l-fr"')).Count -eq 1 -and ([regex]::Matches($guide, '<section class="cover guide">')).Count -eq 2 -and ([regex]::Matches($guide, '<nav class="toc nopg"')).Count -eq 2)
$guideIds = @('notice', 'glance', 'which', 'pipeda', 'quebec', 'alberta', 'bc', 'other', 'report', 'questions', 'watch', 'sources')
$missingIds = @(foreach ($l in 'en', 'fr') { foreach ($k in $guideIds) { if (-not $guide.Contains(('id="{0}-{1}"' -f $l, $k))) { "$l-$k" } } })
Check ('Guide has the 12 numbered sections in both languages' + $(if ($missingIds) { ': ' + ($missingIds -join ', ') } else { '' })) ($guide.Length -gt 0 -and $missingIds.Count -eq 0)
Check 'Guide states it is not legal advice on the cover band, the cover, section 1 and the closing note, in both languages' (([regex]::Matches($guide, 'class="cover-legal"')).Count -eq 2 -and ([regex]::Matches($guide, 'class="callout legal"')).Count -eq 2 -and ([regex]::Matches($guide, 'class="callout legal closing"')).Count -eq 2 -and $guide.Contains('NOT LEGAL ADVICE') -and $guide.Contains('PAS UN AVIS JURIDIQUE') -and $guide.Contains('It is not legal advice and must not be relied on as legal advice.') -and $guide.Contains('Il ne constitue pas un avis juridique et ne doit pas &#234;tre utilis&#233; comme tel.') -and $guide.Contains('reputable lawyer'))
Check 'Guide carries no finding from the run (no locations, accounts, counts or charts)' ($guide.Length -gt 0 -and -not $guide.Contains('sharepoint.com') -and -not $guide.Contains('@contoso.com') -and -not $guide.Contains('class="donut"') -and -not $guide.Contains('class="sev"'))
Check 'No double-encoded entities, leftover placeholders or page tokens in the guide' ($guide.Length -gt 0 -and $guide -notmatch '&amp;#\d+;' -and $guide -notmatch '\{\{[A-Z_]+\}\}' -and $guide -notmatch '@@[A-Z]+' -and $guide -notmatch '\{\d\}')
Check 'The findings report points to the guide in both languages' ($html.Contains('href="breach-guide.html"') -and $html.Contains('href="breach-guide.html?lang=fr"'))
$reportPdf = Join-Path $synthDir 'report/report.pdf'
if (Test-Path -LiteralPath $reportPdf) { Check 'Guide PDFs are written in both languages next to the report PDFs' ((Test-Path -LiteralPath (Join-Path $synthDir 'report/breach-guide.pdf')) -and (Test-Path -LiteralPath (Join-Path $synthDir 'report/breach-guide.en.pdf'))) }
$stSynth = Read-ScopeJson -Path (Join-Path $synthDir 'state.json')
$lastRun = @($stSynth.ReportRuns)[-1]
Check 'Report run records the guide review date and age' ($lastRun.BreachGuide.Reviewed -eq $script:BreachGuideReviewed.ToString('yyyy-MM-dd') -and $null -ne $lastRun.BreachGuide.AgeDays)
$script:ReportLang = 'fr'; $dFr = Format-ScopeLongDate ([datetime]'2026-11-29'); $dFr1 = Format-ScopeLongDate ([datetime]'2027-01-01'); $script:ReportLang = 'en'
Check ('Guide dates read naturally in both languages ({0} / {1})' -f $dFr, (ConvertFrom-ScopeEntity $dFr1)) ((Format-ScopeLongDate ([datetime]'2026-11-29')) -eq 'November 29, 2026' -and $dFr -eq '29 novembre 2026' -and $dFr1 -eq ('1er janvier 2027'))
$fresh = Get-ScopeBreachGuideAge -GeneratedUtc $script:BreachGuideReviewed.AddDays(10)
$old = Get-ScopeBreachGuideAge -GeneratedUtc $script:BreachGuideReviewed.AddDays($script:BreachGuideMaxAgeDays + 20)
$staleBody = Get-ScopeBreachGuideBody -RunId 'RUN-1' -GeneratedUtc $script:BreachGuideReviewed.AddDays($script:BreachGuideMaxAgeDays + 20) -ToolVersion 'x'
$freshBody = Get-ScopeBreachGuideBody -RunId 'RUN-1' -GeneratedUtc $script:BreachGuideReviewed.AddDays(10) -ToolVersion 'x'
Check 'Guide warns on the cover and in section 1 when its legal review is older than the limit' (-not $fresh.Stale -and $old.Stale -and $old.Days -eq ($script:BreachGuideMaxAgeDays + 20) -and $staleBody.Contains('This guide may be out of date') -and $staleBody.Contains('class="cover-stale"') -and -not $freshBody.Contains('This guide may be out of date'))
$guideCssFr = Get-ScopePageCss -Lang 'fr' -Text (Get-ScopeBreachGuidePageText)
Check 'Guide print pages carry their own header, "not legal advice" marking and footer' ($guideCssFr -match 'Pas un avis juridique' -and $guideCssFr -match 'Information g\\0000e9n\\0000e9rale seulement' -and $guideCssFr -notmatch 'Confidentiel' -and $script:ReportLang -eq 'en')
if (Test-Path -LiteralPath $reportPdf) {
    # Switching the report language removes the other alternate PDFs; the hash log records the removal so Cleanup accepts it.
    & $selfExe -NoProfile -File $ScriptPath -Mode Report -OutputPath $synthDir -ReportLanguage EN *> $null
    $hl = @{}; foreach ($h in @(Import-Csv -LiteralPath (Join-Path $synthDir 'logs/hashes.csv'))) { $hl[$h.RelativePath.Replace('\', '/')] = $h.SHA256 }
    Check 'Alternate-language PDFs replaced on a language switch are logged as REMOVED, not left missing' ($hl['report/report.en.pdf'] -eq 'REMOVED' -and $hl['report/breach-guide.en.pdf'] -eq 'REMOVED' -and $hl['report/breach-guide.fr.pdf'] -match '^[0-9A-F]{64}$' -and -not (Test-Path -LiteralPath (Join-Path $synthDir 'report/breach-guide.en.pdf')))
}

# ---------------------------------------------------------------- 21. Script help
$help = Get-Help -Name $ScriptPath -Full
Check 'Get-Help shows the script help (synopsis, parameters, repository link)' ([string]$help.Synopsis -match 'Swift Classification Of Post-Exfiltration Data' -and @($help.parameters.parameter).Count -ge 20 -and [string]$help.relatedLinks.navigationLink.uri -eq 'https://github.com/IronBranded/Project-SCOPE')

# ---------------------------------------------------------------- Result
Write-Host ''
if ($KeepOutput) { Write-Host "Output kept in $OutDir" }
else { Remove-Item -LiteralPath $OutDir -Recurse -Force -ErrorAction SilentlyContinue }
if ($script:fail -eq 0) { Write-Host ("ALL {0} CHECKS PASSED" -f $script:pass) -ForegroundColor Green; exit 0 }
Write-Host ("{0} CHECK(S) FAILED, {1} passed" -f $script:fail, $script:pass) -ForegroundColor Red
exit 1
