# Identifier table

Every identifier Project S.C.O.P.E. evaluates: whether it is built-in or custom and why, its validation lever, and its confidence tiers.

**Confidence tiers.** Purview has three levels, set by the `confidenceLevel` of each pattern: **Low = 65, Medium = 75, High = 85**. The project spec's "medium / high / highest" map to Purview's 65 / 75 / 85 respectively. Simulation rules and compliance searches use only Medium (75) and High (85). Content Explorer reports every level. For identifiers with **no checksum**, the script never defines a pattern-only tier: the lowest tier always requires a keyword, because the pattern alone is not distinctive enough.

**Severity tiers** (used to rank locations in the report):

| Tier | Meaning |
|---|---|
| 1 | Critical: combination findings or full card track data |
| 2 | High: government, health or financial identifier |
| 3 | Moderate: business identifier, often public |
| 4 | Low: weak identifier, used only as corroboration |

## Built-in (Microsoft) identifiers

Names are **resolved from the tenant at run time** (`Get-DlpSensitiveInformationType`, `Publisher = Microsoft Corporation`). The script selects names starting with `Canada` or `Canadian`, plus `Credit card number` and `International Banking Account Number`. Definitions below are from Microsoft Learn (October 2026). Microsoft can change them; check the entity definition pages.

| Identifier | Why built-in | Validation lever (Microsoft) | Tiers (Microsoft definition) | Severity |
|---|---|---|---|---|
| Canada social insurance number | Covered by Microsoft | Checksum (`Func_canadian_sin`) | 85: formatted SIN + SIN keyword *or* collaborative keyword (DOB, driver's licence); 75: unformatted SIN + SIN keyword | 2 |
| Canada bank account number | Covered by Microsoft | Structure (7 or 12 digits) + keyword; transit regex adds confidence | 85: account + keyword + transit; 75: account + keyword | 2 |
| Canada passport number | Covered by Microsoft | Structure (2 letters + 6 digits) + keyword | 75 only | 2 |
| Canada driver's license number | Covered by Microsoft | Province-specific functions (AB, BC, MB, NB, NL, NS, ON, PE, QC, SK) + province name or abbreviation + licence keyword | 75 only | 2 |
| Canada health service number | Covered by Microsoft | Generic 10 digits + health keyword (no checksum) | 75 only | 2 |
| Canada personal health identification number (PHIN) | Covered by Microsoft | 9 digits + at least 2 keywords (no checksum) | 75 only | 2 |
| Canada physical addresses | Covered by Microsoft | Address model (unbundled named entity) | Medium | 4 (weak: excluded from simulation rules) |
| Credit card number | Covered by Microsoft | Luhn + issuer formats (`Func_credit_card`); **excludes well-known test numbers** | 85: PAN + verification keyword, card keyword or expiry date; 65: PAN alone | 2 |
| International Banking Account Number (IBAN) | Covered by Microsoft (related bank type) | `Func_iban` checksum, 68 countries | 85 on the validated number alone | 2 |

What the Microsoft definitions imply for a Canadian, bilingual estate (Microsoft Learn entity definitions, checked November 2026; the report's SIT appendix carries the same notes in English and French):

- **Bank account number.** The keywords are English direct-deposit and government-benefit terms (`direct deposit`, `institution number`, `banking information`, `Canada Revenue Agency`...). There is no `bank account` or `account number`, and nothing in French, so French direct-deposit forms are missed. The custom PAD / void-cheque SIT has French keywords.
- **Health service number.** Any 10 digits near English health keywords. RAMQ numbers (letters + digits) never match; the custom RAMQ, OHIP and BC PHN types fill the gap and overlap with it.
- **PHIN.** Two keywords suffice and the province list includes `Canada`. Any 9-digit number (SINs included) in a document naming two provinces, or Canada and a province, can match. Treat PHIN hits outside Manitoba with caution.
- **Driver's licence.** Yukon, Northwest Territories and Nunavut are not covered. The keyword list includes generic `id` and `identification`.
- **Credit card number.** Luhn alone scores 65 (Low). The compliance searches (75+) do not count it, but Content Explorer does, which is one source of reconciliation gaps.
- **IBAN.** Canada does not use IBANs, so every hit is a foreign account, usually a supplier's.
- **Passport and SIN** have French keywords (`numéro de passeport`, `numéro d'assurance sociale`, `NAS`). The SIN list also contains US terms (`SSN`, `social security`).

## Custom (gap) identifiers: `-IncludeCustomSits`

Each custom SIT is deployed only if the tenant has no built-in equivalent. The script checks this by name pattern before deploying and records the result. **Every format below must be verified against issuer documentation before use in an engagement.**

| Identifier | Why custom | Validation lever | Low 65 | Medium 75 | High 85 | Severity |
|---|---|---|---|---|---|---|
| **SCOPE CA PAD or void cheque routing** | Built-in bank account SIT doesn't check the institution number or target PAD / void-cheque forms | **Closed list** of Payments Canada institution numbers (`$script:InstitutionNumbers`); transit-institution (MICR) or `0`+institution+transit (EFT) format. No checksum exists. | (none) | routing + PAD / void-cheque keyword | + account-number pattern **or** bank acronym **or** bank-name dictionary (booster only) | 2 |
| **SCOPE Card PAN with expiry and CVV** | Built-in accepts expiry **or** keyword; it can't require the PAN + expiry + CVV combination | **Luhn** via documented `Func_credit_card` validator + `Func_expiration_date` + labelled 3-4 digit CVV. Doesn't infer debit vs credit. | (none) | PAN + expiry | PAN + expiry + labelled CVV (**combination finding**) | 1 |
| **SCOPE Card magnetic stripe Track 2 data** | No built-in; PCI DSS forbids storing full track data | **Structure**: PAN (3-6 prefix) `=` YYMM (valid month) + service code / discretionary digits (ISO/IEC 7813) | (none) | pattern | + track / magstripe keyword | 1 |
| **SCOPE QC RAMQ health insurance number** | Built-in health SITs are numeric only; the NAM is alphanumeric | **Embedded date**: 4 letters + YYMMDD, with month 01-12 or 51-62 (female +50) and day 01-31 | pattern | + RAMQ keyword | + a date (`Func_eu_date` / `Func_us_date`) | 2 |
| **SCOPE ON OHIP health card number** | Built-in health service number is generic 10 digits (expect overlap) | **Structure** (4-3-3 grouping, 2-letter version code) + mandatory keyword. The number has a mod-10 check digit, but no documented Purview validator supports it here. | (none) | 10 digits + OHIP keyword | 10 digits + **version code** + OHIP keyword | 2 |
| **SCOPE BC Personal Health Number** | Built-in health service number is generic (expect overlap) | **Structure** (leading 9, 10 digits) + mandatory PHN keyword. The mod-11 check is not used because the generic Checksum validator's semantics are undocumented. | (none) | pattern + PHN keyword | + a date **or** "British Columbia" | 2 |
| **SCOPE CA CRA Business Number with program account** | No built-in | **Closed suffix list** RT, RP, RC, RR, RM, RZ + fixed 9 + 2 + 4 structure | (none) | pattern | + CRA / GST / payroll keyword | 3 |
| **SCOPE QC TVQ QST registration number** | No built-in | **Suffix** `TQ` + fixed 10 + 2 + 4 structure | (none) | pattern | + TVQ / QST / Revenu Quebec keyword | 3 |
| **SCOPE QC NEQ enterprise number** | No built-in | **Structure** (10 digits; prefix 1, 22 or 33 assumed) + mandatory NEQ keyword | (none) | pattern + NEQ keyword | + enterprise-register context | 3 |
| **SCOPE CA temporary resident SIN** | Microsoft doesn't document whether its SIN validator accepts 9-series SINs | **Luhn** via documented `Func_canadian_sin` validator + leading 9. If the validator rejects 9-series numbers, the service test fails and the SIT is excluded. | pattern + checksum | + SIN keyword | + temporary-resident keyword **or** a date | 2 |
| **SCOPE CA identity bundle SIN DOB postal code** | No built-in combines a strong ID with DOB and postal code (identity-theft kit) | **Luhn** (`Func_canadian_sin`) + date + postal code (closed letter set: no D, F, I, O, Q, U; first letter not W or Z). Names cannot be required inside a custom SIT. | (none) | SIN + SIN keyword + date | + postal code (**combination finding**) | 1 |

How custom SITs are handled:

- **Before upload:** the XML is generated inside the script, linted (well-formed, IDs consistent, one capturing group per regex, Microsoft's regex restrictions, ≤50-character keywords, ≤770 KB) and checked locally against synthetic samples.
- **After upload:** `Test-DataClassification` runs positive and negative samples. Samples are synthetic, regenerated each run and never written to disk. Microsoft's own validators reject well-known test card numbers, which is why the samples are random. A SIT that fails is excluded. If none pass, the whole package is rolled back.
- **In the report:** custom SITs stay **pending**. Existing content is classified only after re-indexing or on-demand classification (billed separately), so a zero count is not evidence of absence.

## Keywords and false-positive risk

All keyword groups use `matchStyle="word"`. Each term is entered once. The script generates the accented and unaccented spellings and the straight (') and curly (’) apostrophe variants automatically. Short acronyms are separate `caseSensitive="true"` groups. Long bank and issuer name lists live in the keyword dictionary `SCOPE-CA-FinancialInstitutions` and are used only as a confidence booster, never as a requirement.

| Keyword group | Terms (one spelling shown) | False-positive risk |
|---|---|---|
| PAD / void cheque context | void cheque, voided cheque, specimen cheque, chèque annulé, pre-authorized debit, PAD agreement, débit préautorisé, prélèvement automatique, direct deposit, dépôt direct, transit number, numéro de transit, institution number, numéro d'institution, banking information, renseignements bancaires, coordonnées bancaires, financial institution | **Low** for cheque / PAD terms; **Medium** for "direct deposit", "banking information" and "financial institution" (common in HR and finance boilerplate) |
| PAD acronyms (case-sensitive) | PAD, DPA | **Medium**: "PAD" also appears in engineering and real-estate text |
| Bank acronyms (case-sensitive) | RBC, BMO, CIBC, HSBC, ATB, BNC | **Low-Medium**: "BNC" is also a connector type; booster only. "TD" was deliberately excluded (HTML `<td>`, sports). |
| Bank-name dictionary | Royal Bank of Canada, Banque Nationale du Canada, Desjardins, caisse populaire, Tangerine, EQ Bank, Interac, credit union, ... | **Medium**: names appear in ordinary correspondence; booster only |
| Track 2 | track 2, track data, magstripe, magnetic stripe, piste magnétique, bande magnétique, card swipe, card reader | **Low**: the structure is already distinctive |
| RAMQ | assurance maladie, carte d'assurance maladie, numéro d'assurance maladie, health insurance card, Régie de l'assurance maladie, carte soleil; RAMQ, NAM (case-sensitive) | **Medium**: "assurance maladie" appears in benefits documents; "NAM" can mean North America |
| OHIP | Ontario Health Insurance, Ontario health card, health card number, health number, version code, Assurance-santé de l'Ontario, carte Santé; OHIP, RAMO (case-sensitive) | **Medium**: "health number" and "version code" are generic |
| BC PHN | personal health number, BC Services Card, Medical Services Plan, CareCard; PHN (case-sensitive) | **Low**. "MSP" was deliberately excluded (managed service provider). |
| CRA Business Number | business number, numéro d'entreprise, program account, payroll account, Canada Revenue Agency; CRA, ARC, GST, HST, TPS, TVH, BN (case-sensitive) | **Medium**: GST/HST appear on every invoice; "ARC" and "BN" are short |
| TVQ / QST | taxe de vente du Québec, Quebec sales tax, numéro d'inscription, Revenu Québec; TVQ, QST (case-sensitive) | **Medium**: invoices |
| NEQ | numéro d'entreprise du Québec, Quebec enterprise number; NEQ (case-sensitive); context: Registraire des entreprises, déclaration de mise à jour | **Low** |
| SIN | social insurance number, numéro d'assurance sociale, carte d'assurance sociale, assurance sociale; SIN, NAS (case-sensitive) | **Medium**: "SIN" (case-sensitive) still appears in maths and religious text; "NAS" also means network-attached storage |
| Temporary resident | temporary resident, résident temporaire, work permit, permis de travail, study permit, permis d'études, foreign worker; IRCC (case-sensitive) | **Low** |

## Document types (supporting layer, never mixed with SIT counts)

Document types are found with **statistics-only keyword searches** (`-DocTypeSearches`, default `Both`). These search the full-text index that already exists, so unlike custom SITs they don't wait for re-indexing.

**How fidelity is achieved.** A bare form code such as `T4` is useless: keyword search is case-insensitive and "T4" is also a product and part code. Each document type is defined instead as:

1. **Title group:** the form's printed title, in English and French.
2. **Two or more label groups:** printed box or section labels that only that form carries.
3. Every group must match (AND); terms inside a group are alternatives (OR).

Two queries run per form:

| Query | Matches | Use |
|---|---|---|
| **Form text** (Structure) | Title AND labels | Every copy of the form: completed, blank, guides that quote the labels |
| **With valid SIN** (Validated) | Form text AND built-in `Canada social insurance number` SIT (count 1+, confidence 75+) | **Completed** forms. The SIT needs a checksum-valid SIN plus a SIN keyword |

The report also shows **Form text only** (Structure minus Validated): mostly blank templates, guides and SIN-less copies. For TD1 and TP-1015.3 in particular, expect HR onboarding libraries full of blank forms. The Validated count is the one that means personal data.

Construction rules (enforced by `Test-ScopeKqlQuery` and the offline tests):

- **Wording:** phrases are copied from the official blank forms and issued samples listed below. They avoid apostrophes, hyphens, commas and slashes, which the eDiscovery index treats as special characters or tokenizes unevenly. Accented phrases automatically get an unaccented twin.
- **Limits:** at most 1,900 characters and 90 operators per query, leaving headroom under Microsoft's 10,000 characters and 100 operators. Site URLs in SharePoint batches count against the character limit.
- **Offline tests:** `tests\Test-ScopeOffline.ps1` checks every type against synthetic texts built from the real labels:
  - a completed form, a blank form and a near-miss (guide, summary or business invoice);
  - French typed without accents;
  - a cross-check that no form matches another type's query.

### The proposed additions: verdict

| Proposed | Verdict | Why |
|---|---|---|
| T4 | **Keep (Validated)** | SIN in box 12, employer BN + **RP** in box 54, income. The old query `"T4"` was noise; replaced by title + box labels |
| T5018 | **Keep (Validated)** | Payer BN + **RZ**, box 24 is the recipient's SIN **or** program account (BN + RT). Most recipients are businesses, so expect Validated far below Structure |
| T4A | **Keep (Validated)** | SIN (box 012) or recipient BN (box 013), payer BN + RP (box 061); covers contractors (box 048 fees, box 020 commissions) and pensions (box 016, 018) |
| T4RSP / T4RIF | **Keep (Validated)**, two separate types | Different titles and boxes; both carry the recipient's SIN and the **spouse's SIN** (T4RSP box 36, T4RIF box 32) |
| TD1 (federal) | **Keep (Validated), Tier 1** | A completed TD1 is an identity bundle: name, **date of birth**, address, postal code, SIN, dependants, disability claims |
| Provincial TD1 | **Keep, as a subset** | Same fields; detected by form code (TD1AB, TD1BC, TD1MB, TD1NB, TD1NL, TD1NS, TD1NT, TD1NU, TD1ON, TD1PE, TD1SK, TD1YT). **There is no TD1QC:** Quebec employees use Revenu Québec **TP-1015.3** (added) |
| Telecom / ISP statements | **Keep, Tier 3, Structure only** | No SIN and no validated anchor: account numbers have no checksum and formats differ by carrier. Value: proof-of-address document, account details that support SIM-swap and account-takeover pretexting, call and usage details. Main false positive: corporate carrier invoices in accounts payable (business-branded ones are excluded) |

Also added because they carry the same data: **RL-1** and **RL-2** (Quebec slips), **T5** (kept from the spec), **ROE** (SIN in block 8). Kept from the spec without a Validated variant: **Notice of Assessment** (the current CRA notice masks the SIN as `XXX XXX XXX`) and **pay stubs** (no official layout; full SINs are rarely printed).

**Certificate of Indian Status (escalation flag).** Your spec requires escalating Indian Status card numbers rather than handling them routinely. The type matches the official card names (Secure Certificate of Indian Status, Certificate of Indian Status, Temporary Confirmation of Registration Document; French: Certificat sécurisé de statut, Certificat de statut) AND registration vocabulary (registration number, Indian Act / Loi sur les Indiens, Indian Registrar, Indigenous Services Canada / Services aux Autochtones Canada). Indigenous Services Canada doesn't publish the card's field labels, so recall is favoured over precision: procedures that mention the card also match, and every hit needs review. The registration number (9 or 10 digits: 3-digit band, family number, 2-digit position) has no checksum and no built-in SIT, so there is no Validated variant. Copies are usually scans or photos, which are only searchable with OCR; see Coverage in the report.

### Definitions

Titles and labels as printed on the official forms. The French spelling is shown where it differs. **Verify against issuer documentation** each tax year; form codes change yearly (`T4 (25)`).

| Document type | A completed form holds | Title group | Label groups (each must match) | Validated | Tier |
|---|---|---|---|---|---|
| T4 | Name, address, SIN (box 12), employer BN + RP (box 54), income | Statement of Remuneration Paid / État de la rémunération payée | Income tax deducted / Impôt sur le revenu retenu; insurable earnings / pensionable earnings / Gains assurables / ouvrant droit à pension | Yes | 2 |
| RL-1 | Name, address, SIN, income, QPP / QPIP / EI | Relevé 1 / RL 1 | Impôt du Québec retenu / Québec income tax; Salaire admissible / Pensionable salary or wages / Eligible salary or wages | Yes | 2 |
| ROE | Name, address, SIN (block 8), insurable earnings, reason for separation | Record of Employment | insurable hours / insurable earnings / Heures assurables / Rémunération assurable; Reason for issuing / First day worked / Last day for which paid | Yes | 2 |
| Pay stub | Name, pay, deductions; sometimes bank details | pay stub / paystub / pay statement / earnings statement / talon de paie / bulletin de paie / relevé de paie / relevé de salaire | Net pay / Gross pay / Gross earnings / salaire net / salaire brut / paie nette; Year to date / YTD / Cumul annuel / cumulatif | No | 3 |
| T4A | Name, address, SIN (012) or BN (013), payer BN + RP (061), pension / fees / commissions | Statement of Pension Retirement Annuity and Other Income / État du revenu de pension | Income tax deducted / Impôt sur le revenu retenu; Fees for services / Pension or superannuation / Self employed commissions / Lump sum payments / Honoraires ou autres sommes / Prestations de retraite ou autres pensions / Paiements forfaitaires | Yes | 2 |
| T5018 | Name, address, SIN or BN + RT (box 24), payer BN + RZ, payments (box 22) | Statement of Contract Payments / État des paiements contractuels | Construction subcontractor payments / For the period ending / sous traitant de la construction / période se terminant; program account number / compte de programme / Social insurance number / assurance sociale | Yes | 2 |
| T4RSP | Name, address, SIN (12), spouse SIN (36), contract number (14) | Statement of RRSP Income / Retrait et paiements de conversion | Income tax deducted / Impôt sur le revenu retenu; Refund of premiums / Withdrawal and commutation payments / Remboursement de primes / Contract number / Numéro de contrat | Yes | 2 |
| T4RIF | Name, address, SIN (12), spouse SIN (32), contract number (14) | Registered Retirement Income Fund / fonds enregistré de revenu de retraite | Income tax deducted / Impôt sur le revenu retenu; Taxable amounts / Excess amount / Montants imposables / Montants excédent; Contract number / Numéro de contrat | Yes | 2 |
| RL-2 | Name, address, SIN, spouse SIN (box N), retirement income | Relevé 2 / RL 2 | Revenus de retraite et rentes / Retirement and annuity income; Impôt du Québec retenu / Québec income tax | Yes | 2 |
| T5 | Name, address, SIN or BN (22), account number (29), transit (28) | Statement of Investment Income / État des revenus de placement | Recipient identification number / identification du bénéficiaire; Interest from Canadian sources / Intérêts de source canadienne / eligible dividends / dividendes déterminés | Yes | 2 |
| TD1 | Name, **date of birth**, address, postal code, SIN, employee number, dependants | Personal Tax Credits Return / Déclaration des crédits | Basic personal amount / Montant personnel de base; Total claim amount / Montant total de la demande | Yes | 1 |
| Provincial TD1 | Same as TD1 | TD1AB … TD1YT (form code) | Personal Tax Credits Return / Déclaration des crédits; Basic personal amount / Montant personnel de base | Yes | 1 |
| TP-1015.3 | Name, **date of birth**, SIN, employee number, dependants | Source Deductions Return / Déclaration pour la retenue | Basic personal amount / Montant personnel de base; Additional income tax to be withheld / Retenue supplémentaire | Yes | 1 |
| Notice of Assessment | Name, address, income, balance (SIN masked) | Notice of Assessment / Avis de cotisation | Taxable income / Net income / Revenu imposable / Revenu net; Balance from this assessment / Total income tax deducted / Total credits / Solde de cette cotisation (FR labels: verify) | No | 2 |
| Telecom / ISP | Name, service address, account number, phone numbers, usage | Vidéotron / TELUS / Koodo / Virgin Plus / Virgin Mobile / Bell Canada / Bell Mobility / Bell Mobilité / Rogers Communications / Rogers Wireless / Fido Solutions / Freedom Mobile / Public Mobile / Lucky Mobile / Chatr / Fizz / Cogeco / Eastlink / SaskTel | Account number / Numéro de compte / Customer ID / Client ID / Numéro de client; Amount due / Total due / Montant dû / Total à payer / Montant à payer / Solde à payer / Due date / Date limite de paiement; Monthly charges / Monthly services / Usage summary / Frais mensuels / Services mensuels / Long distance / Interurbain / Itinérance. **NOT** Bell Business / Bell Affaires / Rogers for Business / TELUS Business / TELUS Affaires / Vidéotron Affaires / Vidéotron Business | No | 3 |
| Certificate of Indian Status (**escalate**) | Name, photo, registration number, renewal date | Certificate of Indian Status / Temporary Confirmation of Registration / Certificat sécurisé de statut / Certificat de statut | Registration number / Indian Act / Loi sur les Indiens / Indian Registrar / registraire des Indiens / Indigenous Services Canada / Services aux Autochtones Canada | No | 2 |

Notes:

- **Brand names left out:** bare "Bell", "Rogers" and "Fido" are not anchors (common words and surnames, and search is case-insensitive); the legal or product names are used instead.
- **Account-number formats** are listed for reference only (they're not used, because none has a checksum): Bell 9 digits plus a 14-digit customer ID; Rogers 9 digits (older accounts 12) plus an 11-digit bank payment ID; TELUS 8–9 digits; Koodo 8 digits. Verify against issuer documentation.
- **Slips the T4 title excludes:** the T4 Summary ("Summary of Remuneration Paid") is the employer's aggregate return and holds no individual SINs.

### Sources (templates and issued examples)

| Form | Official template or specification | Issued example / label source |
|---|---|---|
| T4 | [CRA T619 T4 spec (EN)](https://www.canada.ca/en/revenue-agency/services/e-services/filing-information-returns-electronically-t4-t5-other-types-returns-overview/t619-2026/t4-2026.html), [FR](https://www.canada.ca/fr/agence-revenu/services/services-electroniques/produire-declarations-renseignements-voie-electronique-t4-t5-autres-genres-declarations-apercu/annee-venir-t619/t4.html) | [Employer-issued bilingual T4 (2019)](https://amp.homedepot.ca/content/dam/homedepot/pdf/company-information/t4-and-releve/2019-T4.pdf), [French T4 guide](https://tools.avanti.ca/wp-content/uploads/2019/12/T4-Tax-Slip-Guide-French-1.pdf) |
| T4A | [CRA T619 T4A spec](https://www.canada.ca/en/revenue-agency/services/e-services/filing-information-returns-electronically-t4-t5-other-types-returns-overview/t619-2026/t4a-2026.html) | [Blank T4A (21)](https://www.cchwebsites.com/content/pdf/tax_forms/ca/en/t4a_en.pdf) |
| T5018 | [CRA T5018 slip page](https://www.canada.ca/en/revenue-agency/services/tax/businesses/topics/payroll/completing-filing-information-returns/t5018-slip-statement-contract-payments.html), [T619 T5018 spec](https://www.canada.ca/en/revenue-agency/services/e-services/filing-information-returns-electronically-t4-t5-other-types-returns-overview/t619-2026/t5018-2026.html) | [Blank T5018 (21)](https://www.cchwebsites.com/content/pdf/tax_forms/ca/en/t5018_en.pdf) |
| T4RSP | [CRA T619 T4RSP spec](https://www.canada.ca/en/revenue-agency/services/e-services/filing-information-returns-electronically-t4-t5-other-types-returns-overview/t619-2026/t4rsp-2026.html) | [Blank T4RSP (21)](https://www.cchwebsites.com/content/pdf/tax_forms/ca/en/t4rsp_en.pdf) |
| T4RIF | [CRA T619 T4RIF spec](https://www.canada.ca/en/revenue-agency/services/e-services/filing-information-returns-electronically-t4-t5-other-types-returns-overview/t619-2026/t4rif-2026.html) | [Blank T4RIF (21)](https://www.cchwebsites.com/content/pdf/tax_forms/ca/en/t4rif_en.pdf) |
| T5 | — | [Blank T5 (09/21)](https://www.cchwebsites.com/content/pdf/tax_forms/ca/en/t5_en.pdf) |
| TD1 | CRA TD1 E (25) / TD1 F (25) | [TD1 2025 (EN)](https://animalbiosciences.uoguelph.ca/sites/default/files/2025-_td1-fillable_tax_form.pdf), [TD1 2025 (FR)](https://csscc.gouv.qc.ca/cssccfa-fichier/td1-25f_federal-2025), [TD1ON 2025](https://animalbiosciences.uoguelph.ca/sites/default/files/2025-td1on-fillable_tax_form.pdf) |
| TP-1015.3 | [Revenu Québec TP-1015.3 page](https://www.revenuquebec.ca/fr/entreprises/retenues-et-cotisations/calculer-les-retenues-a-la-source-et-vos-cotisations-demployeur/retenue-dimpot-du-quebec/demandes-du-particulier-pouvant-modifier-sa-retenue-dimpot/declaration-pour-la-retenue-dimpot/) | [TP-1015.3-V 2026 (EN)](https://www.essb.qc.ca/wp-content/uploads/2026/08/Prov_Credits_Taxes_2026_TP-1015.3-E.pdf), [TP-1015.3 2026 (FR)](https://www.cssdgs.gouv.qc.ca/wp-content/uploads/2026/08/Retenue_impot_provincial_TP-1015.3.pdf) |
| RL-1 | [Revenu Québec RL-1 guide](https://www.revenuquebec.ca/en/online-services/forms-and-publications/current-details/rl-1-g-v/) | [RL-1 (2024-10)](https://canada.ca/content/dam/pspc-spac/documents/services/pay-paye/RL-1-202410.pdf), [English box labels](https://tools.avanti.ca/wp-content/uploads/2019/12/Relev%C3%A9-1-English.pdf) |
| RL-2 | [Revenu Québec RL-2 page](https://www.revenuquebec.ca/fr/entreprises/retenues-et-cotisations/produire-les-releves-et-le-sommaire-1-regles-generales/releve-2-revenus-de-retraite-et-rentes/) | [RL-2 example](https://qtrade.ca/content/dam/investor/pdfs/en/sample-tax-forms/Releve-2-Example.pdf) |
| ROE | Service Canada ROE form | [How to complete the ROE (Service Canada)](https://payroll.ca/getmedia/0721d1db-d5e5-44cd-bd24-854b08cb2438/Record-of-Employment-Guide-from-Service-Canada-ENG.PDF) |
| Notice of Assessment | [CRA: understand your NOA](https://www.canada.ca/en/revenue-agency/services/tax/individuals/topics/about-your-tax-return/notice-assessment-understand.html) | [Sample NOA (SIN masked)](https://www.toronto.ca/wp-content/uploads/2023/08/8d6b-Sample-NOA.pdf) |
| Telecom | [Rogers bill](https://www.rogers.com/support/billing-accounts/understanding-your-bill), [Bell One Bill](https://www.bell.ca/Styles/OneBill/BillInserts/en/invoice1_en.pdf), [TELUS account number](https://www.telus.com/en/support/article/find-your-account-number), [Fido bill](https://www.fido.ca/consumer/content/monthly-bill-explained) | Account-number formats: [Rogers](https://www.neobanc.com/cashback/rogers), [Koodo](https://www.neobanc.com/cashback/koodo), [Virgin Plus](https://www.neobanc.com/cashback/virgin-plus) (third-party; verify) |
| Certificate of Indian Status | [ISC: confirm registration (SCIS, CIS, TCRD)](https://sac-isc.gc.ca/eng/1100100032405/1100100032419), [ISC: is your status card valid](https://www.sac-isc.gc.ca/eng/1100100032424) | [Revenu Québec definition (9- or 10-digit number)](https://www.revenuquebec.ca/en/definitions/certificate-of-indian-status/), [Alberta design system (band / family / position)](https://v2.design.alberta.ca/examples/ask-a-user-for-an-indian-registration-number) |

## Item-level bundles (Content Explorer)

Content Explorer exports one record per item and SIT, so Report can count **unique files** (de-duplicated by workload, location and item) and flag files where identifiers **co-occur**. It uses Microsoft's own detectors only, so it doesn't wait for custom SITs to be re-indexed.

| Bundle | Rule | Why it matters |
|---|---|---|
| Two or more strong identifiers | Two or more different Tier 1-2 SITs in one file | Concentrated exposure per file |
| SIN with address or name | Canada SIN AND (Canada physical addresses OR All full names) | An identity-theft starter kit |
| SIN, address and name | All three (needs `-IncludeNames`) | Full identity bundle, built-in detectors only |
| Government ID with financial data | SIN / passport / licence / health number AND bank, card or IBAN | Account takeover and fraud |

- **"All full names"** is a Microsoft named entity. It needs E5 and *advanced classification* to be on, and it matches almost every business document. `-IncludeNames` therefore exports it from Content Explorer only, in Selected scope only, and never uses it in searches, simulation rules or the top-locations ranking.
- **Limits:**
  - Bundles depend on Content Explorer having an item column (Probe checks this).
  - Two files with the same name in different folders of one site merge when the export only gives file names, not URLs.
  - Content Explorer counts every confidence level.

### Other supporting signals

- **Weak identifiers** (postal code, date of birth, phone, VIN, physical address) are used only as corroboration inside combination SITs and are never reported on their own.
- **Built-in trainable classifiers** (Tax documents, Paystub, Employee pension records, Personal financial information) are not used. They are English-only (Bank statement alone also covers French), and Content Explorer shows classifier matches only for content Microsoft has already classified. They would add little over the keyword layer for Quebec content.
- **Document fingerprinting** is not used. A fingerprint built from the CRA blank form only catches files that keep the CRA layout, not payroll-vendor facsimiles, and like any new SIT it doesn't reclassify existing files without on-demand classification.
- **Exact Data Match (recommended where an authoritative source exists):** EDM identifies *whose* data is affected and cuts false positives. Plan for schema creation, hashed upload and indexing time before results appear.
