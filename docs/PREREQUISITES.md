# Prerequisites

Run **Probe** (README, step 0) to check most of this for you: it reports licensing, role coverage and search permissions filters, and ends with a *Manual checks* list for the settings PowerShell can't read from a Security & Compliance session.

## Minimum vs full experience

| | Minimum | Full |
|---|---|---|
| Tenant licence | Microsoft 365 or Office 365 **E3** | **E5-tier**: Microsoft 365 E5, Office 365 E5, Microsoft Purview Suite (formerly Microsoft 365 E5 Compliance) or Microsoft 365 E5 Information Protection and Governance |
| Kickoff switches | `-SkipContentExplorer -SkipSimulation` | none (add `-IncludeCustomSits`, `-IncludeNames` as needed) |
| What you get | Compliance search counts per location: built-in SITs, document types, coverage gaps | Everything in the minimum run, plus Content Explorer item-level results (unique files, co-occurrence bundles, source reconciliation) and the auto-labeling simulation |

## Licensing, per feature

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

## Roles (user rights) for the operator account

Use a dedicated, named, MFA-protected account: app-only (certificate) sign-in is not supported for the eDiscovery cmdlets. A **Global Administrator is not enough**, because it doesn't include the Content Explorer roles. Assign these explicitly.

| Needed for | Role group (any one) | Notes |
|---|---|---|
| All modes: SIT discovery and `Test-DataClassification` | Compliance Administrator, Compliance Data Administrator or Information Protection | |
| Content Explorer export | **Content Explorer List Viewer** | If Probe reports *item names empty*, also add **Content Explorer Content Viewer**: Microsoft says it is needed to see item names in list view. It also lets the holder open item contents in the portal, so agree it with counsel. |
| Compliance searches | **eDiscovery Manager**, or any group with the Compliance Search role (such as Compliance Administrator) | Preview, Export and Search And Purge are **not** needed: searches are statistics only. eDiscovery Administrator is not needed. |
| Temporary label and auto-labeling simulation | **Information Protection Admins**, Information Protection, Compliance Administrator or Compliance Data Administrator | Previewing a matched item in the portal (README, step 3) also needs Data Classification Content Viewer, which Global Administrators don't have by default |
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

## Tenant settings

| Setting | Needed for | How to check | Checked by |
|---|---|---|---|
| Microsoft 365 auditing **on** | Simulation | Exchange Online PowerShell: `Get-AdminAuditLogConfig \| Format-List UnifiedAuditLogIngestionEnabled` (always reads `False` in Security & Compliance PowerShell) | Manual |
| Sensitivity labels enabled for Office files in SharePoint and OneDrive | Simulation in SharePoint and OneDrive (without it, policies can run and match nothing, with no error) | SharePoint Online Management Shell: `(Get-SPOTenant).EnableAIPIntegration` | Manual |
| PDF support for sensitivity labels | Simulation evaluating PDFs | `(Get-SPOTenant).EnableSensitivityLabelforPDF` | Manual |
| Auto-labeling available in the tenant's region | Simulation | The *Auto-labeling* page appears in the Purview portal | Manual (Kickoff stops if policy creation fails) |
| Alert policies on auto-labeling or SIT activity | Telling the SOC: **simulation still triggers these alerts** | Purview portal › alert policies | Manual |
| Advanced classification | `-IncludeNames` (Microsoft says named entities need it before they are discoverable) | Purview data loss prevention settings | Probe (Info) |

Changing any of these is a tenant-wide decision, so agree it with the tenant owner. Turning on PDF support also widens any auto-labeling policy that is already **on**, not just this tool's simulation.

## Workstation

| Item | Detail |
|---|---|
| OS for Kickoff / Collect / Cleanup / Probe | **Windows**, PowerShell 7.4+ (recommended) or Windows PowerShell 5.1. Microsoft Learn says `Connect-IPPSSession` is not available in PowerShell 7 on macOS or Linux. |
| OS for Report | Windows or macOS (PowerShell 7). Needs Microsoft Edge or Google Chrome for the PDF; otherwise you get the HTML only. |
| Modules | `ExchangeOnlineManagement` **3.9.0 or later** (compliance search cmdlets need `-EnableSearchOnlySession`). `Microsoft.Graph.Authentication` (optional) for the licensing check. |
| Disk | BitLocker on. The script warns when it can't confirm encryption. |
| Run folder | A local Downloads folder that isn't redirected to OneDrive, or `-OutputPath` pointing to a local encrypted folder. Kickoff refuses synced folders unless you pass `-AllowSyncedFolder`. |
| Sign-in | Interactive browser sign-in with MFA. Tokens last about an hour; the script reconnects on its own. |

Sources (Microsoft Learn): [Purview service description](https://learn.microsoft.com/office365/servicedescriptions/microsoft-365-service-descriptions/microsoft-365-tenantlevel-services-licensing-guidance/microsoft-purview-service-description), [Content Explorer permissions](https://learn.microsoft.com/purview/data-classification-content-explorer), [auto-labeling prerequisites](https://learn.microsoft.com/purview/apply-sensitivity-label-automatically), [eDiscovery permissions](https://learn.microsoft.com/purview/edisc-permissions), [search permissions filtering](https://learn.microsoft.com/purview/edisc-search-permission-filtering), [administrative units](https://learn.microsoft.com/purview/purview-admin-units), [roles and role groups](https://learn.microsoft.com/defender-office-365/scc-permissions), [auditing](https://learn.microsoft.com/purview/audit-log-enable-disable), [labels in SharePoint and OneDrive](https://learn.microsoft.com/purview/sensitivity-labels-sharepoint-onedrive-files), [named entities](https://learn.microsoft.com/purview/sit-named-entities-learn), [OCR](https://learn.microsoft.com/purview/ocr-learn-about), [on-demand classification](https://learn.microsoft.com/purview/on-demand-classification), [List subscribedSkus](https://learn.microsoft.com/graph/api/subscribedsku-list).
