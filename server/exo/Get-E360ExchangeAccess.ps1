<#
.SYNOPSIS
  Read-only: one identity's Exchange Online role groups, direct management role assignments, mailbox permissions
  (both directions) and Microsoft Purview role groups. Run by Entity 360 when a person's Exchange & Purview tab opens.

.DESCRIPTION
  Input arrives as one JSON object on stdin, never on the command line (it carries the viewer's access tokens):
    exchangeToken    delegated token for https://outlook.office365.com (the signed-in viewer's own)
    complianceToken  delegated token for https://ps.compliance.protection.outlook.com (optional)
    viewerUpn        the signed-in viewer's UPN (Connect-* -UserPrincipalName)
    target           { id, upn, name }  the identity being investigated
    groups           [{ id, name, mail }] every group the target is in (transitive, from Graph)
    mailboxLimit     how many mailboxes to check for permissions held by the target (default 1000)
  Only Get-* cmdlets run. Output: one JSON object on stdout. Needs ExchangeOnlineManagement 3.8.0 or later
  (Connect-IPPSSession -AccessToken arrived in 3.8.0).
#>
[CmdletBinding()]
param()
$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'
$WarningPreference = 'SilentlyContinue'

function Out-Result($obj) { [Console]::Out.Write(($obj | ConvertTo-Json -Depth 8 -Compress)); exit 0 }
function Short($e) { $m = "$($e.Exception.Message)" -replace '\s+', ' '; if ($m.Length -gt 400) { $m.Substring(0, 400) } else { $m } }
# Any error nothing else caught still comes back as JSON, with the step it failed in, instead of an empty stdout.
$script:step = 'start'
trap { Out-Result @{ status = 'error'; message = "The Exchange script stopped at step '$($script:step)': $(Short $_)" } }

$script:step = 'read input'
$raw = [Console]::In.ReadToEnd()
try { $in = $raw | ConvertFrom-Json } catch { Out-Result @{ status = 'error'; message = 'Input was not valid JSON.' } }
$raw = $null
$script:step = 'find module'
$module = Get-Module -ListAvailable ExchangeOnlineManagement | Sort-Object Version -Descending | Select-Object -First 1
if (-not $module) { Out-Result @{ status = 'noModule'; message = 'The ExchangeOnlineManagement module is not installed on the Entity 360 host.' } }
if ($module.Version -lt [version]'3.8.0') { Out-Result @{ status = 'noModule'; message = "ExchangeOnlineManagement $($module.Version) is installed; 3.8.0 or later is needed." } }
$script:step = "import ExchangeOnlineManagement $($module.Version)"
Import-Module $module.Path -ErrorAction Stop

# Everything that identifies the target or one of its groups, lowercased, for matching members and trustees.
$targetKeys = @{}
$addKey = { param($k, $label, $isGroup) if ($k) { $targetKeys[("$k").ToLowerInvariant()] = @{ label = $label; group = $isGroup } } }
& $addKey $in.target.id 'Direct' $false
& $addKey $in.target.upn 'Direct' $false
foreach ($g in @($in.groups)) { foreach ($k in @($g.id, $g.mail)) { & $addKey $k $g.name $true } }
function Match-Principal($o) {
  foreach ($p in @('ExternalDirectoryObjectId', 'PrimarySmtpAddress', 'WindowsLiveID', 'UserPrincipalName', 'User', 'Trustee')) {
    $v = $o.$p
    if ($v) { $hit = $targetKeys[("$v").ToLowerInvariant()]; if ($hit) { return $hit } }
  }
  return $null
}
$via = { param($hit) if ($hit.group) { "Through $($hit.label)" } else { 'Direct' } }

$result = @{ status = 'live'; exchange = @{ status = 'notRun' }; purview = @{ status = 'notRun' } }

# ---------- Exchange Online ----------
$script:step = 'Exchange Online'
$ex = @{ status = 'live'; roleGroups = @(); directAssignments = @(); ownMailbox = @(); canAccess = @(); notes = @() }
try {
  Connect-ExchangeOnline -AccessToken $in.exchangeToken -UserPrincipalName $in.viewerUpn -ShowBanner:$false -SkipLoadingFormatData `
    -CommandName Get-RoleGroup, Get-RoleGroupMember, Get-ManagementRoleAssignment, Get-EXOMailbox, Get-EXOMailboxPermission, Get-EXORecipientPermission | Out-Null
  try {
    foreach ($rg in @(Get-RoleGroup -ResultSize Unlimited)) {
      foreach ($m in @(Get-RoleGroupMember -Identity $rg.Identity -ResultSize Unlimited)) {
        $hit = Match-Principal $m
        if ($hit) { $ex.roleGroups += @{ name = "$($rg.Name)"; via = (& $via $hit); roles = @($rg.Roles | ForEach-Object { "$_" -replace '^.*\\', '' }); description = "$($rg.Description)" }; break }
      }
    }
  } catch { $ex.notes += "Role groups not read: $(Short $_)" }
  try {
    foreach ($a in @(Get-ManagementRoleAssignment -RoleAssigneeType User -Delegating $false)) {
      $k = ("$($a.RoleAssigneeName)").ToLowerInvariant(); $hit = $targetKeys[$k]
      if (-not $hit -and $in.target.name -and $k -eq ("$($in.target.name)").ToLowerInvariant()) { $hit = @{ label = 'Direct'; group = $false } }
      if ($hit) { $ex.directAssignments += @{ role = "$($a.Role)"; scope = (@($a.CustomResourceScope, $a.RecipientWriteScope) | Where-Object { $_ } | Select-Object -First 1) -as [string]; name = "$($a.Name)" } }
    }
  } catch { $ex.notes += "Direct role assignments not read: $(Short $_)" }
  # Mailbox permissions: who can use the target's mailbox, and which mailboxes the target (or one of its groups) can use.
  $limit = if ($in.mailboxLimit) { [int]$in.mailboxLimit } else { 1000 }
  try {
    $mailboxes = @(Get-EXOMailbox -ResultSize ($limit + 1) -Properties GrantSendOnBehalfTo, ExternalDirectoryObjectId, RecipientTypeDetails)
    if ($mailboxes.Count -gt $limit) { $ex.notes += "Only the first $limit mailboxes were checked for permissions this identity holds."; $mailboxes = $mailboxes[0..($limit - 1)] }
    $sendAs = @(Get-EXORecipientPermission -ResultSize Unlimited -AccessRights SendAs | Where-Object { $_.Trustee -notlike 'NT AUTHORITY\*' -and $_.AccessControlType -eq 'Allow' })
    foreach ($mb in $mailboxes) {
      $own = ("$($mb.ExternalDirectoryObjectId)").ToLowerInvariant() -eq ("$($in.target.id)").ToLowerInvariant()
      $perms = @(Get-EXOMailboxPermission -Identity $mb.ExternalDirectoryObjectId | Where-Object { $_.User -notlike 'NT AUTHORITY\*' -and -not $_.Deny -and "$($_.AccessRights)" -match 'FullAccess' })
      foreach ($p in $perms) {
        if ($own) { $ex.ownMailbox += @{ right = 'Full Access'; holder = "$($p.User)"; inherited = [bool]$p.IsInherited } }
        $hit = Match-Principal $p
        if ($hit -and -not $own) { $ex.canAccess += @{ mailbox = "$($mb.DisplayName)"; address = "$($mb.PrimarySmtpAddress)"; kind = "$($mb.RecipientTypeDetails)"; right = 'Full Access'; via = (& $via $hit) } }
      }
      foreach ($p in @($sendAs | Where-Object { "$($_.Identity)" -eq "$($mb.Identity)" -or "$($_.Identity)" -eq "$($mb.Name)" })) {
        if ($own) { $ex.ownMailbox += @{ right = 'Send As'; holder = "$($p.Trustee)"; inherited = $false } }
        $hit = Match-Principal $p
        if ($hit -and -not $own) { $ex.canAccess += @{ mailbox = "$($mb.DisplayName)"; address = "$($mb.PrimarySmtpAddress)"; kind = "$($mb.RecipientTypeDetails)"; right = 'Send As'; via = (& $via $hit) } }
      }
      foreach ($d in @($mb.GrantSendOnBehalfTo)) {
        if (-not $d) { continue }
        if ($own) { $ex.ownMailbox += @{ right = 'Send on Behalf'; holder = "$d"; inherited = $false } }
        $hit = $targetKeys[("$d").ToLowerInvariant()]
        if (-not $hit -and $in.target.name -and ("$d").ToLowerInvariant() -eq ("$($in.target.name)").ToLowerInvariant()) { $hit = @{ label = 'Direct'; group = $false } }
        if ($hit -and -not $own) { $ex.canAccess += @{ mailbox = "$($mb.DisplayName)"; address = "$($mb.PrimarySmtpAddress)"; kind = "$($mb.RecipientTypeDetails)"; right = 'Send on Behalf'; via = (& $via $hit) } }
      }
    }
    $ex.mailboxesChecked = $mailboxes.Count
  } catch { $ex.notes += "Mailbox permissions not read: $(Short $_)" }
} catch {
  $msg = Short $_
  $ex = @{ status = if ($msg -match 'unauthori|401|403|AADSTS|token') { 'denied' } else { 'error' }; message = "Could not connect to Exchange Online: $msg" }
} finally { try { Disconnect-ExchangeOnline -Confirm:$false -ErrorAction SilentlyContinue | Out-Null } catch { } }
$result.exchange = $ex

# ---------- Microsoft Purview (Security & Compliance) ----------
$script:step = 'Purview'
if (-not $in.complianceToken) { $result.purview = @{ status = 'notConnected'; message = 'No Purview token: run Grant-E360ExchangeScopes.ps1, then sign out of Entity 360 and back in.' } }
else {
  $pv = @{ status = 'live'; roleGroups = @(); notes = @() }
  try {
    Connect-IPPSSession -AccessToken $in.complianceToken -UserPrincipalName $in.viewerUpn -ShowBanner:$false -CommandName Get-RoleGroup, Get-RoleGroupMember | Out-Null
    foreach ($rg in @(Get-RoleGroup)) {
      foreach ($m in @(Get-RoleGroupMember -Identity $rg.Identity)) {
        $hit = Match-Principal $m
        if ($hit) { $pv.roleGroups += @{ name = "$($rg.DisplayName)"; via = (& $via $hit); roles = @($rg.Roles | ForEach-Object { "$_" -replace '^.*\\', '' }); description = "$($rg.Description)" }; break }
      }
    }
  } catch {
    $msg = Short $_
    $pv = @{ status = if ($msg -match 'unauthori|401|403|AADSTS|token') { 'denied' } else { 'error' }; message = "Could not read Purview role groups: $msg" }
  } finally { try { Disconnect-ExchangeOnline -Confirm:$false -ErrorAction SilentlyContinue | Out-Null } catch { } }
  $result.purview = $pv
}
$in = $null
Out-Result $result
