<#
.SYNOPSIS
  Read-only: every Exchange Online role group (built-in and custom) with its roles and its members. Run by Entity 360
  when TENANT > Exchange role groups or Exchange role group members opens.

.DESCRIPTION
  Input arrives as one JSON object on stdin, never on the command line (it carries the viewer's access token):
    exchangeToken    delegated token for https://outlook.office365.com (the signed-in viewer's own)
    viewerUpn        the signed-in viewer's UPN (Connect-ExchangeOnline -UserPrincipalName)
    members          true to read each group's members as well (Get-RoleGroupMember)
  Only Get-RoleGroup and Get-RoleGroupMember run. Output: one JSON object on stdout.
  Needs ExchangeOnlineManagement 3.8.0 or later.

  The same read by hand:
    Connect-ExchangeOnline -UserPrincipalName you@contoso.com
    Get-RoleGroup -ResultSize Unlimited | ForEach-Object { $g = $_; Get-RoleGroupMember -Identity $g.Identity -ResultSize Unlimited |
      Select-Object @{n='RoleGroup';e={$g.Name}}, DisplayName, RecipientType, PrimarySmtpAddress }
#>
[CmdletBinding()]
param()
$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'
$WarningPreference = 'SilentlyContinue'

function Out-Result($obj) { [Console]::Out.Write(($obj | ConvertTo-Json -Depth 8 -Compress)); exit 0 }
function Short($e) { $m = "$($e.Exception.Message)" -replace '\s+', ' '; if ($m.Length -gt 400) { $m.Substring(0, 400) } else { $m } }
$script:step = 'start'
trap { Out-Result @{ status = 'error'; message = "The Exchange role group script stopped at step '$($script:step)': $(Short $_)" } }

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

$result = @{ status = 'live'; groups = @(); notes = @() }
$script:step = 'connect to Exchange Online'
try {
  Connect-ExchangeOnline -AccessToken $in.exchangeToken -UserPrincipalName $in.viewerUpn -ShowBanner:$false -SkipLoadingFormatData `
    -CommandName Get-RoleGroup, Get-RoleGroupMember | Out-Null
  $script:step = 'Get-RoleGroup'
  foreach ($rg in @(Get-RoleGroup -ResultSize Unlimited)) {
    $g = @{
      name = "$($rg.Name)"; displayName = "$($rg.DisplayName)"; description = "$($rg.Description)"
      roles = @($rg.Roles | ForEach-Object { "$_" -replace '^.*\\', '' })
      capabilities = @($rg.Capabilities | ForEach-Object { "$_" })
      managedBy = @($rg.ManagedBy | ForEach-Object { "$_" -replace '^.*/', '' })
      created = if ($rg.WhenCreatedUTC) { $rg.WhenCreatedUTC.ToString('o') } else { '' }
      members = @(); membersRead = $false; membersError = ''
    }
    if ($in.members) {
      try {
        $g.members = @(Get-RoleGroupMember -Identity $rg.Identity -ResultSize Unlimited | ForEach-Object {
          @{ name = "$(if ($_.DisplayName) { $_.DisplayName } else { $_.Name })"; alias = "$($_.Name)"; type = "$($_.RecipientTypeDetails)"
             fallbackType = "$($_.RecipientType)"; address = "$(if ($_.PrimarySmtpAddress) { $_.PrimarySmtpAddress } else { $_.WindowsLiveID })"; id = "$($_.ExternalDirectoryObjectId)" }
        })
        $g.membersRead = $true
      } catch { $g.membersError = Short $_ }
    }
    $result.groups += $g
  }
} catch {
  $msg = Short $_
  $result = @{ status = if ($msg -match 'unauthori|401|403|AADSTS|token') { 'denied' } else { 'error' }; message = "Could not read Exchange Online role groups: $msg" }
} finally { try { Disconnect-ExchangeOnline -Confirm:$false -ErrorAction SilentlyContinue | Out-Null } catch { } }
$in = $null
Out-Result $result
