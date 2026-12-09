<#
.SYNOPSIS
  Lets Entity 360 read Exchange Online and Purview role groups and mailbox permissions with the signed-in person's own
  sign-in: adds one delegated permission on each of two Microsoft resources and grants tenant-wide admin consent for
  those two only. Also checks the ExchangeOnlineManagement module on this PC.

.DESCRIPTION
  INVESTIGATE > Access > Exchange & Purview runs server\exo\Get-E360ExchangeAccess.ps1 on this PC when the tab is opened.
  It connects with the viewer's own delegated tokens:
    Office 365 Exchange Online           (00000002-0000-0ff1-ce00-000000000000)  Exchange.Manage  -> Connect-ExchangeOnline -AccessToken
    Microsoft Exchange Online Protection (00000007-0000-0ff1-ce00-000000000000)  Exchange.Manage  -> Connect-IPPSSession -AccessToken
  Delegated means the token can do only what the signed-in person's own Exchange / Purview roles allow, and the script
  runs Get-* cmdlets only. Nothing else changes:
    1. Declares the two permissions on app 00000000-0000-4000-8000-0000000000a3 (requiredResourceAccess). Permission ids
       are read from each resource's service principal at run time, not typed in here. If a resource does not publish a
       delegated permission named Exchange.Manage, the script stops and lists what it does publish.
    2. Adds Exchange.Manage to the AllPrincipals delegated grant for each resource (creating the grant if there is none).
       Existing scopes are kept; old scope strings are backed up first.
  It does NOT run "az ad app permission admin-consent", which would consent every declared scope at once.

  Default is a dry run that shows what would change. Add -Apply to make the change.
  Undo: -Remove -Apply (takes Exchange.Manage out of both grants and the registration again).
  -ExchangeOnly limits every step to Office 365 Exchange Online (what TENANT > Exchange role group members needs);
  Microsoft Exchange Online Protection (Purview) is left exactly as it is.

.EXAMPLE
  .\Grant-E360ExchangeScopes.ps1            # dry run
  .\Grant-E360ExchangeScopes.ps1 -Apply     # make the change
  .\Grant-E360ExchangeScopes.ps1 -Remove -Apply
  .\Grant-E360ExchangeScopes.ps1 -ExchangeOnly -Apply   # Exchange Online only, not Purview
#>
[CmdletBinding()]
param([switch]$Apply, [switch]$Remove, [switch]$ExchangeOnly)
$ErrorActionPreference = 'Stop'

$AppId     = '00000000-0000-4000-8000-0000000000a3'   # Entity 360
$Tenant    = '00000000-0000-4000-8000-0000000000a1'
$ScopeName = 'Exchange.Manage'
$Resources = @(
  @{ Name = 'Office 365 Exchange Online'; AppId = '00000002-0000-0ff1-ce00-000000000000'; Uri = 'https://outlook.office365.com' },
  @{ Name = 'Microsoft Exchange Online Protection'; AppId = '00000007-0000-0ff1-ce00-000000000000'; Uri = 'https://ps.compliance.protection.outlook.com' }
)
if ($ExchangeOnly) { $Resources = @($Resources[0]) }
$BackupDir = 'C:\path\to\scripts'

# Module check (Windows PowerShell 5.1 is what Entity 360 runs the script with).
$mod = Get-Module -ListAvailable ExchangeOnlineManagement | Sort-Object Version -Descending | Select-Object -First 1
if (-not $mod -or $mod.Version -lt [version]'3.8.0') {
  Write-Host "ExchangeOnlineManagement 3.8.0 or later is needed for Windows PowerShell (found: $(if ($mod) { $mod.Version } else { 'none' }))." -ForegroundColor Yellow
  Write-Host "Install it with: powershell.exe -NoProfile -Command `"Install-Module ExchangeOnlineManagement -MinimumVersion 3.8.0 -Scope CurrentUser -Force`""
} else { Write-Host "ExchangeOnlineManagement $($mod.Version) found." -ForegroundColor Green }

$account = az account show --query "{tenant:tenantId,user:user.name}" -o json | ConvertFrom-Json
if ($account.tenant -ne $Tenant) { throw "az is signed in to tenant $($account.tenant), not $Tenant. Run: az login --tenant $Tenant" }
Write-Host "Signed in as $($account.user) in $Tenant"

$spId = az ad sp show --id $AppId --query id -o tsv
$plans = foreach ($r in $Resources) {
  $sp = az ad sp show --id $r.AppId --query "{id:id,names:servicePrincipalNames,scopes:oauth2PermissionScopes[].{value:value,id:id}}" -o json 2>$null | ConvertFrom-Json
  if (-not $sp) { throw "$($r.Name) ($($r.AppId)) has no service principal in this tenant. Stop." }
  $scope = $sp.scopes | Where-Object { $_.value -eq $ScopeName } | Select-Object -First 1
  if (-not $scope) { throw "$($r.Name) publishes no delegated permission named $ScopeName. It publishes: $(($sp.scopes.value) -join ', '). Stop." }
  if ($sp.names -notcontains $r.Uri -and -not ($sp.names | Where-Object { $_ -like "$($r.Uri)*" })) { Write-Host "Note: $($r.Name) does not list $($r.Uri) as a service principal name ($($sp.names -join ', '))." -ForegroundColor Yellow }
  $filter = [uri]::EscapeDataString("clientId eq '$spId' and resourceId eq '$($sp.id)' and consentType eq 'AllPrincipals'")
  $grant = (az rest --method GET --uri "https://graph.microsoft.com/v1.0/oauth2PermissionGrants?`$filter=$filter" | ConvertFrom-Json).value | Select-Object -First 1
  $declared = @(az ad app show --id $AppId --query "requiredResourceAccess[?resourceAppId=='$($r.AppId)'].resourceAccess[].id" -o json | ConvertFrom-Json)
  $current = if ($grant) { @($grant.scope -split ' ' | Where-Object { $_ }) } else { @() }
  [pscustomobject]@{ Resource = $r.Name; ResourceAppId = $r.AppId; ResourceSpId = $sp.id; ScopeId = $scope.id; Grant = $grant; Current = $current
    Declared = $declared -contains $scope.id; Consented = $current -contains $ScopeName }
}
$plans | Select-Object Resource, Declared, Consented | Format-Table -AutoSize | Out-String | Write-Host

$todo = @($plans | Where-Object { if ($Remove) { $_.Declared -or $_.Consented } else { -not $_.Declared -or -not $_.Consented } })
if (-not $todo.Count) { Write-Host 'Nothing to change.' -ForegroundColor Green; return }
foreach ($p in $todo) { Write-Host "$(if ($Remove) { 'Would REMOVE' } else { 'Would ADD' }) $ScopeName on $($p.Resource)" -ForegroundColor Yellow }
if (-not $Apply) { Write-Host 'Dry run only. Re-run with -Apply to make the change.'; return }

$stamp = Get-Date -Format 'yyyyMMdd-HHmmss'
if (-not (Test-Path $BackupDir)) { New-Item -ItemType Directory -Path $BackupDir | Out-Null }
foreach ($p in $todo) {
  if ($p.Grant) { Set-Content -Path (Join-Path $BackupDir "e360-exo-grant-backup-$($p.ResourceAppId)-$stamp.txt") -Value $p.Grant.scope -Encoding utf8 }
  if ($Remove) { if ($p.Declared) { az ad app permission delete --id $AppId --api $p.ResourceAppId --api-permissions $p.ScopeId | Out-Null } }
  elseif (-not $p.Declared) { az ad app permission add --id $AppId --api $p.ResourceAppId --api-permissions "$($p.ScopeId)=Scope" 2>$null | Out-Null }
  $new = if ($Remove) { @($p.Current | Where-Object { $_ -ne $ScopeName }) } else { @($p.Current) + @($ScopeName | Where-Object { $p.Current -notcontains $_ }) }
  $body = Join-Path $env:TEMP "e360-exo-grant-$stamp.json"
  if ($p.Grant) {
    if (($new -join ' ') -ne ($p.Current -join ' ')) {
      @{ scope = ($new -join ' ') } | ConvertTo-Json | Set-Content -Path $body -Encoding utf8
      az rest --method PATCH --uri "https://graph.microsoft.com/v1.0/oauth2PermissionGrants/$($p.Grant.id)" --headers 'Content-Type=application/json' --body "@$body" | Out-Null
    }
  } elseif (-not $Remove) {
    @{ clientId = $spId; consentType = 'AllPrincipals'; resourceId = $p.ResourceSpId; scope = $ScopeName } | ConvertTo-Json | Set-Content -Path $body -Encoding utf8
    az rest --method POST --uri 'https://graph.microsoft.com/v1.0/oauth2PermissionGrants' --headers 'Content-Type=application/json' --body "@$body" | Out-Null
  }
  if (Test-Path $body) { Remove-Item $body }
}
Write-Host "Done. Sign out of Entity 360 and sign in again, then open a person and the Access > Exchange & Purview tab." -ForegroundColor Green
