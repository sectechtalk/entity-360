// HOW-TO > Identity setup: step-by-step processes for PIM-enabled (role-assignable) groups, PIM for Groups,
// Microsoft 365 groups, dynamic groups and Conditional Access, a matrix of which object does what, and worked scenarios
// with the portal steps and the Microsoft Graph PowerShell that does the same thing.
// Static content only (no API, no role needed), built as DOM nodes (no innerHTML).
//
// Every portal step here was walked in the real Entra admin center (entra.microsoft.com, Contoso tenant) on
// 2 Dec 2026 UTC with e360-howto-test-* objects, and every PowerShell block was run against the same tenant by
// docs/howto/Invoke-E360HowToScenarios.ps1; the test objects were deleted afterwards. Labels below are
// the ones the portal showed that day. Microsoft renames blades often: if a label moved, the step order still holds.

import { PIM_ACTIVATION_LINKS } from './device-links.js';

export const HOWTO_VIEWS = {
  'howto-identity': ['Identity setup', 'Step-by-step: PIM-enabled groups, Microsoft 365 groups, dynamic groups and Conditional Access, with a comparison matrix and PowerShell for every scenario.'],
};

export const VERIFIED_ON = '2 Dec 2026';

// Portal links opened in a signed-in browser before they were added here (see the PR for the check).
export const PORTAL = {
  newGroup: 'https://entra.microsoft.com/#view/Microsoft_AAD_IAM/AddGroupBlade',
  allGroups: 'https://entra.microsoft.com/#view/Microsoft_AAD_IAM/GroupsManagementMenuBlade/~/AllGroups',
  caPolicies: 'https://entra.microsoft.com/#view/Microsoft_AAD_ConditionalAccess/ConditionalAccessBlade/~/Policies',
  // PIM activation links live in one place (device-links.js); the Groups one is My roles > Groups.
  myPimGroups: PIM_ACTIVATION_LINKS.find(([, u]) => u.endsWith('/aadgroup'))[1],
};

// [object, what it is for, can hold Entra roles, membership, mail / Teams / SharePoint, PIM for Groups, license, made in]
export const MATRIX_HEAD = ['Object', 'Use it for', 'Can be given Entra roles', 'Membership', 'Mail, Teams, SharePoint', 'PIM for Groups', 'License needed', 'Where you create it'];
export const MATRIX = [
  ['Security group (assigned)', 'Access to apps, files, Conditional Access scoping, Intune targeting, Azure RBAC.', 'No', 'Assigned', 'No', 'Yes', 'Entra ID Free', 'Entra admin center > Groups > New group, type Security'],
  ['Security group (dynamic)', 'Groups that keep themselves up to date from user or device attributes (department, OS, location).', 'No', 'Dynamic User or Dynamic Device', 'No', 'No (members come from the rule)', 'Entra ID P1 for each member', 'Same form, Membership type Dynamic User or Dynamic Device'],
  ['Role-assignable security group', 'Holding Entra admin roles, so access is granted by group membership instead of one assignment per person.', 'Yes', 'Assigned only. No nested groups.', 'No', 'Yes, the usual pairing', 'Entra ID P1 (P2 to add PIM)', 'Same form, turn on "Microsoft Entra roles can be assigned to the group" when you create it'],
  ['Microsoft 365 group (assigned)', 'A team: shared mailbox and calendar, SharePoint site, Planner, and a Teams team if you add one.', 'Only if made role-assignable at creation', 'Assigned', 'Yes', 'Yes', 'Entra ID Free (members need Microsoft 365 licenses for the workloads)', 'Same form, type Microsoft 365 (needs a group email address)'],
  ['Microsoft 365 group (dynamic)', 'A team whose members follow an attribute, for example everyone in one department.', 'No', 'Dynamic User only (no Dynamic Device)', 'Yes', 'No', 'Entra ID P1 for each member', 'Same form, type Microsoft 365, Membership type Dynamic User'],
  ['Distribution list, mail-enabled security group', 'Email distribution, or email plus permissions in Exchange.', 'No', 'Assigned', 'Mail only', 'No', 'Exchange Online', 'Exchange admin center. The Entra form only offers Security and Microsoft 365.'],
  ['PIM for Groups (a setting on a group, not a group type)', 'Time-bound membership or ownership: people are eligible and activate for a few hours, with MFA, justification or approval.', 'Through the group, if it is role-assignable', 'Eligible or active assignments with an end date', 'Same as the group', 'This is it', 'Entra ID P2 or Entra ID Governance', 'The group > Privileged Identity Management. No enable step: Add assignments is there for any cloud security or Microsoft 365 group.'],
];

// [setting, what it means, can you change it later]
export const SETTINGS = [
  ['Group type: Security or Microsoft 365', 'Security is for access. Microsoft 365 adds a mailbox, SharePoint site and the option of a Teams team.', 'No. Make a new group.'],
  ['Microsoft Entra roles can be assigned to the group', 'Makes the group role-assignable (isAssignableToRole). Turning it on locks Membership type to Assigned and adds a Roles picker to the form.', 'No. It can only be set when the group is created.'],
  ['Membership type: Assigned, Dynamic User, Dynamic Device', 'Assigned: people are added by hand or by PIM. Dynamic: a rule decides membership. Microsoft 365 groups offer Assigned and Dynamic User only.', 'Yes, between Assigned and Dynamic (existing members are replaced by the rule).'],
  ['Group priority (dynamic groups): High or Standard', 'How fast Entra processes the rule. Standard is only for rules that use MemberOf or Transitive Reports To. Any other rule with Standard fails with "Couldn\'t create group".', 'Yes.'],
  ['Owners', 'Owners manage membership without an admin role. Give every Microsoft 365 group at least one. On a role-assignable group, owners can change who holds the role, so keep owners to admins.', 'Yes.'],
  ['Visibility (Microsoft 365 only): Private or Public', 'Public lets anyone in the company join the team. Private needs an owner to add people.', 'Yes.'],
  ['PIM: eligible or active assignment', 'Eligible: the person must activate to become a member. Active: a member now, until the assignment ends. The portal defaults eligible assignments to 1 year and active to 6 months.', 'Yes, per assignment.'],
  ['PIM activation rules (role settings > Member > Edit)', 'Activation maximum duration (default 8 hours), what activation needs (None, Azure MFA, or a Conditional Access authentication context), justification (on by default), ticket information, approval and approvers.', 'Yes, any time.'],
  ['Conditional Access: Report-only, On, Off', 'Report-only (the default for a new policy) logs what would happen without blocking anyone. Switch to On after the sign-in logs look right.', 'Yes.'],
];

// Gotchas found by doing it, not by reading about it.
export const LAB_NOTES = [
  'A dynamic group with Group priority set to Standard and a normal rule (department, accountEnabled) is refused: "Standard priority supports only MemberOf and Transitive Reports To rules". Use High for everything else.',
  'PIM for Groups no longer has an "Enable" step. A new cloud group\'s Privileged Identity Management blade opens straight to Eligible, Active and Expired assignments.',
  'Turning on "Microsoft Entra roles can be assigned to the group" greys out Membership type at Assigned and adds a Roles picker. There is no confirmation prompt, and it cannot be turned off afterwards.',
  'The New group form only offers Security and Microsoft 365. Distribution lists and mail-enabled security groups are made in the Exchange admin center.',
  'In Conditional Access, "Require authentication strength" cannot be combined with "Require multifactor authentication". Pick one.',
  'New Conditional Access policies start in Report-only. Assignments are now labelled "Users or agents", "Target resources" (with "All resources (formerly \'All cloud apps\')") and "Network".',
  'In Windows PowerShell 5.1, Connect-MgGraph failed with "An error occurred when writing to a listener" on a machine with other Graph versions loaded. PowerShell 7 (pwsh) does not have this problem.',
  'Right after a group is created, PIM can answer 404 (ResourceNotFound) to an eligibility request for about a minute. Wait and send it again.',
  'A PIM self-deactivation inside 5 minutes of activating is refused, so a script that activates and deactivates has to wait.',
];

const H = 'Entity 360 how-to test object. Safe to delete.';

// Each scenario: title, the situation, portal steps, PowerShell, how to check it worked, how to undo it.
export const SCENARIOS = [
  {
    id: 'pim-group',
    title: 'Scenario 1: A PIM-enabled admin group (role-assignable group + PIM for Groups)',
    why: 'Helpdesk staff need Helpdesk Administrator a few hours at a time. Put the role on one role-assignable group and make the staff eligible members, so they activate the group with MFA and a reason, and nobody holds the role all day. The lab used Message Center Reader so the test was harmless.',
    needs: 'Entra ID P2 or Entra ID Governance. You: Privileged Role Administrator or Global Administrator.',
    portal: [
      ['Create the group', 'Groups > New group. Group type: Security. Group name and description. Turn on "Microsoft Entra roles can be assigned to the group". Membership type locks to Assigned. Select Create.'],
      ['Give the group the role', 'Open the group > Assigned roles > Add assignments. Select role: the admin role. Next. Assignment type: Active, Permanently assigned. Enter a justification. Assign. (The group holds the role; the people get time-bound access to the group.)'],
      ['Make people eligible', 'The group > Privileged Identity Management > Add assignments. Select role: Member. Select member(s): the people. Next. Assignment type: Eligible (the portal shows "Maximum allowed eligible duration is 1 year(s)"). Assign.'],
      ['Set activation rules', 'The group > Privileged Identity Management > Settings > Member > Edit. Activation maximum duration: 4. On activation, require: Azure MFA. Keep Require justification on activation. Optional: Require approval to activate, then pick approvers. Update. Back on Settings, select Refresh: Member shows Modified Yes.'],
      ['Activate (the eligible person)', 'My roles > Groups (or MY ACCOUNT > My PIM in Entity 360). Eligible assignments > Activate on the group. Enter a reason, sign in with MFA when asked. They are a member, and hold the role, until the time runs out.'],
    ],
    ps: `Connect-MgGraph -Scopes 'Group.ReadWrite.All','RoleManagement.ReadWrite.Directory','PrivilegedEligibilitySchedule.ReadWrite.AzureADGroup','RoleManagementPolicy.ReadWrite.AzureADGroup','User.Read.All'

# 1. Role-assignable security group (isAssignableToRole can only be set now)
$group = New-MgGroup -DisplayName 'e360-howto-test-pim-ps' -Description '${H}' \`
  -MailEnabled:$false -MailNickname 'e360-howto-test-pim-ps' -SecurityEnabled -IsAssignableToRole

# 2. The group holds the role, active and permanent
$role = Get-MgRoleManagementDirectoryRoleDefinition -Filter "displayName eq 'Message Center Reader'"
New-MgRoleManagementDirectoryRoleAssignment -PrincipalId $group.Id -RoleDefinitionId $role.Id -DirectoryScopeId '/'

# 3. Make a person an eligible member for 1 year
$user = Get-MgUser -UserId 'e360-test1@contoso.com'
New-MgIdentityGovernancePrivilegedAccessGroupEligibilityScheduleRequest -BodyParameter @{
  accessId = 'member'; principalId = $user.Id; groupId = $group.Id; action = 'adminAssign'
  justification = 'Helpdesk on-call'
  scheduleInfo = @{ startDateTime = (Get-Date).ToUniversalTime().ToString('o'); expiration = @{ type = 'afterDuration'; duration = 'P365D' } }
}

# 4. Activation rules for Member: 4 hours max, MFA and justification
$policyId = (Get-MgPolicyRoleManagementPolicyAssignment -Filter "scopeId eq '$($group.Id)' and scopeType eq 'Group' and roleDefinitionId eq 'member'").PolicyId
$target = @{ caller = 'EndUser'; operations = @('All'); level = 'Assignment'; inheritableSettings = @(); enforcedSettings = @() }
Update-MgPolicyRoleManagementPolicyRule -UnifiedRoleManagementPolicyId $policyId -UnifiedRoleManagementPolicyRuleId 'Expiration_EndUser_Assignment' -BodyParameter @{
  '@odata.type' = '#microsoft.graph.unifiedRoleManagementPolicyExpirationRule'; id = 'Expiration_EndUser_Assignment'
  isExpirationRequired = $true; maximumDuration = 'PT4H'; target = $target }
Update-MgPolicyRoleManagementPolicyRule -UnifiedRoleManagementPolicyId $policyId -UnifiedRoleManagementPolicyRuleId 'Enablement_EndUser_Assignment' -BodyParameter @{
  '@odata.type' = '#microsoft.graph.unifiedRoleManagementPolicyEnablementRule'; id = 'Enablement_EndUser_Assignment'
  enabledRules = @('MultiFactorAuthentication','Justification'); target = $target }`,
    check: `Get-MgGroup -GroupId $group.Id -Property displayName,isAssignableToRole | Format-List
Get-MgIdentityGovernancePrivilegedAccessGroupEligibilitySchedule -Filter "groupId eq '$($group.Id)'" | Format-Table PrincipalId,AccessId,Status
Get-MgPolicyRoleManagementPolicyRule -UnifiedRoleManagementPolicyId $policyId -UnifiedRoleManagementPolicyRuleId 'Expiration_EndUser_Assignment' | Select-Object -ExpandProperty AdditionalProperties`,
    undo: `Get-MgRoleManagementDirectoryRoleAssignment -Filter "principalId eq '$($group.Id)'" | ForEach-Object { Remove-MgRoleManagementDirectoryRoleAssignment -UnifiedRoleAssignmentId $_.Id }
Remove-MgGroup -GroupId $group.Id`,
  },
  {
    id: 'activate',
    title: 'Scenario 2: Activate and end your own PIM group membership',
    why: 'You are eligible for an admin group and need it now. Activation makes you a member for the hours you ask for (up to the group\'s maximum); deactivate when you are done. Entity 360 does the same from MY ACCOUNT > My PIM.',
    needs: 'An eligible assignment on the group for yourself.',
    portal: [
      ['Open your eligible groups', 'Entra admin center > My roles > Groups (Privileged Identity Management | My roles). Eligible assignments lists every group you can activate, with its end date.'],
      ['Activate', 'Select Activate on the group. Set the duration, enter a reason, and complete MFA if the group asks for it. The row moves to Active assignments.'],
      ['End early', 'Active assignments > Deactivate. PIM refuses a deactivation within 5 minutes of activating.'],
    ],
    ps: `Connect-MgGraph -Scopes 'PrivilegedAssignmentSchedule.ReadWrite.AzureADGroup','Group.Read.All'
$me = Get-MgUser -UserId (Get-MgContext).Account
$group = Get-MgGroup -Filter "displayName eq 'e360-howto-test-pim-ps'"

# Activate for 1 hour
New-MgIdentityGovernancePrivilegedAccessGroupAssignmentScheduleRequest -BodyParameter @{
  accessId = 'member'; principalId = $me.Id; groupId = $group.Id; action = 'selfActivate'
  justification = 'Fixing ticket 1234'
  scheduleInfo = @{ startDateTime = (Get-Date).ToUniversalTime().ToString('o'); expiration = @{ type = 'afterDuration'; duration = 'PT1H' } }
}

# End it (at least 5 minutes after activating)
New-MgIdentityGovernancePrivilegedAccessGroupAssignmentScheduleRequest -BodyParameter @{
  accessId = 'member'; principalId = $me.Id; groupId = $group.Id; action = 'selfDeactivate' }`,
    check: `Get-MgGroupMember -GroupId $group.Id -All | Where-Object Id -eq $me.Id`,
    undo: 'Nothing to undo: an activation ends on its own when the time runs out.',
    psNote: 'If the group requires MFA on activation, the activation request must come from a sign-in that satisfied MFA for PIM; otherwise Graph returns an ACRS validation error. Activate in the portal, or in Entity 360 My PIM, in that case.',
  },
  {
    id: 'm365',
    title: 'Scenario 3: A Microsoft 365 group for a team',
    why: 'The Finance team needs a shared mailbox, calendar and SharePoint site. A Microsoft 365 group gives all three; add a Teams team to it later if they want chat.',
    needs: 'Entra ID Free. You: Groups Administrator, User Administrator or Global Administrator (or any user, if your tenant lets users create Microsoft 365 groups).',
    portal: [
      ['Start the group', 'Groups > New group. Group type: Microsoft 365. A "Group email address" field appears with your onmicrosoft.com domain after it.'],
      ['Name it', 'Group name, Group email address (the part before the @) and a description. Leave "Microsoft Entra roles can be assigned to the group" off.'],
      ['Membership', 'Membership type: Assigned (Microsoft 365 groups also offer Dynamic User, but not Dynamic Device).'],
      ['Owner and members', 'Owners > No owners selected > pick at least one owner > Select. Members > add the team. Create. The mailbox and site take a few minutes to appear.'],
    ],
    ps: `Connect-MgGraph -Scopes 'Group.ReadWrite.All','User.Read.All'
$owner = Get-MgUser -UserId (Get-MgContext).Account
$group = New-MgGroup -DisplayName 'e360-howto-test-m365-ps' -Description '${H}' \`
  -MailEnabled -MailNickname 'e360-howto-test-m365-ps' -SecurityEnabled:$false -GroupTypes 'Unified' -Visibility 'Private' \`
  -AdditionalProperties @{ 'owners@odata.bind' = @("https://graph.microsoft.com/v1.0/users/$($owner.Id)") }

# Add a member
New-MgGroupMember -GroupId $group.Id -DirectoryObjectId (Get-MgUser -UserId 'e360-test1@contoso.com').Id`,
    check: `Get-MgGroup -GroupId $group.Id -Property displayName,mail,groupTypes,visibility | Format-List
Get-MgGroupOwner -GroupId $group.Id | ForEach-Object { $_.AdditionalProperties.userPrincipalName }`,
    undo: 'Remove-MgGroup -GroupId $group.Id   # Microsoft 365 groups can be restored from Deleted groups for 30 days',
  },
  {
    id: 'dynamic',
    title: 'Scenario 4: A dynamic group that follows an attribute',
    why: 'Everyone whose department is Finance, and whose account is enabled, should be in one security group for app access and Intune targeting, without anyone keeping the list up to date.',
    needs: 'Entra ID P1 for each member of the group. You: Groups Administrator or Global Administrator.',
    portal: [
      ['Start the group', 'Groups > New group. Group type: Security. Name and description. Leave the roles toggle off (role-assignable groups cannot be dynamic).'],
      ['Pick dynamic', 'Membership type: Dynamic User (Dynamic Device for devices). A "Group priority" field appears: leave it on High. Standard only works for MemberOf and Transitive Reports To rules.'],
      ['Write the rule', 'Dynamic user members > Add dynamic query. Either fill Property / Operator / Value rows, or select Edit next to Rule syntax and paste the rule, then OK. The builder fills in from the syntax. Select Save rule.'],
      ['Create and wait', 'Create. Entra evaluates the rule in the background; membership can take minutes in a small tenant and longer in a big one. The group\'s Dynamic membership rules page has Validate Rules to test a user against the rule first.'],
    ],
    ps: `Connect-MgGraph -Scopes 'Group.ReadWrite.All'
New-MgGroup -DisplayName 'e360-howto-test-dyn-ps' -Description '${H}' \`
  -MailEnabled:$false -MailNickname 'e360-howto-test-dyn-ps' -SecurityEnabled -GroupTypes 'DynamicMembership' \`
  -MembershipRule '(user.department -eq "E360HowToTest") -and (user.accountEnabled -eq true)' \`
  -MembershipRuleProcessingState 'On'`,
    check: `Get-MgGroup -Filter "displayName eq 'e360-howto-test-dyn-ps'" -Property id,groupTypes,membershipRule,membershipRuleProcessingState | Format-List`,
    undo: `Get-MgGroup -Filter "displayName eq 'e360-howto-test-dyn-ps'" | ForEach-Object { Remove-MgGroup -GroupId $_.Id }`,
  },
  {
    id: 'ca',
    title: 'Scenario 5: Conditional Access that requires MFA for an admin group',
    why: 'Members of the admin group must always use MFA, everywhere. Start in Report-only, check the sign-in logs, then turn it On. Always exclude your break-glass accounts (MORE TOOLS > Emergency access checks them).',
    needs: 'Entra ID P1. You: Conditional Access Administrator or Security Administrator.',
    portal: [
      ['New policy', 'Conditional Access > Policies > New policy. Name: what it does and who it is for.'],
      ['Who', 'Users or agents > Include > Select users and groups > tick Users and groups > search the group > Select. Under Exclude, add your break-glass accounts.'],
      ['What', 'Target resources > Include > All resources (formerly \'All cloud apps\').'],
      ['Control', 'Grant > Grant access > tick Require multifactor authentication (or Require authentication strength, not both) > Select. With several controls ticked, choose Require all the selected controls or Require one.'],
      ['Turn it on safely', 'Enable policy is already Report-only. Create. After a few days, check AUTHENTICATION > Conditional Access in Entity 360 or the sign-in logs\' Report-only tab, then edit the policy and set Enable policy to On.'],
    ],
    ps: `Connect-MgGraph -Scopes 'Policy.ReadWrite.ConditionalAccess','Policy.Read.All','Group.Read.All'
$group = Get-MgGroup -Filter "displayName eq 'e360-howto-test-pim-ps'"
$policy = New-MgIdentityConditionalAccessPolicy -BodyParameter @{
  displayName = 'e360-howto-test-ca-require-mfa-ps'
  state = 'enabledForReportingButNotEnforced'   # Report-only. 'enabled' = On, 'disabled' = Off
  conditions = @{
    clientAppTypes = @('all')
    users = @{ includeGroups = @($group.Id) }   # add excludeUsers = @('<break-glass object id>') in production
    applications = @{ includeApplications = @('All') }
  }
  grantControls = @{ operator = 'OR'; builtInControls = @('mfa') }
}

# Later, after checking report-only results:
# Update-MgIdentityConditionalAccessPolicy -ConditionalAccessPolicyId $policy.Id -State 'enabled'`,
    check: `Get-MgIdentityConditionalAccessPolicy -ConditionalAccessPolicyId $policy.Id | Select-Object DisplayName,State,@{n='Groups';e={$_.Conditions.Users.IncludeGroups}},@{n='Grant';e={$_.GrantControls.BuiltInControls}}`,
    undo: 'Remove-MgIdentityConditionalAccessPolicy -ConditionalAccessPolicyId $policy.Id   # restorable from Deleted Policies',
  },
];

const table = (el, head, rows, cls = '') => el('div', { className: `table-wrap howto-table ${cls}`.trim() }, el('table', {},
  el('thead', {}, el('tr', {}, ...head.map(h => el('th', { scope: 'col', textContent: h })))),
  el('tbody', {}, ...rows.map(r => el('tr', {}, el('th', { scope: 'row', textContent: r[0] }), ...r.slice(1).map(c => el('td', { textContent: c })))))));

const ext = (el, href, label) => el('a', { href, target: '_blank', rel: 'noopener noreferrer', textContent: `${label} ↗` });

// A PowerShell block with a Copy button. The app-wide button feedback says "Copied ✓" once the text is on the clipboard.
export function codeBlock(el, code, label = 'PowerShell') {
  const btn = el('button', { type: 'button', className: 'btn howto-copy', textContent: `Copy ${label}` });
  btn.addEventListener('click', () => { try { globalThis.navigator?.clipboard?.writeText(code); } catch { /* clipboard blocked: the text is still selectable */ } });
  return el('div', { className: 'howto-code' }, el('div', { className: 'howto-code-bar' }, el('span', { textContent: label }), btn), el('pre', {}, el('code', { textContent: code })));
}

function scenarioPanel(el, s) {
  // Each part (portal steps, PowerShell, check, undo) is its own collapsible section under the scenario (sections.js
  // folds every .e360-section), so no heading on the page sits outside a section.
  const part = (title, ...kids) => el('div', { className: 'e360-section howto-part' }, el('h3', { textContent: title }), ...kids.filter(Boolean));
  return el('section', { className: 'panel howto-scenario', id: `howto-${s.id}` },
    el('h2', { textContent: s.title }),
    el('p', { textContent: s.why }),
    el('p', { className: 'muted', textContent: `Needs: ${s.needs}` }),
    part('In the portal', el('ol', { className: 'howto-steps' }, ...s.portal.map(([t, d]) => el('li', {}, el('strong', { textContent: t }), el('span', { textContent: ` ${d}` }))))),
    part('The same in PowerShell (Microsoft Graph PowerShell)', codeBlock(el, s.ps), s.psNote ? el('p', { className: 'muted', textContent: s.psNote }) : null),
    part('Check it worked', codeBlock(el, s.check, 'check')),
    part('Undo', s.undo.startsWith('Nothing') ? el('p', { textContent: s.undo }) : codeBlock(el, s.undo, 'undo')),
    el('p', { className: 'howto-verified', textContent: `Walked in the portal and run in PowerShell against the tenant on ${VERIFIED_ON}, with e360-howto-test-* objects that were deleted afterwards.` }));
}

export function howtoIdentityPage(el) {
  return [
    el('div', { className: 'panel howto-lead' },
      el('h2', { textContent: 'How to use this page' }),
      el('p', { textContent: 'Each section is a process you can follow start to finish. Open the matrix first if you are not sure which kind of group you need. Every scenario has the portal steps and the Microsoft Graph PowerShell that does the same, plus a check and an undo.' }),
      el('p', {}, 'Portal: ', ext(el, PORTAL.newGroup, 'New group'), el('span', { textContent: ' · ' }), ext(el, PORTAL.allGroups, 'All groups'), el('span', { textContent: ' · ' }), ext(el, PORTAL.caPolicies, 'Conditional Access policies'), el('span', { textContent: ' · ' }), ext(el, PORTAL.myPimGroups, 'My roles > Groups')),
      el('p', { className: 'muted', textContent: `Verified ${VERIFIED_ON}: every portal step was clicked through in the real Entra admin center and every PowerShell block was run against the tenant, using test objects that were then deleted. Entity 360 itself only reads; nothing on this page changes the tenant.` })),
    el('section', { className: 'panel' },
      el('h2', { textContent: 'Which object do I need? (matrix)' }),
      table(el, MATRIX_HEAD, MATRIX, 'howto-matrix')),
    el('section', { className: 'panel' },
      el('h2', { textContent: 'Settings on the New group and PIM forms' }),
      table(el, ['Setting', 'What it means', 'Change it later?'], SETTINGS)),
    el('section', { className: 'panel' },
      el('h2', { textContent: 'Before you start: PowerShell setup' }),
      el('p', { textContent: 'Use PowerShell 7 (pwsh). In Windows PowerShell 5.1, Connect-MgGraph can fail with "An error occurred when writing to a listener" when another Graph or Az module version is loaded. Run this once; Connect-MgGraph opens a sign-in window, and each scenario below lists the scopes it needs.' }),
      codeBlock(el, "winget install --id Microsoft.PowerShell --source winget   # only if pwsh is missing\npwsh\nInstall-Module Microsoft.Graph -Scope CurrentUser\nConnect-MgGraph -Scopes 'Group.ReadWrite.All','User.Read.All'\nGet-MgContext | Format-List Account,TenantId,Scopes")),
    ...SCENARIOS.map(s => scenarioPanel(el, s)),
    el('section', { className: 'panel' },
      el('h2', { textContent: 'Found while verifying' }),
      el('ul', { className: 'howto-notes' }, ...LAB_NOTES.map(n => el('li', { textContent: n })))),
  ];
}

// Small DOM builder: properties are assigned (textContent, href, className), never parsed as HTML.
export const el = (tag, props = {}, ...kids) => { const n = Object.assign(document.createElement(tag), props); n.append(...kids.filter(k => k != null)); return n; };

export function createHowtoUi({ root }) {
  const show = (id, build) => root(id).replaceChildren(el('div', { className: 'howto' }, ...build(el)));
  return { 'howto-identity': () => show('howto-identity', howtoIdentityPage) };
}
