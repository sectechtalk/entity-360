# Security policy

## Status

Entity 360 is published as-is under the MIT license. It is not actively maintained: there is no support promise and no
release schedule. If you run it, you own its updates (`npm ci` after a `git pull`, then rebuild the container image).

## What was checked before release

Every release copy is checked before it is published, by CodeScanner 360 (the required `cs360` check) and the
repository's own checks:

- Secrets: Gitleaks over the whole git history of the private source repository and of this copy.
- Dependencies: `npm audit` (production packages) and OSV-Scanner; Dependabot raises update pull requests.
- Code: static analysis (Semgrep CE registry rules; CodeQL on this public copy).
- Workflows: zizmor for GitHub Actions mistakes; every action is pinned to a commit SHA.
- Container image: Syft (software bill of materials) and Grype (known vulnerabilities). The image ships without npm.
- Running app: an OWASP ZAP baseline (passive) scan of the built image, signed out.
- Unit and browser tests (`npm test`), including the sign-in, app role, CSP and hosted demo rules.

"No known vulnerabilities" means none of the checks above found an open issue on the release date. It is not a promise
that none exist.

## Design limits you should know

- Every Microsoft call runs with the signed-in person's own delegated token, so they never see more than Microsoft
  already lets them see. The app has no application permissions and no client secret (certificate sign-in only).
- It reads. Three delegated write scopes exist only for actions the signed-in person starts themselves: PIM
  self-activation and deactivation (`RoleAssignmentSchedule.ReadWrite.Directory`,
  `PrivilegedAssignmentSchedule.ReadWrite.AzureADGroup`) and Intune on-demand remediation runs
  (`DeviceManagementManagedDevices.PrivilegedOperations.All`). The hosted demo drops all three.
- Run it locally (it binds to 127.0.0.1 by default) or behind Entra sign-in with app roles enforced. Demo mode
  (`DEMO_MODE=true`) shows fictional data with no sign-in: never expose a demo-mode copy on a network address.
- The on-prem AD reader account is a normal domain user with read access only; its password is stored encrypted for the
  current Windows user (DPAPI) and never written to a log.
- Uploaded device snapshots are untrusted input: they are validated and size-limited, and nothing in them is executed.

## Reporting a vulnerability

Use GitHub's private vulnerability reporting on this repository (Security tab, "Report a vulnerability"). Do not open a
public issue for a security problem. Because the project is not actively maintained, a fix is not guaranteed; reports
are still published as advisories so people running it can act.
