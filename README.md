# PAMCheck: security checks for CyberArk PAM Windows servers

`PAMCheck.ps1` audits the Windows servers of CyberArk PAM Self-Hosted (Vault, PVWA, CPM, PSM and the Central Credential Provider) against the CyberArk documentation. It writes a self-contained HTML report and offers a Y/N fix for every failed check that can be fixed safely.

## Coverage

About 130 checks in three categories: **Hardening**, **Post-Hardening** and **Best Practice**.

| Component | Checks |
|---|---|
| Vault | 35 |
| PVWA | 38 |
| CPM | 30 |
| PSM | 21 |
| CCP | 5, plus the 30 PVWA hardening tasks on a dedicated CCP server |

Components are detected automatically, including several on one server. CyberArk publishes no hardening for the CCP, so a dedicated CCP server is also checked against the PVWA hardening tasks.

Every check has an ID, the expected and the actual value, a status (PASS, FAIL, WARN, N/A, FIXED), why it matters, the fix type (Auto, Manual-GPO or Manual), the fix steps and a link to the documentation page.

## Usage

```powershell
# First run on a production server: read-only, no questions, no changes
powershell.exe -ExecutionPolicy Bypass -File .\PAMCheck.ps1 -AuditOnly

# Audit, then a Y/N question for every failed check with an automatic fix
powershell.exe -ExecutionPolicy Bypass -File .\PAMCheck.ps1

# Read-only, plus the raw data behind every check (for tuning on a lab)
powershell.exe -ExecutionPolicy Bypass -File .\PAMCheck.ps1 -AuditOnly -Diag
```

`-Mode Domain` or `-Mode Workgroup` overrides the detected domain membership.

## Output (next to the script)

| File | Content |
|---|---|
| `<host>_<yyyyMMdd-HHmm>.html` | The report: score, charts by category and by component, server card, filterable table of checks. One offline file with a light and a dark theme |
| `.log` | Full log: every failed check with the expected value and the fix, for servers where a browser is blocked |
| `_undo.ps1` | Reverts the fixes of this run |
| `_gpo.txt` | Domain members only: what to change in which GPO, the current value, the GPO that sets it now, and why |
| `_diag.txt` | `-Diag` only: policy export, registry keys, ACLs, IIS sections, component parameter files (secrets masked), why services are not running |
| `.zip` | The report, the log and the undo or diag file in one archive to hand over |

## Safety

- Nothing changes without a **Y**, and nothing is restarted.
- Before a fix changes anything, it writes how to put the old value back into the undo file. The IIS configuration is backed up before the first IIS fix.
- On a domain member, a setting applied by a domain GPO is never changed locally: it becomes a recommendation for the Group Policy administrator. The script reads the Resultant Set of Policy and names the GPO behind each difference.
- On a Vault the script never starts, stops or restarts the Vault itself and never changes its firewall or hardening. A `DBParm.ini` fix keeps a copy of the file and changes one line.

## Requirements

Windows PowerShell 5.1, run as Administrator. No modules and no internet access needed. Documentation links point to CyberArk PAM Self-Hosted 15.2.

Not affiliated with or endorsed by CyberArk.
