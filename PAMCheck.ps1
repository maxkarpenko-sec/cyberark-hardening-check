<#
.SYNOPSIS
    CyberArk PAM Self-Hosted security checks for Windows component servers.

.DESCRIPTION
    Detects the CyberArk components on this server and checks them against the
    CyberArk documentation in three categories: Best Practice, Hardening and
    Post-Hardening. Writes an HTML report and a log next to the script:
    <host>_<yyyyMMdd-HHmm>.html and <host>_<yyyyMMdd-HHmm>.log.
    The log is complete on its own: every failed check and warning is listed
    with the expected value and the fix, for servers where a browser is blocked.

    After the audit, every failed check that has an automatic fix is offered
    as a Y/N question: what will change, Y/N, old value to the log, fix,
    re-check. Nothing is changed without a Y answer and nothing is restarted.
    Every fix first records how to put the old value back: the run writes
    <host>_<yyyyMMdd-HHmm>_undo.ps1, which reverts the fixes of that run,
    and packs report, log and undo file into <host>_<yyyyMMdd-HHmm>.zip.
    Failed checks without an automatic fix are listed with their manual steps.
    On a Vault the fixes never start, stop or restart the Vault itself and
    never change its firewall or its hardening settings. A fix that changes
    DBParm.ini keeps a copy of the file and changes one line; the Vault
    reads it at its next restart.

    Components checked: Vault, PVWA, CPM, PSM, CCP (Central Credential Provider:
    the AIMWebService application in IIS with the Credential Provider service).
    CyberArk publishes no hardening for the CCP: a dedicated CCP server is also
    checked, with Y/N fixes, against the PVWA hardening tasks.

    On a domain member the script reads the Resultant Set of Policy (the data
    behind gpresult) and shows, for every policy setting that differs, the
    domain GPO that sets it. The settings to change in Group Policy go to
    <host>_<yyyyMMdd-HHmm>_gpo.txt, a file for the Group Policy administrator:
    what to change, where, the current value and the GPO behind it, and why.

.PARAMETER Mode
    Domain or Workgroup. Detected from domain membership when omitted.
    In Domain mode a setting applied by a domain GPO is never changed
    locally: the fix becomes a GPO recommendation (Manual-GPO), listed in
    <host>_<yyyyMMdd-HHmm>_gpo.txt.

.PARAMETER AuditOnly
    Read-only run, for the first run on a production server:
    no questions, no changes, no restarts.

.PARAMETER Diag
    Read-only: no fixes are offered in a -Diag run. Also writes
    <host>_<yyyyMMdd-HHmm>_diag.txt with the raw data behind the checks
    (policy export, registry keys, ACLs, IIS sections, local Group Policy
    files, installed programs, component INI files, parameter names of the
    credential files without their values), the CyberArk hardening
    configuration and log files found on the server, and the reason CyberArk
    services are not running (Service Control Manager events, newest log
    files). Packs report, log and diag into <host>_<yyyyMMdd-HHmm>.zip.
    Used to tune the script on a lab; not needed for a normal audit.

.EXAMPLE
    powershell.exe -ExecutionPolicy Bypass -File .\PAMCheck.ps1 -AuditOnly

.EXAMPLE
    powershell.exe -ExecutionPolicy Bypass -File .\PAMCheck.ps1 -AuditOnly -Diag

.EXAMPLE
    powershell.exe -ExecutionPolicy Bypass -File .\PAMCheck.ps1
    Audit, then a Y/N question for every failed check with an automatic fix.

.NOTES
    Author : Max Karpenko
    Version: 0.6.1
    Date   : 2026-11-19
    Windows PowerShell 5.1, run as Administrator. No modules, no internet.
    Documentation links point to CyberArk PAM Self-Hosted 15.2; CCP links point
    to the Credential Providers docs (latest = 15.2).
#>
#Requires -Version 5.1
#Requires -RunAsAdministrator
[CmdletBinding()]
param(
    [ValidateSet('Domain', 'Workgroup')]
    [string]$Mode,
    [switch]$AuditOnly,
    [switch]$Diag
)

$ErrorActionPreference = 'Stop'
$ScriptVersion = '0.6.1'
if ($Diag) { $AuditOnly = $true }   # -Diag is always a read-only run

# ---- Settings ----
$CertWarnDays = 30   # WARN when a certificate expires within this many days
$PatchMaxDays = 45   # WARN when the newest Windows update is older (monthly cadence plus slack)

# ---- Output: <host>_<yyyyMMdd-HHmm>.html / .log next to the script ----
$Started    = Get-Date
$HostName   = $env:COMPUTERNAME
$OutDir     = if ($PSScriptRoot) { $PSScriptRoot } else { (Get-Location).Path }
$OutBase    = Join-Path $OutDir ('{0}_{1}' -f $HostName, $Started.ToString('yyyyMMdd-HHmm'))
$LogFile    = "$OutBase.log"
$ReportFile = "$OutBase.html"
$DiagFile   = "${OutBase}_diag.txt"
$UndoFile   = "${OutBase}_undo.ps1"
$GpoFile    = "${OutBase}_gpo.txt"
$ZipFile    = "$OutBase.zip"

$Checks      = New-Object System.Collections.Generic.List[object]
$Components  = New-Object System.Collections.Generic.List[object]
$Undo        = New-Object System.Collections.Generic.List[string]   # lines of the undo file
$UndoTail    = New-Object System.Collections.Generic.List[string]   # its last lines: the full-file backups, as comments
$Section     = ''      # component name that Add-Check stamps on new checks
$FixCount    = 0       # fixes that ran without an error
$FixOffered  = $false  # at least one fix was offered (the report is rewritten)
$FixId       = ''      # check whose fix is running: Add-Undo groups its lines under it
$UndoFor     = ''      # check that owns the last block of undo lines
$IisBackup   = ''      # IIS configuration backup taken before the first IIS fix of the run
$CheckErrors = 0       # checks that threw: a script problem, not a finding

#region ---------- Core ----------

function Write-RunLog([string]$Text) {
    $line = '{0}  {1}' -f (Get-Date -Format 'yyyy-MM-dd HH:mm:ss'), $Text
    Add-Content -LiteralPath $LogFile -Value $line -Encoding UTF8
}

# Console line that also goes to the log.
function Write-Both([string]$Text, [string]$Color) {
    if ($Color) { Write-Host $Text -ForegroundColor $Color } else { Write-Host $Text }
    if ($Text) { Write-RunLog $Text }
}

# Text as a single-quoted PowerShell literal (for the undo file).
function Q([string]$Text) { "'" + $Text.Replace("'", "''") + "'" }

# A fix records how to put the old value back before it changes anything.
# The lines become <host>_<yyyyMMdd-HHmm>_undo.ps1, one block per check.
function Add-Undo([string]$Line) {
    if ($script:UndoFor -ne $script:FixId) { $Undo.Add("# $($script:FixId)"); $script:UndoFor = $script:FixId }
    $Undo.Add($Line)
}

# Written at the top of an undo file that puts lines of a parameter file back (the reverse of Edit-IniLine).
$UndoIni = @'
# Puts one line of a parameter file back; an empty -Was removes the line a fix added. No other byte of the file changes.
function Undo-IniLine([string]$File, [string]$Now, [string]$Was) {
    $e = [Text.Encoding]::GetEncoding(28591)
    $t = $e.GetString([IO.File]::ReadAllBytes($File))
    $m = [regex]::Match($t, '(?m)^' + [regex]::Escape($Now) + '(\r?\n|\r?$)')
    if (-not $m.Success) { Write-Warning "Line not found in ${File}: $Now"; return }
    $at = $m.Index; $len = if ($Was) { $Now.Length } else { $m.Length }
    # A line that was added after a last line without a line end has its line end in front of it.
    if (-not $Was -and $len -eq $Now.Length -and $at -gt 0 -and $t[$at - 1] -eq "`n") {
        $at--; $len++
        if ($at -gt 0 -and $t[$at - 1] -eq "`r") { $at--; $len++ }
    }
    [IO.File]::WriteAllBytes($File, $e.GetBytes($t.Remove($at, $len).Insert($at, $Was)))
}
'@

# A check's Test script block returns one of these results.
# A result may also carry Gpo = $true when the setting comes from a domain GPO.
function Pass([string]$Actual) { @{ Status = 'PASS'; Actual = $Actual } }
function Fail([string]$Actual) { @{ Status = 'FAIL'; Actual = $Actual } }
function Warn([string]$Actual) { @{ Status = 'WARN'; Actual = $Actual } }
function NA([string]$Actual)   { @{ Status = 'N/A';  Actual = $Actual } }

$StatusColor = @{ 'PASS' = 'Green'; 'FIXED' = 'Green'; 'WARN' = 'Yellow'; 'FAIL' = 'Red'; 'N/A' = 'DarkGray' }

function Write-CheckLine($Check) {
    Write-Host ('{0,-8}' -f "[$($Check.Status)]") -ForegroundColor $StatusColor[$Check.Status] -NoNewline
    Write-Host ('{0,-9}{1}' -f $Check.Id, $Check.Name) -NoNewline
    Write-Host (' - ' + $Check.Actual) -ForegroundColor DarkGray
}

function Invoke-Test($Check) {
    $Ctx = $Check.Ctx   # read by the Test block of a check that serves more than one component (Add-WebHardening)
    try {
        $r = @(& $Check.Test) | Where-Object { $_ -is [hashtable] } | Select-Object -Last 1
        if (-not $r) { $r = Warn 'The check returned no result.' }
    } catch {
        # A check that throws is a script problem, not a finding: the log gets the exception and the script line.
        $r = Warn ('Check error: ' + $_.Exception.Message)
        $script:CheckErrors++
        $at = 'unknown line'
        if ($_.InvocationInfo) { $at = 'line {0}: {1}' -f $_.InvocationInfo.ScriptLineNumber, "$($_.InvocationInfo.Line)".Trim() }
        Write-RunLog ('ERROR  {0} {1}: {2} ({3})' -f $Check.Id, $_.Exception.GetType().FullName, $_.Exception.Message, $at)
    }
    # Documented only for the in-domain hardening GPO: out of a domain a difference is a warning, not a failure.
    if ($Check.GpoOnly -and $RunMode -eq 'Workgroup' -and $r.Status -eq 'FAIL') {
        $r = Warn ($r.Actual + '. Documented for the in-domain hardening GPO; the docs do not list the out-of-domain values')
    }
    # Domain: the GPO behind the policy settings of the check (Resultant Set of Policy). A setting that a domain GPO
    # sets is fixed in that GPO, never locally.
    if ($RunMode -eq 'Domain' -and $Check.Rsop.Count -and $r.Status -ne 'N/A') {
        $Check.Src = Get-RsopSource $Check.Rsop ([string]$r.Actual)
        if ($Check.Src.Domain) { $r.Gpo = $true }
    }
    $Check.Status = $r.Status
    $Check.Actual = [string]$r.Actual
    # A setting that comes from a domain GPO is never fixed locally.
    if ($r.Gpo -and $RunMode -eq 'Domain' -and $Check.FixType -eq 'Auto') { $Check.FixType = 'Manual-GPO' }
}

# Add-Check @{ Id; Category; Name; Expected; Why; FixType; Fix; Doc; Test [; AutoFix; Change; GpoOnly; Rsop; Ctx; Recheck] }
#   Category : Best Practice | Hardening | Post-Hardening
#   FixType  : Auto | Manual-GPO | Manual   (Auto needs AutoFix and Change)
#   Test     : script block that returns Pass/Fail/Warn/NA
#   GpoOnly  : the expected value is documented only for the in-domain hardening GPO
#   Rsop     : the policy settings the check reads, as Resultant Set of Policy keys (Get-Rsop): in a domain the
#              report, the log and the GPO file show the domain GPO that sets them
#   Ctx      : component context, $Ctx in the Test and AutoFix blocks (Add-WebHardening)
#   Recheck  : IDs of manual checks that read what the fix changes; they are tested again after the fix
function Add-Check([hashtable]$Def) {
    foreach ($k in 'Id', 'Category', 'Name', 'Expected', 'Why', 'FixType', 'Fix', 'Doc', 'Test') {
        if (-not $Def.ContainsKey($k)) { throw "Check $($Def.Id): '$k' is missing." }
    }
    if ($Def.Category -notin 'Best Practice', 'Hardening', 'Post-Hardening') { throw "Check $($Def.Id): bad Category." }
    if ($Def.FixType -notin 'Auto', 'Manual-GPO', 'Manual') { throw "Check $($Def.Id): bad FixType." }
    if ($Def.FixType -eq 'Auto' -and (-not $Def.AutoFix -or -not $Def.Change)) { throw "Check $($Def.Id): Auto needs AutoFix and Change." }
    $c = [pscustomobject]@{
        Id = $Def.Id; Component = $Section; Category = $Def.Category; Name = $Def.Name
        Expected = $Def.Expected; Actual = ''; Status = ''; Why = $Def.Why
        FixType = $Def.FixType; Fix = $Def.Fix; Doc = $Def.Doc
        Test = $Def.Test; AutoFix = $Def.AutoFix; Change = $Def.Change; GpoOnly = [bool]$Def.GpoOnly
        Rsop = @($Def.Rsop | Where-Object { $_ }); Src = $null; Ctx = $Def.Ctx; Recheck = @($Def.Recheck | Where-Object { $_ })
        Before = $null; BeforeActual = $null; FixResult = $null
    }
    Invoke-Test $c
    $Checks.Add($c)
    Write-CheckLine $c
    Write-RunLog ('{0,-6}{1,-9}{2} | {3}' -f $c.Status, $c.Id, $c.Name, $c.Actual)
    if ($c.Status -in 'FAIL', 'WARN') {
        Write-RunLog ('       Expected: ' + $c.Expected)
        Write-RunLog ('       Fix ({0}): {1}' -f $c.FixType, $c.Fix)
        if ($c.Src) { Write-RunLog ('       GPO source: ' + $c.Src.Text) }
    }
}

function Get-Tally($List) {
    $t = [ordered]@{ 'PASS' = 0; 'FIXED' = 0; 'WARN' = 0; 'FAIL' = 0; 'N/A' = 0 }
    foreach ($c in $List) { $t[$c.Status]++ }
    $applicable = $t.PASS + $t.FIXED + $t.WARN + $t.FAIL
    # Same formula as the HTML report: warnings count as half, N/A is excluded.
    $t.Score = if ($applicable) { [math]::Round(($t.PASS + $t.FIXED + 0.5 * $t.WARN) * 100 / $applicable, [MidpointRounding]::AwayFromZero) } else { $null }
    $t
}

# Score tables: console and log.
function Write-Summary {
    $fmt = '{0,-16}{1,6}{2,7}{3,6}{4,6}{5,6}{6,8}'
    Write-Host ''
    Write-Both ($fmt -f 'Category', 'Pass', 'Fixed', 'Warn', 'Fail', 'N/A', 'Score') 'Cyan'
    foreach ($name in 'Best Practice', 'Hardening', 'Post-Hardening', 'Total') {
        $set = if ($name -eq 'Total') { $Checks } else { $Checks | Where-Object Category -eq $name }
        $t = Get-Tally $set
        $score = if ($null -eq $t.Score) { '-' } else { "$($t.Score)%" }
        Write-Both ($fmt -f $name, $t.PASS, $t.FIXED, $t.WARN, $t.FAIL, $t['N/A'], $score)
    }
    $names = @($Checks | ForEach-Object { $_.Component } | Select-Object -Unique)
    if ($names.Count -gt 1) {
        Write-Host ''
        Write-Both ($fmt -f 'Component', 'Pass', 'Fixed', 'Warn', 'Fail', 'N/A', 'Score') 'Cyan'
        foreach ($name in $names) {
            $t = Get-Tally ($Checks | Where-Object Component -eq $name)
            $score = if ($null -eq $t.Score) { '-' } else { "$($t.Score)%" }
            Write-Both ($fmt -f $name, $t.PASS, $t.FIXED, $t.WARN, $t.FAIL, $t['N/A'], $score)
        }
    }
    if ($CheckErrors) {
        Write-Host ''
        Write-Both ('{0} check(s) could not run and show "Check error": a script problem, not a finding. See the ERROR lines in the log.' -f $CheckErrors) 'Yellow'
    }
}

function Write-Report {
    $now = Get-Date
    $data = [ordered]@{
        schema     = 1
        tool       = [ordered]@{ name = 'PAMCheck'; version = $ScriptVersion; author = 'Max Karpenko' }
        host       = [ordered]@{
            name = $HostName; os = $OsText; domain = $CS.Domain; joined = [bool]$CS.PartOfDomain
            mode = $RunMode; modeSource = $ModeSource; ip = ($LocalIPs -join ', ')
        }
        run        = [ordered]@{
            start = $Started.ToString('yyyy-MM-ddTHH:mm:sszzz'); end = $now.ToString('yyyy-MM-ddTHH:mm:sszzz')
            user = "$env:USERDOMAIN\$env:USERNAME"; auditOnly = [bool]$AuditOnly; fixesApplied = $FixCount
        }
        components = @($Components | ForEach-Object {
            [ordered]@{ name = $_.Name; version = $_.Version; role = $_.Role; path = $_.Dir }
        })
        checks     = @($Checks | ForEach-Object {
            [ordered]@{
                id = $_.Id; component = $_.Component; category = $_.Category; name = $_.Name
                expected = $_.Expected; actual = $(if ($_.Src -and $_.Status -in 'FAIL', 'WARN') { $_.Actual.TrimEnd('.') + '. ' + $_.Src.Text } else { $_.Actual })
                status = $_.Status; why = $_.Why
                fixType = $_.FixType; fix = $_.Fix; doc = $_.Doc
                before = $_.Before; beforeActual = $_.BeforeActual; fixResult = $_.FixResult
            }
        })
    }
    $json = ConvertTo-Json -InputObject $data -Depth 6 -Compress
    # Keep the JSON inert inside the <script> block (JSON unicode escapes).
    $json = $json.Replace('<', '\' + 'u003c').Replace('>', '\' + 'u003e').Replace('&', '\' + 'u0026')
    # The data goes into the pam-data script block only (the token is replaced once).
    $slot = '<script id="pam-data" type="application/json">'
    $html = $ReportTemplate.Replace($slot + '__PAM_DATA__', $slot + $json)
    [IO.File]::WriteAllText($ReportFile, $html, (New-Object System.Text.UTF8Encoding $false))
}

# The undo file: the lines the fixes recorded, then the full-file backups (IIS configuration, parameter files) as a fallback.
function Write-UndoFile {
    if (-not $Undo.Count -and -not $UndoTail.Count) { return }
    $text = @(
        "# PAMCheck $ScriptVersion undo file: $HostName, run of $($Started.ToString('yyyy-MM-dd HH:mm'))."
        '# Puts back what the fixes of this run changed. Delete the blocks you want to keep, then run as Administrator:'
        "#   powershell.exe -ExecutionPolicy Bypass -File `"$UndoFile`""
        '# A change that needed a restart needs one after the undo too. This file restarts nothing.'
        "`$ErrorActionPreference = 'Continue'"
    ) + @(if ($Undo -like 'Undo-IniLine *') { $UndoIni -split "`r?`n" }) + $Undo + $UndoTail
    Set-Content -LiteralPath $UndoFile -Value $text -Encoding UTF8
    $name = [IO.Path]::GetFileName($UndoFile)
    # Every check whose fix recorded undo lines, a fix that failed halfway included.
    foreach ($c in @($Checks | Where-Object { $_.FixResult -and $Undo -contains ('# {0} {1}' -f $_.Id, $_.Name) })) { $c.FixResult += " To undo: $name." }
    Write-Host ''
    Write-Host "Undo  : $UndoFile (puts back the changes of this run)"
    Write-RunLog "Undo file: $UndoFile"
}

# Domain: <host>_<yyyyMMdd-HHmm>_gpo.txt for the Group Policy administrator, written when there is something to change.
# One entry per policy setting of the hardening that differs on this server: what is required, the current value,
# the GPO that sets it now (Resultant Set of Policy), what to do, where in the GPO editor, why, and the doc.
function Write-GpoFile {
    if ($RunMode -ne 'Domain') { return }
    $todo = @($Checks | Where-Object { $_.FixType -eq 'Manual-GPO' -and $_.Status -in 'FAIL', 'WARN' })
    if (-not $todo.Count) { Write-RunLog 'Group Policy changes: none.'; return }
    $d = Get-Rsop
    $text = @(
        'PAMCheck {0} - Group Policy changes for {1} ({2}), domain {3}' -f $ScriptVersion, $HostName, (($Components | ForEach-Object { "$($_.Name) $($_.Version)".Trim() }) -join ', '), $CS.Domain
        'Run {0:yyyy-MM-dd HH:mm} by {1}\{2}. Report: {3}' -f $Started, $env:USERDOMAIN, $env:USERNAME, [IO.Path]::GetFileName($ReportFile)
    )
    $ou = 'the OU of this server'
    if ($d.Error) { $text += "Resultant Set of Policy not readable ($($d.Error)): the GPO behind each setting is not shown." }
    else {
        if ($d.Som) {
            $text += "OU of the computer (RSoP scope of management; the domain itself when the computer is in no OU): $($d.Som)"
            if ($d.Som -match '(^|,)OU=') { $ou = "the OU of this server ($($d.Som))" }
            elseif ($d.Som -match '(^|,)DC=') { $text += 'The computer account is in no OU (for example, in the default Computers container), and a GPO cannot be linked to a container: move the computer account to an OU for the CyberArk servers and link the CyberArk hardening GPO to that OU.' }
        }
        $text += 'GPOs applied to the computer, in the order applied (for the same setting a later GPO wins; an enforced link cannot be overridden from below):'
        $n = 0
        foreach ($a in $d.Applied) { $n++; $text += '  {0}. {1} (linked to {2}{3})' -f $n, $a.Name, $(if ($a.Som) { $a.Som } else { 'unknown' }), $(if ($a.Enforced) { ', enforced' }) }
    }
    $text += '', 'On a domain member the script changes no policy locally: a domain GPO overwrites a local change when the policy is refreshed.',
        'Change each setting below in Group Policy, then run gpupdate /force on the server (or restart it) and run PAMCheck again.'
    $n = 0
    foreach ($c in $todo) {
        $n++
        # Account policies (password policy): set at the domain level they are the policy of every domain account; in an
        # OU GPO they apply to the local accounts of the computers in the OU (Microsoft Learn, Account Policies).
        $acct = @($c.Rsop | Where-Object { $_ -match '^(num|bool):(MinimumPasswordLength|MaximumPasswordAge|PasswordComplexity)$' }).Count
        $act = if ($c.Src -and $c.Src.Enforced) { 'Change the value in the domain GPO named above: its link is enforced, so a GPO linked lower cannot override it.' }
               elseif ($acct) { "Set it in a GPO linked to $ou`: an account policy in an OU GPO applies to the local accounts of the computers in that OU. Do not change it in a GPO linked to the domain for this server: there it is the password policy of every domain account." }
               elseif ($c.Src -and $c.Src.Shown) { "Change the value in the domain GPO named above, or set it in a GPO linked to $ou that wins over that GPO." }
               elseif ($c.Src -and $c.Src.Known) { "No domain GPO sets this: set it in the CyberArk hardening GPO linked to $ou." }
               else { "Set it in the CyberArk hardening GPO linked to $ou. The script could not tell which GPO sets it now: check with gpresult /h on the server." }
        $text += '', ('{0}. {1} {2} - {3} ({4}, {5})' -f $n, $c.Id, $c.Name, $c.Status, $c.Component, $c.Category),
            ('   Required: ' + $c.Expected), ('   Current : ' + $c.Actual),
            ('   GPO     : ' + $(if ($c.Src) { $c.Src.Text } else { 'not read by the script for this check' })),
            ('   Action  : ' + $act), ('   How     : ' + $c.Fix), ('   Why     : ' + $c.Why), ('   Doc     : ' + $c.Doc)
    }
    Set-Content -LiteralPath $GpoFile -Value $text -Encoding UTF8
    Write-Host ('GPO   : {0} ({1} setting(s) to change in Group Policy, for the domain administrator)' -f $GpoFile, $todo.Count)
    Write-RunLog ('Group Policy changes: {0} setting(s), file {1}' -f $todo.Count, $GpoFile)
}

function Invoke-Fixes {
    $failed = @($Checks | Where-Object { $_.Status -eq 'FAIL' })
    $todo   = @($failed | Where-Object { $_.FixType -eq 'Auto' -and $_.AutoFix })
    $manual = @($failed | Where-Object { $_ -notin $todo } | ForEach-Object { $_.Id })
    Write-Host ''
    if (-not $todo.Count) {
        Write-Host 'No automatic fixes for the failed checks. Manual steps are in the report.'
        return
    }
    $script:FixOffered = $true
    Write-Host ('{0} of {1} failed check(s) have an automatic fix. Y applies the fix, N skips it.' -f $todo.Count, $failed.Count) -ForegroundColor Cyan
    if ($manual.Count) { Write-Both ('Manual steps (Fix in the report and log): ' + ($manual -join ', ')) }
    $n = 0; $restart = 0
    foreach ($c in $todo) {
        $n++
        Write-Host ''
        Write-Host ('[{0}/{1}] {2}  {3}' -f $n, $todo.Count, $c.Id, $c.Name) -ForegroundColor Cyan
        Write-Host ('  Current : {0}' -f $c.Actual)
        Write-Host ('  Expected: {0}' -f $c.Expected)
        Write-Host ('  Change  : {0}' -f $c.Change)
        try {
            $answer = Read-Host '  Apply this fix? [Y/N]'
        } catch {
            Write-Host '  No interactive input available. No more fixes.' -ForegroundColor Yellow
            Write-RunLog 'FIX stopped: no interactive input.'
            break
        }
        if ($answer -notmatch '^\s*(y|yes)\s*$') {
            Write-Host '  Skipped.'
            Write-RunLog "FIX $($c.Id) skipped. Current value: $($c.Actual)"
            continue
        }
        $old = $c.Actual
        $script:FixId = '{0} {1}' -f $c.Id, $c.Name
        Write-RunLog "FIX $($c.Id) approved. Old value: $old | Change: $($c.Change)"
        $note = $null; $err = $null; $Ctx = $c.Ctx
        try {
            # An AutoFix may return one note string. A note that starts with "Restart needed" is counted for the reminder.
            $note = @(& $c.AutoFix) | Where-Object { $_ -is [string] } | Select-Object -Last 1
        } catch {
            $err = $_.Exception.Message
        }
        # The re-check runs after a failed fix too: it may have changed a part before it failed (that part is in the undo file).
        Invoke-Test $c
        if ($err) {
            $c.FixResult = 'The fix failed: ' + $err
            Write-CheckLine $c
            Write-Host ('  ' + $c.FixResult) -ForegroundColor Red
            Write-RunLog "FIX $($c.Id) error: $err | Value now: $($c.Actual)"
            continue
        }
        # A note that starts with "Not changed" means the fix stopped before any change (for example, Enter at its question).
        if ("$note" -like 'Not changed*') {
            $c.FixResult = $note
            Write-CheckLine $c
            Write-Host ('  ' + $note) -ForegroundColor Yellow
            Write-RunLog "FIX $($c.Id) not applied. $note"
            continue
        }
        if ("$note" -like 'Restart needed*') { $restart++ }
        $script:FixCount++
        if ($c.Status -eq 'PASS') {
            $c.Status = 'FIXED'; $c.Before = 'FAIL'; $c.BeforeActual = $old
            $c.FixResult = 'Applied in this run; the re-check passed.'
        } else {
            $c.FixResult = "Applied in this run; the re-check shows $($c.Status)."
        }
        if ($note) { $c.FixResult += " $note" }
        Write-CheckLine $c
        if ($note) { Write-Host ('  ' + $note) -ForegroundColor Yellow }
        Write-RunLog "FIX $($c.Id) result: $($c.Status). New value: $($c.Actual)$(if ($note) { ". $note" })"
        foreach ($o in @($Checks | Where-Object { $_.Id -in $c.Recheck })) {
            Invoke-Test $o
            Write-CheckLine $o
            Write-RunLog "Re-check $($o.Id) after the fix of $($c.Id): $($o.Status) | $($o.Actual)"
        }
    }
    if ($restart) {
        Write-Host ''
        Write-Both ('{0} fix(es) take effect after a restart: see the notes above. The script restarts nothing.' -f $restart) 'Yellow'
    }
    Write-UndoFile
}

#endregion

#region ---------- Helpers ----------

function Fmt($Value) { if ($null -eq $Value -or "$Value" -eq '') { '(not set)' } else { "$Value" } }

function Get-RegValue([string]$Path, [string]$Name) {
    $p = Get-ItemProperty -LiteralPath $Path -Name $Name -ErrorAction SilentlyContinue
    if ($null -ne $p) { $p.$Name }
}

# Text of a registry string value without control characters (a value may hold only NUL characters).
function Get-RegText([string]$Path, [string]$Name) {
    ((@(Get-RegValue $Path $Name) -join ' ') -replace '[\x00-\x1F]', '').Trim()
}

# Service by service name or display name (first match), queried fresh every time.
function Get-Svc([string[]]$Names) {
    $filter = ($Names | ForEach-Object { "Name='{0}' OR DisplayName='{0}'" -f $_ }) -join ' OR '
    Get-CimInstance -ClassName Win32_Service -Filter $filter | Select-Object -First 1
}

function Get-ExePath([string]$PathName) {
    if ($PathName -match '^\s*"([^"]+)"') { return $Matches[1] }
    if ($PathName -match '^\s*(.+?\.exe)') { return $Matches[1] }
    $PathName
}

# INI text as a case-insensitive hashtable: key -> list of values (a key may repeat).
function ConvertFrom-Ini([string[]]$Lines) {
    $ini = @{}
    foreach ($line in $Lines) {
        if ($line -match '^\s*([^;#\[=\s][^=]*?)\s*=\s*(.*?)\s*$') {
            if (-not $ini.ContainsKey($Matches[1])) { $ini[$Matches[1]] = New-Object System.Collections.Generic.List[string] }
            $ini[$Matches[1]].Add($Matches[2])
        }
    }
    $ini
}

function Read-Ini([string]$Path) {
    if (-not $Path -or -not (Test-Path -LiteralPath $Path)) { return $null }
    ConvertFrom-Ini @(Get-Content -LiteralPath $Path)
}

function Get-IniValue($Ini, [string]$Key, $Default = $null) {
    if ($Ini -and $Ini.ContainsKey($Key) -and $Ini[$Key].Count) { $Ini[$Key][$Ini[$Key].Count - 1] } else { $Default }
}

function Get-IniValues($Ini, [string]$Key) {
    if ($Ini -and $Ini.ContainsKey($Key)) { $Ini[$Key] }
}

# Native command output as text lines; stderr is kept, never thrown.
function Invoke-Native([string]$File, [string[]]$Arguments) {
    $ErrorActionPreference = 'Continue'
    & $File @Arguments 2>&1 | ForEach-Object { "$_" }
}

# Security policy and user rights in effect on the server (secedit export of the system settings), read once.
# The export is checked for data: an export without values must never read as "nothing is configured".
function Get-SecurityPolicy {
    if ($null -eq $script:SecPolicy) {
        $f = Join-Path $env:TEMP ('pamcheck_{0}.inf' -f [guid]::NewGuid().ToString('N'))
        try {
            $out = @(Invoke-Native 'secedit.exe' @('/export', '/cfg', $f, '/areas', 'SECURITYPOLICY', 'USER_RIGHTS', '/quiet'))
            if (-not (Test-Path -LiteralPath $f)) { throw ('secedit did not write the export: ' + ($out -join ' ')) }
            $script:SecPolicyText = @(Get-Content -LiteralPath $f)
        } finally {
            Remove-Item -LiteralPath $f -Force -ErrorAction SilentlyContinue
        }
        $ini = ConvertFrom-Ini $script:SecPolicyText
        if (-not $ini.ContainsKey('MinimumPasswordLength')) { throw 'The secedit export has no [System Access] values.' }
        $script:SecPolicy = $ini
    }
    $script:SecPolicy
}

# GPO key of an RSoP GPO id or GPOID (a GPOID is the DN of the computer part of the GPO): the GUID in braces, or the id.
function Get-GpoKey([string]$Id) { if ($Id -match '\{[0-9A-Fa-f-]{36}\}') { $Matches[0].ToUpper() } else { $Id } }

# Registry path of an RSoP setting without the hive prefix.
function Get-RsopPath([string]$Path) { $Path -replace '^\\?(HKEY_LOCAL_MACHINE|HKLM|MACHINE)\\', '' }

# Data of an Administrative Templates setting in RSoP: bytes and registry type (4 DWORD, 11 QWORD, 1, 2 and 7 strings).
function ConvertFrom-RsopValue($Item) {
    if ($Item.deleted) { return '(deleted)' }
    $b = if ($null -ne $Item.value) { [byte[]]$Item.value } else { [byte[]]@() }
    $t = [int]$Item.valueType
    if ($t -eq 4 -and $b.Count -ge 4) { [BitConverter]::ToUInt32($b, 0) }
    elseif ($t -eq 11 -and $b.Count -ge 8) { [BitConverter]::ToUInt64($b, 0) }
    elseif ($t -in 1, 2, 7) { [Text.Encoding]::Unicode.GetString($b).TrimEnd([char]0) -replace "`0", ',' }
    else { ($b | ForEach-Object { $_.ToString('x2') }) -join '' }
}

# Domain: the Resultant Set of Policy logging data of the computer (WMI root\rsop\computer, the data gpresult reports),
# read once. Applied: the GPOs in the order applied, with the link (scope of management) and Enforced.
# Map: '<kind>:<name>' -> the winning setting (precedence 1): value, GPO, raw SOMID, and whether it is a domain GPO.
# Kinds: num, bool, str = account policies (RSOP_SecuritySettingNumeric, Boolean, String); right = user rights
# (RSOP_UserPrivilegeRight); evlog = event logs (RSOP_SecurityEventLogSettingNumeric, '<type>:<key>', type 0 System,
# 1 Security, 2 Application); pol = Administrative Templates (RSOP_RegistryPolicySetting, '<key>\<value>');
# cse = a client-side extension that an applied GPO carries (RSOP_GPO extensionIds).
# regval (security options) and svc (system services): RSOP_RegistryValue and RSOP_SystemService of the security
# extension. Microsoft Learn has no page for these two: read when present, otherwise the source shows as unknown.
function Get-Rsop {
    if ($script:RsopData) { return $script:RsopData }
    $ns = 'root\rsop\computer'
    $d = [pscustomobject]@{ Map = @{}; Read = @{}; NotRead = [ordered]@{}; Count = [ordered]@{}; Gpo = @{}; Applied = @(); Som = ''; Error = '' }
    $script:RsopData = $d
    try {
        foreach ($g in @(Get-CimInstance -Namespace $ns -ClassName RSOP_GPO -ErrorAction Stop)) { $d.Gpo[(Get-GpoKey $g.id)] = $g }
        $d.Applied = @(Get-CimInstance -Namespace $ns -ClassName RSOP_GPLink -ErrorAction Stop | Where-Object { $_.appliedOrder -gt 0 } |
            Sort-Object appliedOrder | ForEach-Object {
                $g = $d.Gpo[(Get-GpoKey $_.GPO.id)]
                [pscustomobject]@{ Name = $(if ($g) { $g.name } else { "$($_.GPO.id)" }); Key = Get-GpoKey "$($_.GPO.id)"; Som = "$($_.SOM.id)"; Enforced = [bool]$_.noOverride
                    Domain = "$($_.GPO.id)" -match 'CN=Policies,CN=System'; Ext = @(if ($g) { @($g.extensionIds) | ForEach-Object { "$_".Trim('{}').ToUpper() } }) }
            })
    } catch { $d.Error = $_.Exception.Message; return $d }
    # Where the computer account is (the scope of management of the session): shown in the GPO file, not needed for the checks.
    try { $s = @(Get-CimInstance -Namespace $ns -ClassName RSOP_Session -ErrorAction Stop); if ($s.Count) { $d.Som = "$($s[0].SOM)" } } catch { }
    if (-not $d.Applied.Count) { $d.Error = 'no applied GPO in the data (RSoP logging may be turned off)'; return $d }
    $kinds = @(
        , @('RSOP_SecuritySettingNumeric', 'num', { $_.KeyName }, { $_.Setting })
        , @('RSOP_SecuritySettingBoolean', 'bool', { $_.KeyName }, { [int][bool]$_.Setting })
        , @('RSOP_SecuritySettingString', 'str', { $_.KeyName }, { $_.Setting })
        , @('RSOP_UserPrivilegeRight', 'right', { $_.UserRight }, { @($_.AccountList) -join ',' })
        , @('RSOP_SecurityEventLogSettingNumeric', 'evlog', { if ($_.KeyName) { '{0}:{1}' -f $_.Type, $_.KeyName } }, { $_.Setting })
        , @('RSOP_RegistryPolicySetting', 'pol', { if ($_.valueName) { (Get-RsopPath $_.registryKey) + '\' + $_.valueName } }, { ConvertFrom-RsopValue $_ })
        , @('RSOP_RegistryValue', 'regval', { Get-RsopPath "$($_.Path)" }, { $_.Data })
        , @('RSOP_SystemService', 'svc', { $_.Service }, { @{ 2 = 'Automatic'; 3 = 'Manual'; 4 = 'Disabled' }[[int]$_.StartupMode] })
    )
    foreach ($k in $kinds) {
        try {
            $all = @(Get-CimInstance -Namespace $ns -ClassName $k[0] -Filter 'precedence=1' -ErrorAction Stop)
            $n = 0
            foreach ($i in $all) {
                $name = "$($i | ForEach-Object -Process $k[2])"
                if (-not $name) { continue }
                $g = $d.Gpo[(Get-GpoKey $i.GPOID)]
                $d.Map[('{0}:{1}' -f $k[1], $name)] = [pscustomobject]@{ Value = ($i | ForEach-Object -Process $k[3]); Gpo = $(if ($g) { $g.name } else { "$($i.GPOID)" })
                    Key = Get-GpoKey "$($i.GPOID)"; SomId = "$($i.SOMID)"; Domain = "$($i.GPOID)" -match 'CN=Policies,CN=System' }
                $n++
            }
            # Entries without the expected properties mean another class layout, not "nothing is set".
            if ($all.Count -and -not $n -and $k[1] -ne 'pol') { throw "$($all.Count) entries without the expected properties" }
            $d.Read[$k[1]] = $true; $d.Count[$k[0]] = $n
        } catch { $d.NotRead[$k[0]] = $_.Exception.Message }
    }
    $d
}

# Label of an RSoP key in the texts: the value name, the right, the service, '<log> <setting>' or the extension.
$RsopCse = @{ 'F3CCC681-B74C-4060-9F26-CD84525DCA2A' = 'Advanced Audit Policy Configuration' }
function Get-RsopLabel([string]$Key) {
    $kind, $name = $Key.Split(':', 2)
    if ($kind -eq 'pol' -and $name -match '\\EventLog\\(\w+)\\(\w+)$') { return '{0} {1}' -f $Matches[1], $Matches[2] }
    if ($kind -in 'pol', 'regval') { return $name.Split('\')[-1] }
    if ($kind -eq 'cse') { return $RsopCse[$name.Trim('{}').ToUpper()] }
    if ($kind -eq 'evlog') { $t, $n = $name.Split(':', 2); return ('{0} {1}' -f @{ '0' = 'System'; '1' = 'Security'; '2' = 'Application' }["$t"], $n) }
    $name
}

# Links (Applied entries) of the GPO behind an RSoP entry. The link comes from RSOP_GPLink: the SOMID of a setting is
# not always a link (on Windows Server 2022 the password policy settings report SOMID 3).
function Get-RsopLinks($D, [string]$Key, [string]$SomId) {
    $l = @($D.Applied | Where-Object { $_.Key -eq $Key })
    $same = @($l | Where-Object { $_.Som -eq $SomId })
    if ($same.Count) { $same } else { $l }
}

# Domain: which GPO sets the policy settings of a check (Keys) and their values. Domain = a domain GPO sets one of them;
# Enforced = one of those GPOs is linked with Enforced; Known = the RSoP data covers every setting. When the result
# text (Actual) names some of the settings, only those are listed; Shown = a domain GPO sets one of the listed ones.
function Get-RsopSource([string[]]$Keys, [string]$Actual) {
    $d = Get-Rsop
    if ($d.Error) { return @{ Domain = $false; Shown = $false; Enforced = $false; Known = $false; Text = "Domain GPO unknown: the Resultant Set of Policy is not readable ($($d.Error))" } }
    $named = @($Keys | Where-Object { $Actual -match ('(^|\W)' + [regex]::Escape("$(Get-RsopLabel $_)") + '(\W|$)') })
    $by = [ordered]@{}; $unknown = @(); $domain = $false; $enforced = $false; $read = 0
    foreach ($k in $Keys) {
        $kind, $name = $k.Split(':', 2)
        $label = Get-RsopLabel $k
        $show = -not $named.Count -or $k -in $named
        $hits = @()
        if ($kind -eq 'cse') {
            $read++
            $hits = @($d.Applied | Where-Object { $_.Domain -and $_.Ext -contains $name.Trim('{}').ToUpper() } | ForEach-Object { @{ Gpo = $_.Name; Links = @($_); Text = $label } })
        } elseif ($d.Read[$kind]) {
            $read++
            $e = $d.Map[$k]
            $v = if ("$($e.Value)" -eq '') { '(empty)' } else { Fmt $e.Value }
            if ($e -and $e.Domain) { $hits = @(@{ Gpo = $e.Gpo; Links = @(Get-RsopLinks $d $e.Key $e.SomId); Text = '{0}={1}' -f $label, $v }) }
        } else { if ($show) { $unknown += $label }; continue }
        if ($hits.Count) { $domain = $true }
        if (-not $show) { continue }
        foreach ($h in $hits) {
            $enf = [bool]@($h.Links | Where-Object { $_.Enforced }).Count
            if ($enf) { $enforced = $true }
            $som = (@($h.Links | ForEach-Object { $_.Som } | Where-Object { $_ }) -join ' and ')
            $g = "domain GPO '{0}' (linked to {1}{2})" -f $h.Gpo, $(if ($som) { $som } else { 'unknown' }), $(if ($enf) { ', enforced' })
            if (-not $by.Contains($g)) { $by[$g] = @() }
            $by[$g] += $h.Text
        }
    }
    $txt = if (-not $read) { 'Domain GPO unknown: the Resultant Set of Policy data does not report ' + ($unknown -join ', ') }
           elseif ($by.Count) { 'Set by ' + ((@($by.Keys) | ForEach-Object { '{0}: {1}' -f $_, ($by[$_] -join ', ') }) -join '; ') }
           else { 'No domain GPO sets it' }
    if ($read -and $unknown.Count) { $txt += ' (not in the RSoP data: ' + ($unknown -join ', ') + ')' }
    @{ Domain = $domain; Shown = [bool]$by.Count; Enforced = $enforced; Known = -not $unknown.Count; Text = $txt }
}

function Test-IpInSpec([string]$Ip, [string]$Spec) {
    foreach ($part in ($Spec -split ',')) {
        $part = $part.Trim()
        if ($part -match '^(\d+\.\d+\.\d+\.\d+)\s*-\s*(\d+\.\d+\.\d+\.\d+)$') {
            if ([version]$Ip -ge [version]$Matches[1] -and [version]$Ip -le [version]$Matches[2]) { return $true }
        } elseif ($part -eq $Ip) {
            return $true
        }
    }
    $false
}

function Get-DriveType([string]$Path) {
    if ($Path -notmatch '^([A-Za-z]:)') { return 0 }
    $d = Get-CimInstance -ClassName Win32_LogicalDisk -Filter ("DeviceID='{0}'" -f $Matches[1])
    if ($d) { [int]$d.DriveType } else { 0 }
}

# Installed programs from the Uninstall keys (64-bit and 32-bit views).
function Get-InstalledApps {
    $keys = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\*', 'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall\*'
    Get-ItemProperty -Path $keys -ErrorAction SilentlyContinue | Where-Object { $_.DisplayName }
}

# Built-in local account by RID: 500 = Administrator, 501 = Guest (names may be renamed).
function Get-BuiltinUser([int]$Rid) {
    Get-LocalUser | Where-Object { "$($_.SID)" -like "S-1-5-21-*-$Rid" } | Select-Object -First 1
}

# Local name of a well-known SID (localized on non-English Windows).
function Get-SidName([string]$Sid, [string]$Fallback) {
    try { ([System.Security.Principal.SecurityIdentifier]$Sid).Translate([System.Security.Principal.NTAccount]).Value } catch { $Fallback }
}

function Test-LastUpdate {
    $all  = @(Get-HotFix)
    $last = $all | Where-Object { $_.InstalledOn } | Sort-Object InstalledOn -Descending | Select-Object -First 1
    if (-not $last) {
        # Windows did not list any dated update (Win32_QuickFixEngineering); the OS build shows the cumulative update level.
        $build = '{0}{1}' -f $OS.Version, $(if ($null -ne $Ubr) { ".$Ubr" })
        return (Warn ('Windows lists no dated updates ({0} entries). OS build {1}: compare it with the latest cumulative update' -f $all.Count, $build))
    }
    $days = [int][math]::Floor(((Get-Date) - $last.InstalledOn).TotalDays)
    $txt = '{0} installed {1:yyyy-MM-dd} ({2} days ago)' -f $last.HotFixID, $last.InstalledOn, $days
    if ($days -le $PatchMaxDays) { Pass $txt } else { Warn $txt }
}

# Undo line that puts a registry value back as it is now, or removes it if it does not exist yet.
function Add-RegUndo([string]$Path, [string]$Name) {
    $old = Get-RegValue $Path $Name
    if ($null -eq $old) { Add-Undo ('Remove-ItemProperty -LiteralPath {0} -Name {1} -ErrorAction SilentlyContinue' -f (Q $Path), (Q $Name)) }
    else { Add-Undo ('Set-ItemProperty -LiteralPath {0} -Name {1} -Value {2}' -f (Q $Path), (Q $Name), $(if ($old -is [ValueType]) { $old } else { Q "$old" })) }
}

# Used by fixes only: the old value (or its absence) goes to the undo file first.
function Set-RegDword([string]$Path, [string]$Name, [int]$Value) {
    Add-RegUndo $Path $Name
    if (-not (Test-Path -LiteralPath $Path)) { New-Item -Path $Path -Force | Out-Null }
    New-ItemProperty -LiteralPath $Path -Name $Name -Value $Value -PropertyType DWord -Force | Out-Null
}

# Security descriptor of a folder, a file or an HKLM registry key.
# Registry keys are read through .NET, without the PowerShell registry provider.
function Get-Sd([string]$Path, [switch]$Audit) {
    if ($Path -notmatch '^HKLM:\\(.+)$') {
        if ($Audit) { return (Get-Acl -LiteralPath $Path -Audit) }
        return (Get-Acl -LiteralPath $Path)
    }
    $key = [Microsoft.Win32.Registry]::LocalMachine.OpenSubKey($Matches[1])
    if (-not $key) { throw "Registry key not found: $Path" }
    $sections = if ($Audit) { 'Access, Audit' } else { 'Access' }
    try { $key.GetAccessControl([System.Security.AccessControl.AccessControlSections]$sections) } finally { $key.Close() }
}

# Allow entries of a file, folder or registry key ACL (account names).
function Get-AclAllow([string]$Path) {
    @((Get-Sd $Path).GetAccessRules($true, $true, [System.Security.Principal.NTAccount]) | Where-Object { "$($_.AccessControlType)" -eq 'Allow' })
}

# Audit entries (SACL) of a file, folder or registry key for one SID.
function Get-AuditRules([string]$Path, [string]$Sid) {
    @((Get-Sd $Path -Audit).GetAuditRules($true, $true, [System.Security.Principal.SecurityIdentifier]) | Where-Object { $_.IdentityReference.Value -eq $Sid })
}

function Test-FullControl($Ace) { "$($Ace.FileSystemRights)$($Ace.RegistryRights)" -match 'FullControl|268435456' }

# Entries of a Group Policy Registry.pol file (PReg format): [key;value;type;size;data] in UTF-16.
function Read-RegistryPol([string]$Path) {
    $b = [IO.File]::ReadAllBytes($Path)
    if ($b.Length -lt 8) { return }
    $t = [Text.Encoding]::Unicode.GetString($b, 8, $b.Length - 8)   # after the PReg header and version
    $i = 0
    while (($i = $t.IndexOf([char]'[', $i)) -ge 0) {
        $k = $t.IndexOf([char]0, $i + 1)
        $n = if ($k -ge 0) { $t.IndexOf([char]0, $k + 2) } else { -1 }
        if ($n -lt 0 -or $n + 8 -gt $t.Length) { break }
        $type = [int]$t[$n + 2] + ([int]$t[$n + 3] -shl 16)
        $size = [int]$t[$n + 5] + ([int]$t[$n + 6] -shl 16)
        $len  = [int][math]::Ceiling($size / 2)
        $data = $t.Substring($n + 8, [math]::Min($len, $t.Length - $n - 8))
        [pscustomobject]@{
            Key = $t.Substring($i + 1, $k - $i - 1); Name = $t.Substring($k + 2, $n - $k - 2); Type = $type
            Data = if ($type -eq 4 -and $data.Length -ge 2) { [int]$data[0] + ([int]$data[1] -shl 16) } else { $data.TrimEnd([char]0) }
        }
        $i = $n + 8 + $len
    }
}

# Sessions tab of a local user (Terminal Services properties of the WinNT user object). Minutes; 0 = never.
function Get-TsUserSettings([string]$User) {
    $u = [ADSI]"WinNT://$env:COMPUTERNAME/$User,user"
    $r = @{}
    foreach ($p in 'MaxDisconnectionTime', 'MaxConnectionTime', 'BrokenConnectionAction', 'ReconnectionAction') { $r[$p] = $u.InvokeGet($p) }
    $r
}

# Fix: writes Sessions-tab values of a local user ($Values: property -> number).
function Set-TsUserSettings([string]$User, $Values) {
    $u = [ADSI]"WinNT://$env:COMPUTERNAME/$User,user"
    foreach ($p in $Values.Keys) { $u.InvokeSet($p, [int]$Values[$p]) }
    $u.SetInfo()
}

#endregion

#region ---------- Writing permissions and audit entries (fixes) ----------
# Only the changed part of a security descriptor is written back (permissions or audit entries); the owner is never touched.
# The undo lines are recorded by the callers before the change.

function Save-Sd([string]$Path, $Sd) {
    if ($Path -match '^HKLM:\\(.+)$') {
        $key = [Microsoft.Win32.Registry]::LocalMachine.OpenSubKey($Matches[1], $true)
        if (-not $key) { throw "Registry key not found: $Path" }
        try { $key.SetAccessControl($Sd) } finally { $key.Close() }
    } else {
        [IO.Directory]::SetAccessControl($Path, $Sd)
    }
}

# Adds audit entries for Everyone to a folder or an HKLM key. $Rules: @{ Rights; Type } with Type Success, Failure or both.
function Add-EveryoneAudit([string]$Path, $Rules) {
    $who = [System.Security.Principal.SecurityIdentifier]$EveryoneSid
    $sd  = Get-Sd $Path -Audit
    foreach ($r in $Rules) {
        if ($Path -like 'HKLM:\*') { $sd.AddAuditRule((New-Object System.Security.AccessControl.RegistryAuditRule($who, $r.Rights, 'ContainerInherit', 'None', $r.Type))) }
        else { $sd.AddAuditRule((New-Object System.Security.AccessControl.FileSystemAuditRule($who, $r.Rights, 'ContainerInherit', 'None', $r.Type))) }
    }
    Save-Sd $Path $sd
}

# Replaces the permissions of a folder or an HKLM key: Full control for the given SIDs only, nothing inherited from the parent.
function Set-FullControlOnly([string]$Path, [string[]]$Sids) {
    $isKey = $Path -like 'HKLM:\*'
    $sd = if ($isKey) { New-Object System.Security.AccessControl.RegistrySecurity } else { New-Object System.Security.AccessControl.DirectorySecurity }
    $sd.SetAccessRuleProtection($true, $false)
    foreach ($s in $Sids) {
        $who = [System.Security.Principal.SecurityIdentifier]$s
        if ($isKey) { $sd.AddAccessRule((New-Object System.Security.AccessControl.RegistryAccessRule($who, 'FullControl', 'ContainerInherit', 'None', 'Allow'))) }
        else { $sd.AddAccessRule((New-Object System.Security.AccessControl.FileSystemAccessRule($who, 'FullControl', 'ContainerInherit, ObjectInherit', 'None', 'Allow'))) }
    }
    Save-Sd $Path $sd
}

# Adds a Full control entry for each account to a folder. Nothing is removed.
function Add-FullControl([string]$Path, [string[]]$Accounts) {
    $sd = Get-Sd $Path
    foreach ($a in $Accounts) {
        $sd.AddAccessRule((New-Object System.Security.AccessControl.FileSystemAccessRule($a, 'FullControl', 'ContainerInherit, ObjectInherit', 'None', 'Allow')))
    }
    Save-Sd $Path $sd
}

# Undo line that puts back the permissions a folder or an HKLM key has now (SDDL text).
function Get-PermUndo([string]$Path) {
    $sddl = (Get-Sd $Path).GetSecurityDescriptorSddlForm('Access')
    if ($Path -match '^HKLM:\\(.+)$') {
        '$k = [Microsoft.Win32.Registry]::LocalMachine.OpenSubKey({0}, $true); $s = New-Object System.Security.AccessControl.RegistrySecurity; $s.SetSecurityDescriptorSddlForm({1}, ''Access''); $k.SetAccessControl($s); $k.Close()' -f (Q $Matches[1]), (Q $sddl)
    } else {
        '$s = New-Object System.Security.AccessControl.DirectorySecurity; $s.SetSecurityDescriptorSddlForm({0}, ''Access''); [IO.Directory]::SetAccessControl({1}, $s)' -f (Q $sddl), (Q $Path)
    }
}

# Undo line that removes the audit entries for Everyone (the fix adds them only where there were none).
function Get-AuditUndo([string]$Path) {
    $purge = '$s.PurgeAuditRules([System.Security.Principal.SecurityIdentifier]''S-1-1-0'')'
    if ($Path -match '^HKLM:\\(.+)$') {
        '$k = [Microsoft.Win32.Registry]::LocalMachine.OpenSubKey({0}, $true); $s = $k.GetAccessControl(''Audit''); {1}; $k.SetAccessControl($s); $k.Close()' -f (Q $Matches[1]), $purge
    } else {
        '$s = [IO.Directory]::GetAccessControl({0}, ''Audit''); {1}; [IO.Directory]::SetAccessControl({0}, $s)' -f (Q $Path), $purge
    }
}

#endregion

#region ---------- Writing a parameter file (fixes) ----------

# Sets one parameter line in a section of a CyberArk parameter file (DBParm.ini): the last line of the parameter is
# replaced, or the line is added as the last line of the section. -Add: the parameter may repeat, so a line is always
# added and no line is replaced.
# No other byte of the file changes: it is read and written as Latin-1, which keeps ANSI and UTF-8 text as it is.
# A copy of the file is kept next to it, the new content is written to a second file first and read back after it
# is copied over the parameter file, and the undo file gets the reverse change of this one line.
function Edit-IniLine([string]$Path, [string]$Section, [string]$Key, [string]$Value, [switch]$Add) {
    $enc  = [Text.Encoding]::GetEncoding(28591)
    $text = $enc.GetString([IO.File]::ReadAllBytes($Path))
    if ($text.IndexOf([char]0) -ge 0) { throw "$Path is not an ANSI or UTF-8 text file: change it by hand." }
    $nl   = if ($text.Contains("`r`n")) { "`r`n" } else { "`n" }
    $new  = "$Key=$Value"
    $rows = @([regex]::Matches($text, '[^\r\n]*(\r?\n|$)') | Where-Object { $_.Length })
    $head = '^\s*\[(.*)\]\s*$'
    # The section runs from its header to the next header. Without the header, the lines before the first header count.
    $from = 0
    for ($i = 0; $i -lt $rows.Count; $i++) { if ($rows[$i].Value -match $head -and $Matches[1].Trim() -eq $Section) { $from = $i + 1; break } }
    $to = $rows.Count; $hit = -1
    for ($i = $from; $i -lt $rows.Count; $i++) {
        if ($rows[$i].Value -match $head) { $to = $i; break }
        if ($rows[$i].Value -match ('^\s*' + [regex]::Escape($Key) + '\s*=')) { $hit = $i }
    }
    if ($hit -ge 0 -and -not $Add) {
        $old = $rows[$hit].Value.TrimEnd("`r", "`n")
        if ($old.Equals($new)) { return }
        $out = $text.Remove($rows[$hit].Index, $old.Length).Insert($rows[$hit].Index, $new)
    } else {
        $old = ''
        $i = $to - 1
        while ($i -ge $from -and -not $rows[$i].Value.Trim()) { $i-- }   # the blank lines that end the section stay last
        if ($i -lt 0) { throw "$Path has no [$Section] section: change it by hand." }
        $out = $text.Insert($rows[$i].Index + $rows[$i].Length, $(if ($rows[$i].Value -match '\n\z') { $new + $nl } else { $nl + $new }))
    }
    $bak = '{0}.pamcheck-{1}' -f $Path, $Started.ToString('yyyyMMdd-HHmmss')
    if (-not (Test-Path -LiteralPath $bak)) {
        Copy-Item -LiteralPath $Path -Destination $bak
        $UndoTail.Add(('# Fallback, if the lines above are not enough: {0} as it was before the first change of this run:' -f [IO.Path]::GetFileName($Path)))
        $UndoTail.Add("#   $bak")
    }
    $tmp = "$Path.pamcheck"
    try {
        [IO.File]::WriteAllBytes($tmp, $enc.GetBytes($out))   # a full disk stops the fix here, before the parameter file is touched
        Add-Undo ('Undo-IniLine {0} {1} {2}' -f (Q $Path), (Q $new), (Q $old))
        Copy-Item -LiteralPath $tmp -Destination $Path -Force
        if (-not $enc.GetString([IO.File]::ReadAllBytes($Path)).Equals($out)) {
            [IO.File]::WriteAllBytes($Path, $enc.GetBytes($text))
            throw "$Path did not read back as written: its content from before the change was put back."
        }
    } finally {
        Remove-Item -LiteralPath $tmp -Force -ErrorAction SilentlyContinue
    }
}

#endregion

#region ---------- IIS (applicationHost.config and appcmd) ----------

$IisDir  = Join-Path $env:windir 'System32\inetsrv'
$AppCmd  = Join-Path $IisDir 'appcmd.exe'
$HttpSys = 'HKLM:\SYSTEM\CurrentControlSet\Services\HTTP\Parameters'

function Invoke-AppCmd([string[]]$Arguments) {
    $out = @(Invoke-Native $AppCmd $Arguments)
    if ($LASTEXITCODE) { throw ('appcmd: ' + ($out -join ' ')) }
    $out
}

# One IIS configuration backup per run, taken before the first IIS fix (appcmd add backup). The undo file names it as
# a fallback; the fixes record their own reverse commands, because a whole-configuration restore does not fit a server
# whose roles and features changed after the backup.
function Backup-Iis {
    if ($script:IisBackup) { return }
    $name = 'PAMCheck-' + $Started.ToString('yyyyMMdd-HHmmss')
    Invoke-AppCmd @('add', 'backup', $name) | Out-Null
    $script:IisBackup = $name
    $UndoTail.Add('# Fallback, if the lines above are not enough: the whole IIS configuration as it was before the first IIS fix of this run.')
    $UndoTail.Add('# Do not restore it while a role or feature that was installed at that time is removed: IIS would fail to load its module.')
    $UndoTail.Add(('#   & "$env:windir\System32\inetsrv\appcmd.exe" restore backup "{0}"' -f $name))
}

# Undo line that runs appcmd with these arguments.
function Add-AppCmdUndo([string[]]$Arguments) {
    Add-Undo ('& "$env:windir\System32\inetsrv\appcmd.exe" ' + (($Arguments | ForEach-Object { Q $_ }) -join ' '))
}

# Effective configuration section at an IIS path ('' = server level), as XML.
# Default: appcmd /config:* prints every attribute, default values included. -Explicit: only the values that are set.
function Get-IisSection([string]$Path, [string]$Section, [switch]$Explicit) {
    $a = @('list', 'config')
    if ($Path) { $a += $Path }
    $a += "-section:$Section"
    if (-not $Explicit) { $a += '/config:*' }
    $text = (Invoke-AppCmd $a) -join "`n"
    try { [xml]$text } catch { throw "appcmd output is not XML: $text" }
}

# IIS application by path (for example /PasswordVault): site, pool, bindings.
function Find-IisApp([string]$AppPath) {
    if (-not $AppHost) { return $null }
    foreach ($s in $AppHost.SelectNodes('/configuration/system.applicationHost/sites/site')) {
        foreach ($a in $s.SelectNodes('application')) {
            if ($a.GetAttribute('path') -ne $AppPath) { continue }
            $pool = $a.GetAttribute('applicationPool')
            return [pscustomobject]@{
                Site     = $s.GetAttribute('name')
                Path     = $AppPath
                Pool     = if ($pool) { $pool } else { 'DefaultAppPool' }
                Bindings = @($s.SelectNodes('bindings/binding') | ForEach-Object {
                    [pscustomobject]@{ Protocol = $_.GetAttribute('protocol'); Info = $_.GetAttribute('bindingInformation'); SslFlags = [int]('0' + $_.GetAttribute('sslFlags')) }
                })
            }
        }
    }
}

# Application pools with pipeline mode and the identity name used in ACLs.
function Get-IisPools {
    $root = '/configuration/system.applicationHost/applicationPools'
    $def  = $AppHost.SelectSingleNode("$root/applicationPoolDefaults")
    $defPm = if ($def) { $def.SelectSingleNode('processModel') }
    foreach ($p in $AppHost.SelectNodes("$root/add")) {
        $name = $p.GetAttribute('name')
        $mode = $p.GetAttribute('managedPipelineMode')
        if (-not $mode -and $def) { $mode = $def.GetAttribute('managedPipelineMode') }
        $pm   = $p.SelectSingleNode('processModel')
        $type = if ($pm) { $pm.GetAttribute('identityType') }
        if (-not $type -and $defPm) { $type = $defPm.GetAttribute('identityType') }
        $id = switch ($type) {
            'LocalSystem'    { 'NT AUTHORITY\SYSTEM' }
            'LocalService'   { 'NT AUTHORITY\LOCAL SERVICE' }
            'NetworkService' { 'NT AUTHORITY\NETWORK SERVICE' }
            'SpecificUser'   { $pm.GetAttribute('userName') }
            default          { "IIS APPPOOL\$name" }
        }
        [pscustomobject]@{ Name = $name; Mode = $(if ($mode) { $mode } else { 'Integrated' }); Identity = $id }
    }
}

# Certificate bound by http.sys to an IIS https binding (sslFlags 1 = SNI, 2 = central store).
# -AllowSelfSigned: a self-signed certificate is noted, not a warning (CCP: the application machines trust it).
function Test-BindingCert($Binding, [switch]$AllowSelfSigned) {
    if ($Binding.Info -notmatch '^(.*):(\d+):(.*)$') { return (Fail "Unreadable binding $($Binding.Info)") }
    $ip = $Matches[1]; $port = $Matches[2]; $hn = $Matches[3]
    if ($Binding.SslFlags -band 2) { return (Warn "$($Binding.Info): central certificate store, check the certificate manually") }
    if ($ip -in '', '*') { $ip = '0.0.0.0' }
    $key = if ($Binding.SslFlags -band 1) { "$HttpSys\SslSniBindingInfo\${hn}:$port" } else { "$HttpSys\SslBindingInfo\${ip}:$port" }
    $hash = Get-RegValue $key 'SslCertHash'
    if (-not $hash) { return (Fail "$($Binding.Info): no certificate bound") }
    $thumb = (@($hash) | ForEach-Object { '{0:X2}' -f $_ }) -join ''
    $store = Get-RegValue $key 'SslCertStoreName'
    if (-not $store) { $store = 'MY' }
    $cert = Get-ChildItem -LiteralPath "Cert:\LocalMachine\$store" | Where-Object { $_.Thumbprint -eq $thumb } | Select-Object -First 1
    if (-not $cert) { return (Fail "$($Binding.Info): certificate $thumb not found in LocalMachine\$store") }
    $days = [int][math]::Floor(($cert.NotAfter - (Get-Date)).TotalDays)
    $txt  = '{0}: {1}, issuer {2}, expires {3:yyyy-MM-dd} ({4} days)' -f $Binding.Info, $cert.Subject, $cert.Issuer, $cert.NotAfter, $days
    if ($days -lt 0) { return (Fail "$txt. Expired") }
    $warn = @()
    if ($cert.Subject -eq $cert.Issuer) { if ($AllowSelfSigned) { $txt += ', self-signed' } else { $warn += 'self-signed' } }
    else {
        $chain = New-Object System.Security.Cryptography.X509Certificates.X509Chain
        $chain.ChainPolicy.RevocationMode = [System.Security.Cryptography.X509Certificates.X509RevocationMode]::NoCheck
        if (-not $chain.Build($cert)) { $warn += 'chain not trusted: ' + (($chain.ChainStatus | ForEach-Object { $_.Status }) -join ', ') }
    }
    if ($days -lt $CertWarnDays) { $warn += "expires in $days days" }
    if ($warn.Count) { Warn ("$txt. " + ($warn -join '; ')) } else { Pass $txt }
}

#endregion

#region ---------- Server facts and mode ----------

$CS  = Get-CimInstance -ClassName Win32_ComputerSystem
$OS  = Get-CimInstance -ClassName Win32_OperatingSystem
$Ubr = Get-RegValue 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion' 'UBR'
$OsText = '{0} {1}{2}' -f "$($OS.Caption)".Trim(), $OS.Version, $(if ($null -ne $Ubr) { ".$Ubr" })
$DnsSuffix = Get-RegValue 'HKLM:\SYSTEM\CurrentControlSet\Services\Tcpip\Parameters' 'NV Domain'
$Fqdn = if ($DnsSuffix) { "$HostName.$DnsSuffix" } else { $HostName }
$LocalIPs = @(Get-NetIPAddress -AddressFamily IPv4 -ErrorAction SilentlyContinue |
    Where-Object { $_.IPAddress -notlike '127.*' -and $_.IPAddress -notlike '169.254.*' } | ForEach-Object { $_.IPAddress })
$RunMode    = if ($Mode) { $Mode } elseif ($CS.PartOfDomain) { 'Domain' } else { 'Workgroup' }
$ModeSource = if ($Mode) { 'set by -Mode' } else { 'detected' }
$Membership = if ($CS.PartOfDomain) { "Domain $($CS.Domain)" } else { "Workgroup $($CS.Domain)" }

try {
    Write-RunLog "PAMCheck $ScriptVersion on $HostName, user $env:USERDOMAIN\$env:USERNAME, $Membership, mode $RunMode ($ModeSource), AuditOnly=$([bool]$AuditOnly), Diag=$([bool]$Diag)"
} catch {
    throw "Cannot write the log next to the script ($OutDir). Copy PAMCheck.ps1 to a writable local folder and run it again."
}
$LastBoot = if ($OS.LastBootUpTime) { '{0:yyyy-MM-dd HH:mm}' -f $OS.LastBootUpTime } else { 'unknown' }
Write-RunLog ('{0}; last boot {1}; PowerShell {2}, language mode {3}, culture {4}, UI culture {5}' -f $OsText, $LastBoot, $PSVersionTable.PSVersion,
    $ExecutionContext.SessionState.LanguageMode, (Get-Culture).Name, (Get-UICulture).Name)
Write-Host ''
Write-Host "CyberArk PAM check $ScriptVersion (Max Karpenko)" -ForegroundColor Cyan
Write-Host ('Host       : {0} - {1}' -f $HostName, $OsText)
Write-Host ('Membership : {0} (check mode {1}, {2})' -f $Membership, $RunMode, $ModeSource)
if ($AuditOnly) {
    Write-Host ('Run        : audit only - no questions, no changes, no restarts' + $(if ($Diag) { ' (-Diag is always read-only: run again without it for the fixes)' }))
} else {
    Write-Host 'Run        : interactive - automatic fixes are offered as Y/N after the audit'
}

#endregion

#region ---------- Shared: docs, policy keys, IIS configuration, other components ----------
# Docs: CyberArk PAM Self-Hosted 15.2 (hardening, post-installation, best practice).

$D152      = 'https://docs.cyberark.com/pam-self-hosted/15.2/en/content'
$DocFund   = "$D152/security/security%20fundamentals-introduction.htm"
$TsPolicy  = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows NT\Terminal Services'
$TsUserPolicy = 'HKCU:\Software\Policies\Microsoft\Windows NT\Terminal Services'
$SysPolicy = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System'
$LsaKey    = 'HKLM:\SYSTEM\CurrentControlSet\Control\Lsa'
# In a domain, policy settings are fixed in the hardening GPO, never locally.
$PolicyManual = if ($RunMode -eq 'Domain') { 'Manual-GPO' } else { 'Manual' }
$PolicyAuto   = if ($RunMode -eq 'Domain') { 'Manual-GPO' } else { 'Auto' }
$AdminsName   = Get-SidName 'S-1-5-32-544' 'BUILTIN\Administrators'
$SystemName   = Get-SidName 'S-1-5-18' 'NT AUTHORITY\SYSTEM'
$EveryoneSid  = 'S-1-1-0'

$AppHost = $null
$AppHostFile = Join-Path $IisDir 'config\applicationHost.config'
if (Test-Path -LiteralPath $AppHostFile) {
    try { $AppHost = [xml](Get-Content -LiteralPath $AppHostFile -Raw) }
    catch {
        Write-Host "IIS configuration is not readable: $($_.Exception.Message)" -ForegroundColor Yellow
        Write-RunLog "applicationHost.config is not readable: $($_.Exception.Message)"
    }
}

# CPM, PSM and the Credential Provider are detected here for the shared-server rules; each has its own section below.
$OnServer = [ordered]@{}
$OtherSvc = [ordered]@{
    CPM = 'CyberArk Password Manager', 'Idira Password Manager'
    PSM = 'Cyber-Ark Privileged Session Manager', 'CyberArk Privileged Session Manager', 'Idira Privileged Session Manager'
    CCP = 'CyberArk Application Password Provider', 'Idira Application Password Provider'
}
foreach ($n in $OtherSvc.Keys) {
    $svc = Get-Svc $OtherSvc[$n]
    if (-not $svc) { continue }
    $exe = Get-ExePath $svc.PathName
    $OnServer[$n] = [pscustomobject]@{
        Name = $n; Version = "$((Get-Item -LiteralPath $exe -ErrorAction SilentlyContinue).VersionInfo.ProductVersion)"
        Role = 'Detected, no checks in this version'; Dir = Split-Path -Parent $exe
    }
}
# The CCP is the Credential Provider service plus the AIMWebService application; the service alone is a Credential Provider.
$CcpApp = Find-IisApp '/AIMWebService'
if ($CcpApp -and -not $OnServer.CCP) {
    $OnServer.CCP = [pscustomobject]@{ Name = 'CCP'; Version = ''; Role = 'AIMWebService without the Credential Provider service'; Dir = '' }
}
if ($OnServer.CCP -and -not $CcpApp) { $OnServer.CCP.Role = 'Credential Provider service without the AIMWebService application' }

#endregion

#region ---------- Windows hardening tests shared by PVWA, CPM and PSM ----------
# PVWA_Hardening.ps1 and CPM_Hardening.ps1 apply the same Windows settings. Each component keeps its own
# check IDs, texts and doc links and calls these tests.

# Roles and features the hardening removes (Windows feature names of the documented display names).
# The documented "Application Server" role does not exist on Windows Server 2016 and later, so it has no entry.
$NoFeatures = 'DirectAccess-VPN', 'Routing', 'Web-Application-Proxy', 'Web-Log-Libraries', 'Web-Http-Tracing',
    'Web-CertProvider', 'Web-Client-Auth', 'Web-Digest-Auth', 'Web-Cert-Auth', 'Web-IP-Security', 'Web-Url-Auth',
    'Web-Includes', 'Web-WebSockets', 'WDS*', 'GPMC', 'Web-WHC', 'InkAndHandwritingServices', 'Server-Media-Foundation',
    'CMAK', 'RSAT*', 'Telnet-Client', 'Windows-Internal-Database', 'FS-SMB1*'
# Features of that list the CPM may need: Telnet Client for the telnet plugin, SMB 1.0 for old targets (Windows XP, 2003).
$CpmFeatures = 'Telnet-Client', 'FS-SMB1', 'FS-SMB1-CLIENT', 'FS-SMB1-SERVER'
# Audit entries for Everyone that the hardening adds: registry keys (Success), hive folders (Failure for reading, both for changes).
$RegAudit = @{ Rights = 'SetValue'; Type = 'Success' }, @{ Rights = 'CreateSubKey, CreateLink, Delete, ChangePermissions, ReadPermissions'; Type = 'Success' }
$DirAudit = @{ Rights = 'ReadData, ReadExtendedAttributes, ExecuteFile, ReadAttributes'; Type = 'Failure' },
    @{ Rights = 'DeleteSubdirectoriesAndFiles, Write, Delete, ChangePermissions, TakeOwnership'; Type = 'Success, Failure' }
# Advanced audit policy: subcategory (auditpol English name) -> 1 Success, 2 Failure, 3 Success and Failure.
$AuditPolicy = [ordered]@{}
foreach ($n in 'Credential Validation', 'Other Account Logon Events', 'Application Group Management',
    'Computer Account Management', 'Distribution Group Management', 'Other Account Management Events',
    'Security Group Management', 'User Account Management', 'Account Lockout', 'Logoff', 'Logon', 'Network Policy Server',
    'Other Logon/Logoff Events', 'Special Logon', 'Application Generated', 'Certification Services', 'File Share',
    'File System', 'Kernel Object', 'Registry', 'SAM', 'Audit Policy Change', 'Authentication Policy Change',
    'Authorization Policy Change', 'Filtering Platform Policy Change', 'MPSSVC Rule-Level Policy Change',
    'Non Sensitive Privilege Use', 'Other System Events', 'Security State Change', 'Security System Extension',
    'System Integrity') { $AuditPolicy[$n] = 3 }
$AuditPolicy['Detailed File Share'] = 2; $AuditPolicy['Removable Storage'] = 1; $AuditPolicy['Sensitive Privilege Use'] = 2
$AuditBits  = @{ 'No Auditing' = 0; 'Success' = 1; 'Failure' = 2; 'Success and Failure' = 3 }
$AuditNames = 'No Auditing', 'Success', 'Failure', 'Success and Failure'
# Remote Desktop Services policy values (Terminal Services policy key); -1 = any value above 0.
$RdsPolicy = [ordered]@{
    fDisableAutoReconnect = 1; KeepAliveEnable = 1; KeepAliveInterval = 1; fDisableForcibleLogoff = 1; Shadow = 4
    fDisableClip = 1; fDisableCcm = 1; fDisableCdm = 1; fDisableLPT = 1; fDisablePNPRedir = 1; fWritableTSCCPermTab = 0
    fEncryptRPCTraffic = 1; MinEncryptionLevel = 3; fResetBroken = 1; MaxIdleTime = -1; MaxDisconnectionTime = -1
    DeleteTempDirsOnExit = 1; PerSessionTempDir = 1
}
# The docs mark every other RDS setting as "not available in the local policy settings":
# out of a domain only these four are expected (remote control, clipboard, end session at limits, idle limit).
$RdsLocal = 'Shadow', 'fDisableClip', 'fResetBroken', 'MaxIdleTime'
# Services the hardening disables: service name -> display name.
$NoServices = [ordered]@{
    RemoteAccess = 'Routing and Remote Access'; SCardSvr = 'Smart Card'; SCPolicySvc = 'Smart Card Removal Policy'
    SNMPTRAP = 'SNMP Trap'; sacsvr = 'Special Administration Console Helper'; WerSvc = 'Windows Error Reporting Service'
}
# SCHANNEL defaults when no registry value is set: Windows Server 2019/2022; TLS 1.3 exists from Server 2022 (build 20348).
$TlsDefaults = [ordered]@{ 'SSL 3.0' = $false; 'TLS 1.0' = $true; 'TLS 1.1' = $true; 'TLS 1.2' = $true
    'TLS 1.3' = ([version]"$($OS.Version)" -ge [version]'10.0.20348') }
$SchKey   = 'HKLM:\SYSTEM\CurrentControlSet\Control\SecurityProviders\SCHANNEL\Protocols'
$SaverKey = 'HKCU:\Software\Policies\Microsoft\Windows\Control Panel\Desktop'
# Event logs: local configuration (MaxSize in bytes, Microsoft Learn: Eventlog key) and the Event Log Service policy
# of Administrative Templates (MaxSize in KB).
$EvLogKey = 'HKLM:\SYSTEM\CurrentControlSet\Services\EventLog'
$EvPolKey = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\EventLog'
$CfgDir   = Join-Path $env:windir 'System32\config'
# Network adapter items. Kept: Client for Microsoft Networks, File and Printer Sharing, IPv4, NIC teaming.
# Switched off by the fix: the Microsoft discovery protocols (and QoS on PVWA, whose doc names the three items to keep).
# IPv6 and third-party items (for example an endpoint security filter) are reported and left to the administrator.
$BindKeep   = 'ms_msclient', 'ms_server', 'ms_tcpip', 'ms_implat'
$BindRemove = 'ms_lltdio', 'ms_rspndr', 'ms_lldp'
# Resultant Set of Policy keys (Get-Rsop) of the policy settings these tests read.
$TsRsop     = 'pol:Software\Policies\Microsoft\Windows NT\Terminal Services\'
# Event logs: Security Settings > Event Log (evlog) and Administrative Templates > Event Log Service, which wins when
# set (Microsoft Learn, Policy CSP EventLogService: not configured = the locally configured value).
$EvLogRsop  = @(foreach ($t in 0, 1, 2) { "evlog:${t}:MaximumLogSize"; "evlog:${t}:AuditLogRetentionPeriod" }) +
    @(foreach ($n in 'Application', 'Security', 'System') { "pol:Software\Policies\Microsoft\Windows\EventLog\$n\MaxSize"; "pol:Software\Policies\Microsoft\Windows\EventLog\$n\Retention" })
$AuditRsop  = 'cse:{F3CCC681-B74C-4060-9F26-CD84525DCA2A}', 'regval:System\CurrentControlSet\Control\Lsa\SCENoApplyLegacyAuditPolicy'
$RenameRsop = 'str:NewAdministratorName', 'str:NewGuestName'

# SCHANNEL state of one protocol on the Server or Client side: on, off, or the Windows default.
function Get-TlsState([string]$Proto, [string]$Side = 'Server') {
    $k = "$SchKey\$Proto\$Side"
    $en = Get-RegValue $k 'Enabled'; $dbd = Get-RegValue $k 'DisabledByDefault'
    if ($null -eq $en -and $null -eq $dbd) { return $(if ($TlsDefaults[$Proto]) { 'on (default)' } else { 'off (default)' }) }
    if (($null -ne $en -and [int64]$en -eq 0) -or ($null -ne $dbd -and [int64]$dbd -ne 0)) { 'off' } else { 'on' }
}

function Get-TlsStates([string]$Side = 'Server') { $s = [ordered]@{}; foreach ($p in $TlsDefaults.Keys) { $s[$p] = Get-TlsState $p $Side }; $s }

# Fix: SCHANNEL server side, switches off the old versions that are still on. TLS 1.3 and the client side are not touched;
# TLS 1.2 is switched on only when asked (PVWA) and only if it is off.
function Disable-OldTls([switch]$EnableTls12) {
    foreach ($p in 'SSL 3.0', 'TLS 1.0', 'TLS 1.1') {
        if ((Get-TlsState $p) -notlike 'on*') { continue }
        Set-RegDword "$SchKey\$p\Server" 'Enabled' 0
        Set-RegDword "$SchKey\$p\Server" 'DisabledByDefault' 1
    }
    if ($EnableTls12 -and (Get-TlsState 'TLS 1.2') -notlike 'on*') {
        Set-RegDword "$SchKey\TLS 1.2\Server" 'Enabled' 1
        Set-RegDword "$SchKey\TLS 1.2\Server" 'DisabledByDefault' 0
    }
    'Restart needed: applies to new connections once the services that use TLS restart (a reboot covers them all); the script restarts nothing.'
}

# Registry policy values that differ from a table of expected values (-1 = any value above 0).
function Get-PolicyDiff([string]$Key, $Table) {
    foreach ($n in $Table.Keys) {
        $v = Get-RegValue $Key $n; $want = $Table[$n]
        if ($null -eq $v -or ($want -lt 0 -and [int64]$v -le 0) -or ($want -ge 0 -and [int64]$v -ne $want)) { '{0}={1}' -f $n, (Fmt $v) }
    }
}

function Format-States($States) { (@($States.Keys) | ForEach-Object { '{0}={1}' -f $_, $States[$_] }) -join ', ' }

# Installed features of the hardening list.
function Get-NoFeatures {
    @(Get-WindowsFeature | Where-Object { $_.Installed } | ForEach-Object { $_.Name } |
        Where-Object { $f = $_; @($NoFeatures | Where-Object { $f -like $_ }).Count })
}

# Fix: removes the features Test-Roles reports as installed without a use. The ones in $Used stay.
function Remove-Roles([string[]]$Used) {
    $rm = @(Get-NoFeatures | Where-Object { $_ -notin $Used })
    if (-not $rm.Count) { return }
    Add-Undo ('Install-WindowsFeature -Name ' + (($rm | ForEach-Object { Q $_ }) -join ', '))
    $r = Uninstall-WindowsFeature -Name $rm
    if ("$($r.RestartNeeded)" -ne 'No') { 'Restart needed: Windows asks for a restart to finish the removal; the script does not restart.' }
}

# $Used: features a CyberArk function on this server may need (WARN instead of FAIL).
function Test-Roles([string[]]$Used) {
    $found = @(Get-NoFeatures)
    if (-not $found.Count) { return (Pass 'None installed') }
    $extra = @($found | Where-Object { $_ -notin $Used })
    $keep  = @($found | Where-Object { $_ -in $Used })
    $txt = @()
    if ($extra.Count) { $txt += 'Installed: ' + ($extra -join ', ') }
    if ($keep.Count) { $txt += 'Remove unless used (CPM telnet plugin, SMB 1.0 for old CPM targets, CCP client certificates): ' + ($keep -join ', ') }
    $txt = $txt -join '. '
    if (-not $extra.Count) { Warn $txt }
    elseif ($OnServer.PSM) { Warn "PSM on this server, review before removing (role validation may affect PSM). $txt" }
    else { Fail $txt }
}

function Test-ScreenSaver {
    $a = Get-RegValue $SaverKey 'ScreenSaveActive'; $s = Get-RegValue $SaverKey 'ScreenSaverIsSecure'
    $t = Get-RegValue $SaverKey 'ScreenSaveTimeOut'; $f = Get-RegValue $SaverKey 'SCRNSAVE.EXE'
    $txt = 'ScreenSaveActive={0}, ScreenSaverIsSecure={1}, ScreenSaveTimeOut={2}, SCRNSAVE.EXE={3}' -f (Fmt $a), (Fmt $s), (Fmt $t), (Fmt $f)
    if ("$a" -eq '1' -and "$s" -eq '1' -and "$t" -match '^\d+$' -and [int]"$t" -gt 0 -and [int]"$t" -le 600 -and "$f") { Pass $txt } else { Fail $txt }
}

# Advanced audit policy in effect: subcategory (auditpol English name) -> 0 to 3. The subcategory GUIDs are kept for the fix.
$AuditGuid = @{}
function Get-AuditNow {
    $now = @{}
    foreach ($r in @(Invoke-Native 'auditpol.exe' @('/get', '/category:*', '/r') | Where-Object { $_ -match ',' } | ConvertFrom-Csv)) {
        $set = "$($r.'Inclusion Setting')".Trim()
        if ($AuditBits.ContainsKey($set)) { $now["$($r.Subcategory)".Trim()] = $AuditBits[$set]; $AuditGuid["$($r.Subcategory)".Trim()] = "$($r.'Subcategory GUID')".Trim() }
    }
    $now
}

# Fix: adds the missing Success and Failure settings of the documented subcategories (auditpol /set). A wider setting is kept.
# The whole audit policy is saved first (auditpol /backup) for the undo file.
function Repair-AuditPolicy {
    $bak = "${OutBase}_auditpol.csv"
    $out = @(Invoke-Native 'auditpol.exe' @('/backup', "/file:$bak"))
    if ($LASTEXITCODE -or -not (Test-Path -LiteralPath $bak)) { throw ('auditpol /backup failed: ' + ($out -join ' ')) }
    Add-Undo ('auditpol.exe /restore {0}' -f (Q "/file:$bak"))
    if ("$(Get-RegValue $LsaKey 'SCENoApplyLegacyAuditPolicy')" -ne '1') { Set-RegDword $LsaKey 'SCENoApplyLegacyAuditPolicy' 1 }
    $now = Get-AuditNow
    foreach ($k in $AuditPolicy.Keys) {
        $need = $AuditPolicy[$k]
        if ($now.ContainsKey($k) -and ($now[$k] -band $need) -eq $need) { continue }
        # The subcategory is passed by its GUID: no spaces in the argument and no dependence on the display language.
        $id = if ($AuditGuid[$k] -match '^\{[0-9A-Fa-f-]{36}\}$') { $AuditGuid[$k] } else { $k }
        $a = @('/set', "/subcategory:$id") + @(if ($need -band 1) { '/success:enable' }) + @(if ($need -band 2) { '/failure:enable' })
        $out = @(Invoke-Native 'auditpol.exe' $a)
        if ($LASTEXITCODE) { throw ("auditpol /set failed for ${k}: " + ($out -join ' ')) }
    }
}

function Test-AuditPolicy {
    $now = Get-AuditNow
    if (-not $now.Count) { return (Warn 'auditpol output not recognized (this check needs an English OS); check Advanced Audit Policy manually') }
    $bad = @()
    if ("$(Get-RegValue $LsaKey 'SCENoApplyLegacyAuditPolicy')" -ne '1') { $bad += 'Force subcategory settings=off' }
    foreach ($k in $AuditPolicy.Keys) {
        $need = $AuditPolicy[$k]
        if (-not $now.ContainsKey($k)) { $bad += "$k=not found" }
        elseif (($now[$k] -band $need) -ne $need) { $bad += '{0}={1}' -f $k, $AuditNames[$now[$k]] }
    }
    if ($bad.Count) { Fail ('{0} of 35 settings differ: {1}' -f $bad.Count, ($bad -join '; ')) }
    else { Pass 'Subcategory override on; 34 subcategories as documented or wider' }
}

# -NeedRole: the check applies only when the Remote Desktop Services role is installed (PVWA).
# Workgroup: only the settings the docs list as available in the local policy; Domain: the whole GPO table.
function Test-RdsPolicy([switch]$NeedRole) {
    if ($OnServer.PSM) { return (NA 'PSM on this server: Remote Desktop Services settings follow the PSM hardening (IsPSMInstalled=True)') }
    if ($NeedRole) {
        $f = Get-WindowsFeature -Name 'Remote-Desktop-Services'
        if (-not ($f -and $f.Installed)) { return (NA 'Remote Desktop Services role is not installed') }
    }
    $want = [ordered]@{}
    foreach ($n in $RdsPolicy.Keys) { if ($RunMode -eq 'Domain' -or $n -in $RdsLocal) { $want[$n] = $RdsPolicy[$n] } }
    $scope = if ($RunMode -eq 'Domain') { 'GPO values' } else { 'values available in the local policy' }
    $src = Get-RdsSource $want
    $bad = @($src.Keys | Where-Object { -not $src[$_] } | ForEach-Object { '{0}={1}' -f $_, (Fmt (Get-RegValue $TsPolicy $_)) })
    $usr = @($src.Keys | Where-Object { $src[$_] -eq 'user' })
    $note = if ($usr.Count) { '. Set in the user policy, where the CPM and PVWA hardening writes them: ' + ($usr -join ', ') }
    if ($bad.Count) { Fail ('{0} of {1} {2} differ: {3}{4}' -f $bad.Count, $want.Count, $scope, ($bad -join ', '), $note) }
    else { Pass ('All {0} {1} set{2}' -f $want.Count, $scope, $note) }
}

# A policy value against the expected one (-1 = any value above 0).
function Test-PolicyValue($Value, [int64]$Want) {
    if ($null -eq $Value -or "$Value" -notmatch '^-?\d+$') { return $false }
    if ($Want -lt 0) { [int64]$Value -gt 0 } else { [int64]$Value -eq $Want }
}

# Where each RDS setting of the table is set: 'machine' (Terminal Services policy key), 'user' or $null. Out of a domain
# the CPM and PVWA hardening (step RemoteDesktopServices) writes them to the user part of the local policy
# (GroupPolicy\User\Registry.pol); a domain GPO can set them in User Configuration too (current user's policy key).
function Get-RdsSource($Want) {
    $file = @{}
    $pol = Join-Path $env:windir 'System32\GroupPolicy\User\Registry.pol'
    if (Test-Path -LiteralPath $pol) {
        foreach ($e in @(Read-RegistryPol $pol)) { if ($e.Key -eq 'Software\Policies\Microsoft\Windows NT\Terminal Services') { $file[$e.Name] = $e.Data } }
    }
    $r = [ordered]@{}
    foreach ($n in $Want.Keys) {
        $w = $Want[$n]
        $r[$n] = if (Test-PolicyValue (Get-RegValue $TsPolicy $n) $w) { 'machine' }
                 elseif ((Test-PolicyValue (Get-RegValue $TsUserPolicy $n) $w) -or ($file.ContainsKey($n) -and (Test-PolicyValue $file[$n] $w))) { 'user' }
    }
    $r
}

# Fix, out of a domain: writes the settings that have a documented value and are set nowhere to the Terminal Services
# policy key. The docs give no value for the idle session limit, so the operator is asked for it.
function Set-RdsLocalPolicy {
    $want = [ordered]@{}
    foreach ($n in $RdsLocal) { $want[$n] = $RdsPolicy[$n] }
    $src = Get-RdsSource $want
    $wrote = 0
    foreach ($n in $RdsLocal) {
        if ($src[$n] -or $RdsPolicy[$n] -lt 0) { continue }
        Set-RegDword $TsPolicy $n $RdsPolicy[$n]; $wrote++
    }
    if (-not $src['MaxIdleTime']) {
        $min = "$(Read-Host '  Idle session limit in minutes (the docs give no value; the CPM and PVWA hardening scripts set 30; Enter leaves it unset)')".Trim()
        if ($min -notmatch '^\d{1,4}$' -or [int]$min -le 0) {
            $txt = 'The idle session limit is left unset: the docs give no value. Set "Set time limit for active but idle Remote Desktop Services sessions" by hand.'
            if (-not $wrote) { return "Not changed: $txt" }
            return $txt
        }
        Set-RegDword $TsPolicy 'MaxIdleTime' ([int]$min * 60000)
    }
    'Written to the Terminal Services policy registry key; gpedit.msc does not show values set this way.'
}

# Size now (Event Log service) and configured size. The Event Log Service policy wins over the local configuration
# (Microsoft Learn, Policy CSP EventLogService; KB 957662), which Security Settings > Event Log of a GPO also writes
# ([MS-GPSB] 3.2.5.5). A size set by a GPO can be in the configuration but not yet in use.
function Test-EventLogs {
    $bad = 0
    $txt = foreach ($n in 'Application', 'Security', 'System') {
        $l = Get-WinEvent -ListLog $n
        $kb = [int64]($l.MaximumSizeInBytes / 1KB)
        $pol = Get-RegValue "$EvPolKey\$n" 'MaxSize'
        $reg = Get-RegValue "$EvLogKey\$n" 'MaxSize'
        $cfg = $kb; $src = ''
        if ($null -ne $pol) { $cfg = [int64]$pol; $src = 'policy' }
        elseif ($null -ne $reg) { $r = [int64]$reg; if ($r -lt 0) { $r += 4294967296 }; $cfg = [int64]($r / 1KB); $src = 'configured' }
        if ([math]::Min($kb, $cfg) -lt 100032 -or "$($l.LogMode)" -ne 'Circular') { $bad++ }
        '{0} {1} KB {2}{3}' -f $n, $kb, $l.LogMode, $(if ($cfg -ne $kb) { ' ({0} {1} KB)' -f $src, $cfg })
    }
    if ($bad) { Fail ($txt -join ', ') } else { Pass ($txt -join ', ') }
}

# Through the log configuration object of Get-WinEvent and SaveChanges (Microsoft Learn, Get-WinEvent, example "Configure
# the classic Security log"). Limit-EventLog can write only the registry configuration, and the Event Log service
# then keeps the old size.
function Repair-EventLogs {
    foreach ($n in 'Application', 'Security', 'System') {
        $l = Get-WinEvent -ListLog $n
        $mode = "$($l.LogMode)"
        if ($l.MaximumSizeInBytes -ge 100032KB -and $mode -eq 'Circular') { continue }
        Add-Undo ('wevtutil.exe sl {0} /ms:{1} /rt:{2} /ab:{3}' -f $n, $l.MaximumSizeInBytes, "$($mode -ne 'Circular')".ToLower(), "$($mode -eq 'AutoBackup')".ToLower())
        if ($l.MaximumSizeInBytes -lt 100032KB) { $l.MaximumSizeInBytes = 100032KB }
        $l.LogMode = 'Circular'
        $l.SaveChanges()
    }
}

# Keys and folders the hardening audits that have no audit entry for Everyone: label -> path.
function Get-NoAudit {
    $paths = [ordered]@{ 'HKLM\SOFTWARE' = 'HKLM:\SOFTWARE'; 'HKLM\SYSTEM' = 'HKLM:\SYSTEM'; 'System32\Config' = $CfgDir; 'Config\RegBack' = (Join-Path $CfgDir 'RegBack') }
    $miss = [ordered]@{}
    foreach ($k in $paths.Keys) {
        if ($k -eq 'Config\RegBack' -and -not (Test-Path -LiteralPath $paths[$k])) { continue }
        if (-not @(Get-AuditRules $paths[$k] $EveryoneSid).Count) { $miss[$k] = $paths[$k] }
    }
    $miss
}

function Test-RegFileAudit {
    $miss = Get-NoAudit
    if ($miss.Count) { Fail ('No audit entries for Everyone: ' + (@($miss.Keys) -join ', ')) } else { Pass 'Everyone audit entries present' }
}

# Fix: adds the documented audit entries for Everyone where there are none.
function Add-RegFileAudit {
    Write-Host '  Adding the audit entries: on the registry keys this can take a few minutes...'
    $miss = Get-NoAudit
    foreach ($k in @($miss.Keys)) {
        $p = $miss[$k]
        if (@(Get-AuditRules $p $EveryoneSid).Count) { continue }   # RegBack inherits the entries once System32\Config has them
        Add-Undo (Get-AuditUndo $p)
        Add-EveryoneAudit $p $(if ($p -like 'HKLM:\*') { $RegAudit } else { $DirAudit })
    }
}

# Winreg key and hive folders whose permissions differ from the hardening: path, the SIDs that keep Full control, findings.
function Get-PermIssues {
    $adm = 'S-1-5-32-544'; $sys = 'S-1-5-18'
    $rules = [ordered]@{
        'Winreg'          = @('HKLM:\SYSTEM\CurrentControlSet\Control\SecurePipeServers\winreg', @($adm))
        'System32\Config' = @($CfgDir, @($adm, $sys))
        'Config\RegBack'  = @((Join-Path $CfgDir 'RegBack'), @($adm, $sys))
    }
    foreach ($k in $rules.Keys) {
        $p = $rules[$k][0]; $sids = $rules[$k][1]
        if ($k -eq 'Config\RegBack' -and -not (Test-Path -LiteralPath $p)) { continue }
        $allowed = @($sids | ForEach-Object { if ($_ -eq $adm) { $AdminsName } else { $SystemName } })
        $acl = Get-AclAllow $p
        $other = @($acl | ForEach-Object { $_.IdentityReference.Value } | Where-Object { $_ -notin $allowed } | Sort-Object -Unique)
        $noFull = @($allowed | Where-Object { $w = $_; -not @($acl | Where-Object { $_.IdentityReference.Value -eq $w -and (Test-FullControl $_) }).Count })
        $txt = @(if ($other.Count) { '{0}: also {1}' -f $k, ($other -join ', ') }) + @(if ($noFull.Count) { '{0}: no Full control for {1}' -f $k, ($noFull -join ', ') })
        if ($txt.Count) { [pscustomobject]@{ Path = $p; Sids = $sids; Text = $txt } }
    }
}

function Test-RegFilePerms {
    $bad = @(Get-PermIssues | ForEach-Object { $_.Text })
    if ($bad.Count) { Fail ($bad -join '; ') } else { Pass 'Winreg: Administrators only; Config and RegBack: Administrators and SYSTEM only' }
}

# Fix: the keys and folders that differ get Full control for the documented accounts only, as the hardening leaves them.
function Set-RegFilePerms {
    foreach ($i in @(Get-PermIssues)) {
        Add-Undo (Get-PermUndo $i.Path)
        Set-FullControlOnly $i.Path $i.Sids
    }
}

function Test-NoServices {
    $on = @(foreach ($n in $NoServices.Keys) {
        $s = Get-Svc @($n, $NoServices[$n])
        if ($s -and $s.StartMode -ne 'Disabled') { '{0} ({1}, {2})' -f $s.Name, $s.StartMode, $s.State }
    })
    if (-not $on.Count) { Pass 'All six are disabled or not installed' }
    elseif ($OnServer.PSM) { Warn ('PSM on this server, review before disabling: ' + ($on -join ', ')) }
    else { Fail ('Not disabled: ' + ($on -join ', ')) }
}

function Disable-NoServices {
    foreach ($n in $NoServices.Keys) {
        $s = Get-Svc @($n, $NoServices[$n])
        if ($s -and $s.StartMode -ne 'Disabled') {
            Add-Undo ('Set-Service -Name {0} -StartupType {1}{2}' -f (Q $s.Name), $(if ($s.StartMode -eq 'Auto') { 'Automatic' } else { $s.StartMode }),
                $(if ($s.State -eq 'Running') { '; Start-Service -Name ' + (Q $s.Name) }))
            Set-Service -Name $s.Name -StartupType Disabled
            if ($s.State -eq 'Running') { Stop-Service -Name $s.Name -Force }
        }
    }
}

# Enabled adapter items outside the kept list, on connected adapters.
# -All: PVWA, where the doc names the three items to keep, so QoS counts too.
# Default: CPM and PSM, where the docs restrict protocols only, so QoS (a service) is not counted.
function Get-ExtraBindings([switch]$All) {
    $up = @(Get-NetAdapter | Where-Object { "$($_.Status)" -eq 'Up' } | ForEach-Object { $_.Name })
    if (-not $up.Count) { return }
    $keep = @($BindKeep) + @(if (-not $All) { 'ms_pacer' })
    Get-NetAdapterBinding -Name $up | Where-Object { $_.Enabled -and $_.ComponentID -notin $keep }
}

function Test-Bindings([switch]$All) {
    if (-not @(Get-NetAdapter | Where-Object { "$($_.Status)" -eq 'Up' }).Count) { return (Warn 'No connected network adapter found') }
    $extra = @(Get-ExtraBindings -All:$All)
    if (-not $extra.Count) { return (Pass 'No extra protocols, services or clients on the connected adapters') }
    $remove = @($BindRemove) + @(if ($All) { 'ms_pacer' })
    $txt = ($extra | ForEach-Object { '{0}: {1} ({2})' -f $_.Name, $_.DisplayName, $_.ComponentID }) -join '; '
    if (@($extra | Where-Object { $_.ComponentID -in $remove }).Count) { Fail "Enabled: $txt" }
    else { Warn "Enabled: $txt. Disable it unless it is required" }
}

# The fix switches off only the Microsoft discovery protocols (and QoS with -All): never IPv4, IPv6,
# the Microsoft client and file sharing, NIC teaming or a third-party item.
function Disable-ExtraBindings([switch]$All) {
    $remove = @($BindRemove) + @(if ($All) { 'ms_pacer' })
    foreach ($b in @(Get-ExtraBindings -All:$All | Where-Object { $_.ComponentID -in $remove })) {
        Add-Undo ('Enable-NetAdapterBinding -Name {0} -ComponentID {1}' -f (Q $b.Name), (Q $b.ComponentID))
        Disable-NetAdapterBinding -Name $b.Name -ComponentID $b.ComponentID
    }
    'IPv6 and third-party items are not changed by the script.'
}

function Test-Antivirus {
    $mp = try { Get-MpComputerStatus } catch { $null }
    if ($mp -and $mp.AntivirusEnabled -and $mp.RealTimeProtectionEnabled) { Pass ('Microsoft Defender real-time protection on, signatures {0:yyyy-MM-dd}' -f $mp.AntivirusSignatureLastUpdated) }
    else { Warn 'Microsoft Defender real-time protection is off or not installed: confirm another antivirus is installed and updated' }
}

function Test-Renamed {
    $a = Get-BuiltinUser 500; $g = Get-BuiltinUser 501
    $txt = 'RID 500={0}, RID 501={1}' -f (Fmt $a.Name), (Fmt $g.Name)
    if ($a.Name -eq 'Administrator' -or $g.Name -eq 'Guest') { Warn $txt } else { Pass $txt }
}

# Effective AppLocker policy: enforced rule collections with rules, and the Application Identity service.
function Get-AppLockerState {
    $p = try { Get-AppLockerPolicy -Effective } catch { $null }
    $col = @(if ($p) { $p.RuleCollections })
    $svc = Get-Svc 'AppIDSvc'
    [pscustomobject]@{
        Enforced = @($col | Where-Object { "$($_.EnforcementMode)" -eq 'Enabled' -and $_.Count -gt 0 } | ForEach-Object { "$($_.RuleCollectionType)" })
        Running  = [bool]($svc -and $svc.State -eq 'Running')
        Text     = $(if ($col.Count) { ($col | ForEach-Object { '{0}={1} ({2} rules)' -f $_.RuleCollectionType, $_.EnforcementMode, $_.Count }) -join ', ' } else { 'No AppLocker rules' }) +
            '; Application Identity service ' + $(if ($svc) { $svc.State } else { 'not found' })
    }
}

function Test-AppLocker {
    $a = Get-AppLockerState
    if ($a.Enforced.Count -and $a.Running) { Pass $a.Text } else { Warn $a.Text }
}

# Programs that belong on a component server (regex of display names): the CyberArk packages, Microsoft runtimes,
# Microsoft Edge (part of Windows Server 2022) and the prerequisites each component installs.
# VcXsrv: present on a clean PSM 14.6 server after the PSM installation alone (not in the docs).
# A shared server allows the programs of every component on it.
$SoftwareAllowed = @{
    Base = '^(CyberArk|Cyber-Ark|Idira|PrivateArk)|Password Vault Web Access|Central Policy Manager|Privileged Session Manager|^Microsoft Visual C\+\+ 20\d\d|^Microsoft (ASP)?\.NET|^Microsoft Edge'
    PVWA = '^IIS URL Rewrite'
    PSM  = 'ScreenPressor|^Google Chrome|^Microsoft SQL Server|Oracle.*Instant ?Client|^VcXsrv'
}

function Test-OtherApps([string]$Self) {
    $names = @('Base', $Self) + @($OnServer.Keys) + @(if ($Pvwa) { 'PVWA' })
    $allowed = (@($names | ForEach-Object { $SoftwareAllowed[$_] } | Where-Object { $_ }) | Select-Object -Unique) -join '|'
    $other = @(Get-InstalledApps | ForEach-Object { "$($_.DisplayName)".Trim() } | Sort-Object -Unique | Where-Object { $_ -notmatch $allowed })
    if ($other.Count) { Warn ('Review: ' + ($other -join '; ')) } else { Pass 'Only CyberArk packages and Microsoft runtimes' }
}

function Test-Domain { if ($CS.PartOfDomain) { Warn "Domain member: $($CS.Domain)" } else { Pass "Workgroup: $($CS.Domain)" } }

#endregion

#region ---------- Vault ----------
# Vault hardening is irreversible and the Windows firewall belongs to the Vault software, so a Vault fix is automatic
# only when it uses a documented channel and can be undone: DBParm.ini (one line, with a copy of the file), the
# Windows Time service, the network category of an adapter, and starting the two helper services of a running Vault.
# The script never starts, stops or restarts the PrivateArk Server and PrivateArk Database services.

$DocHarden = "$D152/pasimp/utility-cavaultharden.htm"
$DocReq    = "$D152/security/cyberark-dv-server-security-standards-requirements.htm"
$DocExcept = "$D152/security/standards-handling%20exceptions.htm"
$DocPre    = "$D152/pas%20inst/before-cyberark-vault-installation.htm"
$DocPost   = "$D152/pas%20inst/following-vault-installation.htm"
$DocInst   = "$D152/pas%20inst/install-the-cyberark-vault-normal-installation.htm"
$DocDrInst = "$D152/pas%20inst/disaster-recovery-installation.htm"
$DocWsus   = "$D152/pas%20inst/integratedvwithwindowspatchserver.htm"
$DocTls    = "$D152/pas%20inst/tls-configure-vault.htm"
$DocDbparm = "$D152/pasref/dbparm.ini.htm"
$DocPadr   = "$D152/pasref/disaster%20recovery%20vault%20parameter%20file.htm"
$DocMon    = "$D152/pasimp/configuring-remote-monitoring.htm"
$DocSiem   = "$D152/pasimp/dv-integrating-with-siem-applications.htm"

# Installed software that is expected on a Vault: CyberArk packages, the documented prerequisites and
# Microsoft Edge (part of Windows Server 2022).
$VaultSoftware = '^(CyberArk|Cyber-Ark|PrivateArk|Idira|MySQL)|^Microsoft Visual C\+\+ 20\d\d|^Microsoft \.NET|^Microsoft Edge'
# Services of the installation check: label -> service names. A fix starts only the last two, the helper services.
$VaultSvc = [ordered]@{
    'PrivateArk Database'       = @('PrivateArk Database')
    'PrivateArk Server'         = @('PrivateArk Server')
    'Logic Container'           = @('CyberArk Logic Container', 'Idira Logic Container', 'PrivateArk Logic Container')
    'Event Notification Engine' = @('Cyber-Ark Event Notification Engine', 'Idira Event Notification Engine')
}
$W32Key  = 'HKLM:\SYSTEM\CurrentControlSet\Services\W32Time'
$W32Parm = "$W32Key\Parameters"

function Find-Vault {
    $svc = Get-Svc 'PrivateArk Server'
    if (-not $svc) { return $null }
    $exe = Get-ExePath $svc.PathName
    $vi  = (Get-Item -LiteralPath $exe).VersionInfo
    $padr = Get-CimInstance -ClassName Win32_Service | Where-Object { $_.PathName -match '[\\/]PADR[\\/]' } | Select-Object -First 1
    [pscustomobject]@{
        Name    = 'Vault'
        Version = '{0}.{1}.{2}.{3}' -f $vi.FileMajorPart, $vi.FileMinorPart, $vi.FileBuildPart, $vi.FilePrivatePart
        Major   = $vi.FileMajorPart; Minor = $vi.FileMinorPart; Patch = $vi.FileBuildPart
        # Running Vault service = active (Primary); stopped Vault service with the DR service installed = DR.
        Role    = if ($svc.State -eq 'Running') { 'Primary' } elseif ($padr) { 'DR' } else { 'Stopped' }
        Dir     = Split-Path -Parent $exe
        Padr    = $padr
        PadrDir = if ($padr) { Split-Path -Parent (Get-ExePath $padr.PathName) } else { $null }
    }
}

function Assert-DBParm { if ($null -eq $VaultDB) { throw "DBParm.ini not found: $VaultDBPath" } }
function Get-DBParm([string]$Key, $Default = $null) { Assert-DBParm; Get-IniValue $VaultDB $Key $Default }

# Fix: one parameter line in [MAIN] of DBParm.ini (see Edit-IniLine); the copy the checks read is loaded again.
function Set-DBParm([string]$Key, [string]$Value, [switch]$Add) {
    Assert-DBParm
    Edit-IniLine $VaultDBPath 'MAIN' $Key $Value -Add:$Add
    $script:VaultDB = Read-Ini $VaultDBPath
}

# AllowNonStandardFWAddresses=[ip or range,...],Yes,port:inbound|outbound/tcp|udp,...
function Get-VaultOpenings {
    Assert-DBParm
    foreach ($v in @(Get-IniValues $VaultDB 'AllowNonStandardFWAddresses')) {
        if ($v -notmatch '^\[([^\]]*)\]\s*,\s*([^,]*),(.*)$') { continue }
        $addr = $Matches[1].Trim(); $ports = $Matches[3]
        foreach ($p in ($ports -split ',')) {
            if ($p.Trim() -match '^(\d+)\s*:\s*(inbound|outbound)\s*/\s*(tcp|udp)$') {
                [pscustomobject]@{ Address = $addr; Port = [int]$Matches[1]; Direction = $Matches[2].ToLower(); Protocol = $Matches[3].ToLower() }
            }
        }
    }
}

# NTP entries of the Vault firewall (123:outbound/udp), and their single IPv4 addresses (ranges are left out).
function Get-NtpOpenings { Get-VaultOpenings | Where-Object { $_.Port -eq 123 -and $_.Direction -eq 'outbound' -and $_.Protocol -eq 'udp' } }
function Get-NtpIps {
    Get-NtpOpenings | ForEach-Object { $_.Address -split ',' } | ForEach-Object { $_.Trim() } |
        Where-Object { $_ -match '^\d{1,3}(\.\d{1,3}){3}$' } | Select-Object -Unique
}

function Test-VaultCert($Cert) {
    $fail = @(); $warn = @()
    $days = [int][math]::Floor(($Cert.NotAfter - (Get-Date)).TotalDays)
    if (-not $Cert.HasPrivateKey) { $fail += 'no private key' }
    if ($days -lt 0) { $fail += 'expired' } elseif ($days -lt $CertWarnDays) { $warn += "expires in $days days" }
    $eku = @($Cert.Extensions | Where-Object { $_.Oid.Value -eq '2.5.29.37' } | ForEach-Object { $_.EnhancedKeyUsages } | ForEach-Object { $_.Value })
    if ($eku -notcontains '1.3.6.1.5.5.7.3.1') { $fail += 'no Server Authentication EKU' }
    if ($eku -notcontains '1.3.6.1.5.5.7.3.2') { $warn += 'no Client Authentication EKU (system requirements list both)' }
    $rsa = [System.Security.Cryptography.X509Certificates.RSACertificateExtensions]::GetRSAPublicKey($Cert)
    $bits = if ($rsa) { $rsa.ExportParameters($false).Modulus.Length * 8 } else { 0 }
    if (-not $rsa) { $fail += "key is not RSA ($($Cert.PublicKey.Oid.FriendlyName))" }
    elseif ($bits -lt 4096) { $fail += "RSA key $bits bit (minimum 4096)" }
    $sig = "$($Cert.SignatureAlgorithm.FriendlyName)"
    if ($sig -match 'PSS|ECDSA') { $fail += "unsupported signature $sig" }
    if (-not ($Cert.Extensions | Where-Object { $_.Oid.Value -eq '2.5.29.35' })) { $fail += 'no AuthorityKeyIdentifier' }
    $cn = $Cert.GetNameInfo([System.Security.Cryptography.X509Certificates.X509NameType]::SimpleName, $false)
    $names = " $cn "
    $san = $Cert.Extensions | Where-Object { $_.Oid.Value -eq '2.5.29.17' } | Select-Object -First 1
    if ($san) { $names += ' ' + $san.Format($false) + ' ' }
    $mine = @($LocalIPs) + $HostName + $Fqdn | Where-Object { $_ }
    if (-not ($mine | Where-Object { $names -match ('[\s=:,]' + [regex]::Escape($_) + '[\s,]') })) { $fail += 'CN/SAN has no Vault IP address or name' }
    $chain = New-Object System.Security.Cryptography.X509Certificates.X509Chain
    $chain.ChainPolicy.RevocationMode = [System.Security.Cryptography.X509Certificates.X509RevocationMode]::NoCheck
    if (-not $chain.Build($Cert)) { $fail += 'chain not trusted: ' + (($chain.ChainStatus | ForEach-Object { $_.Status }) -join ', ') }
    $txt = 'CN={0}, expires {1:yyyy-MM-dd} ({2} days), RSA {3}' -f $cn, $Cert.NotAfter, $days, $bits
    if ($fail.Count) { Fail ("$txt. " + (($fail + $warn) -join '; ')) }
    elseif ($warn.Count) { Warn ("$txt. " + ($warn -join '; ')) }
    else { Pass $txt }
}

$Vault = Find-Vault
if ($Vault) {
    $Section = 'Vault'
    $Components.Add($Vault)
    $VaultDBPath = [IO.Path]::Combine($Vault.Dir, 'Conf', 'DBParm.ini')
    $VaultDB = Read-Ini $VaultDBPath
    $PadrIni = if ($Vault.PadrDir) { Read-Ini ([IO.Path]::Combine($Vault.PadrDir, 'Conf', 'PADR.ini')) } else { $null }
    Write-Host ''
    Write-Host ('Vault {0}, role {1}: {2}' -f $Vault.Version, $Vault.Role, $Vault.Dir) -ForegroundColor Cyan
    Write-Host 'Vault fixes never restart the Vault and never change its firewall or hardening settings.'
    if ($null -eq $VaultDB) { Write-Host "DBParm.ini not found: $VaultDBPath" -ForegroundColor Yellow }
    Write-RunLog ('Vault {0}, role {1}, {2}' -f $Vault.Version, $Vault.Role, $Vault.Dir)

    # ---------------- Hardening ----------------

    Add-Check @{
        Id = 'VLT-H01'; Category = 'Hardening'
        Name = 'Server is not a domain member'
        Expected = 'Workgroup server'
        Why = 'The Vault must be standalone: domain membership opens ports and services and exposes the Vault to GPO changes and domain attacks.'
        FixType = 'Manual'
        Fix = 'Rebuild the Vault on a clean workgroup server. Vault hardening cannot be reverted on the existing OS.'
        Doc = "${DocReq}#TheDigitalVaultServermustnotbeamemberofanyenterprisedomain"
        Test = {
            if ($CS.PartOfDomain) { Fail "Domain member: $($CS.Domain)" } else { Pass "Workgroup: $($CS.Domain)" }
        }
    }

    Add-Check @{
        Id = 'VLT-H02'; Category = 'Hardening'
        Name = 'Network profile is Private'
        Expected = 'Every connected network profile is Private'
        Why = 'CAVaultHarden requires the Private profile on the Vault NICs; the hardened Public profile blocks all traffic.'
        FixType = $(if ($CS.PartOfDomain) { 'Manual' } else { 'Auto' })
        Fix = 'Set the network category of the Vault NIC to Private from the console, then confirm components can reach the Vault.'
        Doc = "${DocHarden}#RuntheCAVaultHardenutility"
        Test = {
            $p = @(Get-NetConnectionProfile)
            if (-not $p.Count) { return (Warn 'No connected network profile found') }
            $txt = ($p | ForEach-Object { '{0}={1}' -f $_.InterfaceAlias, $_.NetworkCategory }) -join ', '
            if (@($p | Where-Object { "$($_.NetworkCategory)" -ne 'Private' }).Count) { Fail $txt } else { Pass $txt }
        }
        AutoFix = {
            foreach ($p in @(Get-NetConnectionProfile | Where-Object { "$($_.NetworkCategory)" -eq 'Public' })) {
                Add-Undo ('Set-NetConnectionProfile -InterfaceIndex {0} -NetworkCategory Public' -f $p.InterfaceIndex)
                Set-NetConnectionProfile -InterfaceIndex $p.InterfaceIndex -NetworkCategory Private
            }
        }
        Change = 'Set the network category of the connected adapters that are Public to Private (Set-NetConnectionProfile). The firewall rules themselves are not touched: the adapter moves from the Public profile, where the hardening blocks all traffic, to the Private profile with the rules the Vault software manages.'
    }

    Add-Check @{
        Id = 'VLT-H03'; Category = 'Hardening'
        Name = 'Static IPv4 address'
        Expected = 'DHCP disabled on every connected IPv4 interface'
        Why = 'Pre-install requirement: the Vault IP must be static. Components, the DR Vault and firewall rules address the Vault by IP.'
        FixType = 'Manual'
        Fix = 'Configure a static IPv4 address on the Vault NIC.'
        Doc = $DocPre
        Test = {
            $i = @(Get-NetIPInterface -AddressFamily IPv4 -ConnectionState Connected | Where-Object { $_.InterfaceAlias -notlike 'Loopback*' })
            $dhcp = @($i | Where-Object { "$($_.Dhcp)" -eq 'Enabled' } | ForEach-Object { $_.InterfaceAlias })
            if ($dhcp.Count) { Fail ('DHCP enabled: ' + ($dhcp -join ', ')) }
            else { Pass ('Static: ' + (($i | ForEach-Object { $_.InterfaceAlias }) -join ', ')) }
        }
    }

    Add-Check @{
        Id = 'VLT-H04'; Category = 'Hardening'
        Name = 'No DNS servers unless syslog or RADIUS needs them'
        Expected = 'No DNS servers on the NICs; allowed only for syslog or RADIUS integration'
        Why = 'DNS can be used as a command-and-control channel. The standard allows DNS on the Vault only for syslog or RADIUS integration.'
        FixType = 'Manual'
        Fix = 'Clear the DNS server addresses in the NIC properties. Put names the Vault needs (WSUS, syslog) in the hosts file.'
        Doc = "${DocReq}#AvoidusingDNSontheDigitalVaultServer"
        Test = {
            $dns = @(Get-DnsClientServerAddress -AddressFamily IPv4 |
                Where-Object { $_.InterfaceAlias -notlike 'Loopback*' -and @($_.ServerAddresses).Count } |
                ForEach-Object { '{0}: {1}' -f $_.InterfaceAlias, (@($_.ServerAddresses) -join ' ') })
            if (-not $dns.Count) { return (Pass 'No DNS servers configured') }
            $need = @()
            if (Get-DBParm 'SyslogServerIP') { $need += 'syslog' }
            if (Get-DBParm 'RadiusServersInfo') { $need += 'RADIUS' }
            if ($need.Count) { Pass ('Used for ' + ($need -join ' and ') + ': ' + ($dns -join '; ')) }
            else { Fail ('DNS set without syslog or RADIUS: ' + ($dns -join '; ')) }
        }
    }

    Add-Check @{
        Id = 'VLT-H05'; Category = 'Hardening'
        Name = 'Data Execution Prevention is enabled'
        Expected = 'DEP policy AlwaysOn or OptOut'
        Why = 'Pre-install task: enable DEP when the machine supports it. DEP blocks code execution from data memory.'
        FixType = 'Manual'
        Fix = 'Enable DEP (bcdedit /set nx OptOut, or AlwaysOn) and reboot.'
        Doc = $DocPre
        Test = {
            if (-not $OS.DataExecutionPrevention_Available) { return (NA 'DEP is not supported by this machine') }
            $p = [int]$OS.DataExecutionPrevention_SupportPolicy
            $name = @('AlwaysOff', 'AlwaysOn', 'OptIn', 'OptOut')[$p]
            if ($p -in 1, 3) { Pass $name } elseif ($p -eq 2) { Warn "$name (Windows components only)" } else { Fail $name }
        }
    }

    Add-Check @{
        Id = 'VLT-H06'; Category = 'Hardening'
        Name = 'Windows Firewall is enabled on all profiles'
        Expected = 'Domain, Private and Public profiles enabled'
        Why = 'The Vault software manages the Windows Firewall and allows only Vault traffic (port 1858 by default). With the firewall off nothing is filtered.'
        FixType = 'Manual'
        Fix = 'Re-run CAVaultHarden from the console with the original parameters. Make firewall changes only in DBParm.ini.'
        Doc = "${DocReq}#TheDigitalVaultsoftwaremustmanagetheMicrosoftWindowsfirewall"
        Test = {
            $f = @(Get-NetFirewallProfile -PolicyStore ActiveStore)
            $txt = ($f | ForEach-Object { '{0}={1}' -f $_.Name, $_.Enabled }) -join ', '
            if (@($f | Where-Object { "$($_.Enabled)" -ne 'True' }).Count) { Fail $txt } else { Pass $txt }
        }
    }

    Add-Check @{
        Id = 'VLT-H07'; Category = 'Hardening'
        Name = 'Public profile blocks all traffic'
        Expected = 'Public profile: inbound Block, outbound Block'
        Why = 'Hardening blocks all inbound and outbound traffic on the Public profile. CyberArk documents how to re-enable it but does not recommend it.'
        FixType = 'Manual'
        Fix = 'Re-run CAVaultHarden from the console with the original parameters to restore the hardened Public profile.'
        Doc = "${DocHarden}#WhyisaccessingtheVaultoverthepublicnetworkprofileofWindowsServer20192022notpossible"
        Test = {
            $f = Get-NetFirewallProfile -Name Public -PolicyStore ActiveStore
            $txt = 'Inbound={0}, Outbound={1}' -f $f.DefaultInboundAction, $f.DefaultOutboundAction
            if ("$($f.DefaultInboundAction)" -eq 'Block' -and "$($f.DefaultOutboundAction)" -eq 'Block') { Pass $txt } else { Warn $txt }
        }
    }

    Add-Check @{
        Id = 'VLT-H08'; Category = 'Hardening'
        Name = 'Monitoring of manual firewall rules is on'
        Expected = 'MonitorFWRulesInterval not -1 (default 15 minutes)'
        Why = 'The Vault periodically checks for firewall rules made outside DBParm.ini. The value -1 turns this check off.'
        FixType = 'Manual'
        Fix = 'Remove MonitorFWRulesInterval=-1 from DBParm.ini (or set a positive number of minutes) and restart the Vault.'
        Doc = "${DocDbparm}#Mainparameters"
        Test = {
            $v = Get-DBParm 'MonitorFWRulesInterval'
            if ($null -eq $v) { Pass 'Not set (default 15 minutes)' }
            elseif ([int]$v -le 0) { Warn "MonitorFWRulesInterval=$v (monitoring is off)" }
            else { Pass "MonitorFWRulesInterval=$v" }
        }
    }

    Add-Check @{
        Id = 'VLT-H09'; Category = 'Hardening'
        Name = 'No inbound openings in the Vault firewall'
        Expected = 'No inbound entries in AllowNonStandardFWAddresses (no direct RDP)'
        Why = 'The standard prohibits direct remote access (RDP, VNC) to the Vault. /AllowRDP and manual inbound rules widen the attack surface.'
        FixType = 'Manual'
        Fix = 'Remove inbound entries from AllowNonStandardFWAddresses, restart the Vault, and use console or out-of-band access (iDRAC, iLO).'
        Doc = "${DocExcept}#AdministratorsneedtoremotelyaccesstheDigitalVaultServer"
        Test = {
            $all = @(Get-VaultOpenings)
            $in  = @($all | Where-Object { $_.Direction -eq 'inbound' })
            if ($in.Count) { Warn ('Inbound: ' + (($in | ForEach-Object { '{0}/{1} from {2}' -f $_.Port, $_.Protocol, $_.Address }) -join '; ')) }
            else { Pass ('No inbound openings. Outbound openings: ' + @($all | Where-Object { $_.Direction -eq 'outbound' }).Count) }
        }
    }

    Add-Check @{
        Id = 'VLT-H10'; Category = 'Hardening'
        Name = 'Local passwords expire within 30 days'
        Expected = 'Maximum password age 1-30 days (hardening sets 30)'
        Why = 'Hardening sets all Vault machine users to expire after 30 days. The value can be changed, but CyberArk does not recommend it.'
        FixType = 'Manual'
        Fix = 'Set Maximum password age to 30 days in Local Security Policy, or re-run CAVaultHarden.'
        Doc = "${DocHarden}#WhyareallVaultmachineuserpasswordssettoexpireafter30days"
        Test = {
            $v = Get-IniValue (Get-SecurityPolicy) 'MaximumPasswordAge'
            if ($null -eq $v) { return (Warn 'MaximumPasswordAge is not in the security policy export') }
            $d = [int]$v
            if ($d -ge 1 -and $d -le 30) { Pass "$d days" } elseif ($d -le 0) { Warn 'Passwords never expire' } else { Warn "$d days" }
        }
    }

    Add-Check @{
        Id = 'VLT-H11'; Category = 'Hardening'
        Name = 'Built-in Administrator password expires'
        Expected = 'Password expiration on for the built-in Administrator (RID 500)'
        Why = 'Hardening sets the built-in Administrator to expire. The standard asks to rotate it and keep it in a physical safe.'
        FixType = 'Manual'
        Fix = 'Turn expiration back on: Set-LocalUser -Name <Administrator> -PasswordNeverExpires $false'
        Doc = "${DocHarden}#WhyisthebuiltinAdministratoruserontheVaultmachinesettoexpire"
        Test = {
            $u = Get-BuiltinUser 500
            if (-not $u) { return (Warn 'Built-in Administrator not found') }
            if ($u.PasswordExpires) { Pass ('{0}: expires {1:yyyy-MM-dd}' -f $u.Name, $u.PasswordExpires) }
            else { Warn "$($u.Name): password never expires" }
        }
    }

    Add-Check @{
        Id = 'VLT-H12'; Category = 'Hardening'
        Name = 'Only expected local users are enabled'
        Expected = 'Enabled: built-in Administrator and LogicContainerUser only'
        Why = 'A local user added after installation is not hardened until CAVaultHarden runs again with HardenWindowsLocalUsers=Yes.'
        FixType = 'Manual'
        Fix = 'Remove users that are not needed, or set HardenWindowsLocalUsers=Yes (all other flags No) in Hardening.ini and run CAVaultHarden.'
        Doc = "${DocHarden}#ShouldtheVaultbehardenedafteraddinganewlocalusertotheVault"
        Test = {
            $en = @(Get-LocalUser | Where-Object { $_.Enabled })
            $extra = @($en | Where-Object { "$($_.SID)" -notlike 'S-1-5-21-*-500' -and $_.Name -ne 'LogicContainerUser' })
            if ($extra.Count) { Warn ('Other enabled users: ' + (($extra | ForEach-Object { $_.Name }) -join ', ')) }
            else { Pass ('Enabled: ' + (($en | ForEach-Object { $_.Name }) -join ', ')) }
        }
    }

    Add-Check @{
        Id = 'VLT-H13'; Category = 'Hardening'
        Name = 'RDP password authentication is blocked'
        Expected = 'DisablePasswordSaving=1 and fPromptForPassword=1 (Terminal Services policy)'
        Why = 'Hardening blocks password authentication over RDP. CyberArk documents re-enabling it as not recommended.'
        FixType = 'Manual'
        Fix = 'Set both values to 1 under HKLM\SOFTWARE\Policies\Microsoft\Windows NT\Terminal Services (or re-run CAVaultHarden) and reboot.'
        Doc = "${DocHarden}#WhyispasswordauthenticationtotheVaultserveroverremotedesktopRDPnotallowedforWindowsServer20192022"
        Test = {
            $a = Get-RegValue $TsPolicy 'DisablePasswordSaving'
            $b = Get-RegValue $TsPolicy 'fPromptForPassword'
            $txt = 'DisablePasswordSaving={0}, fPromptForPassword={1}' -f (Fmt $a), (Fmt $b)
            if ("$a" -eq '1' -and "$b" -eq '1') { Pass $txt } else { Warn $txt }
        }
    }

    Add-Check @{
        Id = 'VLT-H14'; Category = 'Hardening'
        Name = 'RDP clipboard is blocked'
        Expected = 'fDisableCDM=1 and SCClipLevel present (Terminal Services policy)'
        Why = 'Hardening disables copy and paste to the Vault. CyberArk documents re-enabling it as not recommended.'
        FixType = 'Manual'
        Fix = 'Re-run CAVaultHarden to restore fDisableCDM and SCClipLevel, then reboot.'
        Doc = "${DocHarden}#WhyistheclipboardfunctionalitycopypastetotheVaultserverdisabledbydefaultforWindowsServer20192022and2025"
        Test = {
            $a = Get-RegValue $TsPolicy 'fDisableCDM'
            $b = Get-RegValue $TsPolicy 'SCClipLevel'
            $txt = 'fDisableCDM={0}, SCClipLevel={1}' -f (Fmt $a), (Fmt $b)
            if ("$a" -eq '1' -and $null -ne $b) { Pass $txt } else { Warn $txt }
        }
    }

    Add-Check @{
        Id = 'VLT-H15'; Category = 'Hardening'
        Name = 'Logon legal notice is set'
        Expected = 'LegalNoticeCaption and LegalNoticeText are not empty'
        Why = 'Hardening sets a default logon legal notice. It can be customized, and re-hardening overwrites manual changes.'
        FixType = 'Manual'
        Fix = 'Set LegalNoticeCaption and LegalNoticeText under HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System, after hardening.'
        Doc = "${DocHarden}#HowcanIcustomizethelogonLegalNotice"
        Test = {
            $cap = Get-RegText $SysPolicy 'LegalNoticeCaption'
            $txt = Get-RegText $SysPolicy 'LegalNoticeText'
            if ($cap -and $txt) { Pass "Caption: $cap" } else { Warn 'Caption or text is empty' }
        }
    }

    # ---------------- Post-Hardening ----------------

    Add-Check @{
        Id = 'VLT-P01'; Category = 'Post-Hardening'
        Name = 'Vault services are running'
        Expected = 'PrivateArk Database, PrivateArk Server, Logic Container and Event Notification Engine running'
        Why = 'Installation check: these four Vault services must be installed and started on the active Vault.'
        # Only with the Vault itself running: on a stopped Vault (maintenance, passive cluster node) nothing is started.
        FixType = $(if ($Vault.Role -eq 'Primary') { 'Auto' } else { 'Manual' })
        Fix = 'Start the stopped services and review Server\Logs\ITALog.log and VaultConfiguration.log.'
        Doc = $DocInst
        Test = {
            if ($Vault.Role -eq 'DR') { return (NA 'DR Vault: checked on the active (Primary) Vault') }
            $bad = @()
            foreach ($k in $VaultSvc.Keys) {
                $s = Get-Svc $VaultSvc[$k]
                $state = if ($s) { $s.State } else { 'not installed' }
                if ($state -ne 'Running') { $bad += "$k=$state" }
            }
            if ($bad.Count) { Fail ($bad -join ', ') } else { Pass 'All four services running' }
        }
        AutoFix = {
            $err = @(); $off = @()
            foreach ($k in 'Logic Container', 'Event Notification Engine') {
                $s = Get-Svc $VaultSvc[$k]
                if (-not $s -or $s.State -eq 'Running') { continue }
                # A service that is not set to start automatically is stopped on purpose (disabled, or started by a cluster).
                if ($s.StartMode -ne 'Auto') { $off += "$k ($($s.StartMode))"; continue }
                Add-Undo ('Stop-Service -Name {0}' -f (Q $s.Name))
                try { Start-Service -Name $s.Name } catch { $err += $_.Exception.Message }
            }
            if ($err.Count) { throw ($err -join ' ') }
            if ($off.Count) { 'Left as it is, startup type not Automatic: ' + ($off -join ', ') + '.' }
        }
        Change = 'Start the Logic Container and Event Notification Engine services that are stopped and set to start automatically (Start-Service). The PrivateArk Server and PrivateArk Database services are never started, stopped or restarted by the script.'
    }

    Add-Check @{
        Id = 'VLT-P02'; Category = 'Post-Hardening'
        Name = 'NTP servers are open in the Vault firewall'
        Expected = 'AllowNonStandardFWAddresses entry with 123:outbound/udp'
        Why = 'All Vaults must sync time with the organization NTP servers; the hardened firewall needs an explicit outbound rule.'
        FixType = 'Auto'
        Fix = 'Add AllowNonStandardFWAddresses=[NTP IPs],Yes,123:outbound/udp to DBParm.ini and restart the Vault.'
        Doc = "${DocPost}#ConfiguretimesynchronizationontheVaultServerusingNTP"
        Test = {
            $ntp = @(Get-NtpOpenings)
            if ($ntp.Count) { Pass ('NTP: ' + (($ntp | ForEach-Object { $_.Address }) -join '; ')) }
            else { Fail 'No 123:outbound/udp entry in AllowNonStandardFWAddresses' }
        }
        AutoFix = {
            $ips = "$(Read-Host '  NTP server IP addresses, comma-separated (Enter changes nothing)')" -replace '\s', ''
            if (-not $ips) { return 'Not changed: no NTP address was entered; DBParm.ini was not changed.' }
            $bad = @($ips -split ',' | Where-Object { $_ -notmatch '^\d{1,3}(\.\d{1,3}){3}$' -or @($_ -split '\.' | Where-Object { [int]$_ -gt 255 }).Count })
            if ($bad.Count) { throw 'No valid IPv4 addresses were entered: DBParm.ini was not changed.' }
            Set-DBParm 'AllowNonStandardFWAddresses' "[$ips],Yes,123:outbound/udp" -Add
            'Restart needed: the Vault opens the port at its next restart (PrivateArk Central Administration Console); plan it. The script never restarts the Vault.'
        }
        Change = 'Ask for the NTP server IP addresses and add one line to [MAIN] of DBParm.ini: AllowNonStandardFWAddresses=[<addresses>],Yes,123:outbound/udp. The lines that are there stay as they are and a copy of DBParm.ini is kept next to it. The Vault reads the line at its next restart; the script never restarts the Vault.'
    }

    Add-Check @{
        Id = 'VLT-P03'; Category = 'Post-Hardening'
        Name = 'Windows Time is Automatic (Delayed Start) and running'
        Expected = 'W32Time: Automatic, delayed start, running'
        Why = 'Post-install task: the NTP settings take effect only with Windows Time set to Automatic (Delayed Start) and started.'
        FixType = 'Auto'
        Fix = 'Set the Windows Time service to Automatic (Delayed Start) and start it.'
        Doc = "${DocPost}#ConfiguretimesynchronizationontheVaultServerusingNTP"
        Test = {
            $s = Get-Svc 'W32Time'
            if (-not $s) { return (Fail 'Windows Time service not found') }
            $delayed = "$(Get-RegValue $W32Key 'DelayedAutostart')" -eq '1'
            $txt = 'StartMode={0}, Delayed={1}, State={2}' -f $s.StartMode, $delayed, $s.State
            if ($s.StartMode -eq 'Auto' -and $delayed -and $s.State -eq 'Running') { Pass $txt } else { Fail $txt }
        }
        AutoFix = {
            $s = Get-Svc 'W32Time'
            if (-not $s) { throw 'Windows Time service not found.' }
            $delayed = "$(Get-RegValue $W32Key 'DelayedAutostart')" -eq '1'
            if ($s.StartMode -ne 'Auto' -or -not $delayed) {
                $was = if ($s.StartMode -eq 'Auto') { 'auto' } elseif ($s.StartMode -eq 'Disabled') { 'disabled' } else { 'demand' }
                Add-Undo "sc.exe config W32Time start= $was"
                $out = @(Invoke-Native 'sc.exe' @('config', 'W32Time', 'start=', 'delayed-auto'))
                if ($LASTEXITCODE) { throw ('sc.exe config failed: ' + ($out -join ' ')) }
            }
            if ($s.State -ne 'Running') {
                Add-Undo 'Stop-Service -Name W32Time'
                Start-Service -Name 'W32Time'
            }
        }
        Change = 'Set the Windows Time service to Automatic (Delayed Start) and start it if it is stopped (sc.exe config W32Time start= delayed-auto, Start-Service).'
    }

    Add-Check @{
        Id = 'VLT-P04'; Category = 'Post-Hardening'
        Name = 'Time source is a configured NTP server'
        Expected = 'w32tm source is an IP from the 123/udp firewall entry'
        Why = 'The last synced time source must be one of the NTP servers; anything else points to a firewall or sync problem.'
        FixType = 'Auto'
        Fix = 'Point W32Time to the NTP IPs (w32tm /config /manualpeerlist:"<IPs>" /syncfromflags:manual /update) and check w32tm /query /status.'
        Doc = "${DocPost}#ConfiguretimesynchronizationontheVaultServerusingNTP"
        Test = {
            $ntp = @(Get-NtpOpenings | ForEach-Object { $_.Address })
            $src = @(Invoke-Native 'w32tm.exe' @('/query', '/source') | ForEach-Object { $_.Trim() } | Where-Object { $_ }) | Select-Object -First 1
            $ip = if ($src -match '(\d{1,3}(\.\d{1,3}){3})') { $Matches[1] } else { $null }
            if ($ip -and @($ntp | Where-Object { Test-IpInSpec $ip $_ }).Count) { Pass "Source: $src" }
            else { Fail ('Source: {0}. Windows Time peers: {1}' -f (Fmt $src), (Fmt (Get-RegValue $W32Parm 'NtpServer'))) }
        }
        AutoFix = {
            $ips = @(Get-NtpIps)
            if (-not $ips.Count) { return 'Not changed: DBParm.ini names no NTP server address (123:outbound/udp entry, see VLT-P02); Windows Time was not changed.' }
            foreach ($n in 'NtpServer', 'Type') { Add-RegUndo $W32Parm $n }
            Add-Undo 'w32tm.exe /config /update'
            # /update tells the running service to load the change; a stopped service reads the registry when it starts.
            $s = Get-Svc 'W32Time'
            $a = @('/config', ('/manualpeerlist:' + ($ips -join ' ')), '/syncfromflags:manual') + @(if ($s -and $s.State -eq 'Running') { '/update' })
            $out = @(Invoke-Native 'w32tm.exe' $a)
            if ($LASTEXITCODE) { throw ('w32tm /config failed: ' + ($out -join ' ')) }
            'Windows Time now asks {0}. The source changes at the next synchronization; a line added to DBParm.ini opens the port only after the Vault restart.' -f ($ips -join ', ')
        }
        Change = 'Point the Windows Time service to the NTP server addresses of the 123:outbound/udp entry in DBParm.ini (w32tm /config /manualpeerlist /syncfromflags:manual /update). The clock of the Vault then follows these servers.'
    }

    Add-Check @{
        Id = 'VLT-P05'; Category = 'Post-Hardening'
        Name = 'DR replication service is running'
        Expected = 'Disaster Recovery service running on the DR Vault'
        Why = 'The DR Vault replicates the Primary through the Disaster Recovery service. When it stops, replication and failover stop.'
        FixType = 'Manual'
        Fix = 'Start the Disaster Recovery service and check PADR.log for a successful replication.'
        Doc = $DocDrInst
        Test = {
            if ($Vault.Role -ne 'DR') { return (NA 'Not a DR Vault') }
            if ($Vault.Padr.State -eq 'Running') { Pass "$($Vault.Padr.Name) running" } else { Fail "$($Vault.Padr.Name): $($Vault.Padr.State)" }
        }
    }

    Add-Check @{
        Id = 'VLT-P06'; Category = 'Post-Hardening'
        Name = 'DR replication and Primary checks are enabled'
        Expected = 'PADR.ini: EnableReplicate=Yes, EnableCheck=Yes (defaults)'
        Why = 'EnableReplicate=No stops copying data to the DR Vault; EnableCheck=No stops checking the Primary for failures.'
        FixType = 'Manual'
        Fix = 'Set EnableReplicate=Yes and EnableCheck=Yes in PADR.ini and restart the Disaster Recovery service.'
        Doc = $DocPadr
        Test = {
            if ($Vault.Role -ne 'DR') { return (NA 'Not a DR Vault') }
            if ($null -eq $PadrIni) { return (Warn 'PADR.ini not found') }
            $r = Get-IniValue $PadrIni 'EnableReplicate' 'Yes'
            $c = Get-IniValue $PadrIni 'EnableCheck' 'Yes'
            $txt = 'EnableReplicate={0}, EnableCheck={1}, ReplicateInterval={2}' -f $r, $c, (Get-IniValue $PadrIni 'ReplicateInterval' '3600')
            if ($r -eq 'Yes' -and $c -eq 'Yes') { Pass $txt } else { Fail $txt }
        }
    }

    Add-Check @{
        Id = 'VLT-P07'; Category = 'Post-Hardening'
        Name = 'Vault users tree is hidden on the DR Vault'
        Expected = 'DBParm.ini HideVaultUsersTree=Yes on the DR Vault'
        Why = 'Post-install task for the DR Vault: only auditors and managers can browse the Vault users tree.'
        FixType = 'Auto'
        Fix = 'Add HideVaultUsersTree=Yes to DBParm.ini on the DR Vault.'
        Doc = "${DocPost}#HidetheVaultusershierarchy"
        Test = {
            if ($Vault.Role -ne 'DR') { return (NA 'Post-install task for the DR Vault') }
            $v = Get-DBParm 'HideVaultUsersTree' 'No'
            if ($v -eq 'Yes') { Pass 'HideVaultUsersTree=Yes' } else { Fail "HideVaultUsersTree=$v" }
        }
        AutoFix = {
            Set-DBParm 'HideVaultUsersTree' 'Yes'
            'The Vault reads DBParm.ini when its service starts on this DR Vault; the script starts and restarts nothing.'
        }
        Change = 'Set HideVaultUsersTree=Yes in [MAIN] of DBParm.ini on this DR Vault: the line is added, or its value is changed. A copy of DBParm.ini is kept next to it. Nothing is restarted.'
    }

    Add-Check @{
        Id = 'VLT-P08'; Category = 'Post-Hardening'
        Name = 'TLS is enabled for Vault connections'
        Expected = 'VaultCommunicationProtocol includes TLS'
        Why = 'Post-install task: TLS 1.2/1.3 between the Vault and the components. Review the TLS limitations first; dual mode (TLS,CASOS) allows a gradual move.'
        FixType = 'Manual'
        Fix = 'Configure TLS: CA and Vault certificates in the Windows store, TLSPort, VaultCommunicationProtocol and VaultCertificateSerialNumber in DBParm.ini.'
        Doc = $DocTls
        Test = {
            $p = Get-DBParm 'VaultCommunicationProtocol'
            if ("$p" -match 'TLS') { Pass ('VaultCommunicationProtocol={0}, VaultTLSVersions={1}' -f $p, (Get-DBParm 'VaultTLSVersions' 'TLS_1_2,TLS_1_3')) }
            else { Warn ('VaultCommunicationProtocol=' + (Fmt $p)) }
        }
    }

    Add-Check @{
        Id = 'VLT-P09'; Category = 'Post-Hardening'
        Name = 'Vault TLS certificate is valid'
        Expected = 'Certificate from VaultCertificateSerialNumber in LocalMachine\My: private key, not expired, Server Authentication EKU, CN/SAN with Vault IP or name, RSA 4096, trusted chain'
        Why = 'Components connect to the Vault over TLS with this certificate. A bad certificate breaks connections and can trigger a DR failover.'
        FixType = 'Manual'
        Fix = 'Issue a certificate that meets the requirements, import it to LocalMachine\My, set VaultCertificateSerialNumber in DBParm.ini and restart the Vault.'
        Doc = "${DocTls}#Vaultcertificaterequirements"
        Test = {
            if ("$(Get-DBParm 'VaultCommunicationProtocol')" -notmatch 'TLS') { return (NA 'TLS is not enabled') }
            $sn = "$(Get-DBParm 'VaultCertificateSerialNumber')" -replace '\s', ''
            if (-not $sn) { return (Fail 'VaultCertificateSerialNumber is not set') }
            $cert = Get-ChildItem -LiteralPath 'Cert:\LocalMachine\My' | Where-Object { $_.SerialNumber -eq $sn } | Select-Object -First 1
            if (-not $cert) { return (Fail "Certificate $sn not found in LocalMachine\My") }
            Test-VaultCert $cert
        }
    }

    Add-Check @{
        Id = 'VLT-P10'; Category = 'Post-Hardening'
        Name = 'Windows Update service is closed after patching'
        Expected = 'Windows Update (wuauserv) disabled outside patch windows'
        Why = 'The Vault patch procedure opens the update services only for patching (OpeningServices.ps1) and hardens them again (ClosingServices.ps1).'
        FixType = 'Manual'
        Fix = 'Run ClosingServices.ps1 from the Vault WSUS folder as administrator, then reboot.'
        Doc = $DocWsus
        Test = {
            $s = Get-Svc 'wuauserv'
            if (-not $s) { return (Warn 'Windows Update service not found') }
            $txt = 'StartMode={0}, State={1}' -f $s.StartMode, $s.State
            if ($s.StartMode -eq 'Disabled' -and $s.State -ne 'Running') { Pass $txt } else { Warn $txt }
        }
    }

    # ---------------- Best Practice ----------------
    # No latest-patch check (VLT-B01): patch levels change too often to keep in a script.
    # The installed version is on the server card of the report.

    Add-Check @{
        Id = 'VLT-B02'; Category = 'Best Practice'
        Name = 'Windows security updates are current'
        Expected = "Newest update installed within $PatchMaxDays days (monthly updates)"
        Why = 'The Vault OS must receive Microsoft security updates regularly. CyberArk recommends monthly updates through WSUS.'
        FixType = 'Manual'
        Fix = 'Patch with the Vault WSUS scripts: OpeningServices, DownloadUpdatesFromWSUS, InstallUpdates, ClosingServices, reboot.'
        Doc = "${DocReq}#TheDigitalVaultServeroperatingsystemmustbeupdatedwithMicrosoftsissuedsecurityupdates"
        Test = { Test-LastUpdate }
    }

    Add-Check @{
        Id = 'VLT-B03'; Category = 'Best Practice'
        Name = 'WSUS is used over HTTPS by IP address'
        Expected = 'WUServer = https://<WSUS IP>:<port>'
        Why = 'CyberArk recommends patching the Vault through WSUS over HTTPS, using the WSUS IP address rather than DNS.'
        FixType = 'Manual'
        Fix = 'Run ConfigureWSUS.ps1 https://<WSUS IP>:<port> from the Vault WSUS folder.'
        Doc = $DocWsus
        Test = {
            $wu = Get-RegValue 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate' 'WUServer'
            if (-not $wu) { Warn 'WSUS is not configured (WUServer is not set)' }
            elseif ($wu -match '^https://\d{1,3}(\.\d{1,3}){3}(:\d+)?/?$') { Pass "WUServer=$wu" }
            else { Fail "WUServer=$wu" }
        }
    }

    Add-Check @{
        Id = 'VLT-B04'; Category = 'Best Practice'
        Name = 'Vault runs on a physical server'
        Expected = 'Dedicated physical server'
        Why = 'The standard asks for a dedicated physical machine. A VM adds documented risks (image copy, offline brute force, Server Key on disk).'
        FixType = 'Manual'
        Fix = 'Use physical hardware, or accept the documented VM risks and keep the Server Key on an HSM.'
        Doc = "${DocExcept}#OrganizationsprefertoinstalltheDigitalVaultsoftwareinaVirtualEnvironment"
        Test = {
            $hw = ('{0} {1}' -f $CS.Manufacturer, $CS.Model).Trim()
            if ($hw -match 'VMware|Virtual|KVM|QEMU|Xen|HVM|VirtualBox|Bochs|OpenStack|Nutanix|AHV|Parallels|Amazon EC2|Google Compute') { Warn "Virtual machine: $hw" }
            else { Pass "Hardware: $hw" }
        }
    }

    Add-Check @{
        Id = 'VLT-B05'; Category = 'Best Practice'
        Name = 'No third-party software installed'
        Expected = 'Only CyberArk packages and the Visual C++ and .NET runtimes (HSM client if the Server Key is on an HSM)'
        Why = 'The standard forbids third-party software such as antivirus or remote management on the Vault: it opens ports and adds vulnerabilities.'
        FixType = 'Manual'
        Fix = 'Remove software that is not needed. An HSM client is expected when the Server Key is on an HSM.'
        Doc = "${DocReq}#TheDigitalVaultServermustbebuiltfromtheoriginalMicrosoftinstallationmedia"
        Test = {
            $apps  = @(Get-InstalledApps | ForEach-Object { "$($_.DisplayName)".Trim() } | Sort-Object -Unique)
            $other = @($apps | Where-Object { $_ -notmatch $VaultSoftware })
            if ($other.Count) { Warn ('Review: ' + ($other -join '; ')) }
            else { Pass ('{0} entries, all CyberArk or runtimes' -f $apps.Count) }
        }
    }

    Add-Check @{
        Id = 'VLT-B06'; Category = 'Best Practice'
        Name = 'Server Key is not on a fixed disk of the Vault'
        Expected = 'ServerKey on an HSM, or on removable media mounted only for startup'
        Why = 'The Server Key must be stored apart from the Vault file system (HSM recommended). With the key on disk, a copied disk exposes the data.'
        FixType = 'Manual'
        Fix = 'Move the Server Key to an HSM (CAVaultManager GenerateKeyOnHSM), or keep it on removable media mounted only for startup.'
        Doc = "${DocReq}#StoretheDigitalVaultkeyssecurely"
        Test = {
            $sk = Get-DBParm 'ServerKey'
            if (-not $sk) { return (Warn 'ServerKey is not set in DBParm.ini') }
            if ($sk -match '^HSM') { return (Pass "ServerKey=$sk") }
            if (-not (Test-Path -LiteralPath $sk)) { return (Pass "Not present now: $sk") }
            if ((Get-DriveType $sk) -in 2, 5) { Pass "On removable media: $sk" } else { Warn "On a fixed disk: $sk" }
        }
    }

    Add-Check @{
        Id = 'VLT-B07'; Category = 'Best Practice'
        Name = 'Recovery Private Key is not on the Vault'
        Expected = 'The RecoveryPrvKey file is not present on the Vault'
        Why = 'The Recovery Private Key (Master CD) gives Master access. The standard requires it in a physical safe, not on the server.'
        FixType = 'Manual'
        Fix = 'Move the Master key folder (recprv.key) to protected media and store it in a physical safe.'
        Doc = "${DocReq}#StoretheDigitalVaultkeyssecurely"
        Test = {
            $rk = Get-DBParm 'RecoveryPrvKey'
            if (-not $rk) { Pass 'RecoveryPrvKey is not set' }
            elseif (Test-Path -LiteralPath $rk) { Fail "Present on the Vault: $rk" }
            else { Pass "Not present: $rk" }
        }
    }

    Add-Check @{
        Id = 'VLT-B08'; Category = 'Best Practice'
        Name = 'Vault audit is sent to a SIEM'
        Expected = 'SyslogServerIP set in DBParm.ini'
        Why = 'Security Fundamentals: send CyberArk logs to the SIEM and alert on failed logons and on Administrator or Master logons.'
        FixType = 'Manual'
        Fix = 'Configure syslog (TLS) in DBParm.ini: SyslogServerIP, SyslogServerPort, SyslogServerProtocol=TLS, SyslogTranslatorFile; restart the Vault.'
        Doc = $DocSiem
        Test = {
            $s = Get-DBParm 'SyslogServerIP'
            if ($s) { Pass "SyslogServerIP=$s" } else { Warn 'Syslog is not configured' }
        }
    }

    Add-Check @{
        Id = 'VLT-B09'; Category = 'Best Practice'
        Name = 'Syslog uses TLS'
        Expected = 'SyslogServerProtocol=TLS and SyslogTrustedCAPath file present'
        Why = 'Security Fundamentals require TLS for syslog. Plain UDP or TCP sends Vault audit records unencrypted.'
        FixType = 'Manual'
        Fix = 'Set SyslogServerProtocol=TLS and SyslogTrustedCAPath=<base64 root CA file> in DBParm.ini, then restart the Vault.'
        Doc = "${DocFund}#Usesecureprotocols"
        Test = {
            if (-not (Get-DBParm 'SyslogServerIP')) { return (NA 'Syslog is not configured') }
            $p = Get-DBParm 'SyslogServerProtocol' 'UDP'
            $ca = Get-DBParm 'SyslogTrustedCAPath'
            if (@($p -split ',' | Where-Object { $_.Trim() -ne 'TLS' }).Count) { Fail "SyslogServerProtocol=$p" }
            elseif (-not $ca -or -not (Test-Path -LiteralPath $ca)) { Fail ('SyslogTrustedCAPath not found: ' + (Fmt $ca)) }
            else { Pass "SyslogServerProtocol=$p, CA=$ca" }
        }
    }

    Add-Check @{
        Id = 'VLT-B10'; Category = 'Best Practice'
        Name = 'Remote monitoring (SNMP) is configured'
        Expected = 'Remote Control Agent running and SNMPHostIP set in PARAgent.ini'
        Why = 'Instead of monitoring agents, the Vault sends health, Windows and Vault log traps over SNMP through the Remote Control Agent.'
        FixType = 'Manual'
        Fix = 'Set SNMPHostIP and the SNMP options in PARAgent.ini, then restart the PrivateArk Remote Control Agent service.'
        Doc = $DocMon
        Test = {
            $rca = Get-Svc 'PrivateArk Remote Control Agent'
            $dirs = @([IO.Path]::Combine($Vault.Dir, 'Conf'), $Vault.Dir)
            if ($rca) { $dirs += Split-Path -Parent (Get-ExePath $rca.PathName) }
            $ini = $null
            foreach ($d in $dirs) { if ($null -eq $ini) { $ini = Read-Ini ([IO.Path]::Combine($d, 'PARAgent.ini')) } }
            $snmp = Get-IniValue $ini 'SNMPHostIP'
            $txt = 'Remote Control Agent={0}, SNMPHostIP={1}' -f $(if ($rca) { $rca.State } else { 'not installed' }), (Fmt $snmp)
            if ($rca -and $rca.State -eq 'Running' -and $snmp) { Pass $txt } else { Warn $txt }
        }
    }

    Add-Check @{
        Id = 'VLT-B11'; Category = 'Best Practice'
        Name = 'LogicContainerUser password rotated within a year'
        Expected = 'Password last set 365 days ago or less'
        Why = 'Service user credentials should be rotated every year, or when an administrator who knows them leaves.'
        FixType = 'Manual'
        Fix = 'Reset the LogicContainerUser password (15+ characters, complex), set it on the Logic Container service, restart the Vault and the service.'
        Doc = "${DocHarden}#HowdoImanuallychangetheLogicContainerUserpassword"
        Test = {
            $u = Get-LocalUser -Name 'LogicContainerUser' -ErrorAction SilentlyContinue
            if (-not $u) { return (NA 'LogicContainerUser not found') }
            if (-not $u.PasswordLastSet) { return (Warn 'Password last set date is unknown') }
            $days = [int][math]::Floor(((Get-Date) - $u.PasswordLastSet).TotalDays)
            $txt = 'Password last set {0:yyyy-MM-dd} ({1} days ago)' -f $u.PasswordLastSet, $days
            if ($days -le 365) { Pass $txt } else { Warn $txt }
        }
    }
}

#endregion

#region ---------- PVWA ----------
# Out of domain: PVWA_Hardening.ps1. In a domain: the hardening GPO from the PVWA\Hardening folder.

$DocPvTasks = "$D152/pas%20inst/pvwa-hardening-task-descriptions.htm"
$DocPvRun   = "$D152/pas%20inst/pvwa-hardening-runscript.htm"
$DocPvGpo   = "$D152/pas%20inst/pvwa-install-gpo-settings-in-domain.htm"
$DocPvPostH = "$D152/pas%20inst/pvwa-hardening-post-hardening-tasks.htm"
$DocPvPostI = "$D152/pas%20inst/pvwa-install-post-installation.htm"

# MIME types the hardening keeps.
$PvwaMime = '.css', '.csv', '.dll', '.dll.config', '.eot', '.gif', '.htc', '.htm', '.html', '.ico', '.jar', '.jpe', '.jpeg',
    '.jpg', '.js', '.json', '.png', '.svg', '.swf', '.ttf', '.txt', '.xls', '.xlsx', '.xml'
# Cipher suites the hardening sets to Allow. TLS 1.3 suites are allowed too (UseTLS1_3).
$PvwaCiphers = 'TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384', 'TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256',
    'TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384', 'TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256',
    'TLS_ECDHE_ECDSA_WITH_AES_256_CBC_SHA384', 'TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA256',
    'TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA384', 'TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA256', 'TLS_RSA_WITH_AES_128_GCM_SHA256'
$LanmanKey = 'HKLM:\SYSTEM\CurrentControlSet\Services\LanmanServer\Parameters'
$NetFxKey  = 'HKLM:\SOFTWARE\Microsoft\.NETFramework\v4.0'
$MachineConfig = Join-Path $env:windir 'Microsoft.NET\Framework64\v4.0.30319\Config\machine.config'

function Assert-PvwaIis { if (-not $PvwaApp) { throw 'IIS application /PasswordVault not found in applicationHost.config' } }
function Assert-PvwaDir { if (-not $PvwaDir) { throw 'PVWA configuration folder (with CredFiles) not found' } }

# Identity of the PVWA application pool and the folders PVW-P05 checks.
function Get-PvwaPoolIdentity {
    $id = (@(Get-IisPools) | Where-Object { $_.Name -eq $PvwaApp.Pool } | Select-Object -First 1).Identity
    if ($id) { $id } else { "IIS APPPOOL\$($PvwaApp.Pool)" }
}
function Get-PvwaAclDirs {
    [ordered]@{ 'CredFiles' = [IO.Path]::Combine($PvwaDir, 'CredFiles'); 'VaultInfo' = [IO.Path]::Combine($PvwaDir, 'VaultInfo'); 'Windows\Temp' = (Join-Path $env:windir 'Temp') }
}

function Get-MimeExtra([string]$Path) {
    (Get-IisSection $Path 'system.webServer/staticContent').SelectNodes('//mimeMap') |
        ForEach-Object { $_.GetAttribute('fileExtension').ToLower() } | Where-Object { $_ -notin $PvwaMime } | Sort-Object -Unique
}

function Assert-CtxIis { if (-not $Ctx.App) { throw "IIS application /$($Ctx.AppName) not found in applicationHost.config" } }

# The PVWA hardening tasks (PVWA_Hardening.ps1 and the in-domain hardening GPO) and the post-hardening and best practice
# tasks that do not depend on PVWA files. They run for PVWA and, as the same tasks, for a dedicated CCP server: CyberArk
# publishes no hardening for the CCP and supports the CCP on a hardened PVWA server.
# $Ctx: P (ID prefix), Shift (added to the number: CCP-H11 is PVW-H01), Name, AppName, App (Find-IisApp), Path (site and
# application), Used (features of the removal list the fix keeps), Others (other CyberArk components on the server),
# Down (what an IIS restart means for the users), Restart (what an application restart means for them).
# The Test and AutoFix blocks read $Ctx, which Invoke-Test and Invoke-Fixes set from the check.
# Called once per category, so the report keeps the order of the categories: only the checks of $WebCategory are added.
function Add-WebHardening($Ctx, [string]$WebCategory) {
    $CtxName = $Ctx.Name; $IsPvwa = $Ctx.P -eq 'PVW'
    function Add-Web([hashtable]$Def) {
        if ($Def.Category -ne $WebCategory) { return }
        $Def.Id = '{0}-{1}{2:00}' -f $Ctx.P, $Def.Id[0], ([int]$Def.Id.Substring(1) + $Ctx.Shift)
        if (-not $IsPvwa -and $Def.Category -ne 'Best Practice') {
            $Def.Why += ' On a CCP server: a PVWA {0} task. CyberArk publishes no CCP hardening and supports the CCP on a hardened PVWA server.' -f $Def.Category.ToLower()
        }
        $Def.Ctx = $Ctx
        Add-Check $Def
    }

    # ---------------- Hardening ----------------

    Add-Web @{
        Id = 'H01'; Category = 'Hardening'
        Name = 'Unneeded roles and features are removed'
        Expected = 'None of the roles and features listed in the hardening task is installed'
        Why = "Only the roles and features $CtxName needs belong on the server; each extra one adds attack surface."
        FixType = $(if ('PSM' -in $Ctx.Others) { 'Manual' } else { 'Auto' })
        Fix = 'Remove them in Server Manager or with Uninstall-WindowsFeature <name>, then restart if Windows asks. On a shared server keep Telnet Client for the CPM telnet plugin and client certificate mapping for CCP.'
        Doc = "${DocPvTasks}#Validatesserverroles"
        Test = { Test-Roles $Ctx.Used }
        AutoFix = { Remove-Roles $Ctx.Used }
        Change = "Remove the listed roles and features (Uninstall-WindowsFeature). Features another CyberArk component on this server may use are left. IIS may restart during the removal; $($Ctx.Down)."
    }

    Add-Web @{
        Id = 'H02'; Category = 'Hardening'
        Name = 'IIS directory browsing is disabled'
        Expected = "directoryBrowse enabled=false for the $CtxName application"
        Why = 'A directory listing exposes the structure and files of the web application.'
        FixType = 'Auto'
        Fix = "Run %windir%\system32\inetsrv\appcmd set config /section:directoryBrowse /enabled:false. If the $CtxName application overrides it, set it to false there too."
        Doc = "${DocPvTasks}#DisablesIISDirectorybrowsing"
        Test = {
            Assert-CtxIis
            $n = (Get-IisSection $Ctx.Path 'system.webServer/directoryBrowse').SelectSingleNode('//directoryBrowse')
            $v = if ($n) { $n.GetAttribute('enabled') }
            if ($v -eq 'true') { Fail "enabled=true for $($Ctx.Path)" } else { Pass ('enabled=' + $(if ($v) { $v } else { 'false (default)' })) }
        }
        AutoFix = {
            Backup-Iis
            $n = (Get-IisSection '' 'system.webServer/directoryBrowse').SelectSingleNode('//directoryBrowse')
            if ($n -and $n.GetAttribute('enabled') -eq 'true') { Add-AppCmdUndo @('set', 'config', '/section:directoryBrowse', '/enabled:true') }
            Invoke-AppCmd @('set', 'config', '/section:directoryBrowse', '/enabled:false') | Out-Null
        }
        Change = 'Run the documented command appcmd set config /section:directoryBrowse /enabled:false (IIS server level). IIS applies it at once.'
    }

    Add-Web @{
        Id = 'H03'; Category = 'Hardening'
        Name = 'IIS WebDAV is removed'
        Expected = 'Windows feature Web-DAV-Publishing is not installed'
        Why = "WebDAV lets clients write and manage files over HTTP; $CtxName does not use it."
        FixType = 'Auto'
        Fix = 'Run Remove-WindowsFeature Web-DAV-Publishing, then restart if Windows asks.'
        Doc = "${DocPvTasks}#DisablesIISWebDAV"
        Test = {
            $f = Get-WindowsFeature -Name 'Web-DAV-Publishing'
            if ($f -and $f.Installed) { Fail 'Web-DAV-Publishing is installed' } else { Pass 'Not installed' }
        }
        AutoFix = {
            Add-Undo 'Install-WindowsFeature -Name Web-DAV-Publishing'
            $r = Uninstall-WindowsFeature -Name 'Web-DAV-Publishing'
            if ("$($r.RestartNeeded)" -ne 'No') { 'Restart needed: Windows asks for a restart to finish the removal; the script does not restart.' }
        }
        Change = "Run the documented command Remove-WindowsFeature Web-DAV-Publishing (Uninstall-WindowsFeature). IIS may restart during the removal; $($Ctx.Down)."
    }

    Add-Web @{
        Id = 'H04'; Category = 'Hardening'
        Name = 'Only the required IIS MIME types'
        Expected = "MIME map has only the 24 types the hardening keeps, at the IIS server level or for the $CtxName application"
        Why = 'Every extra MIME type lets IIS serve one more kind of file.'
        FixType = 'Auto'
        Fix = 'IIS Manager > server > MIME Types: remove all types except .css .csv .dll .dll.config .eot .gif .htc .htm .html .ico .jar .jpe .jpeg .jpg .js .json .png .svg .swf .ttf .txt .xls .xlsx .xml' + $(if ($IsPvwa) { ', or re-run PVWA_Hardening.ps1' }) + '.'
        Doc = "${DocPvTasks}#RemovesunnecessaryIISMIMEtypes"
        Test = {
            Assert-CtxIis
            $srv = @(Get-MimeExtra '')
            $app = @(Get-MimeExtra $Ctx.Path)
            $txt = 'Extra types: server level {0}, {1} application {2}' -f $srv.Count, $Ctx.Name, $app.Count
            if (-not $srv.Count -or -not $app.Count) { Pass $txt }
            else { Fail ('{0} ({1}{2})' -f $txt, (($app | Select-Object -First 12) -join ' '), $(if ($app.Count -gt 12) { ' ...' })) }
        }
        AutoFix = {
            Backup-Iis
            $set  = @('set', 'config', '/section:system.webServer/staticContent')
            $maps = @((Get-IisSection '' 'system.webServer/staticContent').SelectNodes('//mimeMap') | Where-Object { $_.GetAttribute('fileExtension').ToLower() -notin $PvwaMime })
            for ($i = 0; $i -lt $maps.Count; $i += 40) {
                $part = @($maps[$i..([math]::Min($i + 39, $maps.Count - 1))])
                Add-AppCmdUndo ($set + @($part | ForEach-Object { "/+[fileExtension='{0}',mimeType='{1}']" -f $_.GetAttribute('fileExtension'), $_.GetAttribute('mimeType') }))
                Invoke-AppCmd ($set + @($part | ForEach-Object { "/-[fileExtension='{0}']" -f $_.GetAttribute('fileExtension') })) | Out-Null
            }
        }
        Change = 'Remove the MIME types outside the documented list at the IIS server level, where the hardening removes them (appcmd set config, section system.webServer/staticContent). Types an application adds in its own web.config stay. Other sites on this IIS lose these types too.'
    }

    Add-Web @{
        Id = 'H05'; Category = 'Hardening'
        Name = 'Default administrative shares are disabled'
        Expected = 'AutoShareServer=0 (REG_DWORD) in HKLM\SYSTEM\CurrentControlSet\Services\LanmanServer\Parameters'
        Why = 'Default shares (C$, ADMIN$) give remote file access to anyone with administrator credentials.'
        FixType = 'Auto'
        Fix = 'Set AutoShareServer=0 (REG_DWORD) under HKLM\SYSTEM\CurrentControlSet\Services\LanmanServer\Parameters, then run net stop server and net start server, or reboot.'
        Doc = "${DocPvTasks}#DisablesIISRegistryshares"
        Test = {
            $v = Get-RegValue $LanmanKey 'AutoShareServer'
            if ("$v" -eq '0') { Pass 'AutoShareServer=0' } else { Fail ('AutoShareServer=' + (Fmt $v) + ', administrative shares are created') }
        }
        AutoFix = { Set-RegDword $LanmanKey 'AutoShareServer' 0; 'Restart needed: takes effect after the Server service restarts or after a reboot; the script restarts nothing.' }
        Change = 'Set AutoShareServer=0 (REG_DWORD) in HKLM\SYSTEM\CurrentControlSet\Services\LanmanServer\Parameters. Takes effect after the Server service restarts or a reboot (not done by the script).'
    }

    Add-Web @{
        Id = 'H06'; Category = 'Hardening'
        Name = 'Old SSL/TLS versions are disabled'
        Expected = 'SCHANNEL server side: SSL 3.0 and TLS 1.0 off, TLS 1.1 off (allowed only for endpoints without TLS 1.2), TLS 1.2 on'
        Why = 'The hardening enables TLS 1.2 and disables older SSL/TLS versions, which have known vulnerabilities.'
        FixType = $(if ('PSM' -in $Ctx.Others) { 'Manual' } else { 'Auto' })
        Fix = $(if ($IsPvwa) { 'Re-run PVWA_Hardening.ps1 (UseTLS1_3 adds TLS 1.3), or set' } else { 'Set' }) + ' Enabled=0 and DisabledByDefault=1 under SCHANNEL\Protocols\<version>\Server for SSL 3.0, TLS 1.0 and TLS 1.1, then reboot.'
        Doc = "${DocPvTasks}#UpdatesIISSSLTLSsettings"
        Test = {
            $s = Get-TlsStates
            $txt = Format-States $s
            if ($s['SSL 3.0'] -like 'on*' -or $s['TLS 1.0'] -like 'on*' -or $s['TLS 1.2'] -like 'off*') { Fail $txt }
            elseif ($s['TLS 1.1'] -like 'on*') { Warn "$txt. TLS 1.1 is for endpoints without TLS 1.2 only" }
            else { Pass $txt }
        }
        AutoFix = { Disable-OldTls -EnableTls12 }
        Change = "Switch off SSL 3.0, TLS 1.0 and TLS 1.1 on the server side of SCHANNEL (Enabled=0, DisabledByDefault=1) and switch TLS 1.2 on if it is off. TLS 1.3 and the client side are not touched. Clients that only speak the old versions can no longer connect to $CtxName."
    }

    Add-Web @{
        Id = 'H07'; Category = 'Hardening'
        Name = 'Only the documented cipher suites are enabled'
        Expected = 'Enabled suites: the 9 TLS 1.2 suites the hardening allows, plus TLS 1.3 suites'
        Why = 'Weak suites (3DES, RC4, CBC with SHA1) let an attacker push HTTPS down to weak encryption.'
        FixType = $(if ($Ctx.Others.Count) { $PolicyManual } else { $PolicyAuto })
        Fix = $(if ($IsPvwa) { 'Re-run PVWA_Hardening.ps1, or set' } else { 'Set' }) + " SSL Cipher Suite Order (Computer Configuration > Administrative Templates > Network > SSL Configuration Settings) to the documented suites and reboot. Domain: in the $CtxName hardening GPO."
        Doc = "${DocPvTasks}#Configuresciphersuites"
        Rsop = 'pol:Software\Policies\Microsoft\Cryptography\Configuration\SSL\00010002\Functions'
        Test = {
            $on = @(Get-TlsCipherSuite | ForEach-Object { $_.Name })
            $extra = @($on | Where-Object { $_ -notin $PvwaCiphers -and $_ -notmatch '^TLS_(AES|CHACHA20)_' })
            if ($extra.Count) { Fail ('{0} of {1} enabled suites are not documented: {2}' -f $extra.Count, $on.Count, ($extra -join ', ')) }
            else { Pass ('{0} enabled suites, all documented' -f $on.Count) }
        }
        AutoFix = {
            # A cipher suite order policy overrides the local list that the cmdlets change.
            if (Get-RegValue 'HKLM:\SOFTWARE\Policies\Microsoft\Cryptography\Configuration\SSL\00010002' 'Functions') {
                throw 'An SSL Cipher Suite Order policy is set on this server: change the list in that policy.'
            }
            $on = @(Get-TlsCipherSuite | ForEach-Object { $_.Name })
            for ($i = 0; $i -lt $on.Count; $i++) {
                if ($on[$i] -in $PvwaCiphers -or $on[$i] -match '^TLS_(AES|CHACHA20)_') { continue }
                Add-Undo ('Enable-TlsCipherSuite -Name {0} -Position {1}' -f (Q $on[$i]), $i)
                Disable-TlsCipherSuite -Name $on[$i]
            }
        }
        Change = 'Switch off the cipher suites outside the documented list (Disable-TlsCipherSuite). The 9 documented suites and the TLS 1.3 suites stay. This applies to every TLS connection to and from this server; no restart.'
    }

    Add-Web @{
        Id = 'H08'; Category = 'Hardening'
        Name = 'Screen saver locks the session'
        Expected = 'User policy (checked for the user running the script): screen saver on, forced screen saver file, password protected, timeout 600 s or less'
        Why = "An unattended administrator session on the $CtxName server locks itself."
        FixType = $PolicyManual
        Fix = "User Configuration > Administrative Templates > Control Panel > Personalization: enable screen saver, force a screen saver, password protect it, timeout 600. Domain: in the $CtxName hardening GPO."
        Doc = "${DocPvTasks}#Enablesscreensaverpolicies"
        Test = { Test-ScreenSaver }
    }

    Add-Web @{
        Id = 'H09'; Category = 'Hardening'
        Name = 'Advanced audit policy is configured'
        Expected = 'Subcategory settings override categories; 34 subcategories as in the doc (Success and Failure; Detailed File Share and Sensitive Privilege Use Failure; Removable Storage Success)'
        Why = 'Logons, account, policy and object changes on the server are recorded in the Security log.'
        FixType = $PolicyAuto
        Fix = "Enable `"Audit: Force audit policy subcategory settings to override audit policy category settings`" and set the subcategories in Advanced Audit Policy Configuration (local policy, or the $CtxName hardening GPO in a domain). A GPO with Advanced Audit Policy settings clears the audit policy of the computer before it is applied, so the subcategories set by the hardening script (auditpol) are lost: set every subcategory of the table in a GPO."
        Doc = "${DocPvTasks}#Configuresadvancedauditpolicies"
        Rsop = $AuditRsop
        Test = { Test-AuditPolicy }
        AutoFix = { Repair-AuditPolicy }
        Change = 'Add the missing Success and Failure settings of the documented subcategories (auditpol /set) and set SCENoApplyLegacyAuditPolicy=1. Settings wider than documented are kept. The current audit policy is saved first (auditpol /backup).'
    }

    Add-Web @{
        Id = 'H10'; Category = 'Hardening'
        Name = 'Remote Desktop Services policies are set'
        Expected = 'Terminal Services policy as in the doc table. Out of a domain: the four settings available in the local policy (view-only remote control, no clipboard redirection, end session at time limits, idle session limit). In a domain: every setting of the table'
        Why = "Limits what an RDP session to the $CtxName server can reach and how long it stays open."
        FixType = $PolicyAuto
        Fix = 'Set the policies under Computer Configuration > Administrative Templates > Windows Components > Remote Desktop Services' + $(if ($IsPvwa) { ', or re-run PVWA_Hardening.ps1 with the RemoteDesktopServices step' }) + ". Domain: in the $CtxName hardening GPO."
        Doc = "${DocPvTasks}#ConfiguresRemoteDesktopServicespolicies"
        Rsop = @($RdsPolicy.Keys | ForEach-Object { $TsRsop + $_ })
        Test = { Test-RdsPolicy -NeedRole }
        AutoFix = { Set-RdsLocalPolicy }
        Change = 'Write the Remote Desktop Services policy values to the local policy registry key: view-only remote control (Shadow=4), no clipboard redirection, end session at time limits. The script then asks for the idle session limit: the docs give no value.'
    }

    Add-Web @{
        Id = 'H11'; Category = 'Hardening'
        Name = 'Event log size and retention'
        Expected = 'Application, Security, System: 100032 KB or more, Overwrite events as needed (LogMode Circular)'
        Why = 'Logs large enough to keep evidence; overwriting keeps the server running when a log is full.'
        FixType = $PolicyAuto
        Fix = "Event Viewer > Windows Logs > <log> > Properties: maximum size 100032 KB, Overwrite events as needed. Domain: Security Settings > Event Log in the $CtxName hardening GPO; a GPO that sets Administrative Templates > Windows Components > Event Log Service > <log> (Specify the maximum log file size, Control Event Log behavior) wins over it: change the value there."
        Doc = "${DocPvTasks}#SetsEventLogsizeandretention"
        Rsop = $EvLogRsop
        Test = { Test-EventLogs }
        AutoFix = { Repair-EventLogs }
        Change = 'Application, Security and System logs: maximum size 100032 KB (a larger size is kept) and Overwrite events as needed (log configuration of Get-WinEvent, SaveChanges).'
    }

    Add-Web @{
        Id = 'H12'; Category = 'Hardening'
        Name = 'Registry and system files are audited'
        Expected = 'Audit entries (SACL) for Everyone on HKLM\SOFTWARE, HKLM\SYSTEM, System32\Config and Config\RegBack'
        Why = 'Changes to the registry and to the registry hive files are recorded in the Security log.'
        FixType = $PolicyAuto
        Fix = $(if ($IsPvwa) { 'Re-run PVWA_Hardening.ps1, or add' } else { 'Add' }) + ' the documented audit entries for Everyone (Properties > Security > Advanced > Auditing) on these keys and folders.'
        Doc = "${DocPvTasks}#Generalauditingregistryandfilesystemconfiguration"
        Test = { Test-RegFileAudit }
        AutoFix = { Add-RegFileAudit }
        Change = 'Add the documented audit entries for Everyone to the listed registry keys and folders; subkeys and subfolders inherit them. Permissions are not changed. Can take a few minutes.'
    }

    Add-Web @{
        Id = 'H13'; Category = 'Hardening'
        Name = 'Registry and hive file permissions'
        Expected = 'Winreg key: Administrators Full control only. System32\Config and RegBack: Administrators and SYSTEM Full control only'
        Why = 'Only administrators can read the registry remotely or touch the registry hive files.'
        FixType = $PolicyAuto
        Fix = $(if ($IsPvwa) { 'Re-run PVWA_Hardening.ps1, or set' } else { 'Set' }) + ' the permissions in regedit (HKLM\SYSTEM\CurrentControlSet\Control\SecurePipeServers\Winreg) and in the folder properties, removing all other entries.'
        Doc = "${DocPvTasks}#Registrypermissions"
        Test = { Test-RegFilePerms }
        AutoFix = { Set-RegFilePerms }
        Change = 'Replace the permissions of the listed objects: Winreg key - Full control for Administrators only; System32\Config and RegBack - Full control for Administrators and SYSTEM only, nothing inherited from the parent. All other entries are removed. The old permissions go to the undo file.'
    }

    Add-Web @{
        Id = 'H14'; Category = 'Hardening'
        Name = 'Unneeded services are disabled'
        Expected = 'Disabled or not installed: Routing and Remote Access, Smart Card, Smart Card Removal Policy, SNMP Trap, Special Administration Console Helper, Windows Error Reporting Service'
        Why = "Services $CtxName does not use are attack surface."
        FixType = $(if ('PSM' -in $Ctx.Others) { 'Manual' } else { $PolicyAuto })
        Fix = "services.msc: set these services to Disabled and stop them. Domain: System Services in the $CtxName hardening GPO. With PSM on the server, check the PSM hardening first."
        Doc = "${DocPvTasks}#Disablesservices"
        Rsop = @($NoServices.Keys | ForEach-Object { "svc:$_" })
        Test = { Test-NoServices }
        AutoFix = { Disable-NoServices }
        Change = 'Set Routing and Remote Access, Smart Card, Smart Card Removal Policy, SNMP Trap, Special Administration Console Helper and Windows Error Reporting Service to Disabled, and stop the running ones.'
    }

    Add-Web @{
        Id = 'H15'; Category = 'Hardening'
        Name = 'ASP.NET EnforceViewStateMac is on'
        Expected = 'AspNetEnforceViewStateMac=1 (REG_DWORD) in HKLM\SOFTWARE\Microsoft\.NETFramework\v4.0.30319 (the doc names ...\v4.0)'
        Why = 'MAC validation makes ASP.NET reject tampered ViewState data. The doc names the key ...\v4.0; on a hardened PVWA the value is in ...\v4.0.30319.'
        FixType = 'Auto'
        Fix = 'Set AspNetEnforceViewStateMac=1 (REG_DWORD) under HKLM\SOFTWARE\Microsoft\.NETFramework\v4.0.30319, then run iisreset.'
        Doc = "${DocPvTasks}#EnablesEnforceViewStateMacpropertyinregistry"
        Test = {
            # Either key counts: v4.0.30319 is where the PVWA hardening writes the value, v4.0 is the key named in the doc.
            $a = Get-RegValue "$NetFxKey.30319" 'AspNetEnforceViewStateMac'; $b = Get-RegValue $NetFxKey 'AspNetEnforceViewStateMac'
            $txt = 'v4.0.30319: AspNetEnforceViewStateMac={0}; v4.0: {1}' -f (Fmt $a), (Fmt $b)
            if ("$a" -eq '1' -or "$b" -eq '1') { Pass $txt } else { Fail $txt }
        }
        AutoFix = { Set-RegDword "$NetFxKey.30319" 'AspNetEnforceViewStateMac' 1; 'Restart needed: takes effect after iisreset; the script does not restart IIS.' }
        Change = 'Set AspNetEnforceViewStateMac=1 (REG_DWORD) in HKLM\SOFTWARE\Microsoft\.NETFramework\v4.0.30319 (where the PVWA hardening writes it). Takes effect after iisreset (not run by the script).'
    }

    Add-Web @{
        Id = 'H16'; Category = 'Hardening'
        Name = 'Machine key validation is HMACSHA256 or stronger'
        Expected = "system.web/machineKey validation for the $CtxName application: HMACSHA256, HMACSHA384 or HMACSHA512"
        Why = 'The hardening verifies that the validation method is HMACSHA256 and changes the default SHA1 to HMACSHA256: SHA1 is too weak to protect ViewState and forms data.'
        FixType = 'Auto'
        Fix = "IIS Manager > $($Ctx.AppName) > Machine Key: validation method HMACSHA256" + $(if ($IsPvwa) { ', or re-run PVWA_Hardening.ps1' }) + '. Run iisreset after the change.'
        Doc = "${DocPvTasks}#VerifiestheMachineKeyValidationmethod"
        Test = {
            Assert-CtxIis
            # Effective value (appcmd /config:*); a value that is not set shows the default, SHA1, as in the doc.
            $set = (Get-IisSection $Ctx.Path 'system.web/machineKey' -Explicit).SelectSingleNode('//machineKey')
            $eff = (Get-IisSection $Ctx.Path 'system.web/machineKey').SelectSingleNode('//machineKey')
            $v = if ($eff) { $eff.GetAttribute('validation') }
            $txt = 'validation=' + (Fmt $v) + $(if (-not ($set -and $set.GetAttribute('validation'))) { ' (not set: default)' })
            if ($v -in 'HMACSHA256', 'HMACSHA384', 'HMACSHA512') { Pass $txt } else { Fail $txt }
        }
        AutoFix = {
            # Undo: the old value if one was set; a value that was not set goes back to the default, SHA1.
            $set = (Get-IisSection $Ctx.Path 'system.web/machineKey' -Explicit).SelectSingleNode('//machineKey')
            $old = if ($set -and $set.GetAttribute('validation')) { $set.GetAttribute('validation') } else { 'SHA1' }
            Add-Undo ('& "$env:windir\System32\inetsrv\appcmd.exe" set config {0} "-section:system.web/machineKey" {1}' -f (Q $Ctx.Path), (Q "/validation:$old"))
            Invoke-AppCmd @('set', 'config', $Ctx.Path, '-section:system.web/machineKey', '/validation:HMACSHA256') | Out-Null
        }
        Change = "Set the machine key validation method of the $CtxName application to HMACSHA256 (appcmd set config, section system.web/machineKey, written to the $($Ctx.AppName) web.config). The keys are not changed. The $CtxName application restarts: $($Ctx.Restart)."
    }

    Add-Web @{
        Id = 'H17'; Category = 'Hardening'
        Name = '.NET Framework retail mode is on'
        Expected = 'machine.config (Framework64 v4.0.30319): system.web/deployment retail="true"'
        Why = 'Retail mode turns off page tracing and debug output and shows generic error pages to remote users.'
        FixType = 'Auto'
        Fix = 'Back up %windir%\Microsoft.NET\Framework64\v4.0.30319\Config\machine.config, add <deployment retail="true" /> inside <system.web>, then run iisreset.' + $(if ($IsPvwa) { ' Or re-run PVWA_Hardening.ps1.' })
        Doc = "${DocPvTasks}#EnablesNETFrameworkretailmode"
        Test = {
            $d = ([xml](Get-Content -LiteralPath $MachineConfig -Raw)).SelectSingleNode('/configuration/system.web/deployment')
            $v = if ($d) { $d.GetAttribute('retail') }
            if ($v -eq 'true') { Pass 'retail=true' } else { Fail ('deployment retail=' + (Fmt $v)) }
        }
        AutoFix = {
            $mc  = Convert-Path -LiteralPath $MachineConfig
            $bak = "${OutBase}_machine.config"
            Copy-Item -LiteralPath $mc -Destination $bak -Force
            Add-Undo ('Copy-Item -LiteralPath {0} -Destination {1} -Force' -f (Q $bak), (Q $mc))
            $x = New-Object System.Xml.XmlDocument
            $x.PreserveWhitespace = $true
            $x.Load($mc)
            $sw = $x.SelectSingleNode('/configuration/system.web')
            if (-not $sw) { $sw = $x.DocumentElement.AppendChild($x.CreateElement('system.web')) }
            $d = $sw.SelectSingleNode('deployment')
            if (-not $d) { $d = $sw.AppendChild($x.CreateElement('deployment')) }
            $d.SetAttribute('retail', 'true')
            # The new file must parse before it takes the place of machine.config; the swap is one file system operation.
            $tmp = "$mc.pamcheck"
            $x.Save($tmp)
            (New-Object System.Xml.XmlDocument).Load($tmp)
            [IO.File]::Replace($tmp, $mc, [NullString]::Value)
        }
        Change = "Set <deployment retail=`"true`" /> in <system.web> of the Framework64 machine.config. A copy of the file is saved next to the script first. ASP.NET applications on this server restart: $($Ctx.Restart)."
    }

    Add-Web @{
        Id = 'H18'; Category = 'Hardening'
        Name = 'Only the required network bindings'
        Expected = 'Connected adapters: only Client for Microsoft Networks, File and Printer Sharing and IPv4 enabled (IPv6 only if required)'
        Why = 'Every extra protocol, service or client on the network adapter is attack surface.'
        FixType = 'Auto'
        Fix = 'Network adapter Properties: clear every item except Client for Microsoft Networks, File and Printer Sharing for Microsoft Networks and IPv4; keep IPv6 only if it is required.'
        Doc = "${DocPvRun}#Removeordisableotherprotocolsservicesorclients"
        Test = { Test-Bindings -All }
        AutoFix = { Disable-ExtraBindings -All }
        Change = 'Switch off Link-Layer Topology Discovery (mapper and responder), Microsoft LLDP and QoS Packet Scheduler on the connected adapters (Disable-NetAdapterBinding). IPv4, IPv6, the Microsoft client and file sharing, NIC teaming and third-party items are not touched. The connection may pause for a moment.'
    }

    Add-Web @{
        Id = 'H19'; Category = 'Hardening'
        Name = 'Adobe Flash is not installed'
        Expected = 'No Adobe Flash in the installed programs'
        Why = "Flash is not secure and $CtxName does not need it."
        FixType = 'Manual'
        Fix = 'Uninstall Adobe Flash.'
        Doc = "${DocPvRun}#RemoveAdobeFlash"
        Test = {
            $f = @(Get-InstalledApps | Where-Object { $_.DisplayName -match 'Flash Player' } | ForEach-Object { $_.DisplayName })
            if ($f.Count) { Fail ('Installed: ' + ($f -join ', ')) } else { Pass 'Not installed' }
        }
    }

    # H20 to H24 come from the reference table of the in-domain hardening GPO (GpoOnly).

    Add-Web @{
        Id = 'H20'; Category = 'Hardening'; GpoOnly = $true
        Name = 'Password policy'
        Expected = 'Minimum password length 14 or more; maximum password age 1-30 days'
        Why = "Hardening baseline for local accounts on the $CtxName server."
        FixType = $PolicyManual
        # Microsoft Learn (Account Policies): an account policy set for an OU applies to the local accounts of its computers.
        Fix = "Account Policies > Password Policy: Minimum password length 14, Maximum password age 30. Out of a domain: Local Security Policy. Domain: in a GPO linked to the OU of the $CtxName server; an account policy linked to an OU applies to the local accounts of its computers, the domain accounts keep the policy set at the domain level."
        Doc = $DocPvGpo
        Rsop = 'num:MinimumPasswordLength', 'num:MaximumPasswordAge'
        Test = {
            $sp = Get-SecurityPolicy
            $min = Get-IniValue $sp 'MinimumPasswordLength'; $max = Get-IniValue $sp 'MaximumPasswordAge'
            $txt = 'MinimumPasswordLength={0}, MaximumPasswordAge={1}' -f (Fmt $min), (Fmt $max)
            if ([int]$min -ge 14 -and [int]$max -ge 1 -and [int]$max -le 30) { Pass $txt } else { Fail $txt }
        }
    }

    Add-Web @{
        Id = 'H21'; Category = 'Hardening'; GpoOnly = $true
        Name = 'Built-in Administrator account is disabled'
        Expected = 'Accounts: Administrator account status = Disabled'
        Why = 'The well-known built-in account is the first target of password attacks.'
        FixType = $PolicyManual
        Fix = 'Security Options > Accounts: Administrator account status = Disabled. First make sure another administrator account can log on.'
        Doc = $DocPvGpo
        Rsop = 'bool:EnableAdminAccount'
        Test = {
            $u = Get-BuiltinUser 500
            if (-not $u) { Warn 'Built-in Administrator not found' }
            elseif ($u.Enabled) { Fail "$($u.Name): enabled" }
            else { Pass "$($u.Name): disabled" }
        }
    }

    Add-Web @{
        Id = 'H22'; Category = 'Hardening'; GpoOnly = $true
        Name = 'Guests are denied network access'
        Expected = 'Deny access to this computer from the network includes Guests'
        Why = 'Guest accounts cannot connect to the server over the network.'
        FixType = $PolicyManual
        Fix = 'User Rights Assignment > Deny access to this computer from the network: add Guests.'
        Doc = $DocPvGpo
        Rsop = 'right:SeDenyNetworkLogonRight'
        Test = {
            $v = Get-IniValue (Get-SecurityPolicy) 'SeDenyNetworkLogonRight'
            if ("$v" -match '\*S-1-5-32-546\b|(^|,)\s*Guests\s*(,|$)') { Pass "SeDenyNetworkLogonRight=$v" } else { Fail ('SeDenyNetworkLogonRight=' + (Fmt $v)) }
        }
    }

    Add-Web @{
        Id = 'H23'; Category = 'Hardening'; GpoOnly = $true
        Name = 'Logon banner is set'
        Expected = 'Interactive logon: Message text for users attempting to log on is not empty'
        Why = 'Hardening baseline: a customized logon banner.'
        FixType = $PolicyManual
        Fix = 'Security Options > Interactive logon: Message text for users attempting to log on: set the banner text.'
        Doc = $DocPvGpo
        Rsop = 'regval:Software\Microsoft\Windows\CurrentVersion\Policies\System\LegalNoticeText'
        Test = {
            $t = Get-RegText $SysPolicy 'LegalNoticeText'
            if ($t) { Pass ('Set: ' + $(if ($t.Length -gt 60) { $t.Substring(0, 60) + '...' } else { $t })) } else { Fail 'Message text is empty' }
        }
    }

    Add-Web @{
        Id = 'H24'; Category = 'Hardening'; GpoOnly = $true
        Name = 'Shut down if security audits cannot be logged'
        Expected = 'Audit: Shut down system immediately if unable to log security audits = Enabled (CrashOnAuditFail)'
        Why = 'Nothing happens on the server without an audit record. Keep the Security log on Overwrite events as needed ({0}-H{1:00}).' -f $Ctx.P, (11 + $Ctx.Shift)
        FixType = $PolicyManual
        Fix = 'Security Options > Audit: Shut down system immediately if unable to log security audits = Enabled. Set the Security log to Overwrite events as needed first.'
        Doc = $DocPvGpo
        Rsop = 'regval:System\CurrentControlSet\Control\Lsa\CrashOnAuditFail'
        Test = {
            $v = Get-RegValue $LsaKey 'CrashOnAuditFail'
            if ("$v" -in '1', '2') { Pass "CrashOnAuditFail=$v" } else { Fail ('CrashOnAuditFail=' + (Fmt $v)) }
        }
    }

    # ---------------- Post-Hardening ----------------

    Add-Web @{
        Id = 'P02'; Category = 'Post-Hardening'
        Name = 'Antivirus is active'
        Expected = 'Microsoft Defender real-time protection on, or another antivirus installed and updated'
        Why = 'Post-hardening task for PVWA: install an antivirus and keep it updated (the Vault is the opposite: no antivirus).'
        FixType = 'Manual'
        Fix = 'Install an antivirus and keep it updated, or turn on Microsoft Defender real-time protection.'
        Doc = "${DocPvPostH}#Installanantivirussolution"
        Test = { Test-Antivirus }
    }

    Add-Web @{
        Id = 'P03'; Category = 'Post-Hardening'
        Name = 'Default accounts are renamed'
        Expected = 'Built-in Administrator (RID 500) and Guest (RID 501) not named Administrator and Guest'
        Why = 'Names that do not reveal the account make password attacks harder; the doc also suggests a locked decoy Administrator account.'
        FixType = $PolicyManual
        Fix = 'Security Options > Accounts: Rename administrator account / Rename guest account. Optionally create a locked decoy account named Administrator without privileges.'
        Doc = "${DocPvPostH}#Renamedefaultaccounts"
        Rsop = $RenameRsop
        Test = { Test-Renamed }
    }

    Add-Web @{
        Id = 'P04'; Category = 'Post-Hardening'
        Name = 'Only the required application pools, Integrated mode'
        Expected = "Pools: DefaultAppPool and the $CtxName pool only" + $(if ($IsPvwa) { ' (plus the CCP pool on a shared server)' }) + ', all Integrated'
        Why = 'Classic pipeline mode has known vulnerabilities; every extra pool is extra attack surface.'
        FixType = 'Auto'
        Fix = "IIS Manager > Application Pools: remove all pools except DefaultAppPool and the $CtxName pool, set the rest to Integrated, then run iisreset."
        Doc = "${DocPvPostH}#Removeunneededapplicationpools"
        Test = {
            Assert-CtxIis
            $allowed = @('DefaultAppPool') + @(@($PvwaApp, $CcpApp) | Where-Object { $_ } | ForEach-Object { $_.Pool })
            $pools = @(Get-IisPools)
            $extra = @($pools | Where-Object { $_.Name -notin $allowed } | ForEach-Object { $_.Name })
            $classic = @($pools | Where-Object { $_.Mode -ne 'Integrated' } | ForEach-Object { $_.Name })
            $txt = ($pools | ForEach-Object { '{0} ({1})' -f $_.Name, $_.Mode }) -join ', '
            if ($extra.Count) { $txt += '. Not needed: ' + ($extra -join ', ') }
            if ($classic.Count) { $txt += '. Not Integrated: ' + ($classic -join ', ') }
            if ($extra.Count -or $classic.Count) { Fail $txt } else { Pass $txt }
        }
        AutoFix = {
            # Pools that any application or the application defaults refer to are kept.
            $keep = @('DefaultAppPool') + @(@($PvwaApp, $CcpApp) | Where-Object { $_ } | ForEach-Object { $_.Pool }) +
                @($AppHost.SelectNodes('//*[@applicationPool]') | ForEach-Object { $_.GetAttribute('applicationPool') })
            Backup-Iis
            foreach ($p in @($AppHost.SelectNodes('/configuration/system.applicationHost/applicationPools/add') | Where-Object { $_.GetAttribute('name') -notin $keep })) {
                # Undo: the pool comes back with its name, runtime version and pipeline mode; other pool settings are in the IIS backup.
                Add-AppCmdUndo (@('add', 'apppool', "/name:$($p.GetAttribute('name'))") +
                    @('managedRuntimeVersion', 'managedPipelineMode' | Where-Object { $p.HasAttribute($_) } | ForEach-Object { "/${_}:$($p.GetAttribute($_))" }))
                Invoke-AppCmd @('delete', 'apppool', $p.GetAttribute('name')) | Out-Null
            }
            $script:AppHost = [xml](Get-Content -LiteralPath $AppHostFile -Raw)
            'A pool that an application uses and the pipeline mode of a pool are not changed by the script.'
        }
        Change = 'Delete the application pools that no application uses, except DefaultAppPool, the PVWA pool and the CCP pool (appcmd delete apppool). Pools in use and the pipeline mode are not touched; no restart.'
    }

    # ---------------- Best Practice ----------------

    Add-Web @{
        Id = 'B03'; Category = 'Best Practice'
        Name = 'Server is outside the domain'
        Expected = 'Workgroup server'
        Why = 'Security Fundamentals: consider keeping the CyberArk component servers out of the domain (tier 0 assets).'
        FixType = 'Manual'
        Fix = 'Consider moving the CyberArk component servers out of the domain.'
        Doc = "${DocFund}#Restrictaccesstothecomponentservers"
        Test = { Test-Domain }
    }

    Add-Web @{
        Id = 'B04'; Category = 'Best Practice'
        Name = 'No non-CyberArk applications'
        Expected = 'Only CyberArk packages, Microsoft runtimes and the antivirus'
        Why = 'Security Fundamentals: applications other than CyberArk get in the way of hardening the component server.'
        FixType = 'Manual'
        Fix = "Remove applications $CtxName does not need; keep the antivirus."
        Doc = "${DocFund}#Restrictaccesstothecomponentservers"
        Test = { Test-OtherApps $Ctx.Name }
    }

    Add-Web @{
        Id = 'B05'; Category = 'Best Practice'
        Name = 'Application allowlisting is enforced'
        Expected = 'AppLocker effective policy with enforced rules and the Application Identity service running'
        Why = 'Security Fundamentals: allow only authorized applications to run on the component servers.'
        FixType = 'Manual'
        Fix = 'Configure AppLocker (or another allowlisting tool) with rules for the CyberArk and Windows binaries, enforce it and start the Application Identity service.'
        Doc = "${DocFund}#Restrictaccesstothecomponentservers"
        Test = { Test-AppLocker }
    }
}

$Pvwa    = $null
$PvwaApp = Find-IisApp '/PasswordVault'
$PvwaPkg = Get-InstalledApps | Where-Object { $_.DisplayName -match 'Password Vault Web Access' } | Select-Object -First 1
if ($PvwaApp -or $PvwaPkg) {
    $Section  = 'PVWA'
    $PvwaPath = if ($PvwaApp) { $PvwaApp.Site + $PvwaApp.Path }
    $PvwaDir  = @("$($PvwaPkg.InstallLocation)".Trim(), 'C:\CyberArk\Password Vault Web Access') |
        Where-Object { $_ -and (Test-Path -LiteralPath ([IO.Path]::Combine($_, 'CredFiles'))) } | Select-Object -First 1
    $Pvwa = [pscustomobject]@{
        Name = 'PVWA'; Version = "$($PvwaPkg.DisplayVersion)"; Dir = $PvwaDir
        Role = if ($PvwaApp) { "IIS $PvwaPath, pool $($PvwaApp.Pool)" } else { 'IIS application /PasswordVault not found' }
    }
    $Components.Add($Pvwa)
    Write-Host ''
    Write-Host ('PVWA {0}: {1}, folder {2}' -f (Fmt $Pvwa.Version), $Pvwa.Role, (Fmt $PvwaDir)) -ForegroundColor Cyan
    if ($OnServer.Count) { Write-Host ('Also on this server: {0}. Shared-server rules apply.' -f (@($OnServer.Keys) -join ', ')) }
    Write-RunLog ('PVWA {0}, {1}, folder {2}, also on server: {3}' -f (Fmt $Pvwa.Version), $Pvwa.Role, (Fmt $PvwaDir), (Fmt (@($OnServer.Keys) -join ', ')))

    # Features of the removal list another component on this server may need (CPM: telnet plugin, SMB 1.0 for old targets;
    # CCP: client certificate mapping) are reported as WARN and the fix never removes them.
    $PvwaCtx = [pscustomobject]@{
        P = 'PVW'; Shift = 0; Name = 'PVWA'; AppName = 'PasswordVault'; App = $PvwaApp; Path = $PvwaPath; Others = @($OnServer.Keys)
        Used = @(if ($OnServer.CPM) { $CpmFeatures }) + @(if ($OnServer.CCP) { 'Web-Client-Auth', 'Web-Cert-Auth' })
        Down = 'PVWA users may need to log on again'; Restart = 'signed-in PVWA users log on again'
    }

    # ---------------- Hardening ----------------

    Add-WebHardening $PvwaCtx 'Hardening'

    # ---------------- Post-Hardening ----------------

    Add-Check @{
        Id = 'PVW-P01'; Category = 'Post-Hardening'
        Name = 'Windows updates are current'
        Expected = "Newest update installed within $PatchMaxDays days"
        Why = 'Post-hardening task: keep the operating system on the latest updates, manually or through WSUS.'
        FixType = 'Manual'
        Fix = 'Install the latest Windows updates (manually or through WSUS).'
        Doc = "${DocPvPostH}#Updateyouroperatingsystem"
        Test = { Test-LastUpdate }
    }

    Add-WebHardening $PvwaCtx 'Post-Hardening'

    Add-Check @{
        Id = 'PVW-P05'; Category = 'Post-Hardening'
        Name = 'CredFiles, VaultInfo and Temp permissions'
        Expected = 'CredFiles, VaultInfo, Windows\Temp: Administrators and the PVWA pool identity have Full control; no other entries on CredFiles and VaultInfo'
        Why = 'CredFiles holds the credentials PVWA uses to log on to the Vault. The doc recommends removing inherited entries not in its table.'
        FixType = 'Auto'
        Fix = 'Folder Properties > Security: give Administrators and IIS AppPool\<PVWA pool> Full control on CredFiles, VaultInfo and Windows\Temp; remove other (inherited) entries from CredFiles and VaultInfo.'
        Doc = "${DocPvPostI}#Checktheuserpermissionsonthewebserver"
        Test = {
            Assert-PvwaIis; Assert-PvwaDir
            $pool = Get-PvwaPoolIdentity
            $dirs = Get-PvwaAclDirs
            $fail = @(); $warn = @()
            foreach ($k in $dirs.Keys) {
                $acl = Get-AclAllow $dirs[$k]
                foreach ($who in $AdminsName, $pool) {
                    if (-not @($acl | Where-Object { $_.IdentityReference.Value -eq $who -and (Test-FullControl $_) }).Count) { $fail += "${k}: no Full control for $who" }
                }
                if ($k -eq 'Windows\Temp') { continue }
                $other = @($acl | ForEach-Object { $_.IdentityReference.Value } | Where-Object { $_ -notin $AdminsName, $pool } | Sort-Object -Unique)
                if ($other.Count) { $warn += "${k}: also $($other -join ', ')" }
            }
            if ($fail.Count) { Fail (($fail + $warn) -join '; ') }
            elseif ($warn.Count) { Warn ($warn -join '; ') }
            else { Pass "Administrators and $pool have Full control; no other entries on CredFiles and VaultInfo" }
        }
        AutoFix = {
            $pool = Get-PvwaPoolIdentity
            $dirs = Get-PvwaAclDirs
            foreach ($k in $dirs.Keys) {
                $acl  = Get-AclAllow $dirs[$k]
                $miss = @($AdminsName, $pool | Where-Object { $w = $_; -not @($acl | Where-Object { $_.IdentityReference.Value -eq $w -and (Test-FullControl $_) }).Count })
                if (-not $miss.Count) { continue }
                Add-Undo (Get-PermUndo $dirs[$k])
                Add-FullControl $dirs[$k] $miss
            }
            'Other entries on CredFiles and VaultInfo are not removed by the script.'
        }
        Change = 'Add a Full control entry for Administrators and the PVWA pool identity where it is missing on CredFiles, VaultInfo and Windows\Temp. Nothing is removed.'
    }

    Add-Check @{
        Id = 'PVW-P06'; Category = 'Post-Hardening'
        Name = 'HTTPS certificate is CA-issued and valid'
        Expected = "HTTPS binding certificate: not self-signed, trusted chain, not expired, more than $CertWarnDays days left"
        Why = 'The Prerequisites script creates a self-signed certificate; CyberArk recommends replacing it with a trusted one.'
        FixType = 'Manual'
        Fix = 'Issue a certificate for the PVWA name from your CA, import it to LocalMachine\My and select it on the HTTPS binding (IIS Manager > site > Bindings).'
        Doc = "${DocPvPostI}#Replaceselfsignedcertificate"
        Test = {
            Assert-PvwaIis
            $https = @($PvwaApp.Bindings | Where-Object { $_.Protocol -eq 'https' })
            if (-not $https.Count) { return (Fail "No HTTPS binding on $($PvwaApp.Site)") }
            $r = @($https | ForEach-Object { Test-BindingCert $_ })
            $txt = ($r | ForEach-Object { $_.Actual }) -join ' | '
            if ($r | Where-Object { $_.Status -eq 'FAIL' }) { Fail $txt }
            elseif ($r | Where-Object { $_.Status -eq 'WARN' }) { Warn $txt }
            else { Pass $txt }
        }
    }

    Add-Check @{
        Id = 'PVW-P07'; Category = 'Post-Hardening'
        Name = 'TLS is used to the Vault'
        Expected = 'VaultInfo\Vault.ini: VaultCommunicationProtocol includes TLS'
        Why = 'Post-installation task: TLS 1.2/1.3 between PVWA and the Vault. Needs TLS on the Vault first (VLT-P08).'
        FixType = 'Manual'
        Fix = 'In VaultInfo\Vault.ini set VaultCommunicationProtocol (TLS or dual mode), TLSVersions=TLS_1_2,TLS_1_3 and TLSPort=443, after TLS is enabled on the Vault; then run iisreset.'
        Doc = "${DocPvPostI}#ConfigureTLScommunicationprotocolforthePVWA"
        Test = {
            Assert-PvwaDir
            $ini = Read-Ini ([IO.Path]::Combine($PvwaDir, 'VaultInfo', 'Vault.ini'))
            if ($null -eq $ini) { return (Warn 'VaultInfo\Vault.ini not found') }
            $p = Get-IniValue $ini 'VaultCommunicationProtocol'
            if ("$p" -match 'TLS') { Pass ('VaultCommunicationProtocol={0}, TLSVersions={1}, TLSPort={2}' -f $p, (Fmt (Get-IniValue $ini 'TLSVersions')), (Fmt (Get-IniValue $ini 'TLSPort'))) }
            else { Warn ('VaultCommunicationProtocol=' + (Fmt $p)) }
        }
    }

    Add-Check @{
        Id = 'PVW-P08'; Category = 'Post-Hardening'
        Name = 'Site bindings have a host name'
        Expected = 'Host name set on every HTTP and HTTPS binding of the PVWA site'
        Why = 'Recommended post-installation task: configure host headers for all sites, so the site answers only to its own name.'
        FixType = 'Manual'
        Fix = 'Set the host name on each binding (IIS Manager > site > Bindings, or the appcmd set config -section:system.applicationHost/sites command in the doc).'
        Doc = "${DocPvPostI}#Hostheaderconfiguration"
        Test = {
            Assert-PvwaIis
            $web = @($PvwaApp.Bindings | Where-Object { $_.Protocol -in 'http', 'https' } | ForEach-Object { '{0} {1}' -f $_.Protocol, $_.Info })
            $no = @($web | Where-Object { $_ -match ':$' })
            if ($no.Count) { Warn ('No host name: ' + ($no -join ', ')) } else { Pass ($web -join ', ') }
        }
    }

    Add-Check @{
        Id = 'PVW-P09'; Category = 'Post-Hardening'
        Name = 'Reports service is running'
        Expected = 'CyberArk Scheduled Tasks: running, or Disabled on purpose (multiple PVWAs in different time zones)'
        Why = 'The Windows service CyberArk Scheduled Tasks generates the PVWA reports; it is installed with each PVWA and runs automatically. With PVWAs in several time zones the doc disables it on all but one.'
        FixType = 'Manual'
        Fix = 'Start the CyberArk Scheduled Tasks service and check Services\Logs\CyberArk.WebTasksService.log in the PVWA folder. The service needs the Vault and the PVWA application: start it after the Vault is up.'
        Doc = "$D152/pasimp/reports-manage-in-pvwa.htm#ReportsinamultiplePVWAdeployment"
        Test = {
            $s = Get-Svc 'CyberArk Scheduled Tasks', 'Idira Scheduled Tasks'
            if (-not $s) { return (Warn 'CyberArk Scheduled Tasks service not found') }
            $txt = '{0}: {1}, {2}' -f $s.Name, $s.State, $s.StartMode
            if ($s.State -eq 'Running') { Pass $txt }
            elseif ($s.StartMode -eq 'Disabled') { Pass "$txt (disabled: allowed when PVWAs run in several time zones)" }
            else { Fail $txt }
        }
    }

    # ---------------- Best Practice ----------------
    # No latest-patch check (PVW-B01): the installed version is on the server card of the report.

    Add-Check @{
        Id = 'PVW-B02'; Category = 'Best Practice'
        Name = 'PVWA is reachable over HTTPS only'
        Expected = 'The PVWA application requires SSL, or the site has no HTTP binding'
        Why = 'Security Fundamentals: use secure protocols; PVWA and the REST API over HTTPS.'
        FixType = 'Manual'
        Fix = 'IIS Manager > PasswordVault > SSL Settings: Require SSL, or remove the HTTP binding from the site.'
        Doc = "${DocFund}#Usesecureprotocols"
        Test = {
            Assert-PvwaIis
            $n = (Get-IisSection $PvwaPath 'system.webServer/security/access').SelectSingleNode('//access')
            $flags = if ($n) { $n.GetAttribute('sslFlags') }
            $http = @($PvwaApp.Bindings | Where-Object { $_.Protocol -eq 'http' } | ForEach-Object { $_.Info })
            $txt = 'Require SSL: {0}; HTTP bindings: {1}' -f $(if ("$flags" -match '\bSsl\b') { 'yes' } else { 'no' }), $(if ($http.Count) { $http -join ', ' } else { 'none' })
            if ("$flags" -match '\bSsl\b' -or -not $http.Count) { Pass $txt } else { Fail $txt }
        }
    }

    Add-WebHardening $PvwaCtx 'Best Practice'

    Add-Check @{
        Id = 'PVW-B06'; Category = 'Best Practice'
        Name = 'Components run on separate servers'
        Expected = 'No CPM, PSM or CCP on the PVWA server'
        Why = 'Security Fundamentals: consider one component per server; a shared server is supported and can still be hardened.'
        FixType = 'Manual'
        Fix = 'Consider one CyberArk component per server. On a shared PVWA and PSM server, harden with IsPSMInstalled=True.'
        Doc = "${DocFund}#Restrictaccesstothecomponentservers"
        Test = {
            if ($OnServer.Count) { Warn ('Also on this server: ' + ((@($OnServer.Values) | ForEach-Object { ('{0} {1}' -f $_.Name, $_.Version).Trim() }) -join ', ')) }
            else { Pass 'No CPM, PSM or CCP on this server' }
        }
    }
}

#endregion

#region ---------- CPM ----------
# Out of domain: CPM_Hardening.ps1 (after PVWA_Hardening.ps1 on a shared PVWA server). In a domain: the hardening GPO.

$DocCpTasks = "$D152/pas%20inst/cpm-hardening-task-descriptions.htm"
$DocCpRun   = "$D152/pas%20inst/cpm-hardening-runscript.htm"
$DocCpPostH = "$D152/pas%20inst/cpm-hardening-post-hardening-tasks.htm"
$DocCpPostI = "$D152/pas%20inst/cpm-install-post-install-tasks.htm"
$DocCpGpo   = "$D152/pas%20inst/pvwa-install-gpo-settings-in-domain.htm#CPMGPOpolicysettings"
$DocCpDom   = "$D152/pas%20inst/cpm-hardening-in-domain.htm#AddapplicableaccountstotheGPOobject"

$CpmSvcNames  = 'CyberArk Password Manager', 'Idira Password Manager'
$ScanSvcNames = 'CyberArk Central Policy Manager Scanner', 'Idira Central Policy Manager Scanner'
$NtlmKey = 'HKLM:\SYSTEM\CurrentControlSet\Control\Lsa\MSV1_0'
# Folder rights the hardening gives the CPM service users ('..' = the CyberArk folder above Password Manager).
$CpmAcl = @(
    @{ Dir = '..';      User = 'PasswordManagerUser'; Need = 'ReadAndExecute' }
    @{ Dir = '';        User = 'PluginManagerUser';   Need = 'Read' }
    @{ Dir = 'Logs';    User = 'PluginManagerUser';   Need = 'Modify' }
    @{ Dir = 'bin';     User = 'PluginManagerUser';   Need = 'ReadAndExecute' }
    @{ Dir = 'Scanner'; User = 'PluginManagerUser';   Need = 'None' }
    @{ Dir = 'Scanner'; User = 'ScannerUser';         Need = 'FullControl' }
    @{ Dir = 'Logs';    User = 'ScannerUser';         Need = 'FullControl' }
    @{ Dir = 'Vault';   User = 'ScannerUser';         Need = 'FullControl' }
)

function Assert-CpmDir { if (-not $CpmDir -or -not (Test-Path -LiteralPath $CpmDir)) { throw 'CPM installation folder not found' } }

# Effective rights of a local user on a folder itself: allow minus deny, from the entries for the user and for the
# groups every local user is in (Everyone, Authenticated Users, Users). Inherit-only entries do not apply to the folder.
# Synchronize is left out: on its own it gives no access.
function Get-FolderRights([string]$Path, [string]$User) {
    $who = @("$((Get-LocalUser -Name $User -ErrorAction SilentlyContinue).SID)", 'S-1-1-0', 'S-1-5-11', 'S-1-5-32-545') | Where-Object { $_ }
    $allow = [int64]0; $deny = [int64]0
    foreach ($a in @((Get-Sd $Path).GetAccessRules($true, $true, [System.Security.Principal.SecurityIdentifier]))) {
        if ("$($a.PropagationFlags)" -match 'InheritOnly' -or "$($a.IdentityReference.Value)" -notin $who) { continue }
        $v = [int64][System.Security.AccessControl.FileSystemRights]$a.FileSystemRights
        if ($v -band 0x10000000) { $v = $v -bor 2032127 }   # GENERIC_ALL = Full control
        if ("$($a.AccessControlType)" -eq 'Deny') { $deny = $deny -bor $v } else { $allow = $allow -bor $v }
    }
    $allow -band (-bnot $deny) -band (-bnot [int64]0x100000)
}

# Accounts in a user right of the security policy export, with SID and name.
function Get-RightAccounts([string]$Right) {
    foreach ($e in ("$(Get-IniValue (Get-SecurityPolicy) $Right)" -split ',')) {
        $e = $e.Trim().TrimStart('*')
        if (-not $e) { continue }
        if ($e -match '^S-1-') { [pscustomobject]@{ Sid = $e; Name = (Get-SidName $e $e) } }
        else { [pscustomobject]@{ Sid = ''; Name = $e } }
    }
}

function Test-HasAccount($Accounts, [string]$User) {
    $sid = "$((Get-LocalUser -Name $User -ErrorAction SilentlyContinue).SID)"
    [bool]@($Accounts | Where-Object { ($sid -and $_.Sid -eq $sid) -or $_.Name -eq $User -or $_.Name -like "*\$User" }).Count
}

$Cpm    = $null
$CpmSvc = Get-Svc $CpmSvcNames
if ($CpmSvc) {
    $Section = 'CPM'
    $CpmExe  = Get-ExePath $CpmSvc.PathName
    $CpmDir  = Split-Path -Parent $CpmExe
    if ((Split-Path -Leaf $CpmDir) -eq 'bin') { $CpmDir = Split-Path -Parent $CpmDir }
    $vi = (Get-Item -LiteralPath $CpmExe -ErrorAction SilentlyContinue).VersionInfo
    $Cpm = [pscustomobject]@{
        Name = 'CPM'; Dir = $CpmDir; Role = ''
        Version = if ($vi) { '{0}.{1}.{2}.{3}' -f $vi.FileMajorPart, $vi.FileMinorPart, $vi.FileBuildPart, $vi.FilePrivatePart } else { '' }
    }
    $CpmOthers = @(@(if ($Pvwa) { 'PVWA' }) + @($OnServer.Keys | Where-Object { $_ -ne 'CPM' }))
    $Components.Add($Cpm)
    Write-Host ''
    Write-Host ('CPM {0}: {1}' -f (Fmt $Cpm.Version), $CpmDir) -ForegroundColor Cyan
    if ($CpmOthers.Count) { Write-Host ('Also on this server: {0}. Shared-server rules apply.' -f ($CpmOthers -join ', ')) }
    Write-RunLog ('CPM {0}, {1}, also on server: {2}' -f (Fmt $Cpm.Version), $CpmDir, (Fmt ($CpmOthers -join ', ')))

    # ---------------- Hardening ----------------

    # Features of the removal list a CyberArk function on this server may need (CPM: telnet plugin, SMB 1.0 for old targets;
    # CCP: client certificate mapping). They are reported as WARN and the fix never removes them.
    $CpmUsed = @($CpmFeatures) + @(if ($OnServer.CCP) { 'Web-Client-Auth', 'Web-Cert-Auth' })

    Add-Check @{
        Id = 'CPM-H01'; Category = 'Hardening'
        Name = 'Unneeded roles and features are removed'
        Expected = 'None of the roles and features listed in the hardening task is installed (Telnet Client only for the telnet plugin, SMB 1.0 only for old targets such as Windows XP and 2003)'
        Why = 'Only the roles and features the CPM needs belong on the server; each extra one adds attack surface.'
        FixType = $(if ($OnServer.PSM) { 'Manual' } else { 'Auto' })
        Fix = 'Remove them in Server Manager or with Uninstall-WindowsFeature <name>, then restart if Windows asks. Keep Telnet Client only if the CPM manages accounts with the telnet plugin, and SMB 1.0 only if it manages old targets (Windows XP, 2003).'
        Doc = "${DocCpTasks}#Validatesserverroles"
        Test = { Test-Roles $CpmUsed }
        AutoFix = { Remove-Roles $CpmUsed }
        Change = 'Remove the listed roles and features (Uninstall-WindowsFeature). Telnet Client and SMB 1.0 are left: the CPM may use them.'
    }

    Add-Check @{
        Id = 'CPM-H02'; Category = 'Hardening'
        Name = 'Screen saver locks the session'
        Expected = 'User policy (checked for the user running the script): screen saver on, forced screen saver file, password protected, timeout 600 s or less'
        Why = 'An unattended administrator session on the CPM server locks itself.'
        FixType = $PolicyManual
        Fix = 'User Configuration > Administrative Templates > Control Panel > Personalization: enable screen saver, force a screen saver, password protect it, timeout 600. Domain: in the CPM hardening GPO.'
        Doc = "${DocCpTasks}#Enablesscreensaverpolicies"
        Test = { Test-ScreenSaver }
    }

    Add-Check @{
        Id = 'CPM-H03'; Category = 'Hardening'
        Name = 'Advanced audit policy is configured'
        Expected = 'Subcategory settings override categories; 34 subcategories as in the doc (Success and Failure; Detailed File Share and Sensitive Privilege Use Failure; Removable Storage Success)'
        Why = 'Logons, account, policy and object changes on the CPM server are recorded in the Security log.'
        FixType = $PolicyAuto
        Fix = 'Enable "Audit: Force audit policy subcategory settings to override audit policy category settings" and set the subcategories in Advanced Audit Policy Configuration (local policy, or the CPM hardening GPO in a domain). A GPO with Advanced Audit Policy settings clears the audit policy of the computer before it is applied, so the subcategories set by the hardening script (auditpol) are lost: set every subcategory of the table in a GPO.'
        Doc = "${DocCpTasks}#Configuresadvancedauditpolicies"
        Rsop = $AuditRsop
        Test = { Test-AuditPolicy }
        AutoFix = { Repair-AuditPolicy }
        Change = 'Add the missing Success and Failure settings of the documented subcategories (auditpol /set) and set SCENoApplyLegacyAuditPolicy=1. Settings wider than documented are kept. The current audit policy is saved first (auditpol /backup).'
    }

    Add-Check @{
        Id = 'CPM-H04'; Category = 'Hardening'
        Name = 'Remote Desktop Services policies are set'
        Expected = 'Terminal Services policy as in the doc table. Out of a domain: the four settings available in the local policy (view-only remote control, no clipboard redirection, end session at time limits, idle session limit). In a domain: every setting of the table'
        Why = 'Limits what an RDP session to the CPM server can reach and how long it stays open.'
        FixType = $PolicyAuto
        Fix = 'Set the policies under Computer Configuration > Administrative Templates > Windows Components > Remote Desktop Services, or re-run CPM_Hardening.ps1. Domain: in the CPM hardening GPO.'
        Doc = "${DocCpTasks}#ConfiguresRemoteDesktopServicespolicies"
        Rsop = @($RdsPolicy.Keys | ForEach-Object { $TsRsop + $_ })
        Test = { Test-RdsPolicy }
        AutoFix = { Set-RdsLocalPolicy }
        Change = 'Write the Remote Desktop Services policy values to the local policy registry key: view-only remote control (Shadow=4), no clipboard redirection, end session at time limits. The script then asks for the idle session limit: the docs give no value.'
    }

    Add-Check @{
        Id = 'CPM-H05'; Category = 'Hardening'
        Name = 'CPM service users exist'
        Expected = 'Local users PasswordManagerUser, PluginManagerUser and ScannerUser'
        Why = 'The installation creates PluginManagerUser for plugins; the hardening creates PasswordManagerUser and ScannerUser to run the CPM services with least privilege.'
        FixType = 'Manual'
        Fix = 'Run CPM_Hardening.ps1 (Configures permissions for Local Windows Service users step).'
        Doc = "${DocCpTasks}#ConfigurespermissionsforLocalWindowsServiceusers"
        Test = {
            $miss = @('PasswordManagerUser', 'PluginManagerUser', 'ScannerUser' | Where-Object { -not (Get-LocalUser -Name $_ -ErrorAction SilentlyContinue) })
            if ($miss.Count) { Fail ('Missing: ' + ($miss -join ', ')) } else { Pass 'PasswordManagerUser, PluginManagerUser and ScannerUser exist' }
        }
    }

    Add-Check @{
        Id = 'CPM-H06'; Category = 'Hardening'
        Name = 'CPM services run as the service users'
        Expected = 'Password Manager service runs as PasswordManagerUser; Scanner service runs as ScannerUser'
        Why = 'The hardening moves the CPM services off LocalSystem to dedicated least-privilege users.'
        FixType = 'Manual'
        Fix = 'Run CPM_Hardening.ps1. Do not change the service accounts by hand: the hardening also sets their folder rights and user rights.'
        Doc = "${DocCpTasks}#ConfigurespermissionsforLocalWindowsServiceusers"
        Test = {
            $sc = Get-Svc $ScanSvcNames
            $pm = Get-Svc $CpmSvcNames
            $txt = 'Password Manager: {0}; Scanner: {1}' -f (Fmt $pm.StartName), $(if ($sc) { Fmt $sc.StartName } else { 'service not found' })
            if ("$($pm.StartName)" -like '*\PasswordManagerUser' -and "$($sc.StartName)" -like '*\ScannerUser') { Pass $txt } else { Fail $txt }
        }
    }

    Add-Check @{
        Id = 'CPM-H07'; Category = 'Hardening'
        Name = 'CPM folder permissions for the service users'
        Expected = 'Effective rights (deny entries and the Users group counted). PasswordManagerUser: Read & Execute on the CyberArk folder. PluginManagerUser: Read on Password Manager, Modify on Logs, Read & Execute on bin, no access to Scanner. ScannerUser: Full control on Scanner, Logs and Vault'
        Why = 'Each CPM service user gets only the access it needs; plugins (PluginManagerUser) cannot read the Scanner files.'
        FixType = 'Manual'
        Fix = 'Re-run CPM_Hardening.ps1, or set the folder permissions as in the doc. Plugins that need more access: raise PluginManagerUser rights as described in the post-hardening tasks.'
        Doc = "${DocCpTasks}#ConfigurespermissionsforLocalWindowsServiceusers"
        Test = {
            Assert-CpmDir
            $bad = @(foreach ($e in $CpmAcl) {
                $p = if ($e.Dir -eq '..') { Split-Path -Parent $CpmDir } elseif ($e.Dir) { Join-Path $CpmDir $e.Dir } else { $CpmDir }
                $label = Split-Path -Leaf $p
                if (-not (Test-Path -LiteralPath $p)) { "${label}: folder not found"; continue }
                $have = Get-FolderRights $p $e.User
                if ($e.Need -eq 'None') { if ($have) { "${label}: $($e.User) has access" } }
                else {
                    $need = [int64][System.Security.AccessControl.FileSystemRights]$e.Need -band (-bnot [int64]0x100000)
                    if (($have -band $need) -ne $need) { '{0}: {1} lacks {2}' -f $label, $e.User, $e.Need }
                }
            })
            if ($bad.Count) { Fail ($bad -join '; ') } else { Pass 'Service users have the documented folder rights' }
        }
    }

    Add-Check @{
        Id = 'CPM-H08'; Category = 'Hardening'
        Name = 'Log on as a service: CPM service users only'
        Expected = 'Log on as a service = PasswordManagerUser and ScannerUser; the hardening clears it from all other users (NT SERVICE\ALL SERVICES, the Windows default for service accounts, stays)'
        Why = 'Only the CPM service users can run as services; no other account can be used to start a service on the CPM server.'
        FixType = $PolicyManual
        Fix = 'User Rights Assignment > Log on as a service: PasswordManagerUser and ScannerUser. Domain: in the CPM hardening GPO. Check that no other service on the server needs the right before removing an account.'
        Doc = "${DocCpTasks}#AddsuserstoLocalgrouppolicySecuritysettings"
        Rsop = 'right:SeServiceLogonRight'
        Test = {
            $acc = @(Get-RightAccounts 'SeServiceLogonRight')
            $cpmUsers = 'PasswordManagerUser', 'ScannerUser'
            $txt = 'Log on as a service: ' + $(if ($acc.Count) { ($acc | ForEach-Object { $_.Name }) -join ', ' } else { '(nobody)' })
            $miss = @($cpmUsers | Where-Object { -not (Test-HasAccount $acc $_) })
            # NT SERVICE\ALL SERVICES (S-1-5-80-0) is not a user: the hardening keeps it.
            $other = @($acc | Where-Object { $_.Sid -ne 'S-1-5-80-0' } | Where-Object { $a = $_; -not @($cpmUsers | Where-Object { Test-HasAccount @($a) $_ }).Count })
            if ($miss.Count) { Fail "$txt. Missing: $($miss -join ', ')" }
            elseif ($other.Count) { Warn "$txt. The hardening removes the other accounts" }
            else { Pass $txt }
        }
    }

    Add-Check @{
        Id = 'CPM-H09'; Category = 'Hardening'
        Name = 'PluginManagerUser can log on locally'
        Expected = 'Allow log on locally includes PluginManagerUser'
        Why = 'The CPM hardening grants Allow log on locally; the in-domain CPM hardening names the account: PluginManagerUser. Without it the CPM cannot manage accounts.'
        FixType = $PolicyManual
        Fix = 'User Rights Assignment > Allow log on locally: add PluginManagerUser. Domain: in the CPM hardening GPO.'
        Doc = "${DocCpTasks}#AddsuserstoLocalgrouppolicySecuritysettings"
        Rsop = 'right:SeInteractiveLogonRight'
        Test = {
            $acc = @(Get-RightAccounts 'SeInteractiveLogonRight')
            $txt = 'Allow log on locally: ' + $(if ($acc.Count) { ($acc | ForEach-Object { $_.Name }) -join ', ' } else { '(nobody)' })
            if (Test-HasAccount $acc 'PluginManagerUser') { Pass $txt } else { Fail "$txt. PluginManagerUser is missing" }
        }
    }

    Add-Check @{
        Id = 'CPM-H10'; Category = 'Hardening'
        Name = 'Event log size and retention'
        Expected = 'Application, Security, System: 100032 KB or more, Overwrite events as needed (LogMode Circular)'
        Why = 'Logs large enough to keep evidence; overwriting keeps the server running when a log is full.'
        FixType = $PolicyAuto
        Fix = 'Event Viewer > Windows Logs > <log> > Properties: maximum size 100032 KB, Overwrite events as needed. Domain: Security Settings > Event Log in the CPM hardening GPO; a GPO that sets Administrative Templates > Windows Components > Event Log Service > <log> (Specify the maximum log file size, Control Event Log behavior) wins over it: change the value there.'
        Doc = "${DocCpTasks}#SetsEventLogsizeandretention"
        Rsop = $EvLogRsop
        Test = { Test-EventLogs }
        AutoFix = { Repair-EventLogs }
        Change = 'Application, Security and System logs: maximum size 100032 KB (a larger size is kept) and Overwrite events as needed (log configuration of Get-WinEvent, SaveChanges).'
    }

    Add-Check @{
        Id = 'CPM-H11'; Category = 'Hardening'
        Name = 'Registry and system files are audited'
        Expected = 'Audit entries (SACL) for Everyone on HKLM\SOFTWARE, HKLM\SYSTEM, System32\Config and Config\RegBack'
        Why = 'Changes to the registry and to the registry hive files are recorded in the Security log.'
        FixType = $PolicyAuto
        Fix = 'Re-run CPM_Hardening.ps1, or add the documented audit entries for Everyone (Properties > Security > Advanced > Auditing) on these keys and folders.'
        Doc = "${DocCpTasks}#Generalauditingregistryandfilesystemconfiguration"
        Test = { Test-RegFileAudit }
        AutoFix = { Add-RegFileAudit }
        Change = 'Add the documented audit entries for Everyone to the listed registry keys and folders; subkeys and subfolders inherit them. Permissions are not changed. Can take a few minutes.'
    }

    Add-Check @{
        Id = 'CPM-H12'; Category = 'Hardening'
        Name = 'Registry and hive file permissions'
        Expected = 'Winreg key: Administrators Full control only. System32\Config and RegBack: Administrators and SYSTEM Full control only'
        Why = 'Only administrators can read the registry remotely or touch the registry hive files.'
        FixType = $PolicyAuto
        Fix = 'Re-run CPM_Hardening.ps1, or set the permissions in regedit (HKLM\SYSTEM\CurrentControlSet\Control\SecurePipeServers\Winreg) and in the folder properties, removing all other entries.'
        Doc = "${DocCpTasks}#Registrypermissions"
        Test = { Test-RegFilePerms }
        AutoFix = { Set-RegFilePerms }
        Change = 'Replace the permissions of the listed objects: Winreg key - Full control for Administrators only; System32\Config and RegBack - Full control for Administrators and SYSTEM only, nothing inherited from the parent. All other entries are removed. The old permissions go to the undo file.'
    }

    Add-Check @{
        Id = 'CPM-H13'; Category = 'Hardening'
        Name = 'Unneeded services are disabled'
        Expected = 'Disabled or not installed: Routing and Remote Access, Smart Card, Smart Card Removal Policy, SNMP Trap, Special Administration Console Helper, Windows Error Reporting Service'
        Why = 'Services the CPM does not use are attack surface.'
        FixType = $(if ($OnServer.PSM) { 'Manual' } else { $PolicyAuto })
        Fix = 'services.msc: set these services to Disabled and stop them. Domain: System Services in the CPM hardening GPO. With PSM on the server, check the PSM hardening first.'
        Doc = "${DocCpTasks}#Disablesservices"
        Rsop = @($NoServices.Keys | ForEach-Object { "svc:$_" })
        Test = { Test-NoServices }
        AutoFix = { Disable-NoServices }
        Change = 'Set Routing and Remote Access, Smart Card, Smart Card Removal Policy, SNMP Trap, Special Administration Console Helper and Windows Error Reporting Service to Disabled, and stop the running ones.'
    }

    Add-Check @{
        Id = 'CPM-H14'; Category = 'Hardening'
        Name = 'Old SSL/TLS versions are disabled'
        Expected = 'SCHANNEL server side: SSL 3.0, TLS 1.0 and TLS 1.1 off; TLS 1.3 on, TLS 1.2 on only with UseTLS1_2'
        Why = 'The CPM hardening enables TLS 1.3 and disables older SSL/TLS versions, which have known vulnerabilities; UseTLS1_2 keeps TLS 1.2.'
        FixType = $(if ($OnServer.PSM) { 'Manual' } else { 'Auto' })
        AutoFix = { Disable-OldTls }
        Change = 'Switch off SSL 3.0, TLS 1.0 and TLS 1.1 on the server side of SCHANNEL (Enabled=0, DisabledByDefault=1). TLS 1.2, TLS 1.3 and the client side, which the CPM uses to reach its targets, are not touched.'
        Fix = 'Re-run CPM_Hardening.ps1 (TLSVersions=UseTLS1_2 keeps TLS 1.2), or set Enabled=0 and DisabledByDefault=1 under SCHANNEL\Protocols\<version>\Server for SSL 3.0, TLS 1.0 and TLS 1.1, then reboot.'
        Doc = "${DocCpTasks}#UpdatesIISSSLTLSsettings"
        Test = {
            $s = Get-TlsStates
            $txt = Format-States $s
            $old = @(@('SSL 3.0', 'TLS 1.0', 'TLS 1.1') | Where-Object { $s[$_] -like 'on*' })
            if ($old.Count) { Fail "$txt. Still on: $($old -join ', ')" }
            elseif ($s['TLS 1.2'] -like 'off*' -and $s['TLS 1.3'] -like 'off*') { Fail "$txt. Neither TLS 1.2 nor TLS 1.3 is on" }
            else { Pass $txt }
        }
    }

    # CPM-H15 to CPM-H18 come from the reference table of the in-domain hardening GPO (GpoOnly).

    Add-Check @{
        Id = 'CPM-H15'; Category = 'Hardening'; GpoOnly = $true
        Name = 'Password complexity is enabled'
        Expected = 'Account Policies: Password must meet complexity requirements = Enabled'
        Why = 'CPM hardening GPO baseline for local accounts.'
        FixType = $PolicyManual
        Fix = 'Account Policies > Password Policy: Password must meet complexity requirements = Enabled. Out of a domain: Local Security Policy. Domain: in a GPO linked to the OU of the CPM server; an account policy linked to an OU applies to the local accounts of its computers.'
        Doc = $DocCpGpo
        Rsop = 'bool:PasswordComplexity'
        Test = {
            $v = Get-IniValue (Get-SecurityPolicy) 'PasswordComplexity'
            if ("$v" -eq '1') { Pass 'PasswordComplexity=1' } else { Fail ('PasswordComplexity=' + (Fmt $v)) }
        }
    }

    Add-Check @{
        Id = 'CPM-H16'; Category = 'Hardening'; GpoOnly = $true
        Name = 'NTLM SSP sessions require 128-bit encryption'
        Expected = 'Network security: Minimum session security for NTLM SSP (clients and servers) = Require 128-bit encryption'
        Why = 'CPM hardening GPO baseline: NTLM sessions from and to the CPM server are not negotiated down to weak encryption.'
        FixType = $PolicyManual
        Fix = 'Security Options > Network security: Minimum session security for NTLM SSP based (including secure RPC) clients and servers: Require 128-bit encryption.'
        Doc = $DocCpGpo
        Rsop = 'regval:System\CurrentControlSet\Control\Lsa\MSV1_0\NTLMMinClientSec', 'regval:System\CurrentControlSet\Control\Lsa\MSV1_0\NTLMMinServerSec'
        Test = {
            $c = Get-RegValue $NtlmKey 'NTLMMinClientSec'; $v = Get-RegValue $NtlmKey 'NTLMMinServerSec'
            $txt = 'NTLMMinClientSec={0}, NTLMMinServerSec={1}' -f (Fmt $c), (Fmt $v)
            if (([int64]$c -band 0x20000000) -and ([int64]$v -band 0x20000000)) { Pass $txt } else { Fail "$txt (128-bit = 0x20000000)" }
        }
    }

    Add-Check @{
        Id = 'CPM-H17'; Category = 'Hardening'; GpoOnly = $true
        Name = 'System objects require case insensitivity'
        Expected = 'System objects: Require case insensitivity for non-Windows subsystems = Enabled (ObCaseInsensitive=1)'
        Why = 'CPM hardening GPO baseline.'
        FixType = $PolicyManual
        Fix = 'Security Options > System objects: Require case insensitivity for non-Windows subsystems = Enabled, then reboot.'
        Doc = $DocCpGpo
        Rsop = 'regval:System\CurrentControlSet\Control\Session Manager\Kernel\ObCaseInsensitive'
        Test = {
            $v = Get-RegValue 'HKLM:\SYSTEM\CurrentControlSet\Control\Session Manager\Kernel' 'ObCaseInsensitive'
            if ("$v" -eq '1') { Pass 'ObCaseInsensitive=1' } else { Fail ('ObCaseInsensitive=' + (Fmt $v)) }
        }
    }

    Add-Check @{
        Id = 'CPM-H18'; Category = 'Hardening'; GpoOnly = $true
        Name = 'Shutdown without logon is disabled'
        Expected = 'Shutdown: Allow system to be shut down without having to log on = Disabled (ShutdownWithoutLogon=0)'
        Why = 'CPM hardening GPO baseline: nobody can shut the CPM server down from the logon screen.'
        FixType = $PolicyManual
        Fix = 'Security Options > Shutdown: Allow system to be shut down without having to log on = Disabled.'
        Doc = $DocCpGpo
        Rsop = 'regval:Software\Microsoft\Windows\CurrentVersion\Policies\System\ShutdownWithoutLogon'
        Test = {
            $v = Get-RegValue $SysPolicy 'ShutdownWithoutLogon'
            if ("$v" -eq '0') { Pass 'ShutdownWithoutLogon=0' } else { Fail ('ShutdownWithoutLogon=' + (Fmt $v)) }
        }
    }

    # CPM-H19 comes from Hardening CPM servers in a domain; the out-of-domain task list does not name these rights (GpoOnly).
    Add-Check @{
        Id = 'CPM-H19'; Category = 'Hardening'; GpoOnly = $true
        Name = 'PasswordManagerUser has the process token rights'
        Expected = 'Adjust memory quotas for a process and Replace a process level token include PasswordManagerUser'
        Why = 'The in-domain CPM hardening grants PasswordManagerUser Adjust memory quotas for a process and Replace a process level token besides Log on as a service.'
        FixType = $PolicyManual
        Fix = 'User Rights Assignment: add PasswordManagerUser to Adjust memory quotas for a process and to Replace a process level token. Domain: in the CPM hardening GPO.'
        Doc = $DocCpDom
        Rsop = 'right:SeIncreaseQuotaPrivilege', 'right:SeAssignPrimaryTokenPrivilege'
        Test = {
            $rights = [ordered]@{ SeIncreaseQuotaPrivilege = 'Adjust memory quotas for a process'; SeAssignPrimaryTokenPrivilege = 'Replace a process level token' }
            $miss = @()
            $txt = foreach ($k in $rights.Keys) {
                $acc = @(Get-RightAccounts $k)
                if (-not (Test-HasAccount $acc 'PasswordManagerUser')) { $miss += $rights[$k] }
                '{0}: {1}' -f $rights[$k], $(if ($acc.Count) { ($acc | ForEach-Object { $_.Name }) -join ', ' } else { '(nobody)' })
            }
            $txt = $txt -join '; '
            if ($miss.Count) { Fail "$txt. PasswordManagerUser is missing in: $($miss -join ', ')" } else { Pass $txt }
        }
    }

    # ---------------- Post-Hardening ----------------

    Add-Check @{
        Id = 'CPM-P01'; Category = 'Post-Hardening'
        Name = 'Windows updates are current'
        Expected = "Newest update installed within $PatchMaxDays days"
        Why = 'Post-hardening task: keep the operating system on the latest updates, manually or through WSUS.'
        FixType = 'Manual'
        Fix = 'Install the latest Windows updates (manually or through WSUS).'
        Doc = "${DocCpPostH}#Updateyouroperatingsystem"
        Test = { Test-LastUpdate }
    }

    Add-Check @{
        Id = 'CPM-P02'; Category = 'Post-Hardening'
        Name = 'Antivirus is active'
        Expected = 'Microsoft Defender real-time protection on, or another antivirus installed and updated'
        Why = 'Post-hardening task for the CPM: install an antivirus and keep it updated.'
        FixType = 'Manual'
        Fix = 'Install an antivirus and keep it updated, or turn on Microsoft Defender real-time protection.'
        Doc = "${DocCpPostH}#Installanantivirussolution"
        Test = { Test-Antivirus }
    }

    Add-Check @{
        Id = 'CPM-P03'; Category = 'Post-Hardening'
        Name = 'Default accounts are renamed'
        Expected = 'Built-in Administrator (RID 500) and Guest (RID 501) not named Administrator and Guest'
        Why = 'Names that do not reveal the account make password attacks harder; the doc also suggests a locked decoy Administrator account.'
        FixType = $PolicyManual
        Fix = 'Security Options > Accounts: Rename administrator account / Rename guest account. Optionally create a locked decoy account named Administrator without privileges.'
        Doc = "${DocCpPostH}#Renamedefaultaccounts"
        Rsop = $RenameRsop
        Test = { Test-Renamed }
    }

    Add-Check @{
        Id = 'CPM-P04'; Category = 'Post-Hardening'
        Name = 'Only the required network protocols'
        Expected = 'Connected adapters: no protocol other than TCP/IP enabled (IPv6 only if required)'
        Why = 'Post-hardening task: install only the required protocols (TCP/IP) and remove the others.'
        FixType = 'Auto'
        Fix = 'Network adapter Properties: clear the protocols that are not needed (Link-Layer Topology Discovery, Microsoft LLDP); keep IPv6 only if it is required.'
        Doc = "${DocCpPostH}#Restrictnetworkprotocols"
        Test = { Test-Bindings }
        AutoFix = { Disable-ExtraBindings }
        Change = 'Switch off Link-Layer Topology Discovery (mapper and responder) and Microsoft LLDP on the connected adapters (Disable-NetAdapterBinding). IPv4, IPv6, the Microsoft client and file sharing, QoS, NIC teaming and third-party items are not touched.'
    }

    Add-Check @{
        Id = 'CPM-P05'; Category = 'Post-Hardening'
        Name = 'CPM services are running'
        Expected = 'Password Manager and Central Policy Manager Scanner services running'
        Why = 'Post-installation check: both CPM services exist and start automatically after installation.'
        FixType = 'Manual'
        Fix = 'Start the stopped service and check the Logs folder (pm_error.log, Scanner logs) for the reason.'
        Doc = "${DocCpPostI}#ChecktheCPMservices"
        Test = {
            $sc = Get-Svc $ScanSvcNames
            $pm = Get-Svc $CpmSvcNames
            $txt = 'Password Manager: {0}; Scanner: {1}' -f $pm.State, $(if ($sc) { $sc.State } else { 'not found' })
            if ($pm.State -eq 'Running' -and $sc.State -eq 'Running') { Pass $txt } else { Fail $txt }
        }
    }

    Add-Check @{
        Id = 'CPM-P06'; Category = 'Post-Hardening'
        Name = 'TLS is used to the Vault'
        Expected = 'Vault\Vault.ini: VaultCommunicationProtocol includes TLS'
        Why = 'Optional post-installation task: TLS 1.2/1.3 between the CPM and the Vault. Needs TLS on the Vault first (VLT-P08).'
        FixType = 'Manual'
        Fix = 'In Vault\Vault.ini set VaultCommunicationProtocol (TLS or dual mode), TLSVersions=TLS_1_2,TLS_1_3 and TLSPort=443, after TLS is enabled on the Vault; then restart the CPM services.'
        Doc = "${DocCpPostI}#ConfigureTLScommunicationprotocolfortheCPM"
        Test = {
            Assert-CpmDir
            $ini = Read-Ini ([IO.Path]::Combine($CpmDir, 'Vault', 'Vault.ini'))
            if ($null -eq $ini) { return (Warn 'Vault\Vault.ini not found') }
            $p = Get-IniValue $ini 'VaultCommunicationProtocol'
            if ("$p" -match 'TLS') { Pass ('VaultCommunicationProtocol={0}, TLSVersions={1}, TLSPort={2}' -f $p, (Fmt (Get-IniValue $ini 'TLSVersions')), (Fmt (Get-IniValue $ini 'TLSPort'))) }
            else { Warn ('VaultCommunicationProtocol=' + (Fmt $p)) }
        }
    }

    Add-Check @{
        Id = 'CPM-P07'; Category = 'Post-Hardening'
        Name = 'Unsigned plugin engines are not allowed'
        Expected = 'Password Manager service command line without /AllowUntrustedEngines'
        Why = 'Allowing unsigned engines is an optional security trade-off: the CPM then runs plugin engines that are not signed by CyberArk.'
        FixType = 'Manual'
        Fix = 'Remove /AllowUntrustedEngines from the ImagePath of HKLM\SYSTEM\CurrentControlSet\Services\CyberArk Password Manager and restart the service, unless the unsigned plugin is required.'
        Doc = "${DocCpPostI}#Allowunsignedenginestoruntheplugins"
        Test = {
            $pm = Get-Svc $CpmSvcNames
            if ("$($pm.PathName)" -match '/AllowUntrustedEngines') { Warn ('Allowed: ' + $pm.PathName) } else { Pass 'Not allowed' }
        }
    }

    # ---------------- Best Practice ----------------
    # No latest-patch check (CPM-B01): the installed version is on the server card of the report.

    Add-Check @{
        Id = 'CPM-B02'; Category = 'Best Practice'
        Name = 'Server is outside the domain'
        Expected = 'Workgroup server'
        Why = 'Security Fundamentals: consider keeping the CyberArk component servers out of the domain (tier 0 assets).'
        FixType = 'Manual'
        Fix = 'Consider moving the CyberArk component servers out of the domain.'
        Doc = "${DocFund}#Restrictaccesstothecomponentservers"
        Test = { Test-Domain }
    }

    Add-Check @{
        Id = 'CPM-B03'; Category = 'Best Practice'
        Name = 'No non-CyberArk applications'
        Expected = 'Only CyberArk packages, Microsoft runtimes and the antivirus'
        Why = 'Security Fundamentals: applications other than CyberArk get in the way of hardening the component server.'
        FixType = 'Manual'
        Fix = 'Remove applications the CPM does not need; keep the antivirus and the clients that plugins need.'
        Doc = "${DocFund}#Restrictaccesstothecomponentservers"
        Test = { Test-OtherApps 'CPM' }
    }

    Add-Check @{
        Id = 'CPM-B04'; Category = 'Best Practice'
        Name = 'Application allowlisting is enforced'
        Expected = 'AppLocker effective policy with enforced rules and the Application Identity service running'
        Why = 'Security Fundamentals: allow only authorized applications to run on the component servers.'
        FixType = 'Manual'
        Fix = 'Configure AppLocker (or another allowlisting tool) with rules for the CyberArk and Windows binaries, enforce it and start the Application Identity service.'
        Doc = "${DocFund}#Restrictaccesstothecomponentservers"
        Test = { Test-AppLocker }
    }

    Add-Check @{
        Id = 'CPM-B05'; Category = 'Best Practice'
        Name = 'Components run on separate servers'
        Expected = 'No PVWA, PSM or CCP on the CPM server'
        Why = 'Security Fundamentals: consider one component per server; a shared server is supported and can still be hardened.'
        FixType = 'Manual'
        Fix = 'Consider one CyberArk component per server. On a shared server run CPM_Hardening.ps1 after PVWA_Hardening.ps1, with IsPSMInstalled=True when PSM is there.'
        Doc = "${DocFund}#Restrictaccesstothecomponentservers"
        Test = { if ($CpmOthers.Count) { Warn ('Also on this server: ' + ($CpmOthers -join ', ')) } else { Pass 'No PVWA, PSM or CCP on this server' } }
    }
}

#endregion

#region ---------- PSM ----------
# PSMHardening.ps1 and PSMConfigureAppLocker.ps1 (PSM Hardening folder); in a domain the hardening GPO from the same folder.
# The 15.2 docs do not list the INF/GPO values: the checks cover only what the 15.2 pages state.

$DocPsStage = "$D152/pas%20inst/psm_hardening_stage.htm"
$DocPsAppLk = "$D152/pas%20inst/configure_applocker.htm"
$DocPsPostI = "$D152/pas%20inst/postinstall_mand.htm"
$DocPsRdp   = "$D152/pasimp/securing-rdp-connections-with-ssl.htm"
$DocPsEnv   = "$D152/pas%20inst/privileged-session-manager-environment.htm"

$PsmSvcNames = 'Cyber-Ark Privileged Session Manager', 'CyberArk Privileged Session Manager', 'Idira Privileged Session Manager'
# Out-of-domain RDS settings from the PSM required manual tasks (Terminal Services policy values).
$PsmRds = [ordered]@{
    fDisableAutoReconnect = 1; KeepAliveEnable = 1; KeepAliveInterval = 1; fDisableForcibleLogoff = 1; Shadow = 2
    fDisableLPT = 1; fDisablePNPRedir = 1; fEncryptRPCTraffic = 1; MinEncryptionLevel = 3; fResetBroken = 1
    MaxDisconnectionTime = 60000; DeleteTempDirsOnExit = 1; PerSessionTempDir = 1
}
# Redirection the doc disables when the feature is not used.
$PsmRedirect = [ordered]@{ fDisableClip = 1; fDisableCcm = 1; fDisableCdm = 1; fDisableCpm = 1; fEnableSmartCard = 0 }
# Services that Security Fundamentals says to disable on the PSM host.
$PsmNoServices = 'Spooler', 'DiagTrack', 'MapsBroker'
# Sessions tab of the PSM users (Terminal Services properties of the user): end a disconnected session after 1 minute,
# active session limit never, on a limit or a broken connection disconnect, reconnect from the originating client only.
$PsmSession = [ordered]@{ MaxDisconnectionTime = 1; MaxConnectionTime = 0; BrokenConnectionAction = 0; ReconnectionAction = 1 }

# PSMConnect and PSMAdminConnect, or the names set in PSMConfigureAppLocker.ps1 after renaming.
function Get-PsmUserNames {
    $names = @('PSMConnect', 'PSMAdminConnect')
    $f = Join-Path $PsmDir 'Hardening\PSMConfigureAppLocker.ps1'
    if (Test-Path -LiteralPath $f) {
        $t = Get-Content -LiteralPath $f -Raw
        if ($t -match '\$PSM_CONNECT\s*=\s*["'']([^"'']+)') { $names[0] = $Matches[1] }
        if ($t -match '\$PSM_ADMIN_CONNECT\s*=\s*["'']([^"'']+)') { $names[1] = $Matches[1] }
    }
    $names
}

# PSM users that are local users of this server (domain PSM users are configured in AD).
function Get-PsmLocalUsers {
    foreach ($n in Get-PsmUserNames) {
        $n = $n -replace ('^(\.|' + [regex]::Escape($env:COMPUTERNAME) + ')\\'), ''
        if ($n -notmatch '\\') { Get-LocalUser -Name $n -ErrorAction SilentlyContinue }
    }
}

$Psm    = $null
$PsmSvc = Get-Svc $PsmSvcNames
if ($PsmSvc) {
    $Section = 'PSM'
    $PsmExe  = Get-ExePath $PsmSvc.PathName
    $PsmDir  = Split-Path -Parent $PsmExe
    $vi = (Get-Item -LiteralPath $PsmExe -ErrorAction SilentlyContinue).VersionInfo
    $Psm = [pscustomobject]@{
        Name = 'PSM'; Dir = $PsmDir; Role = ''
        Version = if ($vi) { '{0}.{1}.{2}.{3}' -f $vi.FileMajorPart, $vi.FileMinorPart, $vi.FileBuildPart, $vi.FilePrivatePart } else { '' }
    }
    $PsmOthers = @(@(if ($Pvwa) { 'PVWA' }) + @($OnServer.Keys | Where-Object { $_ -ne 'PSM' }))
    $Components.Add($Psm)
    Write-Host ''
    Write-Host ('PSM {0}: {1}' -f (Fmt $Psm.Version), $PsmDir) -ForegroundColor Cyan
    if ($PsmOthers.Count) { Write-Host ('Also on this server: {0}. Shared-server rules apply.' -f ($PsmOthers -join ', ')) }
    Write-RunLog ('PSM {0}, {1}, also on server: {2}' -f (Fmt $Psm.Version), $PsmDir, (Fmt ($PsmOthers -join ', ')))

    # ---------------- Hardening ----------------

    Add-Check @{
        Id = 'PSM-H01'; Category = 'Hardening'
        Name = 'Old SSL/TLS versions are disabled'
        Expected = 'SCHANNEL Server and Client: SSL 3.0, TLS 1.0 and TLS 1.1 off; TLS 1.2 on'
        Why = 'The PSM TLS hardening step disables SSL/TLS versions earlier than TLS 1.2, which have known vulnerabilities.'
        FixType = 'Manual'
        Fix = 'Re-run the PSM hardening (TLS step), or set Enabled=0 and DisabledByDefault=1 under SCHANNEL\Protocols\<version>\Server and \Client for SSL 3.0, TLS 1.0 and TLS 1.1, then reboot.'
        Doc = "${DocPsStage}#Workflow"
        Test = {
            $bad = @(); $txt = @()
            foreach ($side in 'Server', 'Client') {
                $s = Get-TlsStates $side
                $txt += "${side}: " + (Format-States $s)
                $old = @(@('SSL 3.0', 'TLS 1.0', 'TLS 1.1') | Where-Object { $s[$_] -like 'on*' })
                if ($old.Count) { $bad += "$side still on: $($old -join ', ')" }
                if ($s['TLS 1.2'] -like 'off*') { $bad += "$side TLS 1.2 off" }
            }
            $txt = $txt -join ' | '
            if ($bad.Count) { Fail ("$txt. " + ($bad -join '; ')) } else { Pass $txt }
        }
    }

    Add-Check @{
        Id = 'PSM-H02'; Category = 'Hardening'
        Name = 'AppLocker enforces the PSM rules'
        Expected = 'AppLocker Exe and Dll rule collections enforced with rules; Application Identity service running'
        Why = 'Only the approved applications and their DLLs run in PSM sessions; everything else is blocked.'
        FixType = 'Manual'
        Fix = 'Add the required clients to Hardening\PSMConfigureAppLocker.xml and run PSMConfigureAppLocker.ps1 from the PSM Hardening folder; check blocked files in the AppLocker EXE and DLL event log.'
        Doc = "${DocPsAppLk}#AppLockerrules"
        Test = {
            $a = Get-AppLockerState
            $miss = @(@('Exe', 'Dll') | Where-Object { $_ -notin $a.Enforced })
            if ($miss.Count -or -not $a.Running) { Fail ($a.Text + $(if ($miss.Count) { '. Not enforced: ' + ($miss -join ', ') })) } else { Pass $a.Text }
        }
    }

    Add-Check @{
        Id = 'PSM-H03'; Category = 'Hardening'
        Name = 'RDS session policies are set'
        Expected = 'Terminal Services policy: no auto-reconnect, keep-alive 1, no forced console logoff, remote control with full control, no LPT/PnP redirection, secure RPC, High encryption, end session at time limits, disconnected sessions end after 1 minute, per-session temp folders deleted on exit'
        Why = 'Required manual task for PSM: sessions are encrypted, cannot be resumed from elsewhere and do not stay open after a disconnect.'
        FixType = $PolicyAuto
        Fix = 'Computer Configuration > Administrative Templates > Windows Components > Remote Desktop Services > Remote Desktop Session Host: set the values from the out-of-domain table. Domain: in the PSM hardening GPO.'
        Doc = "${DocPsStage}#OutofDomaindeployments"
        Rsop = @($PsmRds.Keys | ForEach-Object { $TsRsop + $_ })
        Test = {
            $bad = @(Get-PolicyDiff $TsPolicy $PsmRds)
            $txt = '{0} of {1} values differ: {2}' -f $bad.Count, $PsmRds.Count, ($bad -join ', ')
            if (-not $bad.Count) { Pass ('All {0} values set' -f $PsmRds.Count) }
            elseif ($RunMode -eq 'Domain') { Warn "$txt. Values from the out-of-domain table; the GPO in the package is not documented" }
            else { Fail $txt }
        }
        AutoFix = {
            foreach ($n in $PsmRds.Keys) { if ("$(Get-RegValue $TsPolicy $n)" -ne "$($PsmRds[$n])") { Set-RegDword $TsPolicy $n $PsmRds[$n] } }
            'Written to the Terminal Services policy registry key; gpedit.msc does not show values set this way.'
        }
        Change = 'Write the values of the out-of-domain table that differ to the Terminal Services policy registry key (13 values: reconnection, keep-alive, remote control, LPT and Plug and Play redirection, RPC and encryption level, time limits, temporary folders). A disconnected Remote Desktop session on this server, a maintenance session included, then ends after 1 minute.'
    }

    Add-Check @{
        Id = 'PSM-H04'; Category = 'Hardening'
        Name = 'Unused redirection is disabled'
        Expected = 'Clipboard, COM port, drive, printer and smart card redirection disabled, unless the feature is used'
        Why = 'Redirection moves data between the user device and the PSM session; the doc disables what is not used.'
        FixType = $PolicyManual
        Fix = 'Remote Desktop Session Host > Device and Resource Redirection: enable the "Do not allow ... redirection" policies for the features nobody uses. Domain: in the PSM hardening GPO.'
        Doc = "${DocPsStage}#InDomaindeployments"
        Rsop = @($PsmRedirect.Keys | ForEach-Object { $TsRsop + $_ })
        Test = {
            $on = @(Get-PolicyDiff $TsPolicy $PsmRedirect)
            if ($on.Count) { Warn ('Not disabled: ' + ($on -join ', ') + '. Keep only the redirection users need') } else { Pass 'Clipboard, COM, drive, printer and smart card redirection disabled' }
        }
    }

    Add-Check @{
        Id = 'PSM-H05'; Category = 'Hardening'
        Name = 'Smart card services are disabled if not used'
        Expected = 'Smart Card and Smart Card Removal Policy disabled, unless smart cards are used with PSM'
        Why = 'Services PSM does not use are attack surface.'
        FixType = $PolicyManual
        Fix = 'If smart cards are not used with PSM: set Smart Card and Smart Card Removal Policy to Disabled. Domain: System Services in the PSM hardening GPO.'
        Doc = "${DocPsStage}#InDomaindeployments"
        Rsop = 'svc:SCardSvr', 'svc:SCPolicySvc'
        Test = {
            $on = @(foreach ($n in 'SCardSvr', 'SCPolicySvc') { $s = Get-Svc $n; if ($s -and $s.StartMode -ne 'Disabled') { '{0} ({1}, {2})' -f $s.Name, $s.StartMode, $s.State } })
            if ($on.Count) { Warn ('Not disabled: ' + ($on -join ', ') + '. Disable them unless smart cards are used') } else { Pass 'Disabled or not installed' }
        }
    }

    Add-Check @{
        Id = 'PSM-H06'; Category = 'Hardening'
        Name = 'Windows Firewall is enabled'
        Expected = 'Domain, Private and Public profiles enabled'
        Why = 'The doc recommends enabling the Windows firewall once the required network rules are known.'
        FixType = $PolicyManual
        Fix = 'Enable Windows Defender Firewall on all profiles with rules for the traffic PSM needs. Domain: in the PSM hardening GPO.'
        Doc = "${DocPsStage}#InDomaindeployments"
        Test = {
            $f = @(Get-NetFirewallProfile -PolicyStore ActiveStore)
            $txt = ($f | ForEach-Object { '{0}={1}' -f $_.Name, $_.Enabled }) -join ', '
            if (@($f | Where-Object { "$($_.Enabled)" -ne 'True' }).Count) { Warn $txt } else { Pass $txt }
        }
    }

    Add-Check @{
        Id = 'PSM-H07'; Category = 'Hardening'
        Name = 'Remote Desktop Users has no administrators'
        Expected = 'No member of the local Administrators group is also in Remote Desktop Users'
        Why = 'With ClearRemoteDesktopUsers the hardening leaves only non-admin maintenance users in Remote Desktop Users.'
        FixType = 'Manual'
        Fix = 'Remove administrator accounts from Remote Desktop Users (lusrmgr.msc), or run PSMHardening.ps1 with ClearRemoteDesktopUsers and add back only the maintenance and end-user groups you need.'
        Doc = "${DocPsStage}#Workflow"
        Test = {
            try {
                $rdu = @(Get-LocalGroupMember -SID 'S-1-5-32-555')
                $adm = @(Get-LocalGroupMember -SID 'S-1-5-32-544' | ForEach-Object { "$($_.SID)" })
            } catch { return (Warn ('Group members cannot be read: ' + $_.Exception.Message)) }
            $both = @($rdu | Where-Object { "$($_.SID)" -in $adm } | ForEach-Object { $_.Name })
            $txt = 'Remote Desktop Users: ' + $(if ($rdu.Count) { ($rdu | ForEach-Object { $_.Name }) -join ', ' } else { '(empty)' })
            if ($both.Count) { Warn "$txt. Also administrators: $($both -join ', ')" } else { Pass $txt }
        }
    }

    # ---------------- Post-Hardening ----------------

    Add-Check @{
        Id = 'PSM-P01'; Category = 'Post-Hardening'
        Name = 'Windows updates are current'
        Expected = "Newest update installed within $PatchMaxDays days"
        Why = 'Ongoing hardening task: keep the operating system on the latest updates, manually or through WSUS.'
        FixType = 'Manual'
        Fix = 'Install the latest Windows updates (manually or through WSUS).'
        Doc = "${DocPsStage}#Updateyouroperatingsystem"
        Test = { Test-LastUpdate }
    }

    Add-Check @{
        Id = 'PSM-P02'; Category = 'Post-Hardening'
        Name = 'Antivirus is active'
        Expected = 'Microsoft Defender real-time protection on, or another antivirus installed and updated'
        Why = 'Ongoing hardening task for PSM: install an antivirus and keep it updated.'
        FixType = 'Manual'
        Fix = 'Install an antivirus and keep it updated, or turn on Microsoft Defender real-time protection.'
        Doc = "${DocPsStage}#Installanantivirussolution"
        Test = { Test-Antivirus }
    }

    Add-Check @{
        Id = 'PSM-P03'; Category = 'Post-Hardening'
        Name = 'Only the required network protocols'
        Expected = 'Connected adapters: no protocol other than TCP/IP enabled (IPv6 only if required)'
        Why = 'Ongoing hardening task: install only the required protocols (TCP/IP) and remove the others.'
        FixType = 'Auto'
        Fix = 'Network adapter Properties: clear the protocols that are not needed (Link-Layer Topology Discovery, Microsoft LLDP); keep IPv6 only if it is required.'
        Doc = "${DocPsStage}#Restrictnetworkprotocols"
        Test = { Test-Bindings }
        AutoFix = { Disable-ExtraBindings }
        Change = 'Switch off Link-Layer Topology Discovery (mapper and responder) and Microsoft LLDP on the connected adapters (Disable-NetAdapterBinding). IPv4, IPv6, the Microsoft client and file sharing, QoS, NIC teaming and third-party items are not touched.'
    }

    Add-Check @{
        Id = 'PSM-P04'; Category = 'Post-Hardening'
        Name = 'Default accounts are renamed'
        Expected = 'Built-in Administrator (RID 500) and Guest (RID 501) not named Administrator and Guest'
        Why = 'Ongoing hardening task: names that do not reveal the account make password attacks harder.'
        FixType = $PolicyManual
        Fix = 'Security Options > Accounts: Rename administrator account / Rename guest account. Optionally create a locked decoy account named Administrator without privileges.'
        Doc = "${DocPsStage}#Renamedefaultaccounts"
        Rsop = $RenameRsop
        Test = { Test-Renamed }
    }

    Add-Check @{
        Id = 'PSM-P05'; Category = 'Post-Hardening'
        Name = 'PSM service is running'
        Expected = 'Privileged Session Manager service running, startup Automatic'
        Why = 'Without the service there are no PSM sessions, no monitoring and no recordings.'
        FixType = 'Manual'
        Fix = 'Start the service and check the PSM Logs folder for the reason it stopped.'
        Doc = $DocPsEnv
        Test = {
            $s = Get-Svc $PsmSvcNames
            $txt = '{0}: {1}, {2}' -f $s.Name, $s.State, $s.StartMode
            if ($s.State -eq 'Running' -and $s.StartMode -eq 'Auto') { Pass $txt } else { Fail $txt }
        }
    }

    Add-Check @{
        Id = 'PSM-P06'; Category = 'Post-Hardening'
        Name = "PSM users' passwords never expire"
        Expected = 'PSMConnect and PSMAdminConnect (local users): Password never expires'
        Why = 'Post-install task: Windows must not expire the PSM users; the CPM manages their passwords.'
        FixType = 'Auto'
        Fix = 'lusrmgr.msc > PSMConnect and PSMAdminConnect > General: Password never expires.'
        Doc = "${DocPsPostI}#ConfigureusersforPSMsessions"
        Test = {
            $u = @(Get-PsmLocalUsers)
            if (-not $u.Count) { return (NA ('No local PSM users ({0}): domain PSM users are configured in AD' -f ((Get-PsmUserNames) -join ', '))) }
            $txt = ($u | ForEach-Object { '{0}: {1}' -f $_.Name, $(if ($_.PasswordExpires) { 'expires {0:yyyy-MM-dd}' -f $_.PasswordExpires } else { 'never expires' }) }) -join '; '
            if (@($u | Where-Object { $_.PasswordExpires }).Count) { Fail $txt } else { Pass $txt }
        }
        AutoFix = {
            foreach ($u in @(Get-PsmLocalUsers | Where-Object { $_.PasswordExpires })) {
                Add-Undo ('Set-LocalUser -Name {0} -PasswordNeverExpires $false' -f (Q $u.Name))
                Set-LocalUser -Name $u.Name -PasswordNeverExpires $true
            }
        }
        Change = 'Set Password never expires on the local PSM users (Set-LocalUser -PasswordNeverExpires). Running sessions are not affected.'
    }

    Add-Check @{
        Id = 'PSM-P07'; Category = 'Post-Hardening'
        Name = "PSM users' session settings"
        Expected = 'PSMConnect and PSMAdminConnect, Sessions tab: end a disconnected session after 1 minute; active session limit Never; on limit or broken connection: disconnect; reconnect from the originating client only'
        Why = 'Post-install task: PSM sessions do not stay open after a disconnect and cannot be resumed from another client.'
        FixType = 'Auto'
        Fix = 'lusrmgr.msc > PSMConnect and PSMAdminConnect > Sessions tab: set the four values.'
        Doc = "${DocPsPostI}#ConfigureusersforPSMsessions"
        Test = {
            $u = @(Get-PsmLocalUsers)
            if (-not $u.Count) { return (NA 'No local PSM users') }
            $bad = 0
            $txt = foreach ($x in $u) {
                $s = Get-TsUserSettings $x.Name
                if (@($PsmSession.Keys | Where-Object { [int]$s[$_] -ne $PsmSession[$_] }).Count) { $bad++ }
                '{0}: disconnected session ends after {1}, active limit {2}, on limit {3}, reconnect from {4}' -f $x.Name,
                    $(if ([int]$s.MaxDisconnectionTime) { "$($s.MaxDisconnectionTime) min" } else { 'never' }),
                    $(if ([int]$s.MaxConnectionTime) { "$($s.MaxConnectionTime) min" } else { 'never' }),
                    $(if ([int]$s.BrokenConnectionAction) { 'end session' } else { 'disconnect' }),
                    $(if ([int]$s.ReconnectionAction) { 'originating client' } else { 'any client' })
            }
            if ($bad) { Fail ($txt -join '; ') } else { Pass ($txt -join '; ') }
        }
        AutoFix = {
            foreach ($x in @(Get-PsmLocalUsers)) {
                $s = Get-TsUserSettings $x.Name
                if (-not @($PsmSession.Keys | Where-Object { [int]$s[$_] -ne $PsmSession[$_] }).Count) { continue }
                Add-Undo ('$u = [ADSI]{0}; {1}; $u.SetInfo()' -f (Q "WinNT://$env:COMPUTERNAME/$($x.Name),user"),
                    ((@($PsmSession.Keys) | ForEach-Object { '$u.InvokeSet({0}, {1})' -f (Q $_), [int]$s[$_] }) -join '; '))
                Set-TsUserSettings $x.Name $PsmSession
            }
        }
        Change = 'Set the four Sessions-tab values on the local PSM users (Terminal Services properties of the user accounts): end a disconnected session after 1 minute, active session limit Never, disconnect when a limit is reached or the connection is broken, reconnect from the originating client only.'
    }

    Add-Check @{
        Id = 'PSM-P08'; Category = 'Post-Hardening'
        Name = 'Screen saver is disabled for the PSM users'
        Expected = 'User-specific local policy of PSMConnect and PSMAdminConnect: Enable screen saver = Disabled'
        Why = 'Post-install task: the screen saver must be disabled for the PSM local users, or it locks PSM sessions.'
        FixType = 'Manual'
        Fix = 'mmc > Group Policy Object Editor > Browse > Users > PSMConnect (then PSMAdminConnect): User Configuration > Administrative Templates > Control Panel > Personalization > Enable screen saver = Disabled.'
        Doc = "${DocPsPostI}#DisablethescreensaverforthePSMlocalusers"
        Test = {
            $u = @(Get-PsmLocalUsers)
            if (-not $u.Count) { return (NA 'No local PSM users') }
            $bad = 0
            $txt = foreach ($x in $u) {
                $pol = Join-Path $env:windir ('System32\GroupPolicyUsers\{0}\User\Registry.pol' -f $x.SID)
                $v = if (Test-Path -LiteralPath $pol) { (@(Read-RegistryPol $pol) | Where-Object { $_.Name -eq 'ScreenSaveActive' } | Select-Object -Last 1).Data }
                if ("$v" -ne '0') { $bad++ }
                '{0}: {1}' -f $x.Name, $(if ("$v" -eq '0') { 'screen saver disabled' } elseif ($null -eq $v) { 'not configured' } else { "ScreenSaveActive=$v" })
            }
            if ($bad) { Fail ($txt -join '; ') } else { Pass ($txt -join '; ') }
        }
    }

    Add-Check @{
        Id = 'PSM-P09'; Category = 'Post-Hardening'
        Name = 'Infognition ScreenPressor is installed'
        Expected = 'ScreenPressor codec in the installed programs'
        Why = 'PSM uses the codec for session recordings; the doc says not to uninstall it.'
        FixType = 'Manual'
        Fix = 'Reinstall the codec from the PSM installation package (or repair the PSM installation).'
        Doc = "${DocPsPostI}#InfognitionScreenPressor"
        Test = {
            $s = @(Get-InstalledApps | Where-Object { $_.DisplayName -match 'ScreenPressor' } | ForEach-Object { $_.DisplayName })
            if ($s.Count) { Pass ('Installed: ' + ($s -join ', ')) } else { Fail 'Infognition ScreenPressor not found in the installed programs' }
        }
    }

    Add-Check @{
        Id = 'PSM-P10'; Category = 'Post-Hardening'
        Name = 'RDP to the PSM server uses TLS'
        Expected = 'Require use of specific security layer for remote (RDP) connections = SSL (SecurityLayer=2); client connection encryption level High (MinEncryptionLevel=3)'
        Why = 'Optional task: RDP connections to the PSM server are protected with TLS.'
        FixType = $PolicyManual
        Fix = 'Remote Desktop Session Host > Security: Require use of specific security layer = SSL, Set client connection encryption level = High; then add "authentication level:i" = 1 to the RDP connection components in PVWA.'
        Doc = "${DocPsRdp}#SetTLSforRDPtothePSMserver"
        Rsop = ($TsRsop + 'SecurityLayer'), ($TsRsop + 'MinEncryptionLevel')
        Test = {
            $sl = Get-RegValue $TsPolicy 'SecurityLayer'; $el = Get-RegValue $TsPolicy 'MinEncryptionLevel'
            $txt = 'SecurityLayer={0}, MinEncryptionLevel={1}' -f (Fmt $sl), (Fmt $el)
            if ("$sl" -eq '2' -and "$el" -eq '3') { Pass "$txt (SSL, High)" } else { Warn "$txt (expected SecurityLayer=2 SSL, MinEncryptionLevel=3 High)" }
        }
    }

    # ---------------- Best Practice ----------------
    # No latest-patch check (PSM-B01): the installed version is on the server card of the report.

    Add-Check @{
        Id = 'PSM-B02'; Category = 'Best Practice'
        Name = 'Server is outside the domain'
        Expected = 'Workgroup server'
        Why = 'Security Fundamentals: consider keeping the CyberArk component servers out of the domain (tier 0 assets).'
        FixType = 'Manual'
        Fix = 'Consider moving the CyberArk component servers out of the domain.'
        Doc = "${DocFund}#Restrictaccesstothecomponentservers"
        Test = { Test-Domain }
    }

    Add-Check @{
        Id = 'PSM-B03'; Category = 'Best Practice'
        Name = 'No non-CyberArk applications'
        Expected = 'Only CyberArk packages, Microsoft runtimes, ScreenPressor, the browsers and clients the connectors use, SQL Server Express of the RD Connection Broker, the antivirus'
        Why = 'Security Fundamentals: applications other than CyberArk get in the way of hardening the component server.'
        FixType = 'Manual'
        Fix = 'Remove applications PSM does not need; keep the clients used by connectors (and allow them in AppLocker) and the antivirus.'
        Doc = "${DocFund}#Restrictaccesstothecomponentservers"
        Test = { Test-OtherApps 'PSM' }
    }

    Add-Check @{
        Id = 'PSM-B04'; Category = 'Best Practice'
        Name = 'Components run on separate servers'
        Expected = 'No PVWA, CPM or CCP on the PSM server'
        Why = 'Security Fundamentals: consider one component per server; a shared server is supported and can still be hardened.'
        FixType = 'Manual'
        Fix = 'Consider one CyberArk component per server. On a shared server run the PVWA and CPM hardening with IsPSMInstalled=True; in a domain use one combined hardening GPO for PSM and CPM.'
        Doc = "${DocFund}#Restrictaccesstothecomponentservers"
        Test = { if ($PsmOthers.Count) { Warn ('Also on this server: ' + ($PsmOthers -join ', ')) } else { Pass 'No PVWA, CPM or CCP on this server' } }
    }

    Add-Check @{
        Id = 'PSM-B05'; Category = 'Best Practice'
        Name = 'Non-essential services are disabled'
        Expected = 'Print Spooler (Spooler), Connected User Experiences and Telemetry (DiagTrack) and Downloaded Maps Manager (MapsBroker): disabled or not installed'
        Why = 'Security Fundamentals: disable the Windows services that are not essential on the PSM host, including Spooler, DiagTrack and Maps Broker.'
        FixType = 'Auto'
        Fix = 'Stop the three services and set them to Disabled: Stop-Service -Name <service> -Force, then Set-Service -Name <service> -StartupType Disabled (the commands of the doc). When a domain GPO sets the service: Computer Configuration > Policies > Windows Settings > Security Settings > System Services in that GPO.'
        Doc = "${DocFund}#Restrictaccesstothecomponentservers"
        Rsop = @($PsmNoServices | ForEach-Object { "svc:$_" })
        Test = {
            $on = @(foreach ($n in $PsmNoServices) {
                $s = Get-Svc $n
                if ($s -and $s.StartMode -ne 'Disabled') { '{0} ({1}, {2})' -f $s.Name, $s.StartMode, $s.State }
            })
            if ($on.Count) { Fail ('Not disabled: ' + ($on -join ', ')) } else { Pass 'Spooler, DiagTrack and MapsBroker are disabled or not installed' }
        }
        AutoFix = {
            foreach ($n in $PsmNoServices) {
                $s = Get-Svc $n
                if (-not $s -or $s.StartMode -eq 'Disabled') { continue }
                Add-Undo ('Set-Service -Name {0} -StartupType {1}{2}' -f (Q $s.Name), $(if ($s.StartMode -eq 'Auto') { 'Automatic' } else { $s.StartMode }),
                    $(if ($s.State -eq 'Running') { '; Start-Service -Name ' + (Q $s.Name) }))
                if ($s.State -eq 'Running') { Stop-Service -Name $s.Name -Force }
                Set-Service -Name $s.Name -StartupType Disabled
            }
        }
        Change = 'Stop Spooler, DiagTrack and MapsBroker and set them to Disabled, as the doc commands do. The undo file restores the start type and starts the services that were running.'
    }
}

#endregion

#region ---------- CCP ----------
# Central Credential Provider: the Credential Provider for Windows (service Application Password Provider) and the
# AIMWebService application in IIS. CyberArk publishes no hardening script for it: the CCP does not configure IIS,
# securing IIS is the customer's task. CCP-H01 to CCP-B02 cover what the Credential Providers docs state. A dedicated
# CCP server also gets the PVWA hardening tasks as its own checks (Add-WebHardening): CCP-H11 to CCP-H34 are PVW-H01 to
# PVW-H24, CCP-P12 to CCP-P14 are PVW-P02 to PVW-P04, CCP-B13 to CCP-B15 are PVW-B03 to PVW-B05. CIS Microsoft IIS 10
# Benchmark compatibility (dedicated CCP machine only) is applied by hand and is not checked here.

$DCP       = 'https://docs.cyberark.com/credential-providers/latest/en/content'   # Credential Providers docs: latest = version 15.2
$DocCcpWs  = "$DCP/ccp/configure_ccpwindows.htm"
$DocCcpMon = "$DCP/ccp/monitoring-the-central-credential-provider-web-service.htm"
$DocCcpCis = "$DCP/ccp/ccp-cis-benchmark.htm"
$DocCpSec  = "$DCP/cp%20and%20ascp/cps-security-ovw.htm"

function Assert-CcpIis { if (-not $CcpApp) { throw 'IIS application /AIMWebService not found in applicationHost.config' } }

# Fix of CCP-H01. A site without an HTTPS binding first gets one: a self-signed certificate for this server in
# LocalMachine\My (the CCP doc allows a self-signed one; New-SelfSignedCertificate, valid one year), the binding https
# *:443 and its certificate in http.sys (Microsoft Learn: IIS binding element, netsh http add sslcert). A certificate
# already issued to this server name, port 443 in use, or an HTTPS binding without a valid certificate is left to the
# administrator: nothing is changed. Then Require SSL on AIMWebService (Microsoft Learn: IIS access element, commit to
# apphost); client certificate flags stay.
function Set-CcpHttps {
    $note = ''
    $https = @($CcpApp.Bindings | Where-Object { $_.Protocol -eq 'https' })
    # Require SSL on a site whose HTTPS does not work would stop every password request.
    if ($https.Count -and -not @($https | Where-Object { (Test-BindingCert $_ -AllowSelfSigned).Status -ne 'FAIL' }).Count) {
        throw 'No HTTPS binding of the site has a valid certificate (CCP-H02): bind one first. Nothing was changed.'
    }
    if (-not $https.Count) {
        $names = @($Fqdn, $HostName | Select-Object -Unique)
        $taken = @($AppHost.SelectNodes('//sites/site/bindings/binding') | ForEach-Object { $_.GetAttribute('bindingInformation') } | Where-Object { $_ -match ':443:' })
        if ($taken.Count -or (Get-RegValue "$HttpSys\SslBindingInfo\0.0.0.0:443" 'SslCertHash')) {
            throw ('Port 443 is already in use (IIS bindings: {0}; netsh http show sslcert): add the HTTPS binding by hand.' -f (Fmt ($taken -join ', ')))
        }
        $own = @(Get-ChildItem -LiteralPath 'Cert:\LocalMachine\My' | Where-Object { $c = $_; @($names | Where-Object { $c.Subject -match ('^CN=' + [regex]::Escape($_) + '(,|$)') }).Count })
        if ($own.Count) { throw "A certificate for this server is in LocalMachine\My ($($own[0].Subject), $($own[0].Thumbprint)): bind it to an HTTPS binding of $($CcpApp.Site) by hand (IIS Manager > site > Bindings)." }
        $cert = New-SelfSignedCertificate -DnsName $names -CertStoreLocation 'Cert:\LocalMachine\My'
        Add-Undo ('Remove-Item -LiteralPath {0} -DeleteKey' -f (Q "Cert:\LocalMachine\My\$($cert.Thumbprint)"))
        Backup-Iis
        $b = "bindings.[protocol='https',bindingInformation='*:443:']"
        Add-AppCmdUndo @('set', 'site', "/site.name:$($CcpApp.Site)", "/-$b")
        Invoke-AppCmd @('set', 'site', "/site.name:$($CcpApp.Site)", "/+$b") | Out-Null
        Add-Undo 'netsh.exe http delete sslcert ipport=0.0.0.0:443'
        $out = @(Invoke-Native 'netsh.exe' @('http', 'add', 'sslcert', 'ipport=0.0.0.0:443', "certhash=$($cert.Thumbprint)", 'appid={4dc3e181-e14b-4a21-b022-59fc669b0914}', 'certstorename=MY'))
        if ($LASTEXITCODE) { throw ('netsh: ' + ($out -join ' ')) }
        $script:AppHost = [xml](Get-Content -LiteralPath $AppHostFile -Raw)
        $script:CcpApp = Find-IisApp '/AIMWebService'
        $note = 'New self-signed certificate CN={0}, thumbprint {1}, valid until {2:yyyy-MM-dd}: import it to the Trusted Root store of the application machines.' -f $names[0], $cert.Thumbprint, $cert.NotAfter
    }
    $n = (Get-IisSection $CcpPath 'system.webServer/security/access').SelectSingleNode('//access')
    $old = if ($n) { $n.GetAttribute('sslFlags') -replace '\s', '' }
    $flags = @("$old" -split ',' | Where-Object { $_ -and $_ -ne 'None' })
    if ('Ssl' -notin $flags) {
        Backup-Iis
        $a = @('set', 'config', $CcpPath, '-section:system.webServer/security/access')
        Add-AppCmdUndo ($a + @("/sslFlags:$(if ($old) { $old } else { 'None' })", '/commit:apphost'))
        Invoke-AppCmd ($a + @(('/sslFlags:' + ((@('Ssl') + $flags) -join ',')), '/commit:apphost')) | Out-Null
    }
    $note
}

$Ccp = $null
if ($CcpApp) {
    $Section = 'CCP'
    $CcpPath = $CcpApp.Site + $CcpApp.Path
    $Ccp = [pscustomobject]@{
        Name = 'CCP'; Version = "$($OnServer.CCP.Version)"; Dir = "$($OnServer.CCP.Dir)"
        Role = "IIS $CcpPath, pool $($CcpApp.Pool)"
    }
    $CcpOthers = @(@(if ($Pvwa) { 'PVWA' }) + @($OnServer.Keys | Where-Object { $_ -ne 'CCP' }))
    # Dedicated CCP server: the PVWA hardening tasks as CCP checks. Client certificate mapping is kept (CCP client certificates).
    $CcpCtx = if (-not $CcpOthers.Count) {
        [pscustomobject]@{
            P = 'CCP'; Shift = 10; Name = 'CCP'; AppName = 'AIMWebService'; App = $CcpApp; Path = $CcpPath; Others = @()
            Used = 'Web-Client-Auth', 'Web-Cert-Auth'
            Down = 'password requests to the CCP may fail for a moment'; Restart = 'password requests in progress fail'
        }
    }
    $Components.Add($Ccp)
    Write-Host ''
    Write-Host ('CCP {0}: {1}, Credential Provider folder {2}' -f (Fmt $Ccp.Version), $Ccp.Role, (Fmt $Ccp.Dir)) -ForegroundColor Cyan
    if ($CcpOthers.Count) { Write-Host ('Also on this server: {0}. Shared-server rules apply.' -f ($CcpOthers -join ', ')) }
    else { Write-Host 'Dedicated CCP server: the PVWA hardening tasks are checked as CCP-H11 to CCP-H34, CCP-P12 to CCP-P14, CCP-B13 to CCP-B15.' }
    Write-RunLog ('CCP {0}, {1}, Credential Provider folder {2}, also on server: {3}' -f (Fmt $Ccp.Version), $Ccp.Role, (Fmt $Ccp.Dir), (Fmt ($CcpOthers -join ', ')))

    # ---------------- Hardening ----------------

    Add-Check @{
        Id = 'CCP-H01'; Category = 'Hardening'
        Name = 'The web service requires SSL'
        Expected = 'AIMWebService SSL settings: Require SSL; the site has an HTTPS binding'
        Why = 'CCP web service configuration: secure the communication between the applications and the web service with HTTPS (Require SSL on AIMWebService), so passwords never travel in clear text.'
        FixType = 'Auto'
        Fix = "IIS Manager > $($CcpApp.Site) > AIMWebService > SSL Settings: Require SSL. The site needs an HTTPS binding with a server certificate (CCP-H02). Applications that call the web service over HTTP must move to HTTPS first."
        Doc = "${DocCcpWs}#SecurecommunicationbetweenapplicationsandtheCentralCredentialProvider"
        Recheck = 'CCP-H02'
        Test = {
            Assert-CcpIis
            $n = (Get-IisSection $CcpPath 'system.webServer/security/access').SelectSingleNode('//access')
            $flags = if ($n) { $n.GetAttribute('sslFlags') }
            $https = @($CcpApp.Bindings | Where-Object { $_.Protocol -eq 'https' } | ForEach-Object { $_.Info })
            $txt = 'Require SSL: {0}; HTTPS bindings: {1}' -f $(if ("$flags" -match '\bSsl\b') { 'yes' } else { 'no' }), $(if ($https.Count) { $https -join ', ' } else { 'none' })
            if ("$flags" -match '\bSsl\b' -and $https.Count) { Pass $txt } else { Fail $txt }
        }
        AutoFix = { Set-CcpHttps }
        Change = "Site without an HTTPS binding: a self-signed certificate for this server (LocalMachine\My, valid one year), an https binding on port 443 of $($CcpApp.Site) and the certificate bound to it in http.sys. Then Require SSL on AIMWebService (appcmd, commit to applicationHost.config); client certificate settings stay. Applications that call the CCP over http:// get HTTP 403 from then on and must use https:// and trust the certificate. If a certificate for this server is already in LocalMachine\My or port 443 is in use, nothing is changed: bind it by hand."
    }

    Add-Check @{
        Id = 'CCP-H02'; Category = 'Hardening'
        Name = 'HTTPS certificate is valid'
        Expected = "Certificate on every HTTPS binding of the CCP site: bound, not expired, more than $CertWarnDays days left (self-signed is allowed when the application machines trust it)"
        Why = 'The doc allows a self-signed server certificate or one from a private CA; the application machines must trust it, and an expired certificate stops every password request.'
        FixType = 'Manual'
        Fix = 'Bind a valid server certificate to the HTTPS binding of the site (IIS Manager > site > Bindings) and make sure the application machines trust it.'
        Doc = "${DocCcpWs}#SecurecommunicationbetweenapplicationsandtheCentralCredentialProvider"
        Test = {
            Assert-CcpIis
            $https = @($CcpApp.Bindings | Where-Object { $_.Protocol -eq 'https' })
            if (-not $https.Count) { return (Fail "No HTTPS binding on $($CcpApp.Site)") }
            $r = @($https | ForEach-Object { Test-BindingCert $_ -AllowSelfSigned })
            $txt = ($r | ForEach-Object { $_.Actual }) -join ' | '
            if ($r | Where-Object { $_.Status -eq 'FAIL' }) { Fail $txt }
            elseif ($r | Where-Object { $_.Status -eq 'WARN' }) { Warn $txt }
            else { Pass $txt }
        }
    }

    if ($CcpCtx) { Add-WebHardening $CcpCtx 'Hardening' }

    # ---------------- Post-Hardening ----------------

    Add-Check @{
        Id = 'CCP-P01'; Category = 'Post-Hardening'
        Name = 'Credential Provider service is running'
        Expected = 'CyberArk Application Password Provider: running, startup Automatic'
        Why = 'The service of the CCP is the Application Password Provider; the doc monitors it, because the web service cannot return passwords while it is stopped.'
        FixType = 'Auto'
        Fix = 'Start the CyberArk Application Password Provider service after the Vault is up. If it does not start, the doc says to read APPConsole.log in the Logs folder of the Credential Provider (older logs in Logs\Old).'
        Doc = $DocCcpMon
        Test = {
            $s = Get-Svc $OtherSvc.CCP
            if (-not $s) { return (Fail 'Credential Provider service (Application Password Provider) not found') }
            $txt = '{0}: {1}, {2}' -f $s.Name, $s.State, $s.StartMode
            if ($s.State -eq 'Running' -and $s.StartMode -eq 'Auto') { Pass $txt } else { Fail $txt }
        }
        AutoFix = {
            $s = Get-Svc $OtherSvc.CCP
            if (-not $s) { throw 'Credential Provider service (Application Password Provider) not found' }
            if ($s.StartMode -ne 'Auto') {
                Add-Undo ('Set-Service -Name {0} -StartupType {1}' -f (Q $s.Name), $(if ($s.StartMode -eq 'Disabled') { 'Disabled' } else { 'Manual' }))
                Set-Service -Name $s.Name -StartupType Automatic
            }
            if ($s.State -ne 'Running') {
                Add-Undo ('Stop-Service -Name {0}' -f (Q $s.Name))
                Start-Service -Name $s.Name
            }
        }
        Change = 'Set the CyberArk Application Password Provider service to Automatic and start it. If it does not start, the fix reports the error: read APPConsole.log in the Logs folder of the Credential Provider.'
    }

    if ($CcpCtx) { Add-WebHardening $CcpCtx 'Post-Hardening' }

    # ---------------- Best Practice ----------------

    Add-Check @{
        Id = 'CCP-B01'; Category = 'Best Practice'
        Name = 'CCP runs on a dedicated server'
        Expected = 'No PVWA, CPM or PSM on the CCP server'
        Why = 'CCP docs: compatibility with the CIS Microsoft IIS 10 Benchmark is achievable only on a dedicated CCP machine. The CCP on the PVWA server is supported (installed after the PVWA hardening).'
        FixType = 'Manual'
        Fix = 'Move the CCP to its own server and apply the CIS Microsoft IIS 10 Benchmark there by hand. CyberArk notes one exception: with "allowed URLs only" (recommendation 4.7) add /AIMWebService/api/Accounts to the allowed URLs.'
        Doc = $DocCcpCis
        Test = { if ($CcpOthers.Count) { Warn ('Also on this server: ' + ($CcpOthers -join ', ')) } else { Pass 'No PVWA, CPM or PSM on this server' } }
    }

    Add-Check @{
        Id = 'CCP-B02'; Category = 'Best Practice'
        Name = 'Windows updates are current'
        Expected = "Newest update installed within $PatchMaxDays days"
        Why = 'Central Credential Provider best practice: the CCP, its dedicated Credential Provider and IIS are always up to date.'
        FixType = 'Manual'
        Fix = 'Install the latest Windows updates (manually or through WSUS); keep the CCP and the Credential Provider on the latest version.'
        Doc = $DocCpSec
        Test = { Test-LastUpdate }
    }

    if ($CcpCtx) { Add-WebHardening $CcpCtx 'Best Practice' }
}

#endregion

#region ---------- Report template ----------
# --- BEGIN REPORT TEMPLATE (report-template.html, shared with the bash checkers) ---
$ReportTemplate = @'
<!doctype html>
<!--
  PAMCheck report template 1
  Author: Max Karpenko
  Shared by the Windows (PowerShell) and Linux (bash) checkers.
  The checker replaces the data token in the pam-data script block below with one JSON object:
  { schema, tool{name,version,author}, host{name,os,domain,joined,mode,modeSource,ip},
    run{start,end,user,auditOnly,fixesApplied}, components[{name,version,role,path}],
    checks[{id,component,category,name,expected,actual,status,why,fixType,fix,doc,
            before,beforeActual,fixResult}] }
  status: PASS | FAIL | WARN | N/A | FIXED. Keep this file ASCII-only.
  The token must appear in this file exactly once (in the script block).
-->
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>PAM check report</title>
<style>
:root {
  color-scheme: light;
  --page: #f3f5f8; --surface: #ffffff; --sunk: #eef1f5; --hover: #f6f8fb;
  --ink: #15233a; --ink-2: #46546a; --muted: #5f6b7e;
  --line: #dde2ea; --line-strong: #c4ccd8;
  --accent: #2a78d6; --link: #1c5cab;
  --good: #0ca30c; --warn: #fab219; --bad: #d03b3b; --na: #8792a5;
  --on-good: #ffffff; --on-warn: #0b0b0b; --on-bad: #ffffff;
  --font-ui: "Segoe UI", system-ui, -apple-system, "Helvetica Neue", Arial, sans-serif;
  --font-num: Bahnschrift, "DIN Alternate", "Segoe UI", system-ui, sans-serif;
}
@media screen and (prefers-color-scheme: dark) {
  :root:not([data-theme="light"]) {
    color-scheme: dark;
    --page: #0d1219; --surface: #141b25; --sunk: #1b2431; --hover: #18202b;
    --ink: #e7ecf3; --ink-2: #b0bac8; --muted: #8d98aa;
    --line: #253041; --line-strong: #344156;
    --accent: #3987e5; --link: #86b6ef; --na: #6b7689;
  }
}
@media screen {
  :root[data-theme="dark"] {
    color-scheme: dark;
    --page: #0d1219; --surface: #141b25; --sunk: #1b2431; --hover: #18202b;
    --ink: #e7ecf3; --ink-2: #b0bac8; --muted: #8d98aa;
    --line: #253041; --line-strong: #344156;
    --accent: #3987e5; --link: #86b6ef; --na: #6b7689;
  }
}
* { box-sizing: border-box; }
body { margin: 0; background: var(--page); color: var(--ink); font: 14px/1.5 var(--font-ui); }
a { color: var(--link); }
button, input, select { font: inherit; color: inherit; }
:focus-visible { outline: 2px solid var(--accent); outline-offset: 2px; }
[hidden] { display: none !important; }
.wrap { max-width: 1280px; margin: 0 auto; padding: 28px 32px 40px; }

/* Masthead */
.masthead { display: flex; justify-content: space-between; align-items: flex-end; gap: 16px 24px; flex-wrap: wrap;
  padding-bottom: 16px; border-bottom: 2px solid var(--ink); }
.product { margin: 0; color: var(--ink-2); font: 600 15px/1.3 var(--font-num); }
h1 { margin: 2px 0 0; font: 600 40px/1.05 var(--font-num); letter-spacing: -0.01em; overflow-wrap: anywhere; }
.sub { margin: 6px 0 0; color: var(--ink-2); }
.actions { display: flex; gap: 8px; }
.btn { border: 1px solid var(--line-strong); background: var(--surface); border-radius: 6px; padding: 6px 12px; cursor: pointer; }
.btn:hover { background: var(--sunk); }
h2 { margin: 0 0 14px; font: 600 18px/1.25 var(--font-num); }

/* Overview: score, totals, strip of every check */
.overview { display: grid; grid-template-columns: 200px 1fr; gap: 20px 40px; padding: 24px 0 26px; border-bottom: 1px solid var(--line); }
.score { font: 600 76px/0.9 var(--font-num); letter-spacing: -0.02em; }
.score small { font-size: 34px; margin-left: 2px; letter-spacing: 0; }
.score-note { margin: 10px 0 0; color: var(--ink-2); max-width: 24ch; }
.totals { display: flex; flex-wrap: wrap; gap: 8px 28px; margin: 0 0 16px; padding: 0; list-style: none; }
.totals li { display: flex; align-items: center; gap: 8px; color: var(--ink-2); }
.totals b { color: var(--ink); font: 600 24px/1 var(--font-num); }
.strip-comp { margin: 12px 0 4px; font: 600 14px/1.3 var(--font-num); }
.strip-row { display: grid; grid-template-columns: 112px 1fr; gap: 12px; align-items: center; margin: 5px 0; }
.strip-cat { color: var(--ink-2); font-size: 13px; }
.cells { display: flex; flex-wrap: wrap; gap: 3px; }
.cell { width: 22px; height: 22px; padding: 0; border: 0; border-radius: 4px; display: grid; place-items: center; cursor: pointer; }
.cell svg { width: 14px; height: 14px; }
.cell:hover { outline: 2px solid var(--ink); outline-offset: 1px; }

/* Status colors: fills carry an icon, labels stay in text colors */
.s-good { background: var(--good); color: var(--on-good); }
.s-warn { background: var(--warn); color: var(--on-warn); }
.s-bad { background: var(--bad); color: var(--on-bad); }
.s-na { background: transparent; color: var(--na); box-shadow: inset 0 0 0 1.5px var(--na); }
.dot { width: 18px; height: 18px; border-radius: 50%; display: inline-grid; place-items: center; flex: none; }
.dot svg { width: 12px; height: 12px; }

/* Band: server facts and the two charts */
.band { display: grid; grid-template-columns: 1.15fr 1fr 1fr; border-bottom: 1px solid var(--line); }
.panel { padding: 22px 28px 24px 0; min-width: 0; }
.panel + .panel { padding-left: 28px; border-left: 1px solid var(--line); }
.facts { display: grid; grid-template-columns: max-content 1fr; gap: 6px 16px; margin: 0; }
.facts dt { color: var(--ink-2); }
.facts dd { margin: 0; overflow-wrap: anywhere; }
.facts dd div + div { margin-top: 2px; }
.chart-head { display: flex; justify-content: space-between; align-items: flex-start; gap: 12px; }
.toggle { display: inline-flex; border: 1px solid var(--line-strong); border-radius: 6px; overflow: hidden; flex: none; }
.toggle button { border: 0; background: transparent; padding: 3px 10px; font-size: 12.5px; color: var(--ink-2); cursor: pointer; }
.toggle button[aria-pressed="true"] { background: var(--sunk); color: var(--ink); font-weight: 600; }
.bars { display: grid; gap: 14px; }
.bar-row { display: grid; grid-template-columns: minmax(84px, 34%) 1fr 46px; gap: 12px; align-items: center; }
.bar-label { font-size: 13px; overflow-wrap: anywhere; }
.bar { display: flex; gap: 2px; height: 18px; }
.seg { min-width: 6px; display: flex; align-items: center; justify-content: center; overflow: hidden;
  font: 600 11.5px/1 var(--font-num); cursor: default; }
.seg:last-child { border-radius: 0 4px 4px 0; }
.seg.tight { color: transparent; }
.bar-empty { color: var(--muted); font-size: 12.5px; }
.bar-score { text-align: right; font: 600 15px/1 var(--font-num); font-variant-numeric: tabular-nums; }
.legend { display: flex; flex-wrap: wrap; gap: 6px 16px; margin: 16px 0 0; color: var(--ink-2); font-size: 12.5px; }
.legend span { display: inline-flex; align-items: center; gap: 6px; }
.key { width: 10px; height: 10px; border-radius: 2px; display: inline-block; }
.mini { width: 100%; border-collapse: collapse; font-size: 12.5px; }
.mini th, .mini td { padding: 4px 6px; border-bottom: 1px solid var(--line); text-align: right; font-variant-numeric: tabular-nums; }
.mini th:first-child, .mini td:first-child { text-align: left; }
.mini th { color: var(--ink-2); font-weight: 600; }

/* Checks table */
.checks { padding-top: 24px; }
.filters { display: flex; flex-wrap: wrap; align-items: center; gap: 10px; margin: 0 0 14px; }
.chips { display: flex; flex-wrap: wrap; gap: 6px; }
.chip { display: inline-flex; align-items: center; gap: 6px; border: 1px solid var(--line-strong); background: var(--surface);
  border-radius: 999px; padding: 3px 11px 3px 4px; cursor: pointer; font-size: 13px; }
.chip[aria-pressed="false"] { background: transparent; color: var(--muted); border-style: dashed; }
.chip[aria-pressed="false"] .dot { opacity: 0.35; }
.chip b { font-weight: 600; font-variant-numeric: tabular-nums; }
.filters select, .filters input { background: var(--surface); border: 1px solid var(--line-strong); border-radius: 6px; padding: 5px 8px; }
.filters input { min-width: 200px; flex: 1 1 200px; max-width: 320px; }
.count { color: var(--ink-2); margin-left: auto; }
.table-wrap { background: var(--surface); border: 1px solid var(--line); border-radius: 6px; }
table.list { width: 100%; border-collapse: collapse; }
.list th { text-align: left; font-size: 12.5px; font-weight: 600; color: var(--ink-2); background: var(--sunk);
  padding: 8px 12px; border-bottom: 1px solid var(--line); }
.list td { padding: 10px 12px; border-bottom: 1px solid var(--line); vertical-align: top; }
.list tr:last-child td { border-bottom: 0; }
.list tr.row { cursor: pointer; }
.list tr.row:hover td { background: var(--hover); }
.list tr.open td { background: var(--hover); border-bottom-color: transparent; }
.badge { display: inline-flex; align-items: center; gap: 6px; font-size: 13px; font-weight: 600; white-space: nowrap; }
.id { font: 600 13.5px/1.4 var(--font-num); white-space: nowrap; font-variant-numeric: tabular-nums; }
.name { display: block; border: 0; background: none; padding: 0; text-align: left; font-weight: 600; cursor: pointer; }
.meta { color: var(--muted); font-size: 12.5px; margin-top: 2px; }
.val { color: var(--ink-2); overflow-wrap: anywhere; }
.was { display: block; color: var(--muted); font-size: 12.5px; margin-top: 2px; }
.tag { display: inline-block; font-size: 12px; border: 1px solid var(--line-strong); border-radius: 4px; padding: 0 6px; color: var(--ink-2); white-space: nowrap; }
.list tr.detail td { background: var(--hover); padding: 2px 12px 18px 12px; }
.detail-grid { display: grid; grid-template-columns: max-content minmax(0, 1fr); gap: 8px 20px; max-width: 120ch; margin: 0; padding: 12px 0 0 0; border-top: 1px solid var(--line); }
.detail-grid dt { color: var(--ink-2); }
.detail-grid dd { margin: 0; overflow-wrap: anywhere; }
.empty { padding: 28px 12px; text-align: center; color: var(--ink-2); }
.empty button { margin-left: 8px; }
.foot { margin-top: 28px; color: var(--muted); font-size: 12.5px; }
.foot p { margin: 2px 0; }
.nodata { padding: 48px 0; color: var(--ink-2); }

/* Tooltip */
.tip { position: fixed; z-index: 10; pointer-events: none; background: var(--surface); color: var(--ink);
  border: 1px solid var(--line-strong); border-radius: 6px; padding: 8px 10px; max-width: 340px; font-size: 12.5px;
  box-shadow: 0 6px 20px rgba(13, 18, 25, 0.18); }
.tip strong { display: block; font: 600 14px/1.3 var(--font-num); }
.tip span { color: var(--ink-2); }

@media (max-width: 1100px) {
  .band { grid-template-columns: 1fr 1fr; }
  .panel.server { grid-column: 1 / -1; padding-right: 0; border-bottom: 1px solid var(--line); }
  .panel.server + .panel { border-left: 0; padding-left: 0; }
}
@media (max-width: 760px) {
  .wrap { padding: 20px 16px 32px; }
  h1 { font-size: 30px; }
  .overview { grid-template-columns: 1fr; }
  .score { font-size: 60px; }
  .strip-row { grid-template-columns: 1fr; gap: 4px; }
  .band { grid-template-columns: 1fr; }
  .panel, .panel + .panel { padding: 20px 0; border-left: 0; }
  .panel + .panel { border-top: 1px solid var(--line); }
  .count { margin-left: 0; width: 100%; }
  .list thead { display: none; }
  .list, .list tbody, .list tr, .list td { display: block; width: 100%; }
  .list td { border-bottom: 0; padding: 3px 12px; }
  .list tr.row { padding: 8px 0; border-bottom: 1px solid var(--line); }
  .list td[data-label]::before { content: attr(data-label) ": "; color: var(--muted); }
  .detail-grid { grid-template-columns: 1fr; gap: 2px; }
  .detail-grid dd { margin-bottom: 8px; }
}
@media print {
  body { background: #ffffff; }
  .wrap { max-width: none; padding: 0; }
  .actions, .filters, .toggle, .tip { display: none !important; }
  .list tr.detail { display: table-row !important; }
  .list tr { break-inside: avoid; }
  .table-wrap { border: 0; }
}
</style>
</head>
<body>
<div class="wrap">
  <header class="masthead">
    <div>
      <p class="product">CyberArk PAM check</p>
      <h1 id="host">Report</h1>
      <p class="sub" id="sub"></p>
    </div>
    <div class="actions">
      <button class="btn" id="theme" type="button">Dark theme</button>
      <button class="btn" id="print" type="button">Print</button>
    </div>
  </header>
  <main id="main">
    <section class="overview" aria-label="Summary">
      <div>
        <div class="score" id="score"></div>
        <p class="score-note" id="score-note"></p>
      </div>
      <div>
        <ul class="totals" id="totals"></ul>
        <div id="strip"></div>
      </div>
    </section>
    <section class="band">
      <article class="panel server">
        <h2>Server</h2>
        <dl class="facts" id="facts"></dl>
      </article>
      <article class="panel">
        <div class="chart-head"><h2>By category</h2><div class="toggle" data-for="by-cat"></div></div>
        <div id="by-cat"></div>
      </article>
      <article class="panel">
        <div class="chart-head"><h2>By component</h2><div class="toggle" data-for="by-comp"></div></div>
        <div id="by-comp"></div>
      </article>
    </section>
    <section class="checks">
      <h2>Checks</h2>
      <div class="filters" role="group" aria-label="Filter checks">
        <div class="chips" id="f-status"></div>
        <select id="f-cat" aria-label="Category"></select>
        <select id="f-comp" aria-label="Component"></select>
        <input id="f-q" type="search" placeholder="Search checks" aria-label="Search checks">
        <button class="btn" id="f-expand" type="button">Expand all</button>
        <span class="count" id="f-count" aria-live="polite"></span>
      </div>
      <div class="table-wrap">
        <table class="list">
          <colgroup><col style="width:96px"><col style="width:86px"><col style="width:28%"><col style="width:20%"><col><col style="width:96px"></colgroup>
          <thead><tr><th>Status</th><th>ID</th><th>Check</th><th>Expected</th><th>Actual</th><th>Fix</th></tr></thead>
          <tbody id="rows"></tbody>
        </table>
      </div>
    </section>
  </main>
  <footer class="foot" id="foot"></footer>
</div>
<div class="tip" id="tip" role="tooltip" hidden></div>
<script id="pam-data" type="application/json">__PAM_DATA__</script>
<script>
(function () {
  'use strict';

  var STATUS = {
    'FAIL':  { label: 'Failed',         word: 'Fail',  cls: 's-bad',  rank: 0 },
    'WARN':  { label: 'Warnings',       word: 'Warn',  cls: 's-warn', rank: 1 },
    'FIXED': { label: 'Fixed',          word: 'Fixed', cls: 's-good', rank: 2 },
    'PASS':  { label: 'Passed',         word: 'Pass',  cls: 's-good', rank: 3 },
    'N/A':   { label: 'Not applicable', word: 'N/A',   cls: 's-na',   rank: 4 }
  };
  var ORDER = ['FAIL', 'WARN', 'FIXED', 'PASS', 'N/A'];
  var CAT_ORDER = ['Best Practice', 'Hardening', 'Post-Hardening'];
  var SVG = {
    'PASS':  '<path d="M3.5 8.4l3 3 6-6.8"/>',
    'FIXED': '<circle cx="8" cy="8" r="6.2"/><path d="M5.3 8.2l1.9 1.9 3.6-3.9"/>',
    'WARN':  '<path d="M8 3.2v6"/><path d="M8 12.6v0.2"/>',
    'FAIL':  '<path d="M4.5 4.5l7 7M11.5 4.5l-7 7"/>',
    'N/A':   '<path d="M4.5 8h7"/>'
  };

  function byId(id) { return document.getElementById(id); }
  function el(tag, cls, text) {
    var e = document.createElement(tag);
    if (cls) { e.className = cls; }
    if (text !== undefined && text !== null) { e.textContent = String(text); }
    return e;
  }
  function icon(status) {
    var s = document.createElementNS('http://www.w3.org/2000/svg', 'svg');
    s.setAttribute('viewBox', '0 0 16 16');
    s.setAttribute('aria-hidden', 'true');
    s.setAttribute('fill', 'none');
    s.setAttribute('stroke', 'currentColor');
    s.setAttribute('stroke-width', '2.2');
    s.setAttribute('stroke-linecap', 'round');
    s.setAttribute('stroke-linejoin', 'round');
    s.innerHTML = SVG[status];
    return s;
  }
  function dot(status) {
    var d = el('span', 'dot ' + STATUS[status].cls);
    d.appendChild(icon(status));
    return d;
  }
  function when(s) {
    var m = /^(\d{4}-\d{2}-\d{2})[T ](\d{2}:\d{2})(?::\d{2})?(.*)$/.exec(String(s || ''));
    if (!m) { return String(s || ''); }
    return m[1] + ' ' + m[2] + (m[3] ? ' (UTC' + m[3] + ')' : '');
  }

  /* ---------- Data ---------- */
  var data = null;
  try { data = JSON.parse(byId('pam-data').textContent); } catch (e) { data = null; }
  if (!data || !Array.isArray(data.checks)) {
    byId('main').innerHTML = '';
    byId('main').appendChild(el('p', 'nodata', 'No report data. This file is the report template: run the checker to generate a report.'));
    return;
  }
  var host = data.host || {}, run = data.run || {}, tool = data.tool || {};
  var comps = Array.isArray(data.components) ? data.components : [];
  var checks = data.checks.map(function (c, i) {
    var s = String(c.status || '').toUpperCase();
    if (s === 'NA') { s = 'N/A'; }
    if (!STATUS[s]) { s = 'WARN'; }
    return {
      i: i, id: String(c.id || ''), component: String(c.component || 'Other'), category: String(c.category || 'Other'),
      name: String(c.name || ''), expected: String(c.expected || ''), actual: String(c.actual || ''), status: s,
      why: String(c.why || ''), fixType: String(c.fixType || ''), fix: String(c.fix || ''), doc: String(c.doc || ''),
      before: c.before ? String(c.before) : '', beforeActual: c.beforeActual ? String(c.beforeActual) : '',
      fixResult: c.fixResult ? String(c.fixResult) : ''
    };
  });
  var cats = CAT_ORDER.slice();
  checks.forEach(function (c) { if (cats.indexOf(c.category) < 0) { cats.push(c.category); } });
  var compNames = comps.map(function (c) { return String(c.name); });
  checks.forEach(function (c) { if (compNames.indexOf(c.component) < 0) { compNames.push(c.component); } });

  function tally(list) {
    var t = { 'FAIL': 0, 'WARN': 0, 'FIXED': 0, 'PASS': 0, 'N/A': 0, applicable: 0, score: null };
    list.forEach(function (c) { t[c.status] += 1; });
    t.applicable = t.FAIL + t.WARN + t.FIXED + t.PASS;
    if (t.applicable) { t.score = Math.round((t.PASS + t.FIXED + 0.5 * t.WARN) * 100 / t.applicable); }
    return t;
  }

  /* ---------- Header and summary ---------- */
  var hostName = String(host.name || 'Unknown host');
  document.title = 'PAM check - ' + hostName + ' - ' + when(run.start);
  byId('host').textContent = hostName;
  byId('sub').textContent = 'Checked ' + when(run.start) + '. ' +
    (run.auditOnly ? 'Audit only, no changes made.' : 'Interactive run, fixes offered.');

  var all = tally(checks);
  var score = byId('score');
  if (all.score === null) {
    score.textContent = '--';
  } else {
    score.textContent = String(all.score);
    score.appendChild(el('small', null, '%'));
  }
  byId('score-note').textContent = all.applicable
    ? 'Score across ' + all.applicable + ' applicable checks. Warnings count as half.'
    : 'No applicable checks.';

  ORDER.forEach(function (s) {
    var li = el('li');
    li.appendChild(dot(s));
    li.appendChild(el('b', null, all[s]));
    li.appendChild(el('span', null, STATUS[s].label));
    byId('totals').appendChild(li);
  });

  /* ---------- Tooltip ---------- */
  var tip = byId('tip');
  function showTip(target, x, y) {
    tip.innerHTML = '';
    tip.appendChild(el('strong', null, target.getAttribute('data-tip-value')));
    tip.appendChild(el('span', null, target.getAttribute('data-tip-label')));
    tip.hidden = false;
    var r = tip.getBoundingClientRect();
    var left = Math.min(x + 14, window.innerWidth - r.width - 8);
    var top = y + 16;
    if (top + r.height > window.innerHeight - 8) { top = y - r.height - 12; }
    tip.style.left = Math.max(8, left) + 'px';
    tip.style.top = Math.max(8, top) + 'px';
  }
  function hideTip() { tip.hidden = true; }
  function tipFor(node, value, label) {
    node.setAttribute('data-tip-value', value);
    node.setAttribute('data-tip-label', label);
    node.addEventListener('pointermove', function (e) { showTip(node, e.clientX, e.clientY); });
    node.addEventListener('pointerleave', hideTip);
    node.addEventListener('focus', function () { var r = node.getBoundingClientRect(); showTip(node, r.left, r.bottom); });
    node.addEventListener('blur', hideTip);
  }

  /* ---------- Strip: every check as one cell ---------- */
  var strip = byId('strip');
  compNames.forEach(function (comp) {
    var inComp = checks.filter(function (c) { return c.component === comp; });
    if (!inComp.length) { return; }
    strip.appendChild(el('div', 'strip-comp', comp));
    cats.forEach(function (cat) {
      var list = inComp.filter(function (c) { return c.category === cat; });
      if (!list.length) { return; }
      var row = el('div', 'strip-row');
      row.appendChild(el('span', 'strip-cat', cat));
      var cells = el('div', 'cells');
      list.forEach(function (c) {
        var b = el('button', 'cell ' + STATUS[c.status].cls);
        b.type = 'button';
        b.appendChild(icon(c.status));
        b.setAttribute('aria-label', c.id + ' ' + STATUS[c.status].word + ': ' + c.name);
        tipFor(b, c.id + '  ' + STATUS[c.status].word, c.name);
        b.addEventListener('click', function () { reveal(c); });
        cells.appendChild(b);
      });
      row.appendChild(cells);
      strip.appendChild(row);
    });
  });

  /* ---------- Server facts ---------- */
  var facts = byId('facts');
  function fact(term, lines) {
    facts.appendChild(el('dt', null, term));
    var dd = el('dd');
    (Array.isArray(lines) ? lines : [lines]).forEach(function (t) { dd.appendChild(el('div', null, t)); });
    facts.appendChild(dd);
  }
  fact('Host', hostName);
  fact('Operating system', String(host.os || ''));
  fact('Membership', (host.joined ? 'Domain: ' : 'Workgroup: ') + String(host.domain || ''));
  fact('Check mode', String(host.mode || '') + (host.modeSource ? ', ' + host.modeSource : ''));
  if (host.ip) { fact('IP addresses', String(host.ip)); }
  fact('Components', comps.length ? comps.map(function (c) {
    return String(c.name) + ' ' + String(c.version || '') + (c.role ? ', ' + c.role : '');
  }) : 'None found');
  fact('Started', when(run.start));
  if (run.end) { fact('Finished', when(run.end)); }
  fact('Run', run.auditOnly ? 'Audit only' : 'Interactive, fixes applied: ' + (run.fixesApplied || 0));
  if (run.user) { fact('Run by', String(run.user)); }

  /* ---------- Charts by category and by component ---------- */
  var SEGMENTS = [
    { key: 'FAIL', cls: 's-bad', word: 'failed' },
    { key: 'WARN', cls: 's-warn', word: 'warnings' },
    { key: 'PASSALL', cls: 's-good', word: 'passed' }
  ];
  function legend() {
    var lg = el('div', 'legend');
    [['FAIL', 'Failed'], ['WARN', 'Warning'], ['PASS', 'Passed or fixed']].forEach(function (p) {
      var s = el('span');
      s.appendChild(el('i', 'key ' + STATUS[p[0]].cls));
      s.appendChild(document.createTextNode(p[1]));
      lg.appendChild(s);
    });
    return lg;
  }
  function chart(target, groups) {
    var box = byId(target);
    var bars = el('div', 'bars');
    var table = el('table', 'mini');
    table.hidden = true;
    var head = el('tr');
    ['', 'Fail', 'Warn', 'Pass', 'Fixed', 'N/A', 'Score'].forEach(function (h) { head.appendChild(el('th', null, h)); });
    var thead = el('thead'); thead.appendChild(head); table.appendChild(thead);
    var tbody = el('tbody'); table.appendChild(tbody);
    groups.forEach(function (g) {
      var t = tally(g.list);
      t.PASSALL = t.PASS + t.FIXED;
      var row = el('div', 'bar-row');
      row.appendChild(el('span', 'bar-label', g.name));
      var bar = el('div', 'bar');
      if (!t.applicable) {
        bar.appendChild(el('span', 'bar-empty', 'No applicable checks'));
      } else {
        bar.setAttribute('role', 'img');
        bar.setAttribute('aria-label', g.name + ': ' + t.FAIL + ' failed, ' + t.WARN + ' warnings, ' + t.PASSALL + ' passed of ' + t.applicable);
        SEGMENTS.forEach(function (sg) {
          if (!t[sg.key]) { return; }
          var seg = el('span', 'seg ' + sg.cls);
          seg.appendChild(el('span', null, t[sg.key]));
          seg.style.flex = t[sg.key] + ' 1 0';
          var extra = sg.key === 'PASSALL' && t.FIXED ? ' (' + t.FIXED + ' fixed)' : '';
          tipFor(seg, t[sg.key] + ' ' + sg.word + extra, g.name + ', ' + t.applicable + ' applicable checks');
          bar.appendChild(seg);
        });
      }
      row.appendChild(bar);
      row.appendChild(el('span', 'bar-score', t.score === null ? '--' : t.score + '%'));
      bars.appendChild(row);
      var tr = el('tr');
      [g.name, t.FAIL, t.WARN, t.PASS, t.FIXED, t['N/A'], t.score === null ? '--' : t.score + '%'].forEach(function (v) { tr.appendChild(el('td', null, v)); });
      tbody.appendChild(tr);
    });
    box.appendChild(bars);
    box.appendChild(table);
    var lg = legend();
    box.appendChild(lg);
    var tg = document.querySelector('.toggle[data-for="' + target + '"]');
    ['Chart', 'Table'].forEach(function (name, i) {
      var b = el('button', null, name);
      b.type = 'button';
      b.setAttribute('aria-pressed', i === 0 ? 'true' : 'false');
      b.addEventListener('click', function () {
        var showTable = i === 1;
        bars.hidden = showTable; lg.hidden = showTable; table.hidden = !showTable;
        Array.prototype.forEach.call(tg.children, function (x, j) { x.setAttribute('aria-pressed', j === i ? 'true' : 'false'); });
        if (!showTable) { fitLabels(); }
      });
      tg.appendChild(b);
    });
  }
  chart('by-cat', cats.map(function (cat) {
    return { name: cat, list: checks.filter(function (c) { return c.category === cat; }) };
  }).filter(function (g) { return g.list.length; }));
  chart('by-comp', compNames.map(function (comp) {
    return { name: comp, list: checks.filter(function (c) { return c.component === comp; }) };
  }).filter(function (g) { return g.list.length; }));

  function fitLabels() {
    Array.prototype.forEach.call(document.querySelectorAll('.seg'), function (s) {
      s.classList.remove('tight');
      if (s.firstChild && s.firstChild.offsetWidth + 8 > s.clientWidth) { s.classList.add('tight'); }
    });
  }
  var resizeTimer = null;
  window.addEventListener('resize', function () { clearTimeout(resizeTimer); resizeTimer = setTimeout(fitLabels, 120); });

  /* ---------- Checks table ---------- */
  var rowsBody = byId('rows');
  var sorted = checks.slice().sort(function (a, b) {
    return STATUS[a.status].rank - STATUS[b.status].rank || a.i - b.i;
  });
  var items = sorted.map(function (c) {
    var tr = el('tr', 'row');
    tr.id = 'check-' + c.i;
    var tdS = el('td'); tdS.setAttribute('data-label', 'Status');
    var bd = el('span', 'badge'); bd.appendChild(dot(c.status)); bd.appendChild(el('span', null, STATUS[c.status].word));
    tdS.appendChild(bd);
    if (c.status === 'FIXED' && c.before) { tdS.appendChild(el('span', 'was', 'was ' + c.before)); }
    var tdId = el('td', 'id', c.id); tdId.setAttribute('data-label', 'ID');
    var tdN = el('td');
    var btn = el('button', 'name', c.name);
    btn.type = 'button';
    btn.setAttribute('aria-expanded', 'false');
    btn.setAttribute('aria-controls', 'detail-' + c.i);
    tdN.appendChild(btn);
    tdN.appendChild(el('div', 'meta', c.component + ', ' + c.category));
    var tdE = el('td', 'val', c.expected); tdE.setAttribute('data-label', 'Expected');
    var tdA = el('td', 'val', c.actual); tdA.setAttribute('data-label', 'Actual');
    if (c.status === 'FIXED' && c.beforeActual) { tdA.appendChild(el('span', 'was', 'was: ' + c.beforeActual)); }
    var tdF = el('td'); tdF.setAttribute('data-label', 'Fix');
    tdF.appendChild(el('span', 'tag', c.fixType || 'Manual'));
    [tdS, tdId, tdN, tdE, tdA, tdF].forEach(function (td) { tr.appendChild(td); });

    var det = el('tr', 'detail');
    det.id = 'detail-' + c.i;
    det.hidden = true;
    var td = el('td');
    td.colSpan = 6;
    var dl = el('dl', 'detail-grid');
    function item(term, value) {
      if (!value) { return; }
      dl.appendChild(el('dt', null, term));
      var dd = el('dd');
      if (value.nodeType) { dd.appendChild(value); } else { dd.textContent = value; }
      dl.appendChild(dd);
    }
    item('Why it matters', c.why);
    item('How to fix', c.fix);
    item('Fix type', c.fixType);
    if (c.fixResult) { item('Fix in this run', c.fixResult); }
    if (/^https:\/\//i.test(c.doc)) {
      var a = el('a', null, c.doc);
      a.href = c.doc; a.target = '_blank'; a.rel = 'noopener noreferrer';
      item('Documentation', a);
    } else if (c.doc) {
      item('Documentation', c.doc);
    }
    td.appendChild(dl);
    det.appendChild(td);

    function toggle(open) {
      var show = typeof open === 'boolean' ? open : det.hidden;
      det.hidden = !show;
      tr.classList.toggle('open', show);
      btn.setAttribute('aria-expanded', show ? 'true' : 'false');
    }
    tr.addEventListener('click', function (e) {
      if (e.target.closest('a')) { return; }
      if (window.getSelection && String(window.getSelection()).length) { return; }
      toggle();
    });
    rowsBody.appendChild(tr);
    rowsBody.appendChild(det);
    var text = [c.id, c.name, c.expected, c.actual, c.why, c.fix, c.component, c.category].join(' ').toLowerCase();
    return { c: c, tr: tr, det: det, toggle: toggle, text: text };
  });
  var emptyRow = el('tr');
  var emptyTd = el('td', 'empty', 'No checks match these filters.');
  emptyTd.colSpan = 6;
  var clearBtn = el('button', 'btn', 'Clear filters');
  clearBtn.type = 'button';
  emptyTd.appendChild(clearBtn);
  emptyRow.appendChild(emptyTd);
  emptyRow.hidden = true;
  rowsBody.appendChild(emptyRow);

  /* ---------- Filters ---------- */
  var active = {};
  ORDER.forEach(function (s) { active[s] = true; });
  var chipBox = byId('f-status');
  var chips = {};
  ORDER.forEach(function (s) {
    var b = el('button', 'chip');
    b.type = 'button';
    b.setAttribute('aria-pressed', 'true');
    b.appendChild(dot(s));
    b.appendChild(el('span', null, STATUS[s].label + ' '));
    b.appendChild(el('b', null, all[s]));
    b.addEventListener('click', function () { active[s] = !active[s]; b.setAttribute('aria-pressed', String(active[s])); apply(); });
    chips[s] = b;
    chipBox.appendChild(b);
  });
  function fill(sel, first, values) {
    sel.appendChild(new Option(first, ''));
    values.forEach(function (v) { sel.appendChild(new Option(v, v)); });
  }
  var fCat = byId('f-cat'), fComp = byId('f-comp'), fQ = byId('f-q');
  fill(fCat, 'All categories', cats.filter(function (c) { return checks.some(function (x) { return x.category === c; }); }));
  fill(fComp, 'All components', compNames.filter(function (c) { return checks.some(function (x) { return x.component === c; }); }));
  [fCat, fComp].forEach(function (s) { s.addEventListener('change', apply); });
  fQ.addEventListener('input', apply);

  function apply() {
    var q = fQ.value.trim().toLowerCase(), cat = fCat.value, comp = fComp.value, shown = 0;
    items.forEach(function (it) {
      var ok = active[it.c.status] && (!cat || it.c.category === cat) && (!comp || it.c.component === comp) &&
        (!q || it.text.indexOf(q) >= 0);
      it.tr.hidden = !ok;
      if (!ok) { it.det.hidden = true; it.tr.classList.remove('open'); }
      if (ok) { shown += 1; }
    });
    emptyRow.hidden = shown > 0 || !items.length;
    byId('f-count').textContent = 'Showing ' + shown + ' of ' + items.length + ' checks';
  }
  function clearFilters() {
    ORDER.forEach(function (s) { active[s] = true; chips[s].setAttribute('aria-pressed', 'true'); });
    fCat.value = ''; fComp.value = ''; fQ.value = '';
    apply();
  }
  clearBtn.addEventListener('click', clearFilters);
  var expanded = false;
  byId('f-expand').addEventListener('click', function () {
    expanded = !expanded;
    items.forEach(function (it) { if (!it.tr.hidden) { it.toggle(expanded); } });
    this.textContent = expanded ? 'Collapse all' : 'Expand all';
  });
  function reveal(c) {
    var it = items.filter(function (x) { return x.c === c; })[0];
    if (!it) { return; }
    if (it.tr.hidden) { clearFilters(); }
    it.toggle(true);
    it.tr.scrollIntoView({ behavior: 'smooth', block: 'center' });
    it.tr.querySelector('.name').focus({ preventScroll: true });
  }
  apply();

  /* ---------- Theme, print, footer ---------- */
  var root = document.documentElement, themeBtn = byId('theme');
  function isDark() {
    var t = root.getAttribute('data-theme');
    if (t) { return t === 'dark'; }
    return window.matchMedia && window.matchMedia('(prefers-color-scheme: dark)').matches;
  }
  function syncThemeButton() { themeBtn.textContent = isDark() ? 'Light theme' : 'Dark theme'; }
  try { var saved = window.localStorage.getItem('pamcheck-theme'); if (saved) { root.setAttribute('data-theme', saved); } } catch (e) { /* storage unavailable */ }
  themeBtn.addEventListener('click', function () {
    var next = isDark() ? 'light' : 'dark';
    root.setAttribute('data-theme', next);
    try { window.localStorage.setItem('pamcheck-theme', next); } catch (e) { /* storage unavailable */ }
    syncThemeButton();
  });
  syncThemeButton();
  byId('print').addEventListener('click', function () { window.print(); });

  var foot = byId('foot');
  foot.appendChild(el('p', null, String(tool.name || 'PAMCheck') + ' ' + String(tool.version || '') +
    (tool.author ? '. Author: ' + tool.author + '.' : '')));
  foot.appendChild(el('p', null, 'Score = (passed + fixed + half of warnings) / applicable checks. Not applicable checks are excluded.'));

  fitLabels();
})();
</script>
</body>
</html>
'@
# --- END REPORT TEMPLATE ---
#endregion

#region ---------- Diagnostics (-Diag): raw data behind the checks, read-only ----------

function Add-Diag([string]$Title, [scriptblock]$Block) {
    $text = try { (& $Block | Out-String -Width 400).TrimEnd() } catch { 'ERROR: ' + $_.Exception.Message }
    $text = $text -replace '[\x00-\x08\x0B\x0C\x0E-\x1F]', '?'   # control characters from registry values
    Add-Content -LiteralPath $DiagFile -Encoding UTF8 -Value ("`r`n===== $Title =====`r`n$text")
}

# Access and audit entries of a folder or registry key as text lines.
function Format-Sd([string]$Path) {
    foreach ($a in @((Get-Sd $Path).GetAccessRules($true, $true, [System.Security.Principal.NTAccount]))) {
        'ACCESS {0} | {1} | {2}{3} | inherited={4} | {5} {6}' -f $a.AccessControlType, $a.IdentityReference.Value,
            $a.FileSystemRights, $a.RegistryRights, $a.IsInherited, $a.InheritanceFlags, $a.PropagationFlags
    }
    try {
        foreach ($a in @((Get-Sd $Path -Audit).GetAuditRules($true, $true, [System.Security.Principal.NTAccount]))) {
            'AUDIT  {0} | {1} | {2}{3} | inherited={4} | {5} {6}' -f $a.AuditFlags, $a.IdentityReference.Value,
                $a.FileSystemRights, $a.RegistryRights, $a.IsInherited, $a.InheritanceFlags, $a.PropagationFlags
        }
    } catch { 'AUDIT  ERROR: ' + $_.Exception.Message }
}

function Write-Diag {
    Set-Content -LiteralPath $DiagFile -Encoding UTF8 -Value ('PAMCheck {0} diagnostics, {1}, {2:yyyy-MM-dd HH:mm}, {3}, last boot {4}' -f $ScriptVersion, $HostName, $Started, $OsText, $LastBoot)

    Add-Diag 'secedit export (used by the checks)' {
        try { Get-SecurityPolicy | Out-Null } catch { 'Get-SecurityPolicy: ' + $_.Exception.Message }
        $script:SecPolicyText
    }
    Add-Diag 'secedit export /mergedpolicy (for comparison)' {
        $f = Join-Path $env:TEMP ('pamcheck_{0}.inf' -f [guid]::NewGuid().ToString('N'))
        Invoke-Native 'secedit.exe' @('/export', '/mergedpolicy', '/cfg', $f, '/areas', 'SECURITYPOLICY', 'USER_RIGHTS', '/quiet')
        if (Test-Path -LiteralPath $f) { Get-Content -LiteralPath $f; Remove-Item -LiteralPath $f -Force }
    }
    Add-Diag 'auditpol /get /category:* /r' { Invoke-Native 'auditpol.exe' @('/get', '/category:*', '/r') }
    # Domain or not: what the Resultant Set of Policy holds, and the winning entry of every setting the checks map.
    Add-Diag 'Resultant Set of Policy (root\rsop\computer): GPOs, classes, settings of the checks' {
        $d = Get-Rsop
        if ($d.Error) { return ('Not readable: ' + $d.Error) }
        'Computer scope of management (RSOP_Session SOM): ' + (Fmt $d.Som)
        foreach ($a in $d.Applied) { 'Applied | {0} | linked to {1} | enforced={2} | domain={3} | extensions {4}' -f $a.Name, $a.Som, $a.Enforced, $a.Domain, ($a.Ext -join ' ') }
        foreach ($g in $d.Gpo.Values) { 'GPO | {0} | {1} | {2}' -f $g.name, $g.id, $g.fileSystemPath }
        foreach ($k in $d.Count.Keys) { 'Read | {0} | {1} winning entries' -f $k, $d.Count[$k] }
        foreach ($k in $d.NotRead.Keys) { 'Not read | {0} | {1}' -f $k, $d.NotRead[$k] }
        foreach ($c in @($Checks | Where-Object { $_.Rsop.Count })) {
            foreach ($k in $c.Rsop) {
                $e = $d.Map[$k]
                $v = if ($e) { '{0} | {1} | linked to {2} | SOMID {3}' -f (Fmt $e.Value), $e.Gpo, (Fmt ((@(Get-RsopLinks $d $e.Key $e.SomId) | ForEach-Object { $_.Som }) -join ' and ')), $e.SomId }
                     elseif ($k -like 'cse:*') { 'in GPOs: ' + (Fmt ((@($d.Applied | Where-Object { $_.Ext -contains $k.Substring(4).Trim('{}').ToUpper() }) | ForEach-Object { $_.Name }) -join ', ')) }
                     else { '(no entry)' }
                '{0} | {1} | {2}' -f $c.Id, $k, $v
            }
        }
        # Every winning entry as the script keys it: shows the key format of each class on a real server.
        foreach ($k in @($d.Map.Keys | Sort-Object)) {
            $e = $d.Map[$k]; $v = "$(Fmt $e.Value)" -replace '\s+', ' '
            if ($v.Length -gt 80) { $v = $v.Substring(0, 80) + '...' }
            'Entry | {0} = {1} | {2} | SOMID {3}' -f $k, $v, $e.Gpo, $e.SomId
        }
        try {
            Get-CimInstance -Namespace 'root\rsop\computer' -ClassName RSOP_ExtensionStatus -ErrorAction Stop |
                ForEach-Object { 'Extension | {0} | {1} | logging status {2} | error {3}' -f $_.displayName, $_.extensionGuid, $_.loggingStatus, $_.error }
        } catch { 'Extension status not readable: ' + $_.Exception.Message }
    }

    $keys = $TsPolicy, $TsUserPolicy, $SysPolicy, $LsaKey, $NtlmKey, $NetFxKey, "$NetFxKey.30319", $LanmanKey, $SaverKey,
        'HKLM:\SOFTWARE\Policies\Microsoft\Edge', 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate',
        'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\Explorer',
        'HKLM:\SOFTWARE\Policies\Microsoft\Cryptography\Configuration\SSL\00010002',
        'HKLM:\SYSTEM\CurrentControlSet\Services\W32Time\Parameters'
    $keys += foreach ($n in 'Application', 'Security', 'System') { "$EvLogKey\$n"; "$EvPolKey\$n" }
    foreach ($k in $keys) { Add-Diag "Registry $k" { if (Test-Path -LiteralPath $k) { Get-ItemProperty -LiteralPath $k -ErrorAction Stop | Format-List * } else { '(key not present)' } } }
    Add-Diag 'Registry SCHANNEL protocols' {
        Get-ChildItem -LiteralPath $SchKey -Recurse -ErrorAction Stop | ForEach-Object {
            $key = $_
            foreach ($n in $key.GetValueNames()) { '{0} | {1}={2}' -f $key.Name, $n, $key.GetValue($n) }
        }
    }

    $paths = @('HKLM:\SYSTEM\CurrentControlSet\Control\SecurePipeServers\winreg', 'HKLM:\SOFTWARE', 'HKLM:\SYSTEM',
        $CfgDir, (Join-Path $CfgDir 'RegBack'), (Join-Path $env:windir 'Temp'))
    if ($PvwaDir) { $paths += 'CredFiles', 'VaultInfo' | ForEach-Object { [IO.Path]::Combine($PvwaDir, $_) } }
    if ($Cpm) { $paths += (Split-Path -Parent $CpmDir), $CpmDir; $paths += 'Logs', 'bin', 'Scanner', 'Vault' | ForEach-Object { Join-Path $CpmDir $_ } }
    foreach ($p in $paths) { Add-Diag "ACL $p" { Format-Sd $p } }

    if ($PvwaApp) {
        foreach ($s in 'system.webServer/directoryBrowse', 'system.web/machineKey', 'system.webServer/security/access') {
            Add-Diag "appcmd $s (explicit values)" { Invoke-Native $AppCmd @('list', 'config', $PvwaPath, "-section:$s") }
            Add-Diag "appcmd $s /config:*" { Invoke-Native $AppCmd @('list', 'config', $PvwaPath, "-section:$s", '/config:*') }
        }
        Add-Diag 'appcmd system.web/machineKey /config:* /clr:4' { Invoke-Native $AppCmd @('list', 'config', $PvwaPath, '-section:system.web/machineKey', '/config:*', '/clr:4') }
        Add-Diag 'MIME types outside the documented list' { 'Server level: ' + (@(Get-MimeExtra '') -join ' '); 'Application: ' + (@(Get-MimeExtra $PvwaPath) -join ' ') }
    }
    if ($CcpApp) {
        foreach ($s in 'system.webServer/security/access', 'system.webServer/security/authentication/anonymousAuthentication',
            'system.webServer/security/authentication/windowsAuthentication', 'system.webServer/security/authentication/iisClientCertificateMappingAuthentication') {
            Add-Diag "appcmd $s for $CcpPath (explicit values)" { Invoke-Native $AppCmd @('list', 'config', $CcpPath, "-section:$s") }
        }
        if ($CcpCtx) {
            foreach ($s in 'system.webServer/directoryBrowse', 'system.web/machineKey') {
                Add-Diag "appcmd $s for $CcpPath /config:*" { Invoke-Native $AppCmd @('list', 'config', $CcpPath, "-section:$s", '/config:*') }
            }
            Add-Diag 'MIME types outside the documented list' { 'Server level: ' + (@(Get-MimeExtra '') -join ' '); 'AIMWebService: ' + (@(Get-MimeExtra $CcpPath) -join ' ') }
        }
    }
    if ($PvwaApp -or $CcpApp) {
        Add-Diag 'appcmd pools, sites, applications' { foreach ($o in 'apppool', 'site', 'app') { Invoke-Native $AppCmd @('list', $o) } }
        Add-Diag 'http.sys certificate bindings (netsh http show sslcert)' { Invoke-Native 'netsh.exe' @('http', 'show', 'sslcert') }
        Add-Diag 'Certificates in LocalMachine\My' {
            Get-ChildItem -LiteralPath 'Cert:\LocalMachine\My' | ForEach-Object { '{0} | {1} | expires {2:yyyy-MM-dd} | private key {3} | issuer {4}' -f $_.Subject, $_.Thumbprint, $_.NotAfter, $_.HasPrivateKey, $_.Issuer }
        }
    }

    Add-Diag 'Windows features (installed)' { (Get-WindowsFeature | Where-Object { $_.Installed } | ForEach-Object { $_.Name }) -join ', ' }
    Add-Diag 'Installed programs' { Get-InstalledApps | Sort-Object DisplayName | ForEach-Object { '{0} | {1} | {2}' -f $_.DisplayName, $_.DisplayVersion, $_.Publisher } }
    Add-Diag 'Services' {
        $names = @($NoServices.Keys) + $PsmNoServices + 'AppIDSvc', 'W32Time', 'wuauserv'
        Get-CimInstance -ClassName Win32_Service | Where-Object { $_.Name -in $names -or "$($_.PathName)" -match 'CyberArk|PrivateArk|Idira' } |
            ForEach-Object { '{0} | {1} | {2} | {3} | {4} | {5}' -f $_.Name, $_.DisplayName, $_.StartMode, $_.State, $_.StartName, $_.PathName }
    }
    Add-Diag 'Network adapter bindings' { Get-NetAdapterBinding | ForEach-Object { '{0} | {1} | {2} | enabled={3}' -f $_.Name, $_.ComponentID, $_.DisplayName, $_.Enabled } }
    Add-Diag 'Local users' { Get-LocalUser | ForEach-Object { '{0} | enabled={1} | {2} | expires={3} | last set={4}' -f $_.Name, $_.Enabled, $_.SID, $_.PasswordExpires, $_.PasswordLastSet } }
    Add-Diag 'Local groups' { foreach ($sid in 'S-1-5-32-544', 'S-1-5-32-555') { "$sid | " + ((Get-LocalGroupMember -SID $sid | ForEach-Object { $_.Name }) -join ', ') } }
    Add-Diag 'AppLocker' { (Get-AppLockerState).Text }
    Add-Diag 'Cipher suites' { (Get-TlsCipherSuite | ForEach-Object { $_.Name }) -join ', ' }
    # Shows how the hardening wrote its policies: through the local Group Policy files or straight to the registry.
    Add-Diag 'Local Group Policy files (Registry.pol entries)' {
        $gp = Join-Path $env:windir 'System32\GroupPolicy'
        $pol = @((Join-Path $gp 'Machine\Registry.pol'), (Join-Path $gp 'User\Registry.pol')) +
            @(Get-ChildItem -LiteralPath (Join-Path $env:windir 'System32\GroupPolicyUsers') -Filter 'Registry.pol' -File -Recurse -ErrorAction SilentlyContinue | ForEach-Object { $_.FullName })
        foreach ($f in $pol) {
            if (-not (Test-Path -LiteralPath $f)) { "--- $f : not found"; continue }
            "--- $f"
            Read-RegistryPol $f | ForEach-Object { '{0} | {1} | type {2} | {3}' -f $_.Key, $_.Name, $_.Type, $_.Data }
        }
    }
    Add-Diag 'Firewall profiles' { Get-NetFirewallProfile -PolicyStore ActiveStore | ForEach-Object { '{0} | enabled={1} | in={2} | out={3}' -f $_.Name, $_.Enabled, $_.DefaultInboundAction, $_.DefaultOutboundAction } }
    Add-Diag 'Network profiles' { Get-NetConnectionProfile | ForEach-Object { '{0} | {1} | interface index {2}' -f $_.InterfaceAlias, $_.NetworkCategory, $_.InterfaceIndex } }
    if ($Vault) {
        Add-Diag 'Windows Time (w32tm /query /status and /peers)' { foreach ($q in '/status', '/peers') { Invoke-Native 'w32tm.exe' @('/query', $q) } }
        # What the Vault did with the firewall entries of DBParm.ini at its last starts.
        Add-Diag 'Vault log: firewall lines in the newest 20000 lines of ITALog.log (last 40)' {
            $f = [IO.Path]::Combine($Vault.Dir, 'Logs', 'ITALog.log')
            if (-not (Test-Path -LiteralPath $f)) { return "Not found: $f" }
            Get-Content -LiteralPath $f -Tail 20000 | Where-Object { $_ -match 'firewall|ITAFW|NonStandard' } | Select-Object -Last 40
        }
    }
    Add-Diag 'Windows updates (newest five)' { Get-HotFix | Sort-Object InstalledOn -Descending | Select-Object -First 5 | ForEach-Object { '{0} | {1}' -f $_.HotFixID, $_.InstalledOn } }
    Add-Diag 'Microsoft Defender' { Get-MpComputerStatus | Format-List AMServiceEnabled, AntivirusEnabled, RealTimeProtectionEnabled, AntivirusSignatureLastUpdated }
    if ($Psm) {
        Add-Diag 'PSM users' {
            foreach ($u in @(Get-PsmLocalUsers)) {
                $s = Get-TsUserSettings $u.Name
                '{0} | {1} | expires={2} | {3}' -f $u.Name, $u.SID, $u.PasswordExpires, ((@($s.Keys) | Sort-Object | ForEach-Object { '{0}={1}' -f $_, $s[$_] }) -join ', ')
            }
        }
    }

    # Why CyberArk services are not running: Service Control Manager events and the newest log files of each service.
    Add-Diag 'Service Control Manager events for CyberArk services (newest 30)' {
        $ids = 7000, 7001, 7009, 7011, 7022, 7023, 7024, 7031, 7034
        $ev = @(Get-WinEvent -FilterHashtable @{ LogName = 'System'; ProviderName = 'Service Control Manager'; Id = $ids } -MaxEvents 300 -ErrorAction SilentlyContinue |
            Where-Object { "$($_.Message)" -match 'CyberArk|Cyber-Ark|PrivateArk|Idira' } | Select-Object -First 30)
        if (-not $ev.Count) { '(none)' }
        foreach ($e in $ev) { '{0:yyyy-MM-dd HH:mm:ss} | {1} | {2}' -f $e.TimeCreated, $e.Id, ("$($e.Message)" -replace '\s+', ' ') }
    }
    Add-Diag 'CyberArk services set to Automatic but not running: newest log files' {
        $down = @(Get-CimInstance -ClassName Win32_Service | Where-Object { "$($_.PathName)" -match 'CyberArk|PrivateArk|Idira' -and $_.StartMode -eq 'Auto' -and $_.State -ne 'Running' })
        if (-not $down.Count) { '(none)' }
        foreach ($s in $down) {
            "--- Service $($s.Name): $($s.State)"
            $dir  = Split-Path -Parent (Get-ExePath $s.PathName)
            $logs = @(foreach ($d in (Join-Path $dir 'Logs'), (Join-Path (Split-Path -Parent $dir) 'Logs')) {
                if (Test-Path -LiteralPath $d) { Get-ChildItem -LiteralPath $d -Filter '*.log' -File -ErrorAction SilentlyContinue }
            }) | Sort-Object FullName -Unique | Sort-Object LastWriteTime -Descending | Select-Object -First 2
            foreach ($l in $logs) { "--- $($l.FullName), changed $($l.LastWriteTime)"; Get-Content -LiteralPath $l.FullName -Tail 60 }
        }
    }

    # CyberArk hardening configuration and log files anywhere on the fixed disks (outside the Windows folders):
    # shows which hardening steps were enabled and where a step failed. Logs: last 200 lines; other files: first 400.
    # Vault safe files (Safes folder, names with #<number>#) are encrypted copies of stored files: skipped.
    Add-Diag 'Hardening configuration and log files (*Harden*)' {
        $skip  = '^(Windows|\$Recycle\.Bin|System Volume Information|Recovery|PerfLogs)$'
        $roots = @(Get-CimInstance -ClassName Win32_LogicalDisk -Filter 'DriveType=3' | ForEach-Object { '{0}\' -f $_.DeviceID })
        $found = @(foreach ($r in $roots) {
            foreach ($top in @(Get-ChildItem -LiteralPath $r -Directory -ErrorAction SilentlyContinue | Where-Object { $_.Name -notmatch $skip })) {
                Get-ChildItem -LiteralPath $top.FullName -Filter '*Harden*' -File -Recurse -Depth 8 -ErrorAction SilentlyContinue
            }
        }) | Where-Object { $_.Extension -in '.log', '.txt', '.xml', '.ini', '.config' -and $_.Name -notmatch '#\d+#' -and $_.FullName -notmatch '\\Safes\\' } |
            Sort-Object LastWriteTime -Descending | Select-Object -First 15
        if (-not $found.Count) { '(none found)' }
        foreach ($f in $found) {
            "--- $($f.FullName), $($f.Length) bytes, changed $($f.LastWriteTime)"
            $lines = if ($f.Extension -in '.log', '.txt') { Get-Content -LiteralPath $f.FullName -Tail 200 } else { Get-Content -LiteralPath $f.FullName -TotalCount 400 }
            $lines -replace '^(\s*[^=]*(pincode|password|secret)[^=]*=).*$', '$1***'
        }
    }

    # Component parameter files; values of PIN, password and secret parameters are masked.
    $files = @()
    if ($Vault) { $files += $VaultDBPath; if ($Vault.PadrDir) { $files += [IO.Path]::Combine($Vault.PadrDir, 'Conf', 'PADR.ini') } }
    if ($PvwaDir) { $files += [IO.Path]::Combine($PvwaDir, 'VaultInfo', 'Vault.ini') }
    if ($Cpm) { $files += [IO.Path]::Combine($CpmDir, 'Vault', 'Vault.ini') }
    if ($OnServer.CCP -and $OnServer.CCP.Dir) { $files += [IO.Path]::Combine($OnServer.CCP.Dir, 'Vault', 'Vault.ini') }
    foreach ($f in $files) {
        Add-Diag "File $f" {
            if (-not (Test-Path -LiteralPath $f)) { return '(file not present)' }
            (Get-Content -LiteralPath $f -ErrorAction Stop) -replace '^(\s*[^=]*(pincode|password|secret)[^=]*=).*$', '$1***'
        }
    }

    # Credential files of the components: parameter names only, every value is hidden. Shows which CreateCredFile
    # restrictions (application, executable path, host name and so on) the files were created with.
    $cred = @()
    if ($PvwaDir) { $cred += [IO.Path]::Combine($PvwaDir, 'CredFiles', '*.ini') }
    if ($Cpm) { $cred += [IO.Path]::Combine($CpmDir, 'Vault', 'user.ini') }
    if ($Psm) { $cred += [IO.Path]::Combine($PsmDir, 'Vault', '*.cred') }
    if ($OnServer.CCP -and $OnServer.CCP.Dir) { $cred += [IO.Path]::Combine($OnServer.CCP.Dir, 'Vault', '*.cred') }
    if ($cred.Count) {
        Add-Diag 'Credential files (parameter names only, values hidden)' {
            foreach ($f in @(Get-ChildItem -Path $cred -File -ErrorAction SilentlyContinue)) {
                "--- $($f.FullName), $($f.Length) bytes, changed $($f.LastWriteTime)"
                Get-Content -LiteralPath $f.FullName | Where-Object { $_ -match '^\s*([^=#;\[]+?)\s*=(.*)$' } |
                    ForEach-Object { '{0} = {1}' -f $Matches[1], $(if ("$($Matches[2])".Trim()) { '(set)' } else { '(empty)' }) }
            }
        }
    }

    try {
        Compress-Archive -LiteralPath @($ReportFile, $LogFile, $DiagFile, $GpoFile | Where-Object { Test-Path -LiteralPath $_ }) -DestinationPath $ZipFile -Force
        Write-Host "Diag  : $ZipFile (report, log and raw data in one file)"
    } catch {
        Write-Host "Diag  : $DiagFile (no zip: $($_.Exception.Message))" -ForegroundColor Yellow
    }
}

#endregion

#region ---------- Main: summary, report, fixes ----------

# Components found without a section in this version: listed on the server card.
foreach ($o in $OnServer.Values) { if (-not @($Components | Where-Object { $_.Name -eq $o.Name }).Count) { $Components.Add($o) } }
if ($Checks.Count) {
    Write-Summary
} elseif ($Components.Count) {
    Write-Host ''
    Write-Host ('Found {0}: no checks apply in this version.' -f (($Components | ForEach-Object { '{0} ({1})' -f $_.Name, $_.Role }) -join ', ')) -ForegroundColor Yellow
    Write-RunLog 'Components found, no checks for them in this version.'
} else {
    Write-Host ''
    Write-Host 'No CyberArk components found on this server. The report shows the server card only.' -ForegroundColor Yellow
    Write-RunLog 'No CyberArk components found.'
}
Write-Report
Write-Host ''
Write-Host "Report: $ReportFile"
if ($AuditOnly) {
    Write-RunLog 'Audit only: no fixes offered.'
} else {
    Invoke-Fixes
    if ($FixOffered) {
        Write-Summary
        Write-Report
        Write-Host ''
        Write-Host "Report updated: $ReportFile"
    }
}
Write-GpoFile
Write-Host "Log   : $LogFile"
Write-RunLog 'Finished.'
if ($Diag) {
    Write-Host 'Collecting diagnostics (read-only, up to a few minutes)...'
    Write-Diag
} elseif ($FixOffered) {
    # After a fix run: report, log and undo file in one file to hand over.
    try {
        Compress-Archive -LiteralPath @($ReportFile, $LogFile, $UndoFile, $GpoFile | Where-Object { Test-Path -LiteralPath $_ }) -DestinationPath $ZipFile -Force
        Write-Host "Zip   : $ZipFile (report, log, undo and GPO files)"
    } catch {
        Write-Host "Zip   : not created ($($_.Exception.Message))" -ForegroundColor Yellow
    }
}

#endregion
