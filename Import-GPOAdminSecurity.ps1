<#
.SYNOPSIS
    Re-applies container security (role assignments), Block inheritance and approval workflows
    captured by Export-GPOAdminSecurity.ps1 on the old server, onto this GPOADmin server.

    ES-AR: Vuelve a aplicar la seguridad de los contenedores (asignaciones de roles), el bloqueo
    de herencia y los flujos de aprobación capturados con Export-GPOAdminSecurity.ps1 en el
    servidor viejo, sobre este servidor de GPOADmin.

.DESCRIPTION
    Security    Only explicit entries (IsInherited = False) are applied. Each is rebuilt with
                New-VCAce <account> <role> and written with Set-Security. Set-Security OVERWRITES a
                container's explicit security, so by default the container's current explicit
                entries are kept and the exported ones added (merge). -Replace writes only the export.
    Block inh.  Set with Set-Security -BlockInheritance where the export says True.
    Approvals   Set-ApprovalWorkflow -Path -Action -ApprovalWorkflow "acct,n|acct,n", stages in the
                exported order. A 5.13 action this server doesn't accept ("Modify") is mapped to Edit.
                "Process approvals in order" isn't exposed by the cmdlet: check it in the console.

    ES: Seguridad: solo se aplican las entradas explícitas (IsInherited = False), con New-VCAce y
    Set-Security. Set-Security REEMPLAZA la seguridad explícita del contenedor, así que por defecto se
    conservan las entradas actuales y se agregan las exportadas; -Replace escribe solo lo exportado.
    Bloqueo de herencia: Set-Security -BlockInheritance donde el export dice True.
    Aprobaciones: Set-ApprovalWorkflow en el orden exportado; "Modify" de 5.13 se mapea a Edit.
    "Process approvals in order" no lo expone el cmdlet: revisalo en la consola.

    Run with -WhatIf first. Containers that don't exist on this server are skipped (run the rebuild first).
    ES: ejecutalo primero con -WhatIf. Los contenedores que no existen se omiten (primero corré la reconstrucción).

.EXAMPLE
    .\Import-GPOAdminSecurity.ps1 -ExportFolder 'D:\Temp\GPOAdminSecurity' -WhatIf
#>
[CmdletBinding(SupportsShouldProcess = $true)]
param(
    [Parameter(Mandatory)] [string] $ExportFolder,
    [string]   $ModulePath = 'D:\Program Files\Quest\GPOADmin\GPOADmin.psd1',
    # Domain added to accounts exported without one / ES: dominio que se agrega a cuentas exportadas sin dominio
    [string]   $DefaultDomain = 'ARDP',
    [switch]   $Replace,
    [switch]   $SkipSecurity,
    [switch]   $SkipApprovals,
    [string[]] $ExcludeContainer = @()
)

Set-StrictMode -Version 2
$ErrorActionPreference = 'Stop'
trap {
    Write-Host "Unhandled error / Error no controlado: $($_.Exception.GetType().FullName): $($_.Exception.Message)" -ForegroundColor Red
    Write-Host $_.ScriptStackTrace -ForegroundColor Red
    break
}

if (-not (Get-Command Set-Security -ErrorAction SilentlyContinue)) { Import-Module -Name $ModulePath }

$log = New-Object System.Collections.Generic.List[object]
function Write-Result {
    param($Phase, $Target, $Result, $Detail)
    $log.Add([pscustomobject]@{ Phase = $Phase; Target = $Target; Result = $Result; Detail = $Detail })
    if ($Result -in 'Skipped', 'Error') { Write-Warning "[$Phase] $Target - $Result - $Detail" }
}
function Get-Col {
    param($Row, [string[]] $Names)
    foreach ($n in $Names) { if ($Row.PSObject.Properties[$n] -and "$($Row.$n)".Trim()) { return "$($Row.$n)".Trim() } }
    return $null
}
function Get-RoleName {
    param($Role)
    foreach ($p in 'Name', 'DisplayName', 'Display Name') {
        if ($Role.PSObject.Properties[$p] -and "$($Role.$p)") { return "$($Role.$p)" }
    }
    return "$Role"
}
# Same readable form the export uses, so current and exported entries compare equal
# ES: la misma forma legible que usa el export, para comparar entradas actuales con las exportadas
function Get-Readable {
    param($Value)
    if ($null -eq $Value) { return '' }
    if ($Value -is [string] -or $Value -is [ValueType]) { return "$Value" }
    $first = $null
    foreach ($n in 'DisplayName', 'Name', 'AccountName', 'Account', 'SamAccountName', 'NTAccount') {
        try {
            if ($Value.PSObject.Properties[$n] -and "$($Value.$n)") {
                $v = "$($Value.$n)"
                if ($v -like '*\*') { return $v }
                if (-not $first) { $first = $v }
            }
        } catch { }
    }
    if ($first) { return $first }
    return "$Value"
}
function ConvertTo-Account { param([string] $A) $A = $A.Trim(); if ($A -notlike '*\*') { "$DefaultDomain\$A" } else { $A } }
function Test-VCItem { param([string] $Path) try { [bool](Get-Item -Path $Path -ErrorAction Stop) } catch { $false } }
function Test-Excluded { param([string] $C) foreach ($x in $ExcludeContainer) { if ($C -like $x) { return $true } } $false }

$secFile = Join-Path $ExportFolder 'security.csv'
$conFile = Join-Path $ExportFolder 'containers.csv'
$apFile  = Join-Path $ExportFolder 'approvals.csv'
$sec  = if (Test-Path $secFile) { @(Import-Csv $secFile) } else { @() }
$cons = if (Test-Path $conFile) { @(Import-Csv $conFile) } else { @() }
$aps  = if (Test-Path $apFile)  { @(Import-Csv $apFile) }  else { @() }
Write-Host "Export: $($sec.Count) security rows, $($cons.Count) containers, $($aps.Count) approval stages."

$roles = @{}; foreach ($r in @(Get-Roles)) { $roles[(Get-RoleName $r)] = $r }

#region ---------------------------------- Security / Seguridad ---------------------------------

if (-not $SkipSecurity) {
    $hasInheritedCol = ($sec.Count -gt 0) -and [bool]$sec[0].PSObject.Properties['IsInherited']
    if ($sec.Count -and -not $hasInheritedCol) {
        Write-Warning "security.csv has no IsInherited column - every row is treated as explicit (inherited entries would be copied onto child containers)."
    }

    $containerList = New-Object System.Collections.Generic.List[string]
    foreach ($c in @($cons | ForEach-Object { $_.Container }) + @($sec | ForEach-Object { $_.Container })) {
        if ($c -and -not $containerList.Contains($c)) { $containerList.Add($c) }
    }

    foreach ($c in $containerList) {
        if (Test-Excluded $c) { Write-Result 'Security' $c 'Skipped' 'excluded'; continue }
        if (-not (Test-VCItem $c)) { Write-Result 'Security' $c 'Skipped' 'container does not exist on this server'; continue }

        $rows = @($sec | Where-Object { $_.Container -eq $c -and (-not $hasInheritedCol -or "$($_.IsInherited)" -ne 'True') })
        $conRow = @($cons | Where-Object { $_.Container -eq $c }) | Select-Object -First 1
        $block = ($c -ne 'VCRoot:\') -and $conRow -and ("$($conRow.BlockInheritance)" -eq 'True')
        if (-not $rows.Count -and -not $block) { continue }

        $newAces = New-Object System.Collections.Generic.List[object]
        $wanted  = New-Object System.Collections.Generic.List[string]
        foreach ($r in $rows) {
            $acctRaw  = Get-Col $r @('Trustee', 'Account', 'TrusteeData', 'Name')
            $roleName = Get-Col $r @('Role', 'RoleName', 'RoleData')
            if (-not $acctRaw -or -not $roleName) { Write-Result 'Security' $c 'Skipped' "row without trustee or role: $($r | ConvertTo-Json -Compress)"; continue }
            $acct = ConvertTo-Account $acctRaw
            if (-not $roles.ContainsKey($roleName)) { Write-Result 'Security' "$c | $acct" 'Skipped' "role '$roleName' does not exist on this server"; continue }
            $key = "$acct=$roleName".ToLower()
            if ($wanted.Contains($key)) { continue }
            try   { $newAces.Add((New-VCAce $acct $roles[$roleName])); $wanted.Add($key) }
            catch { Write-Result 'Security' "$c | $acct" 'Error' "New-VCAce: $($_.Exception.Message)" }
        }

        # Merge: keep the container's current explicit entries that the export doesn't already cover
        # ES: combinación: se conservan las entradas explícitas actuales que el export no repite
        $keep = New-Object System.Collections.Generic.List[object]
        if (-not $Replace) {
            try {
                foreach ($e in @(Get-Security -Path $c)) {
                    $inh = $false; try { $inh = [bool]$e.IsInherited } catch { }
                    if ($inh) { continue }
                    $k = ("{0}={1}" -f (ConvertTo-Account (Get-Readable $e.Trustee)), (Get-Readable $e.Role)).ToLower()
                    if (-not $wanted.Contains($k)) { $keep.Add($e) }
                }
            } catch { Write-Result 'Security' $c 'Error' "Get-Security: $($_.Exception.Message) - not applied, to avoid overwriting unknown entries"; continue }
        }

        $acl = @($keep) + @($newAces)
        if (-not $acl.Count -and -not $block) { continue }
        $what = "Set-Security: keep $($keep.Count), add $($newAces.Count) [" + ($wanted -join ', ') + "]" + $(if ($block) { ' + BlockInheritance' } else { '' })
        try {
            if ($PSCmdlet.ShouldProcess($c, $what)) {
                $p = @{ Path = $c }
                if ($acl.Count) { $p['Acl'] = $acl }
                if ($block)     { $p['BlockInheritance'] = $true }
                Set-Security @p | Out-Null
                Write-Result 'Security' $c 'Applied' $what
            }
        } catch { Write-Result 'Security' $c 'Error' $_.Exception.Message }
    }
}
#endregion

#region ---------------------------------- Approvals / Aprobaciones -----------------------------

if (-not $SkipApprovals -and $aps.Count) {
    $valid = @()
    $t = (Get-Command Set-ApprovalWorkflow).Parameters['Action'].ParameterType
    if ($t.IsArray) { $t = $t.GetElementType() }
    if ($t.IsEnum) { $valid = [enum]::GetNames($t) }

    foreach ($grp in ($aps | Group-Object Container, Action)) {
        $first  = $grp.Group[0]
        $c      = $first.Container
        $action = $first.Action
        if (Test-Excluded $c) { continue }
        if (-not (Test-VCItem $c)) { Write-Result 'Approval' "$c | $action" 'Skipped' 'container does not exist on this server'; continue }
        if ($valid.Count -and $valid -notcontains $action) {
            if ($action -eq 'Modify' -and $valid -contains 'Edit') { $action = 'Edit' }
            else { Write-Result 'Approval' "$c | $action" 'Skipped' ("action not valid here (valid: " + ($valid -join ', ') + ")"); continue }
        }
        $stages = @($grp.Group | Sort-Object { [int]$_.Order } | ForEach-Object {
            $n = if ("$($_.RequiredApprovals)".Trim()) { "$($_.RequiredApprovals)".Trim() } else { '1' }
            "{0},{1}" -f (ConvertTo-Account $_.Account), $n
        })
        $wf = $stages -join '|'
        try {
            if ($PSCmdlet.ShouldProcess("$c | $action", "Set-ApprovalWorkflow `"$wf`"")) {
                Set-ApprovalWorkflow -Path $c -Action $action -ApprovalWorkflow $wf | Out-Null
                Write-Result 'Approval' "$c | $action" 'Applied' $wf
            }
        } catch { Write-Result 'Approval' "$c | $action" 'Error' $_.Exception.Message }
    }
    Write-Host 'Reminder: "Process approvals in order" is not set by the cmdlet - check it in the console.'
}
#endregion

$report = Join-Path $ExportFolder ('import-log-{0:yyyyMMdd-HHmmss}.csv' -f (Get-Date))
$log | Export-Csv $report -NoTypeInformation -Encoding UTF8 -WhatIf:$false
$log | Group-Object Phase, Result | Sort-Object Name | Format-Table Count, Name -AutoSize
Write-Host "Detailed log: $report"
