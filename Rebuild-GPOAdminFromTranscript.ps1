<#
.SYNOPSIS
    Rebuilds the GPOADmin Version Control Root container tree and custom roles from a
    Start-Transcript of Get-Diagnostics, registers every GPO into its original container
    (matched by GUID), and restores each GPO's Workflow Enabled state.

.DESCRIPTION
    Written against the 5.22 Get-Diagnostics transcript format (tab-indented sections, each
    header followed by a row of dashes, "Key : Value" properties one tab deeper than the header).

    Phase 0  Parse       GPO blocks under "Group Policy Object Info" and roles under "Roles".
    Phase 1  Roles       Creates the custom roles (built-ins with "Modifications Allowed : False" are skipped).
    Phase 1b Users       Adds every account in the "Users" section to the User role at VCRoot:\ (merged
                         with the root's existing ACL, since Set-Security replaces it). -SkipUsers to skip.
    Phase 2  Containers  Creates every container in the tree, parents first; existing ones are left alone.
    Phase 3  Register    Finds each GPO in Get-Unregistered by GUID and runs Select-Register -Container.
    Phase 4  Workflow    Sets Workflow Enabled to the source value (see -Discover; method is detected at runtime).

    NOT recoverable from this transcript: container security (role assignments). It isn't printed by
    Get-Diagnostics; it lives in the -ConfigurationExport .ldf, which failed in this capture.

    Run order:  -ParseOnly   ->   -Discover   ->   -WhatIf   ->   real run.

.EXAMPLE
    .\Rebuild-GPOAdminFromTranscript.ps1 -TranscriptPath .\PowerShell_transcript.txt -ParseOnly
.EXAMPLE
    .\Rebuild-GPOAdminFromTranscript.ps1 -TranscriptPath .\PowerShell_transcript.txt -Discover
.EXAMPLE
    .\Rebuild-GPOAdminFromTranscript.ps1 -TranscriptPath .\PowerShell_transcript.txt -WhatIf
#>
[CmdletBinding(SupportsShouldProcess = $true)]
param(
    [Parameter(Mandatory)] [string] $TranscriptPath,
    [string]   $ModulePath = 'D:\Program Files\Quest\GPOADmin\GPOADmin.psd1',
    [string]   $Server,
    [int]      $Port,
    [pscredential] $Credential,
    [string]   $TargetContainer = '',      # e.g. 'Restored' to build everything under VCRoot:\Restored
    [string[]] $ExcludeContainer = @(),    # wildcards on the relative path, e.g. 'TEMP-Unreg*'
    [switch]   $ParseOnly,
    [switch]   $Discover,
    [switch]   $SkipRoles,
    [switch]   $SkipWorkflow,
    [switch]   $SkipUsers,
    [string]   $UsersRole = 'User',            # role the "Users" section is assigned at VCRoot:\
    [string]   $OutputFolder
)

Set-StrictMode -Version 2
$ErrorActionPreference = 'Stop'
$RootName = 'Version Control Root'
$GuidRx   = '[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}'
if (-not $OutputFolder) { $OutputFolder = Join-Path (Split-Path -Parent (Resolve-Path -LiteralPath $TranscriptPath)) 'GPOAdminRebuild' }
New-Item -ItemType Directory -Path $OutputFolder -Force | Out-Null

#region ---------------------------------- Parsing ----------------------------------------------

function ConvertFrom-DiagnosticsTranscript {
    <#  Returns one object per section block:
          Header, Depth (leading tabs), Path (header chain), Line, Props (ordered key/value), Items (bare lines)
        Only lines that start with exactly Depth+1 tabs are read into a block, so error records,
        call stacks and "+ CategoryInfo" lines (which start at column 0 or with spaces) are ignored. #>
    param([Parameter(Mandatory)] [string] $Path)

    $lines  = [System.IO.File]::ReadAllLines((Resolve-Path -LiteralPath $Path).ProviderPath)
    $blocks = New-Object System.Collections.Generic.List[object]
    $stack  = @{}
    $cur    = $null
    $dashRx = '^\t*-{20,}\s*$'

    for ($i = 0; $i -lt $lines.Count; $i++) {
        $line = $lines[$i].TrimEnd()
        if (-not $line.Trim() -or $line -match $dashRx) { continue }
        $tabs = $line.Length - $line.TrimStart("`t").Length

        if (($i + 1) -lt $lines.Count -and $lines[$i + 1] -match $dashRx) {
            $stack[$tabs] = $line.Trim()
            foreach ($d in @($stack.Keys)) { if ($d -gt $tabs) { $stack.Remove($d) } }
            $chain = (0..$tabs | ForEach-Object { $stack[$_] } | Where-Object { $_ }) -join ' > '
            $cur = [pscustomobject]@{
                Header = $line.Trim(); Depth = $tabs; Path = $chain; Line = $i + 1
                Props  = [ordered]@{}; Items = New-Object System.Collections.Generic.List[string]
                Records = New-Object System.Collections.Generic.List[object]   # repeated entries (e.g. Users list)
            }
            $blocks.Add($cur)
            $i++
            continue
        }
        if (-not $cur -or $tabs -ne $cur.Depth + 1) { continue }

        $body = $line.Substring($tabs)
        $m = [regex]::Match($body, '^(?<k>[^:]+?)\s*:(?: (?<v>.*))?$')
        if ($m.Success -and $m.Groups['k'].Value -notmatch '^\S+\.\S+$') {
            $k = $m.Groups['k'].Value.Trim()
            $v = $m.Groups['v'].Value.TrimEnd()
            if (-not $cur.Props.Contains($k)) { $cur.Props[$k] = $v }
            # A key seen again in the same block starts the next entry of a list
            if ($cur.Records.Count -eq 0 -or $cur.Records[$cur.Records.Count - 1].Contains($k)) { $cur.Records.Add([ordered]@{}) }
            $cur.Records[$cur.Records.Count - 1][$k] = $v
        }
        else { $cur.Items.Add($body.Trim()) }
    }
    return $blocks
}

function Get-Prop { param($Block, [string] $Key) if ($Block.Props.Contains($Key)) { "$($Block.Props[$Key])" } else { $null } }

function ConvertTo-RelPath {
    param([string] $VcPath)
    $p = "$VcPath".Trim().Trim('\')
    if ($p -ieq $RootName) { return '' }
    if ($p.StartsWith("$RootName\", [StringComparison]::OrdinalIgnoreCase)) { return $p.Substring($RootName.Length + 1) }
    return $p
}

function Join-VCPath {
    param([string] $Rel)
    $parts = @($TargetContainer.Trim('\'), "$Rel".Trim('\')) | Where-Object { $_ }
    if (-not $parts) { return 'VCRoot:\' }
    'VCRoot:\' + ($parts -join '\')
}

function Test-Excluded { param([string] $Rel) foreach ($x in $ExcludeContainer) { if ($Rel -like $x) { return $true } } $false }
#endregion

#region ---------------------------------- Phase 0: parse ---------------------------------------

Write-Host "Parsing $TranscriptPath ..."
$blocks = ConvertFrom-DiagnosticsTranscript -Path $TranscriptPath

$gpos = foreach ($b in $blocks) {
    $type = Get-Prop $b 'Type'
    $id   = Get-Prop $b 'Id'
    if ("$type".Trim() -ne 'GPO' -or $id -notmatch "^$GuidRx$") { continue }
    $vcPath = Get-Prop $b 'Version Control Path'
    $rel    = if ($vcPath) { ConvertTo-RelPath $vcPath } else { $null }
    [pscustomobject]@{
        Line            = $b.Line
        Name            = Get-Prop $b 'Name'
        Id              = $id.ToLower()
        Registered      = (Get-Prop $b 'Registered') -eq 'True'
        VcPath          = $vcPath
        RelContainer    = $rel
        Target          = if ($null -ne $rel) { Join-VCPath $rel } else { $null }
        WorkflowEnabled = switch (Get-Prop $b 'Workflow Enabled') { 'True' { $true } 'False' { $false } default { $null } }
        Status          = Get-Prop $b 'Status'
        SubStatus       = Get-Prop $b 'Sub-Status'
        Locked          = Get-Prop $b 'Locked'
        Cloaked         = Get-Prop $b 'Cloaked'
        Domain          = Get-Prop $b 'Domain Name'
    }
}
$gpos = @($gpos)

$roles = for ($k = 0; $k -lt $blocks.Count; $k++) {
    $b = $blocks[$k]
    if ($b.Depth -ne 1 -or $b.Path -notlike 'Roles > *' -or -not $b.Props.Contains('Display Name')) { continue }
    $rights = @()
    if (($k + 1) -lt $blocks.Count -and $blocks[$k + 1].Header -eq 'Rights' -and $blocks[$k + 1].Depth -eq 2) { $rights = @($blocks[$k + 1].Items) }
    [pscustomobject]@{
        Name        = Get-Prop $b 'Display Name'
        Description = Get-Prop $b 'Description'
        Id          = Get-Prop $b 'Id'
        Modifiable  = (Get-Prop $b 'Modifications Allowed') -eq 'True'
        Rights      = $rights
    }
}
$roles = @($roles)

# "Users" section: accounts/groups assigned the User role in the source
$users = @(foreach ($b in $blocks) {
    if ($b.Depth -ne 0 -or $b.Header -ne 'Users') { continue }
    foreach ($r in $b.Records) {
        if ($r.Contains('Name') -and $r['Name']) {
            [pscustomobject]@{ Name = $r['Name']; Sid = $r['Sid']; Type = $r['Type'] }
        }
    }
})

# Container tree: every path a GPO lives in, plus all of its ancestors, parents first
$containerSet = @{}
foreach ($g in $gpos) {
    if (-not $g.RelContainer) { continue }
    $segs = $g.RelContainer -split '\\'
    for ($n = 1; $n -le $segs.Count; $n++) { $containerSet[($segs[0..($n - 1)] -join '\')] = $true }
}
$containers = @($containerSet.Keys | Where-Object { -not (Test-Excluded $_) } | Sort-Object { ($_ -split '\\').Count }, { $_ })

$gpos  | Export-Csv (Join-Path $OutputFolder 'parsed-gpos.csv')  -NoTypeInformation -Encoding UTF8
$roles | Select-Object Name, Description, Id, Modifiable, @{ n = 'Rights'; e = { $_.Rights -join '; ' } } |
         Export-Csv (Join-Path $OutputFolder 'parsed-roles.csv') -NoTypeInformation -Encoding UTF8
$containers | ForEach-Object { [pscustomobject]@{ Container = $_; Target = Join-VCPath $_
    GPOs = @($gpos | Where-Object RelContainer -eq $_).Count } } |
    Export-Csv (Join-Path $OutputFolder 'parsed-containers.csv') -NoTypeInformation -Encoding UTF8

$users | Export-Csv (Join-Path $OutputFolder 'parsed-users.csv') -NoTypeInformation -Encoding UTF8

$toRegister = @($gpos | Where-Object { $_.Registered -and $_.RelContainer -ne $null -and -not (Test-Excluded $_.RelContainer) })
Write-Host ("GPO blocks: {0}   registered in source: {1}   to register: {2}   containers: {3}   roles: {4} ({5} custom)" -f `
    $gpos.Count, @($gpos | Where-Object Registered).Count, $toRegister.Count, $containers.Count, $roles.Count, @($roles | Where-Object Modifiable).Count)
Write-Host ("Users to assign the '{0}' role at the root: {1}" -f $UsersRole, (($users | ForEach-Object Name) -join ', '))
Write-Host ("Workflow Enabled in source: True={0} False={1}" -f @($toRegister | Where-Object { $_.WorkflowEnabled -eq $true }).Count, @($toRegister | Where-Object { $_.WorkflowEnabled -eq $false }).Count)
$transient = @($toRegister | Where-Object { $_.Status -ne 'Available' -or $_.SubStatus -ne 'None' })
if ($transient) { Write-Warning "$($transient.Count) GPOs were mid-workflow in the source (PendingDeployment / CheckedOut / pending delete). They will register as Available; that state can't be restored. See parsed-gpos.csv." }
Write-Host "Parsed output: $OutputFolder"
if ($ParseOnly) { return }
#endregion

#region ---------------------------------- Connect ----------------------------------------------

if (-not (Get-Command Select-Register -ErrorAction SilentlyContinue)) { Import-Module -Name $ModulePath }
$gpoModule = (Get-Command Select-Register).Module
if (-not (Get-PSDrive -Name VCRoot -ErrorAction SilentlyContinue)) {
    $drive = @{ Name = 'VCRoot'; PSProvider = 'PSGPOADmin'; Root = $RootName }
    if ($Server)     { $drive.Server = $Server }
    if ($Port)       { $drive.Port = $Port }
    if ($Credential) { $drive.Credential = $Credential }
    New-PSDrive @drive | Out-Null
}

# Workflow method, detected rather than assumed:
#   A) Select-Register has a *Workflow* parameter -> set it at registration time
#   B) a Select-*Enable*Workflow / Select-*Disable*Workflow pair exists -> pipe the registered object to it
$regCmd       = Get-Command Select-Register
$wfRegParam   = @($regCmd.Parameters.Keys | Where-Object { $_ -like '*Workflow*' }) | Select-Object -First 1
$wfCommands   = @(Get-Command -Module $gpoModule.Name | Where-Object Name -like '*Workflow*')
$wfEnableCmd  = $wfCommands | Where-Object { $_.Name -like '*Enable*Workflow*' }  | Select-Object -First 1
$wfDisableCmd = $wfCommands | Where-Object { $_.Name -like '*Disable*Workflow*' } | Select-Object -First 1

if ($Discover) {
    $f = Join-Path $OutputFolder 'discover.txt'
    & {
        $ErrorActionPreference = 'Continue'
        "== Module: $($gpoModule.Name) $($gpoModule.Version)"
        "== Commands";               Get-Command -Module $gpoModule.Name | Sort-Object Name | ForEach-Object Name
        "== Select-Register syntax"; Get-Command Select-Register -Syntax
        "== Get-Unregistered syntax";Get-Command Get-Unregistered -Syntax
        "== Add-Role syntax";        Get-Command Add-Role -Syntax
        "== Workflow commands";      foreach ($c in $wfCommands) { Get-Command $c.Name -Syntax }
        "== Get-Rights";             Get-Rights | Format-List * | Out-String -Width 300
        "== Get-Roles (names)";      Get-Roles | ForEach-Object { $_.Name }
        "== New-VCAce / Set-Security syntax"; Get-Command New-VCAce -Syntax; Get-Command Set-Security -Syntax
        "== Root container security"; Get-Security -Path 'VCRoot:\' | Format-List * | Out-String -Width 300
        "== Root/user assignment commands"; Get-Command -Module $gpoModule.Name | Where-Object Name -match 'RootContainer|User|Admin' | ForEach-Object Name
        "== First unregistered GPO"; Get-Unregistered -GPO | Select-Object -First 1 | Format-List * | Out-String -Width 300
    } *>&1 | Out-File $f -Width 300 -Encoding UTF8
    Write-Host "Wrote $f - send it back if anything below says 'not found'."
    Write-Host ("Workflow via Select-Register parameter: {0}" -f $(if ($wfRegParam) { "-$wfRegParam" } else { 'not found' }))
    Write-Host ("Workflow enable/disable commands:       {0}" -f $(if ($wfEnableCmd -and $wfDisableCmd) { "$($wfEnableCmd.Name) / $($wfDisableCmd.Name)" } else { 'not found' }))
    return
}

$log = New-Object System.Collections.Generic.List[object]
function Write-Result { param($Phase, $Target, $Result, $Detail) $log.Add([pscustomobject]@{ Phase = $Phase; Target = $Target; Result = $Result; Detail = $Detail }) }
function Test-VCItem  { param([string] $Path) try { [bool](Get-Item -Path $Path -ErrorAction Stop) } catch { $false } }
function Get-Guids    { param($Obj) $s = New-Object System.Collections.Generic.HashSet[string]
    foreach ($p in $Obj.PSObject.Properties) { try { foreach ($m in [regex]::Matches("$($p.Value)", $GuidRx)) { [void]$s.Add($m.Value.ToLower()) } } catch {} }
    , $s }
#endregion

#region ---------------------------------- Phase 1: roles ---------------------------------------

if (-not $SkipRoles) {
    $live = @{}; foreach ($r in @(Get-Roles)) { $live["$($r.Name)"] = $r }

    # The transcript shows rights by display name ("Cloak / Uncloak"); Add-Role may want the
    # internal name. Build a lookup from every string on each Get-Rights item, normalised.
    $norm = { param($s) ("$s" -replace '[^A-Za-z0-9]', '').ToLower() }
    $rightMap = @{}
    foreach ($r in @(Get-Rights)) {
        $canonical = if ($r -is [string] -or $r -is [enum]) { "$r" } elseif ($r.PSObject.Properties['Name']) { "$($r.Name)" } else { "$r" }
        $rightMap[(& $norm $canonical)] = $canonical
        foreach ($p in $r.PSObject.Properties) { if ($p.Value -is [string] -and $p.Value) { $rightMap[(& $norm $p.Value)] = $canonical } }
    }

    foreach ($role in $roles) {
        if (-not $role.Modifiable) { Write-Result 'Role' $role.Name 'Skipped' 'built-in role'; continue }
        if ($live.ContainsKey($role.Name)) { Write-Result 'Role' $role.Name 'Exists' 'left unchanged'; continue }
        $mapped = @(); $missing = @()
        foreach ($rt in $role.Rights) {
            $key = & $norm $rt
            if ($rightMap.ContainsKey($key)) { $mapped += $rightMap[$key] } else { $missing += $rt }
        }
        if ($missing) { Write-Result 'Role' $role.Name 'Skipped' ("rights not recognised by Get-Rights: " + ($missing -join ', ')); continue }
        try {
            if ($PSCmdlet.ShouldProcess($role.Name, "Add-Role ($($mapped.Count) rights)")) {
                $desc = if ("$($role.Description)".Trim()) { $role.Description } else { $role.Name }
                Add-Role $role.Name $desc $mapped | Out-Null
                Write-Result 'Role' $role.Name 'Created' ($mapped -join ', ')
            }
        } catch { Write-Result 'Role' $role.Name 'Error' $_.Exception.Message }
    }
}
#endregion

#region ---------------------------------- Phase 1b: Users role at the root ---------------------

if (-not $SkipUsers -and $users.Count) {
    $rootPath = 'VCRoot:\'
    $role = @(Get-Roles) | Where-Object { "$($_.Name)" -eq $UsersRole } | Select-Object -First 1
    if (-not $role) { Write-Result 'Users' $rootPath 'Skipped' "role '$UsersRole' not found" }
    else {
        try {
            # Set-Security replaces the whole ACL, so start from what is already there
            $existing = @(Get-Security -Path $rootPath)
            $flat = @($existing | ForEach-Object { ($_.PSObject.Properties | ForEach-Object { "$($_.Value)" }) -join '|' })
            $roleRx = [regex]::Escape($UsersRole)
            $new = @()
            foreach ($u in $users) {
                $who = [regex]::Escape($u.Name); $sid = if ($u.Sid) { [regex]::Escape($u.Sid) } else { '^$' }
                $already = @($flat | Where-Object { ($_ -match $who -or $_ -match $sid) -and $_ -match "(^|\|)$roleRx(\||$)" })
                if ($already) { Write-Result 'Users' $u.Name 'Exists' "already has $UsersRole at root"; continue }
                try   { $new += New-VCAce $u.Name $role }
                catch { Write-Result 'Users' $u.Name 'Error' "New-VCAce: $($_.Exception.Message)" }
            }
            if ($new.Count -and $PSCmdlet.ShouldProcess($rootPath, "Set-Security: keep $($existing.Count) ACEs, add $($new.Count) $UsersRole ACEs")) {
                Set-Security -Path $rootPath -Acl ($existing + $new) | Out-Null
                foreach ($u in $users) { if (-not ($log | Where-Object { $_.Phase -eq 'Users' -and $_.Target -eq $u.Name })) { Write-Result 'Users' $u.Name 'Assigned' "$UsersRole at $rootPath" } }
            }
        } catch { Write-Result 'Users' $rootPath 'Error' $_.Exception.Message }
    }
}
#endregion

#region ---------------------------------- Phase 2: containers ----------------------------------

$targets = @()
if ($TargetContainer) {
    $segs = $TargetContainer.Trim('\') -split '\\'
    for ($n = 1; $n -le $segs.Count; $n++) { $targets += 'VCRoot:\' + ($segs[0..($n - 1)] -join '\') }
}
$targets += $containers | ForEach-Object { Join-VCPath $_ }

foreach ($t in $targets) {
    if (Test-VCItem $t) { Write-Result 'Container' $t 'Exists' ''; continue }
    $cut = $t.LastIndexOf('\'); $leaf = $t.Substring($cut + 1); $parent = $t.Substring(0, $cut)
    if ($parent -eq 'VCRoot:') { $parent = 'VCRoot:\' }
    try {
        if ($PSCmdlet.ShouldProcess($t, 'Create container')) {
            New-Item -Path $parent -Name $leaf -ItemType Container | Out-Null
            Write-Result 'Container' $t 'Created' ''
        }
    } catch { Write-Result 'Container' $t 'Error' $_.Exception.Message }
}
#endregion

#region ---------------------------------- Phase 3 + 4: register and set workflow ---------------

$unreg = @(Get-Unregistered -GPO)
$guidCount = @{}; $guidsOf = @{}
for ($n = 0; $n -lt $unreg.Count; $n++) {
    $set = Get-Guids $unreg[$n]; $guidsOf[$n] = $set
    foreach ($x in $set) { $guidCount[$x] = 1 + [int]$guidCount[$x] }
}
# Only index GUIDs unique to one object (drops shared ones like the all-zero WMI filter id)
$index = @{}
for ($n = 0; $n -lt $unreg.Count; $n++) { foreach ($x in $guidsOf[$n]) { if ($guidCount[$x] -eq 1) { $index[$x] = $n } } }
$done = @{}
Write-Host "$($unreg.Count) unregistered GPOs found in the domain."

$wfTodo = New-Object System.Collections.Generic.List[object]
foreach ($g in $toRegister) {
    $label = "$($g.Name) {$($g.Id)}"
    $vc = $null
    if ($index.ContainsKey($g.Id)) { $vc = $unreg[$index[$g.Id]] }
    if (-not $vc) {
        Write-Result 'Register' $label 'NotFound' 'not in Get-Unregistered (already registered, or GPO no longer exists in AD)'
        continue
    }
    $p = @{ Container = $g.Target }
    if ($wfRegParam -and -not $SkipWorkflow -and $null -ne $g.WorkflowEnabled) { $p[$wfRegParam] = $g.WorkflowEnabled }
    try {
        if (-not $PSCmdlet.ShouldProcess("$label -> $($g.Target)", 'Select-Register')) { continue }
        $reg = $vc | Select-Register @p
        $done[$index[$g.Id]] = $true
        Write-Result 'Register' $label 'Registered' $g.Target
    } catch { Write-Result 'Register' $label 'Error' $_.Exception.Message; continue }

    if ($SkipWorkflow -or $null -eq $g.WorkflowEnabled -or $wfRegParam) { continue }
    $current = $null
    if ($reg -and $reg.PSObject.Properties['WorkflowEnabled']) { $current = [bool]$reg.WorkflowEnabled }
    if ($null -ne $current -and $current -eq $g.WorkflowEnabled) { continue }

    $cmd = if ($g.WorkflowEnabled) { $wfEnableCmd } else { $wfDisableCmd }
    if (-not $cmd -or -not $reg) { $wfTodo.Add($g); continue }
    try {
        $reg | & $cmd.Name | Out-Null
        Write-Result 'Workflow' $label 'Set' "WorkflowEnabled=$($g.WorkflowEnabled) via $($cmd.Name)"
    } catch { Write-Result 'Workflow' $label 'Error' $_.Exception.Message; $wfTodo.Add($g) }
}

if ($wfTodo.Count) {
    $todo = Join-Path $OutputFolder 'workflow-todo.csv'
    $wfTodo | Select-Object Name, Id, Target, WorkflowEnabled | Export-Csv $todo -NoTypeInformation -Encoding UTF8
    Write-Warning "$($wfTodo.Count) GPOs still need Workflow Enabled set - no workflow cmdlet was found. List: $todo (run -Discover and send discover.txt)."
}

# Anything still unregistered: includes GPOs that were unregistered in the source, excluded containers,
# and the GPOs Get-Diagnostics failed to enumerate ("Guid should contain 32 digits..." errors).
$left = @(for ($n = 0; $n -lt $unreg.Count; $n++) { if (-not $done.ContainsKey($n)) { $unreg[$n] } })
if ($left) {
    $left | Select-Object * | Export-Csv (Join-Path $OutputFolder 'still-unregistered.csv') -NoTypeInformation -Encoding UTF8
    Write-Host "$($left.Count) GPOs remain unregistered - see still-unregistered.csv"
}
#endregion

$report = Join-Path $OutputFolder ('rebuild-log-{0:yyyyMMdd-HHmmss}.csv' -f (Get-Date))
$log | Export-Csv $report -NoTypeInformation -Encoding UTF8
$log | Group-Object Phase, Result | Sort-Object Name | Format-Table Count, Name -AutoSize
Write-Host "Detailed log: $report"
