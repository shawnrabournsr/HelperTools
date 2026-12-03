<#
.SYNOPSIS
    Rebuilds the GPOADmin Version Control Root container tree and custom roles from a
    Start-Transcript of Get-Diagnostics, registers every GPO into its original container
    (matched by GUID), and restores each GPO's Workflow Enabled state.

    ES-AR: Reconstruye el árbol de contenedores del Version Control Root y los roles
    personalizados de GPOADmin a partir de un transcript de Get-Diagnostics, registra cada
    GPO en su contenedor original (por GUID) y restaura el estado de Workflow Enabled.

.DESCRIPTION
    Tested against Get-Diagnostics transcripts from 5.13 (old server) and 5.22 (same format: tab-indented sections, each
    header followed by a row of dashes, "Key : Value" properties one tab deeper than the header).

    Phase 0  Parse       GPO blocks under "Group Policy Object Info", roles under "Roles", accounts under "Users".
    Phase 1  Roles       Creates the custom roles (built-ins with "Modifications Allowed : False" are skipped).
    Phase 1b Users       Adds every account in the "Users" section to GPOADmin's user list (Add-User).
                         Accounts already listed by Get-Users are skipped. -SkipUsers to skip.
    Phase 2  Containers  Creates every container in the tree, parents first; existing ones are left alone.
    Phase 3  Register    Finds each GPO in Get-Unregistered by GUID and runs Select-Register -Container.
    Phase 4  Workflow    Sets workflow at registration with Select-Register -WorkflowDisabled (inverted from the
                         source "Workflow Enabled"), with Select-WorkflowEnabled/Disabled as a fix-up.

    NOT recoverable from the transcript: per-container role assignments. Get-Diagnostics doesn't print
    them; they live in the -ConfigurationExport .ldf.

    Run order:  -ParseOnly   ->   -Discover   ->   -WhatIf   ->   real run.

    ES-AR:
    Fase 0  Análisis     Lee los bloques de GPO ("Group Policy Object Info"), los roles ("Roles") y las cuentas ("Users").
    Fase 1  Roles        Crea los roles personalizados (los integrados, con "Modifications Allowed : False", se omiten).
    Fase 1b Usuarios     Agrega cada cuenta de la sección "Users" a la lista de usuarios de GPOADmin (Add-User).
                         Las cuentas que ya devuelve Get-Users se omiten. Usá -SkipUsers para omitirlo.
    Fase 2  Contenedores Crea todos los contenedores del árbol, primero los padres; los que ya existen no se tocan.
    Fase 3  Registro     Busca cada GPO en Get-Unregistered por GUID y ejecuta Select-Register -Container.
    Fase 4  Workflow     Define el workflow al registrar con Select-Register -WorkflowDisabled (invertido respecto de
                         "Workflow Enabled" del origen); Select-WorkflowEnabled/Disabled se usan como corrección.

    NO se puede recuperar desde el transcript: las asignaciones de roles por contenedor. Get-Diagnostics no
    las muestra; están en el .ldf de -ConfigurationExport.

    Orden de ejecución:  -ParseOnly   ->   -Discover   ->   -WhatIf   ->   ejecución real.

.NOTES
    HOW TO COLLECT THE Get-Diagnostics OUTPUT (send to the customer)
    1. Open PowerShell.
    2. Run the commands below, in this order:

         Import-Module -Name "<PATH TO GPOADmin>\GPOADmin.psd1"
         Start-Transcript
         Get-Diagnostics -Credentials <DOMAIN>\<SERVICE ACCOUNT> -ConfigurationExport -FileName "<PATH>\<FILENAME>.ldf"
         Stop-Transcript

    3. Stop-Transcript writes the output to a text file and shows you where it was saved.
    4. The result is two files: the transcript (.txt) and the .ldf file.

    ES-AR: CÓMO GENERAR LA SALIDA DE Get-Diagnostics (para enviar al cliente)
    1. Abrí PowerShell.
    2. Ejecutá los siguientes comandos, en este orden:

         Import-Module -Name "<RUTA A GPOADmin>\GPOADmin.psd1"
         Start-Transcript
         Get-Diagnostics -Credentials <DOMINIO>\<CUENTA DE SERVICIO> -ConfigurationExport -FileName "<RUTA>\<NOMBRE DE ARCHIVO>.ldf"
         Stop-Transcript

    3. El comando Stop-Transcript guarda la salida en un archivo de texto y te muestra dónde quedó.
    4. Como resultado vas a tener dos archivos: el transcript (.txt) y el archivo .ldf. Mandanos los dos.

    Nota: si el .ldf no se genera y aparece el error "The server is not operational", revisá que el
    servidor donde lo ejecutás llegue al Version Control Master de GPOADmin.

.EXAMPLE
    .\Rebuild-GPOAdminFromTranscript.ps1 -TranscriptPath .\PowerShell_transcript.txt -ExcludeContainer 'TEMP-Unreg*' -ParseOnly
.EXAMPLE
    .\Rebuild-GPOAdminFromTranscript.ps1 -TranscriptPath .\PowerShell_transcript.txt -Discover
.EXAMPLE
    .\Rebuild-GPOAdminFromTranscript.ps1 -TranscriptPath .\PowerShell_transcript.txt -ExcludeContainer 'TEMP-Unreg*' -WhatIf
#>
[CmdletBinding(SupportsShouldProcess = $true)]
param(
    [Parameter(Mandatory)] [string] $TranscriptPath,
    [string]   $ModulePath = 'D:\Program Files\Quest\GPOADmin\GPOADmin.psd1',
    [string]   $Server,
    [int]      $Port,
    [pscredential] $Credential,
    # e.g. 'Restored' to build everything under VCRoot:\Restored
    # ES: por ej. 'Restored' para armar todo debajo de VCRoot:\Restored
    [string]   $TargetContainer = '',
    # Wildcards on the relative path, e.g. 'TEMP-Unreg*'
    # ES: comodines sobre la ruta relativa, por ej. 'TEMP-Unreg*'
    [string[]] $ExcludeContainer = @(),
    [switch]   $ParseOnly,
    [switch]   $Discover,
    [switch]   $SkipRoles,
    [switch]   $SkipWorkflow,
    [switch]   $SkipUsers,
    # Per-object workflow commands used to fix up workflow after registration, if needed
    # ES: comandos de workflow por objeto para corregir el estado después de registrar, si hace falta
    # Create roles with exactly the transcript's rights (skip the 5.13 -> 5.22 rename / Modify Link Properties rules)
    # ES: crea los roles con los permisos exactos del transcript (sin las reglas de 5.13 a 5.22)
    [switch]   $NoRightsUpgrade,
    # Register at most this many GPOs (0 = all). Use 1-2 for a first test, then re-run; already-registered GPOs are skipped.
    # ES: registra como máximo esta cantidad de GPO (0 = todas). Usá 1 o 2 para probar y después volvé a ejecutar; las ya registradas se omiten.
    [int]      $MaxRegister = 0,
    # Comment recorded in GPOADmin history for each registration ('' = none)
    # ES: comentario que queda en el historial de GPOADmin por cada registro ('' = ninguno)
    [string]   $RegisterComment = 'Restored from Get-Diagnostics transcript (GPOADmin rebuild)',
    [string]   $WorkflowEnableCommand  = 'Select-WorkflowEnabled',
    [string]   $WorkflowDisableCommand = 'Select-WorkflowDisabled',
    [string]   $OutputFolder
)

Set-StrictMode -Version 2
$ErrorActionPreference = 'Stop'

# On an unhandled error, print the script line it came from (some .NET errors otherwise report "line:1 char:1")
# ES: ante un error no controlado, muestra la línea del script donde ocurrió (algunos errores de .NET si no dicen "line:1 char:1")
trap {
    Write-Host "Unhandled error / Error no controlado: $($_.Exception.GetType().FullName): $($_.Exception.Message)" -ForegroundColor Red
    Write-Host $_.ScriptStackTrace -ForegroundColor Red
    break
}
$RootName = 'Version Control Root'
$GuidRx   = '[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}'
if (-not $OutputFolder) { $OutputFolder = Join-Path (Split-Path -Parent (Resolve-Path -LiteralPath $TranscriptPath)) 'GPOAdminRebuild' }
# The script's own report files are always written, even under -WhatIf
# ES: los archivos de reporte del script se escriben siempre, incluso con -WhatIf
New-Item -ItemType Directory -Path $OutputFolder -Force -WhatIf:$false | Out-Null

# GPOADmin role objects may expose DisplayName instead of Name (Set-StrictMode fails on a missing property)
# ES: los objetos de rol de GPOADmin pueden tener DisplayName en lugar de Name (Set-StrictMode falla si falta la propiedad)
function Get-RoleName {
    param($Role)
    foreach ($p in 'Name', 'DisplayName', 'Display Name') {
        if ($Role.PSObject.Properties[$p] -and "$($Role.$p)") { return "$($Role.$p)" }
    }
    return "$Role"
}

#region ---------------------------------- Parsing / Análisis ----------------------------------

function ConvertFrom-DiagnosticsTranscript {
    <#  Returns one object per section block:
          Header, Depth (leading tabs), Path (header chain), Line, Props (ordered key/value), Items (bare lines)
        Only lines that start with exactly Depth+1 tabs are read into a block, so error records,
        call stacks and "+ CategoryInfo" lines (which start at column 0 or with spaces) are ignored.

        ES: Devuelve un objeto por cada bloque de sección. Solo se leen las líneas que empiezan con
        exactamente Depth+1 tabulaciones, así que los errores, las pilas de llamadas y las líneas
        "+ CategoryInfo" (que empiezan en la columna 0 o con espacios) se ignoran. #>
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

        # A line followed by a row of dashes is a section header
        # ES: una línea seguida de una fila de guiones es un encabezado de sección
        if (($i + 1) -lt $lines.Count -and $lines[$i + 1] -match $dashRx) {
            $stack[$tabs] = $line.Trim()
            foreach ($d in @($stack.Keys)) { if ($d -gt $tabs) { $stack.Remove($d) } }
            $chain = (0..$tabs | ForEach-Object { $stack[$_] } | Where-Object { $_ }) -join ' > '
            $cur = [pscustomobject]@{
                Header = $line.Trim(); Depth = $tabs; Path = $chain; Line = $i + 1
                Props  = [ordered]@{}; Items = New-Object System.Collections.Generic.List[string]
                # Repeated entries (e.g. the Users list) / ES: entradas repetidas (por ej. la lista de Users)
                Records = New-Object System.Collections.Generic.List[object]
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
            # ES: si una clave se repite en el mismo bloque, empieza la siguiente entrada de la lista
            if ($cur.Records.Count -eq 0 -or $cur.Records[$cur.Records.Count - 1].Contains($k)) { $cur.Records.Add([ordered]@{}) }
            $cur.Records[$cur.Records.Count - 1][$k] = $v
        }
        else { $cur.Items.Add($body.Trim()) }
    }
    return $blocks
}

function Get-Prop { param($Block, [string] $Key) if ($Block.Props.Contains($Key)) { "$($Block.Props[$Key])" } else { $null } }

# "Version Control Root\A\B" -> "A\B"  (root -> "")
# ES: convierte la ruta completa en una ruta relativa a la raíz
function ConvertTo-RelPath {
    param([string] $VcPath)
    $p = "$VcPath".Trim().Trim('\')
    if ($p -ieq $RootName) { return '' }
    if ($p.StartsWith("$RootName\", [StringComparison]::OrdinalIgnoreCase)) { return $p.Substring($RootName.Length + 1) }
    return $p
}

# Relative path -> VCRoot:\ path, honouring -TargetContainer
# ES: ruta relativa -> ruta VCRoot:\, teniendo en cuenta -TargetContainer
function Join-VCPath {
    param([string] $Rel)
    $parts = @($TargetContainer.Trim('\'), "$Rel".Trim('\')) | Where-Object { $_ }
    if (-not $parts) { return 'VCRoot:\' }
    'VCRoot:\' + ($parts -join '\')
}

function Test-Excluded { param([string] $Rel) foreach ($x in $ExcludeContainer) { if ($Rel -like $x) { return $true } } $false }
#endregion

#region ---------------------------------- Phase 0: parse / Fase 0: análisis --------------------

Write-Host "Parsing $TranscriptPath ..."
$blocks = ConvertFrom-DiagnosticsTranscript -Path $TranscriptPath

# GPO blocks: Type = GPO and a valid GUID in Id
# ES: bloques de GPO: Type = GPO y un GUID válido en Id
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

# Roles: each role block is followed by a "Rights" sub-block listing one right per line
# ES: roles: cada bloque de rol va seguido de un subbloque "Rights" con un permiso por línea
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
# ES: sección "Users": cuentas y grupos que tenían el rol User en el origen
$users = @(foreach ($b in $blocks) {
    if ($b.Depth -ne 0 -or $b.Header -ne 'Users') { continue }
    foreach ($r in $b.Records) {
        if ($r.Contains('Name') -and $r['Name']) {
            [pscustomobject]@{ Name = $r['Name']; Sid = $r['Sid']; Type = $r['Type'] }
        }
    }
})

# Container tree: every path a GPO lives in, plus all of its ancestors, parents first
# ES: árbol de contenedores: cada ruta donde hay una GPO, más todos sus padres, ordenados de arriba hacia abajo
$containerSet = @{}
foreach ($g in $gpos) {
    if (-not $g.RelContainer) { continue }
    $segs = $g.RelContainer -split '\\'
    for ($n = 1; $n -le $segs.Count; $n++) { $containerSet[($segs[0..($n - 1)] -join '\')] = $true }
}
$containers = @($containerSet.Keys | Where-Object { -not (Test-Excluded $_) } | Sort-Object { ($_ -split '\\').Count }, { $_ })

# Export what was parsed so it can be reviewed before anything changes
# ES: exporta lo analizado para revisarlo antes de cambiar nada
$gpos  | Export-Csv (Join-Path $OutputFolder 'parsed-gpos.csv')  -NoTypeInformation -Encoding UTF8 -WhatIf:$false
$roles | Select-Object Name, Description, Id, Modifiable, @{ n = 'Rights'; e = { $_.Rights -join '; ' } } |
         Export-Csv (Join-Path $OutputFolder 'parsed-roles.csv') -NoTypeInformation -Encoding UTF8 -WhatIf:$false
$containers | ForEach-Object { [pscustomobject]@{ Container = $_; Target = Join-VCPath $_
    GPOs = @($gpos | Where-Object RelContainer -eq $_).Count } } |
    Export-Csv (Join-Path $OutputFolder 'parsed-containers.csv') -NoTypeInformation -Encoding UTF8 -WhatIf:$false
$users | Export-Csv (Join-Path $OutputFolder 'parsed-users.csv') -NoTypeInformation -Encoding UTF8 -WhatIf:$false

# Only GPOs that were registered in the source and aren't in an excluded container
# ES: solo las GPO que estaban registradas en el origen y no están en un contenedor excluido
$toRegister = @($gpos | Where-Object { $_.Registered -and $_.RelContainer -ne $null -and -not (Test-Excluded $_.RelContainer) })
Write-Host ("GPO blocks: {0}   registered in source: {1}   to register: {2}   containers: {3}   roles: {4} ({5} custom)" -f `
    $gpos.Count, @($gpos | Where-Object Registered).Count, $toRegister.Count, $containers.Count, $roles.Count, @($roles | Where-Object Modifiable).Count)
Write-Host ("GPOADmin users to add (Add-User): {0}" -f (@($users | ForEach-Object { $_.Name }) -join ', '))
Write-Host ("Workflow Enabled in source: True={0} False={1}" -f @($toRegister | Where-Object { $_.WorkflowEnabled -eq $true }).Count, @($toRegister | Where-Object { $_.WorkflowEnabled -eq $false }).Count)

# GPOs that were mid-workflow can only come back as Available
# ES: las GPO que estaban en medio de un workflow solo pueden volver como Available
$transient = @($toRegister | Where-Object { $_.Status -ne 'Available' -or $_.SubStatus -ne 'None' })
if ($transient) { Write-Warning "$($transient.Count) GPOs were mid-workflow in the source (PendingDeployment / CheckedOut / pending delete). They will register as Available; that state can't be restored. See parsed-gpos.csv." }
Write-Host "Parsed output: $OutputFolder"
if ($ParseOnly) { return }
#endregion

#region ---------------------------------- Connect / Conexión -----------------------------------

if (-not (Get-Command Select-Register -ErrorAction SilentlyContinue)) { Import-Module -Name $ModulePath }
$gpoModule = (Get-Command Select-Register).Module
if (-not (Get-PSDrive -Name VCRoot -ErrorAction SilentlyContinue)) {
    $drive = @{ Name = 'VCRoot'; PSProvider = 'PSGPOADmin'; Root = $RootName }
    if ($Server)     { $drive.Server = $Server }
    if ($Port)       { $drive.Port = $Port }
    if ($Credential) { $drive.Credential = $Credential }
    New-PSDrive @drive | Out-Null
}

# Workflow, as confirmed by -Discover on 5.22:
#   Select-Register -WorkflowDisabled                         -> set at registration time. The parameter is
#                                                                "Disabled", so the source value is INVERTED.
#   Select-WorkflowEnabled / Select-WorkflowDisabled -VCData  -> fix-up after registration if the object disagrees.
#   Get-*Workflow* commands (Get-DisableAllGPOWorkflow, ...) are global settings and are never used.
# ES: workflow, según lo confirmado con -Discover en 5.22:
#   Select-Register -WorkflowDisabled                         -> se define al registrar. El parámetro es
#                                                                "Disabled", así que el valor del origen se INVIERTE.
#   Select-WorkflowEnabled / Select-WorkflowDisabled -VCData  -> corrección después de registrar si el objeto no coincide.
#   Los comandos Get-*Workflow* (Get-DisableAllGPOWorkflow, etc.) son configuraciones globales y nunca se usan.
$regCmd     = Get-Command Select-Register
$wfRegParam = $null
foreach ($cand in 'WorkflowDisabled', 'WorkflowEnabled') { if ($regCmd.Parameters.ContainsKey($cand)) { $wfRegParam = $cand; break } }
$wfCommands   = @(Get-Command -Module $gpoModule.Name -CommandType Cmdlet, Function | Where-Object { $_.Name -like '*Workflow*' })
$wfEnableCmd  = Get-Command $WorkflowEnableCommand  -ErrorAction SilentlyContinue
$wfDisableCmd = Get-Command $WorkflowDisableCommand -ErrorAction SilentlyContinue

# Value to pass to Select-Register's workflow parameter so the result is "workflow = $Enabled"
# ES: valor para el parámetro de workflow de Select-Register de modo que quede "workflow = $Enabled"
function Get-WorkflowRegArg {
    param([bool] $Enabled)
    $want = if ($wfRegParam -eq 'WorkflowDisabled') { -not $Enabled } else { $Enabled }
    if ($regCmd.Parameters[$wfRegParam].ParameterType -eq [System.Management.Automation.SwitchParameter]) {
        return [System.Management.Automation.SwitchParameter]$want
    }
    return $want
}

# Workflow state of a registered object, if it exposes one ($null = unknown)
# ES: estado de workflow de un objeto registrado, si lo expone ($null = desconocido)
function Get-WorkflowState {
    param($Obj)
    if ($null -eq $Obj) { return $null }
    foreach ($n in 'WorkflowEnabled', 'IsWorkflowEnabled') {
        if ($Obj.PSObject.Properties[$n]) { try { return [bool]$Obj.$n } catch { } }
    }
    foreach ($n in 'WorkflowDisabled', 'IsWorkflowDisabled') {
        if ($Obj.PSObject.Properties[$n]) { try { return (-not [bool]$Obj.$n) } catch { } }
    }
    return $null
}

# -Discover: writes the module's commands and syntax to discover.txt; changes nothing
# ES: -Discover: guarda los comandos y la sintaxis del módulo en discover.txt; no modifica nada
if ($Discover) {
    $f = Join-Path $OutputFolder 'discover.txt'
    & {
        $ErrorActionPreference = 'Continue'
        "== Module: $($gpoModule.Name) $($gpoModule.Version)"
        "== Commands";               Get-Command -Module $gpoModule.Name | Sort-Object Name | ForEach-Object { $_.Name }
        "== Select-Register syntax"; Get-Command Select-Register -Syntax
        "== Get-Unregistered syntax";Get-Command Get-Unregistered -Syntax
        "== Add-Role syntax";        Get-Command Add-Role -Syntax
        "== Add-User / Get-Users";   Get-Command Add-User -Syntax; Get-Users | Format-List * | Out-String -Width 300
        "== Root container assignment"; Get-Command Add-RootContainerAssignment -Syntax; Get-RootContainerAssignment | Format-List * | Out-String -Width 300
        "== Select-WorkflowEnabled / Select-WorkflowDisabled syntax"; Get-Command Select-WorkflowEnabled -Syntax; Get-Command Select-WorkflowDisabled -Syntax
        "== Workflow commands";      foreach ($c in $wfCommands) { "-- $($c.Name)"; Get-Command $c.Name -Syntax; (Get-Help $c.Name).Synopsis }
        "== Get-Rights";             Get-Rights | Format-List * | Out-String -Width 300
        "== Get-Roles";              Get-Roles | Format-List * | Out-String -Width 300
        "== New-VCAce / Set-Security syntax"; Get-Command New-VCAce -Syntax; Get-Command Set-Security -Syntax
        "== Root container security"; Get-Security -Path 'VCRoot:\' | Format-List * | Out-String -Width 300
        "== Root/user assignment commands"; Get-Command -Module $gpoModule.Name | Where-Object { $_.Name -match 'RootContainer|User|Admin' } | ForEach-Object { $_.Name }
        "== First unregistered GPO"; Get-Unregistered -GPO -ErrorAction SilentlyContinue | Select-Object -First 1 | Format-List * | Out-String -Width 300

        # Read-only: GPO objects whose name isn't a {GUID} (e.g. replication-conflict "CNF:" copies).
        # These are the usual cause of "Guid should contain 32 digits with 4 dashes".
        # ES: solo lectura: objetos de GPO cuyo nombre no es un {GUID} (por ej. copias "CNF:" por conflicto
        # de replicación). Son la causa habitual de "Guid should contain 32 digits with 4 dashes".
        $braced = '^\{' + $GuidRx + '\}$'
        "== AD Policies entries with a malformed name (CN=Policies,CN=System)"
        try {
            $polDn = 'CN=Policies,CN=System,' + ([ADSI]'LDAP://RootDSE').defaultNamingContext
            $s = New-Object DirectoryServices.DirectorySearcher([ADSI]"LDAP://$polDn", '(objectClass=*)', [string[]]@('name', 'displayName', 'distinguishedName', 'whenCreated'))
            $s.SearchScope = 'OneLevel'; $s.PageSize = 1000
            $bad = @($s.FindAll() | Where-Object { "$($_.Properties['name'])" -notmatch $braced })
            if ($bad) { $bad | ForEach-Object { "{0} | displayName={1} | created={2} | {3}" -f "$($_.Properties['name'])", "$($_.Properties['displayname'])", "$($_.Properties['whencreated'])", "$($_.Properties['distinguishedname'])" } }
            else { '(none found)' }
        } catch { "AD query failed: $($_.Exception.Message)" }
        "== SYSVOL Policies folders with a malformed name"
        try {
            $sysvol = "\\$env:USERDNSDOMAIN\SYSVOL\$env:USERDNSDOMAIN\Policies"
            $badDirs = @(Get-ChildItem -LiteralPath $sysvol -Directory | Where-Object { $_.Name -notmatch $braced -and $_.Name -ne 'PolicyDefinitions' })
            if ($badDirs) { $badDirs | ForEach-Object { "{0} | modified={1}" -f $_.FullName, $_.LastWriteTime } } else { '(none found)' }
        } catch { "SYSVOL check failed: $($_.Exception.Message)" }
    } *>&1 | Out-File $f -Width 300 -Encoding UTF8 -WhatIf:$false
    Write-Host "Wrote $f - send it back if anything below says 'not found'."
    Write-Host ("Workflow via Select-Register parameter: {0}" -f $(if ($wfRegParam) { "-$wfRegParam" } else { 'not found' }))
    Write-Host ("Workflow fix-up commands:               {0}" -f $(if ($wfEnableCmd -and $wfDisableCmd) { "$($wfEnableCmd.Name) / $($wfDisableCmd.Name)" } else { 'not found' }))
    Write-Host ("Add-User available:                     {0}" -f [bool](Get-Command Add-User -ErrorAction SilentlyContinue))
    return
}

$log = New-Object System.Collections.Generic.List[object]
function Write-Result {
    param($Phase, $Target, $Result, $Detail)
    $log.Add([pscustomobject]@{ Phase = $Phase; Target = $Target; Result = $Result; Detail = $Detail })
    # Show problems right away (except per-GPO registration, which can be hundreds of lines)
    # ES: muestra los problemas en el momento (salvo el registro por GPO, que pueden ser cientos de líneas)
    if ($Result -in 'Skipped', 'Error' -and $Phase -ne 'Register') { Write-Warning "[$Phase] $Target - $Result - $Detail" }
}
function Test-VCItem  { param([string] $Path) try { [bool](Get-Item -Path $Path -ErrorAction Stop) } catch { $false } }

#endregion

#region ---------------------------------- Phase 1: roles / Fase 1: roles -----------------------

if (-not $SkipRoles) {
    $live = @{}; foreach ($r in @(Get-Roles)) { $live[(Get-RoleName $r)] = $r }

    # The transcript shows rights by display name ("Cloak / Uncloak"); Add-Role may want the
    # internal name. Build a lookup from every string on each Get-Rights item, normalised.
    # ES: el transcript muestra los permisos por nombre visible ("Cloak / Uncloak") y Add-Role puede
    # necesitar el nombre interno. Se arma una tabla con todos los textos de cada elemento de Get-Rights.
    $norm = { param($s) ("$s" -replace '[^A-Za-z0-9]', '').ToLower() }
    $rightMap = @{}
    foreach ($r in @(Get-Rights)) {
        $canonical = if ($r -is [string] -or $r -is [enum]) { "$r" } elseif ($r.PSObject.Properties['Name']) { "$($r.Name)" } else { "$r" }
        $rightMap[(& $norm $canonical)] = $canonical
        foreach ($p in $r.PSObject.Properties) { if ($p.Value -is [string] -and $p.Value) { $rightMap[(& $norm $p.Value)] = $canonical } }
    }

    # Name-independent mapping: Get-Diagnostics on 5.22 prints the System Administrator role's rights
    # in this order, and the live System Administrator role holds every right in the same order, so
    # pairing them by position maps each display name to its internal name. It is only used when the
    # counts match and every pair whose names already agree sits at the same position.
    # ES: mapeo que no depende del nombre: Get-Diagnostics en 5.22 muestra los permisos del rol System
    # Administrator en este orden, y el rol System Administrator del servidor tiene todos los permisos en
    # el mismo orden, así que al emparejarlos por posición cada nombre visible queda asociado a su nombre
    # interno. Solo se usa si las cantidades coinciden y cada par cuyos nombres ya coinciden está en la misma posición.
    $SystemAdminDisplayRights522 = @(
        'Deploy', 'Create', 'Edit', 'Delete', 'Undo Check-out', 'Export', 'Register', 'Unregister',
        'Compliance Action', 'Delegate Security', 'Cloak / Uncloak', 'View Cloaked', 'Lock / Unlock',
        'Enable / Disable Workflow', 'Create Subcontainers', 'Delete Container', 'Rename Container',
        'Delegate Container Security', 'Label', 'Read', 'Modify Approval Workflow',
        'Block Inheritance for SOM links', 'Link', 'Modify Protected Settings Assignments',
        'Modify Protected Settings Exclusions', 'Block Protected Settings Inheritance',
        'Export Group Policy Objects as Protected Settings Policies', 'Modify Protected Settings',
        'Modify Managed By', 'Modify Keywords', 'Synchronize', 'Modify System-provided Security',
        'Modify Security Filter', 'Delete links outside of workflow', 'Run Reports', 'Run Contextual Reports',
        'Edit Lineage', 'Set Remediation Rules', 'Set Notifications', 'Move', 'Unregister and Remove History',
        'Enable / Disable Approvals', 'Modify Change Window', 'Block Notification Inheritance',
        'Modify Intune Assignments', 'Modify Link Properties', 'Request Approval', 'Reject Changes',
        'List Folders', 'Link Containers', 'Modify Protected Settings Baseline Assignments', 'Assign Keywords',
        'Attest', 'Request Attestation'
    )
    $sa = $live['System Administrator']
    if ($sa -and $sa.PSObject.Properties['Rights']) {
        $internal = @($sa.Rights | ForEach-Object { "$_" })
        # A [Flags] enum prints as one "A, B, C" string / ES: un enum [Flags] se muestra como un solo texto "A, B, C"
        if ($internal.Count -eq 1 -and $internal[0] -like '*, *') { $internal = @($internal[0] -split ',\s*') }
        if ($internal.Count -eq $SystemAdminDisplayRights522.Count) {
            $aligned = $true; $exact = 0
            for ($n = 0; $n -lt $internal.Count; $n++) {
                $d = & $norm $SystemAdminDisplayRights522[$n]
                if ($d -eq (& $norm $internal[$n])) { $exact++ }
                elseif ($rightMap.ContainsKey($d) -and $rightMap[$d] -ne $internal[$n]) { $aligned = $false }
            }
            # Internal names are CamelCase ("BlockInheritance"), so only some names match exactly; the
            # alignment test above is the real guard, and 10 exact matches proves the lists line up.
            # ES: los nombres internos van en CamelCase ("BlockInheritance"), así que solo algunos coinciden
            # exacto; la verificación de alineación es el control real, y 10 coincidencias prueban que las listas coinciden.
            if ($aligned -and $exact -ge 10) {
                for ($n = 0; $n -lt $internal.Count; $n++) { $rightMap[(& $norm $SystemAdminDisplayRights522[$n])] = $internal[$n] }
            }
            else { Write-Warning "System Administrator rights didn't line up with the 5.22 list ($exact exact matches, aligned=$aligned); using name matching only." }
        }
        else { Write-Warning "System Administrator has $($internal.Count) rights (5.22 list has $($SystemAdminDisplayRights522.Count)); using name matching only." }
    }

    foreach ($role in $roles) {
        # Built-in roles and roles that already exist are left alone
        # ES: los roles integrados y los que ya existen no se modifican
        if (-not $role.Modifiable) { Write-Result 'Role' $role.Name 'Skipped' 'built-in role'; continue }
        if ($live.ContainsKey($role.Name)) { Write-Result 'Role' $role.Name 'Exists' 'left unchanged'; continue }

        # 5.13 -> 5.22 rights changes, as the 5.22 upgrade applied them (seen on GPO_Editor and Link):
        #   "Modify Native Security" was renamed "Modify System-provided Security"
        #   "Modify Link Properties" was split out of "Link" and granted to every role that had "Link"
        # ES: cambios de permisos de 5.13 a 5.22, tal como los aplicó la actualización a 5.22 (visto en GPO_Editor y Link):
        #   "Modify Native Security" pasó a llamarse "Modify System-provided Security"
        #   "Modify Link Properties" se separó de "Link" y se otorgó a todos los roles que tenían "Link"
        $rightsToGrant = New-Object System.Collections.Generic.List[string]
        foreach ($rt in $role.Rights) {
            $x = if (-not $NoRightsUpgrade -and $rt -eq 'Modify Native Security') { 'Modify System-provided Security' } else { $rt }
            if (-not $rightsToGrant.Contains($x)) { $rightsToGrant.Add($x) }
        }
        if (-not $NoRightsUpgrade -and $rightsToGrant.Contains('Link') -and -not $rightsToGrant.Contains('Modify Link Properties')) { $rightsToGrant.Add('Modify Link Properties') }

        $mapped = @(); $missing = @()
        foreach ($rt in $rightsToGrant) {
            $key = & $norm $rt
            if ($rightMap.ContainsKey($key)) { $mapped += $rightMap[$key] } else { $missing += $rt }
        }
        # A role is never created with missing rights
        # ES: nunca se crea un rol con permisos faltantes
        if ($missing) { Write-Result 'Role' $role.Name 'Skipped' ("rights not recognised by Get-Rights: " + ($missing -join ', ')); continue }
        # Two transcript rights collapsing onto one Get-Rights value means the lookup is wrong; don't guess
        # ES: si dos permisos del transcript terminan en el mismo valor de Get-Rights, la tabla está mal; no se adivina
        $distinct = @($mapped | Select-Object -Unique)
        if ($distinct.Count -ne $rightsToGrant.Count) {
            Write-Result 'Role' $role.Name 'Skipped' ("rights did not map one-to-one (" + $rightsToGrant.Count + " requested -> " + $distinct.Count + " distinct): " + ($mapped -join ', '))
            continue
        }
        try {
            if ($PSCmdlet.ShouldProcess($role.Name, "Add-Role ($($mapped.Count) rights: $($mapped -join ', '))")) {
                $desc = if ("$($role.Description)".Trim()) { $role.Description } else { $role.Name }
                Add-Role $role.Name $desc $mapped | Out-Null
                Write-Result 'Role' $role.Name 'Created' ($mapped -join ', ')
            }
        } catch { Write-Result 'Role' $role.Name 'Error' $_.Exception.Message }
    }
}
#endregion

#region ---------------------------------- Phase 1b: GPOADmin users / Fase 1b: usuarios de GPOADmin

# The "Users" section of Get-Diagnostics is GPOADmin's user list (Get-Users / Add-User), not a role
# assignment on the root, so it is restored with Add-User. Accounts already in Get-Users are skipped.
# ES: la sección "Users" de Get-Diagnostics es la lista de usuarios de GPOADmin (Get-Users / Add-User), no
# una asignación de rol en la raíz, así que se restaura con Add-User. Las cuentas que ya están en Get-Users se omiten.
if (-not $SkipUsers -and $users.Count) {
    if (-not (Get-Command Add-User -ErrorAction SilentlyContinue)) {
        Write-Result 'Users' 'Add-User' 'Skipped' 'Add-User is not available in this GPOADmin module'
    }
    else {
        $currentText = @()
        try {
            $currentText = @(Get-Users | ForEach-Object {
                $o = $_
                @($o.PSObject.Properties | ForEach-Object { try { [string]$_.Value } catch { '' } }) -join '|'
            })
        } catch { Write-Result 'Users' 'Get-Users' 'Error' $_.Exception.Message }

        foreach ($u in $users) {
            $nameRx = [regex]::Escape($u.Name)
            $sidRx  = if ($u.Sid) { [regex]::Escape($u.Sid) } else { $null }
            $hit = @($currentText | Where-Object { $_ -match "(^|\|)$nameRx(\||$)" -or ($sidRx -and $_ -match $sidRx) })
            if ($hit) { Write-Result 'Users' $u.Name 'Exists' 'already a GPOADmin user'; continue }
            try {
                if ($PSCmdlet.ShouldProcess($u.Name, 'Add-User')) {
                    Add-User $u.Name | Out-Null
                    Write-Result 'Users' $u.Name 'Added' "$($u.Type) $($u.Sid)"
                }
            } catch { Write-Result 'Users' $u.Name 'Error' $_.Exception.Message }
        }
    }
}
#endregion

#region ---------------------------------- Phase 2: containers / Fase 2: contenedores -----------

$targets = @()
if ($TargetContainer) {
    $segs = $TargetContainer.Trim('\') -split '\\'
    for ($n = 1; $n -le $segs.Count; $n++) { $targets += 'VCRoot:\' + ($segs[0..($n - 1)] -join '\') }
}
$targets += $containers | ForEach-Object { Join-VCPath $_ }

# Parents are created before children; existing containers are not touched
# ES: los padres se crean antes que los hijos; los contenedores que ya existen no se tocan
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

#region ---------------------------------- Phase 3 + 4: register and workflow / Fase 3 + 4: registro y workflow

# Get-Unregistered errors out when AD holds a GPO object with a malformed GUID name (the same
# "Guid should contain 32 digits" error Get-Diagnostics hit). Keep whatever it returns, log the
# errors, and only stop if it returns nothing at all. -Discover lists the offending AD objects.
# ES: Get-Unregistered falla cuando en AD hay un objeto de GPO con un GUID mal formado en el nombre
# (el mismo error "Guid should contain 32 digits" de Get-Diagnostics). Se conserva lo que devuelva,
# se registran los errores y solo se corta si no devuelve nada. -Discover lista los objetos de AD problemáticos.
# Streamed into a list so results returned before a terminating error are kept
# ES: se va cargando en una lista para no perder lo que devolvió antes de un error que corte la ejecución
# Non-terminating errors are read back from $Error rather than -ErrorVariable.
# ES: los errores no terminantes se leen de $Error en lugar de usar -ErrorVariable.
$unregList   = New-Object System.Collections.Generic.List[object]
$unregErrors = New-Object System.Collections.Generic.List[object]
$errBefore   = $Error.Count
try {
    Get-Unregistered -GPO -ErrorAction SilentlyContinue | ForEach-Object { [void]$unregList.Add($_) }
}
catch { [void]$unregErrors.Add($_) }
$newErrors = $Error.Count - $errBefore
for ($n = $newErrors - 1; $n -ge 0; $n--) { if ($unregErrors -notcontains $Error[$n]) { [void]$unregErrors.Add($Error[$n]) } }
$unreg = $unregList.ToArray()
foreach ($e in $unregErrors) { Write-Result 'Enumerate' 'Get-Unregistered -GPO' 'Error' ([string]$e) }
if ($unregErrors) {
    Write-Warning "Get-Unregistered reported $($unregErrors.Count) error(s) - likely malformed GPO objects in AD. Run -Discover and check the '== AD Policies entries' section."
}
if (-not $unreg.Count) {
    Write-Warning 'Get-Unregistered returned no GPOs, so nothing can be registered. Fix or exclude the malformed GPO objects first (see -Discover).'
    $report = Join-Path $OutputFolder ('rebuild-log-{0:yyyyMMdd-HHmmss}.csv' -f (Get-Date))
    $log | Export-Csv $report -NoTypeInformation -Encoding UTF8 -WhatIf:$false
    Write-Host "Detailed log: $report"
    return
}
# Match on the unregistered object's Id (the property -Discover showed); fall back to the GUID in ADPath.
# Matching is by GUID, never by name: some names repeat inside the same container.
# ES: se busca por el Id del objeto sin registrar (la propiedad que mostró -Discover); si no, por el GUID de ADPath.
# Siempre por GUID, nunca por nombre: hay nombres repetidos dentro del mismo contenedor.
$index = @{}; $dupIds = @{}
for ($n = 0; $n -lt $unreg.Count; $n++) {
    $id = $null
    try { $id = ([string]$unreg[$n].Id).Trim('{', '}', ' ').ToLower() } catch { }
    if (-not $id -or $id -notmatch "^$GuidRx$") {
        $id = $null
        try { if ([string]$unreg[$n].ADPath -match $GuidRx) { $id = $Matches[0].ToLower() } } catch { }
    }
    if (-not $id) { continue }
    if ($index.ContainsKey($id)) { $dupIds[$id] = $true } else { $index[$id] = $n }
}
foreach ($d in @($dupIds.Keys)) {
    $index.Remove($d)
    Write-Result 'Enumerate' $d 'Skipped' 'same GPO Id returned more than once by Get-Unregistered - not registered'
}
$done = @{}
Write-Host "$($unreg.Count) unregistered GPOs found in the domain."

$wfTodo = New-Object System.Collections.Generic.List[object]
$attempted = 0
foreach ($g in $toRegister) {
    if ($MaxRegister -gt 0 -and $attempted -ge $MaxRegister) { break }
    $label = "$($g.Name) {$($g.Id)}"
    $vc = $null
    if ($index.ContainsKey($g.Id)) { $vc = $unreg[$index[$g.Id]] }
    if (-not $vc) {
        Write-Result 'Register' $label 'NotFound' 'not in Get-Unregistered (already registered, or GPO no longer exists in AD)'
        continue
    }
    $p = @{ Container = $g.Target }
    if ($RegisterComment) { $p['Comment'] = $RegisterComment }
    $wfNote = ''
    if ($wfRegParam -and -not $SkipWorkflow -and $null -ne $g.WorkflowEnabled) {
        $p[$wfRegParam] = Get-WorkflowRegArg $g.WorkflowEnabled
        $wfNote = " -$($wfRegParam):`$$([bool]$p[$wfRegParam])"
    }
    try {
        $attempted++
        if (-not $PSCmdlet.ShouldProcess("$label -> $($g.Target)$wfNote", 'Select-Register')) { continue }
        $reg = $vc | Select-Register @p
        $done[$index[$g.Id]] = $true
        Write-Result 'Register' $label 'Registered' "$($g.Target)$wfNote"
    } catch { Write-Result 'Register' $label 'Error' $_.Exception.Message; continue }

    # Workflow fix-up: only when the registered object reports a different state, or when
    # Select-Register had no workflow parameter at all.
    # ES: corrección de workflow: solo si el objeto registrado informa otro estado, o si
    # Select-Register no tenía ningún parámetro de workflow.
    if ($SkipWorkflow -or $null -eq $g.WorkflowEnabled) { continue }
    $current = Get-WorkflowState $reg
    if ($null -ne $current) { if ($current -eq $g.WorkflowEnabled) { continue } }
    elseif ($wfRegParam) { continue }

    $cmd = if ($g.WorkflowEnabled) { $wfEnableCmd } else { $wfDisableCmd }
    if (-not $cmd -or -not $reg) { $wfTodo.Add($g); continue }
    try {
        if ($cmd.Parameters.ContainsKey('VCData')) { & $cmd.Name -VCData $reg | Out-Null } else { $reg | & $cmd.Name | Out-Null }
        Write-Result 'Workflow' $label 'Set' "WorkflowEnabled=$($g.WorkflowEnabled) via $($cmd.Name)"
    } catch { Write-Result 'Workflow' $label 'Error' $_.Exception.Message; $wfTodo.Add($g) }
}

# If no workflow method was found, list the GPOs that still need it set by hand
# ES: si no se encontró un método para el workflow, se listan las GPO que hay que ajustar a mano
if ($wfTodo.Count) {
    $todo = Join-Path $OutputFolder 'workflow-todo.csv'
    $wfTodo | Select-Object Name, Id, Target, WorkflowEnabled | Export-Csv $todo -NoTypeInformation -Encoding UTF8 -WhatIf:$false
    Write-Warning "$($wfTodo.Count) GPOs still need Workflow Enabled set by hand. List: $todo"
}

# Anything still unregistered: includes GPOs that were unregistered in the source, excluded containers,
# and the GPOs Get-Diagnostics failed to enumerate ("Guid should contain 32 digits..." errors).
# ES: lo que sigue sin registrar incluye las GPO que no estaban registradas en el origen, las de
# contenedores excluidos (por ej. TEMP-Unreg) y las que Get-Diagnostics no pudo enumerar
# (errores "Guid should contain 32 digits...").
$left = @(for ($n = 0; $n -lt $unreg.Count; $n++) { if (-not $done.ContainsKey($n)) { $unreg[$n] } })
if ($left) {
    $left | Select-Object Name, Id, ADPath, DomainName | Export-Csv (Join-Path $OutputFolder 'still-unregistered.csv') -NoTypeInformation -Encoding UTF8 -WhatIf:$false
    Write-Host "$($left.Count) GPOs remain unregistered - see still-unregistered.csv"
}
#endregion

$report = Join-Path $OutputFolder ('rebuild-log-{0:yyyyMMdd-HHmmss}.csv' -f (Get-Date))
$log | Export-Csv $report -NoTypeInformation -Encoding UTF8 -WhatIf:$false
$log | Group-Object Phase, Result | Sort-Object Name | Format-Table Count, Name -AutoSize
Write-Host "Detailed log: $report"
