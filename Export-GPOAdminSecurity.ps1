<#
.SYNOPSIS
    READ-ONLY. Exports GPOADmin container security (role assignments), Block inheritance and
    approval workflows for every container under the Version Control Root, so they can be
    recreated on another server.

    ES-AR: SOLO LECTURA. Exporta la seguridad de los contenedores de GPOADmin (asignaciones de
    roles), el bloqueo de herencia y los flujos de aprobación de cada contenedor del Version
    Control Root, para poder recrearlos en otro servidor.

.DESCRIPTION
    Writes to -OutputFolder:
      containers.csv     every container, its VCRoot path and Block inheritance
      security.csv       one row per role assignment (container, trustee, role, ...)
      security.txt       the raw Get-Security output per container (readable)
      approvals.txt      Get-ApprovalWorkflow output per container and action
      approvals.csv      one row per approval stage (container, action, order, account, required approvals)
      raw-*.xml          Export-Clixml of the raw objects, for later re-processing

    Changes nothing. Errors are written to the output files and the run continues.
    ES: no modifica nada. Los errores quedan en los archivos de salida y la ejecución sigue.

.EXAMPLE
    .\Export-GPOAdminSecurity.ps1
.EXAMPLE
    .\Export-GPOAdminSecurity.ps1 -ModulePath 'D:\Program Files\Quest\GPOADmin\GPOADmin.psd1' -OutputFolder 'D:\Temp\GPOAdminSecurity'
#>
[CmdletBinding()]
param(
    [string] $ModulePath = 'D:\Program Files\Quest\GPOADmin\GPOADmin.psd1',
    [string] $OutputFolder = (Join-Path (Get-Location).Path 'GPOAdminSecurityExport')
)

$ErrorActionPreference = 'Continue'
if (-not (Get-Command Get-Security -ErrorAction SilentlyContinue)) { Import-Module -Name $ModulePath }
New-Item -ItemType Directory -Path $OutputFolder -Force | Out-Null

# Provider path -> VCRoot:\ path ("GPOADmin\PSGPOADmin::Version Control Root\A\B" -> "VCRoot:\A\B")
# ES: ruta del proveedor -> ruta VCRoot:\
function ConvertTo-VCRootPath {
    param([string] $PSPath)
    $i = $PSPath.IndexOf('::Version Control Root')
    if ($i -lt 0) { return $null }
    $rest = $PSPath.Substring($i + '::Version Control Root'.Length).Trim('\')
    if ($rest) { 'VCRoot:\' + $rest } else { 'VCRoot:\' }
}

# Readable text for nested objects (trustee, role): DisplayName / Name / AccountName, else ToString()
# ES: texto legible para objetos anidados (trustee, rol)
function Get-Readable {
    param($Value)
    if ($null -eq $Value) { return '' }
    if ($Value -is [string] -or $Value -is [ValueType]) { return "$Value" }
    if ($Value -is [System.Collections.IEnumerable]) { return (@($Value | ForEach-Object { Get-Readable $_ }) -join '; ') }
    # Prefer a DOMAIN\name form when one exists (trustees); otherwise the first non-empty name (roles)
    # ES: se prefiere la forma DOMINIO\nombre si existe (trustees); si no, el primer nombre no vacío (roles)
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

# Walk the container tree one level at a time (doesn't rely on -Recurse support in the provider)
# ES: recorre el árbol de contenedores nivel por nivel (no depende de que el proveedor soporte -Recurse)
$containers = New-Object System.Collections.Generic.List[string]
$containers.Add('VCRoot:\')
$queue = New-Object System.Collections.Queue
$queue.Enqueue('VCRoot:\')
while ($queue.Count) {
    $p = $queue.Dequeue()
    foreach ($child in @(Get-ChildItem -Path $p -ErrorAction SilentlyContinue)) {
        $isContainer = $false
        try { $isContainer = ("$($child.Type)" -eq 'Container') -or [bool]$child.PSIsContainer } catch { }
        if (-not $isContainer) { continue }
        $cp = ConvertTo-VCRootPath $child.PSPath
        if ($cp -and -not $containers.Contains($cp)) { $containers.Add($cp); $queue.Enqueue($cp) }
    }
}
Write-Host "Containers found: $($containers.Count)"

# Approval actions: read the enum behind Get-ApprovalWorkflow -Action, if the cmdlet exists
# ES: acciones de aprobación: se leen del enum de Get-ApprovalWorkflow -Action, si el cmdlet existe
$actions = @()
$awCmd = Get-Command Get-ApprovalWorkflow -ErrorAction SilentlyContinue
if ($awCmd -and $awCmd.Parameters.ContainsKey('Action')) {
    $t = $awCmd.Parameters['Action'].ParameterType
    if ($t.IsArray) { $t = $t.GetElementType() }
    if ($t.IsEnum) { $actions = [enum]::GetNames($t) }
}

$containerRows = New-Object System.Collections.Generic.List[object]
$aceRows       = New-Object System.Collections.Generic.List[object]
$rawSecurity   = @{}
$rawApprovals  = @{}
$rawApprovalRows = New-Object System.Collections.Generic.List[object]
$approvalRows    = New-Object System.Collections.Generic.List[object]
$secText = New-Object System.Text.StringBuilder
$apText  = New-Object System.Text.StringBuilder

foreach ($c in $containers) {
    # Container details (Block inheritance)
    $item = $null
    try { $item = Get-Item -Path $c -ErrorAction Stop } catch { }
    $block = ''
    if ($item) { try { $block = "$($item.BlockInheritance)" } catch { } }
    $containerRows.Add([pscustomobject]@{ Container = $c; BlockInheritance = $block })

    # Security
    [void]$secText.AppendLine("==================== $c   (BlockInheritance: $block)")
    try {
        $sec = @(Get-Security -Path $c -ErrorAction Stop)
        $rawSecurity[$c] = $sec
        if (-not $sec.Count) { [void]$secText.AppendLine('(no entries returned)') }
        [void]$secText.AppendLine(($sec | Format-List * | Out-String -Width 400))
        foreach ($ace in $sec) {
            $row = [ordered]@{ Container = $c }
            foreach ($prop in $ace.PSObject.Properties) {
                try { $row[$prop.Name] = Get-Readable $prop.Value } catch { $row[$prop.Name] = '<unreadable>' }
            }
            $aceRows.Add([pscustomobject]$row)
        }
    } catch { [void]$secText.AppendLine("ERROR: $($_.Exception.Message)") }

    # Approvals, per action
    if ($actions) {
        foreach ($a in $actions) {
            try {
                $aw = Get-ApprovalWorkflow -Path $c -Action $a -ErrorAction Stop
                if ($null -eq $aw) { continue }
                $rawApprovals["$c|$a"] = $aw
                [void]$apText.AppendLine("==================== $c   Action: $a")
                [void]$apText.AppendLine(($aw | Format-List * | Out-String -Width 400))

                # One row per approval stage, in order: what Set-ApprovalWorkflow "acct,n|acct,n" needs.
                # If a single wrapper object comes back, use its first list property (the stages).
                # ES: una fila por etapa de aprobación, en orden: lo que necesita Set-ApprovalWorkflow "cuenta,n|cuenta,n".
                # Si vuelve un único objeto contenedor, se usa su primera propiedad de lista (las etapas).
                $stages = @($aw)
                if ($stages.Count -eq 1 -and -not $stages[0].PSObject.Properties['RequiredApprovals']) {
                    foreach ($pp in $stages[0].PSObject.Properties) {
                        try {
                            if ($pp.Value -is [System.Collections.IEnumerable] -and $pp.Value -isnot [string]) { $stages = @($pp.Value); break }
                        } catch { }
                    }
                }
                $order = 0
                foreach ($s in $stages) {
                    $acct = ''
                    foreach ($n in 'TrusteeData', 'Account', 'Trustee', 'Name') {
                        try { if ($s.PSObject.Properties[$n] -and $s.$n) { $acct = Get-Readable $s.$n; break } } catch { }
                    }
                    $req = ''
                    try { if ($s.PSObject.Properties['RequiredApprovals']) { $req = "$($s.RequiredApprovals)" } } catch { }
                    if ($acct) {
                        $order++
                        $approvalRows.Add([pscustomobject]@{ Container = $c; Action = $a; Order = $order; Account = $acct; RequiredApprovals = $req })
                    }
                }
                # -Raw form: likely what Set-ApprovalWorkflow -ApprovalWorkflow <string> takes back
                # ES: forma -Raw: probablemente lo que acepta Set-ApprovalWorkflow -ApprovalWorkflow <string>
                if ($awCmd.Parameters.ContainsKey('Raw')) {
                    try {
                        $raw = Get-ApprovalWorkflow -Path $c -Action $a -Raw -ErrorAction Stop
                        if ($raw) {
                            $rawApprovalRows.Add([pscustomobject]@{ Container = $c; Action = $a; Raw = ($raw | Out-String).Trim() })
                            [void]$apText.AppendLine("-- Raw:"); [void]$apText.AppendLine(($raw | Out-String -Width 4000))
                        }
                    } catch { [void]$apText.AppendLine("-- Raw ERROR: $($_.Exception.Message)") }
                }
            } catch { [void]$apText.AppendLine("==================== $c   Action: $a   ERROR: $($_.Exception.Message)") }
        }
    }
}
if (-not $actions) { [void]$apText.AppendLine('Get-ApprovalWorkflow not available or its -Action values could not be read.') }

# Rows can have different property sets; union the columns so Export-Csv keeps them all
# ES: las filas pueden tener propiedades distintas; se unen las columnas para que Export-Csv las conserve todas
$cols = New-Object System.Collections.Generic.List[string]
foreach ($r in $aceRows) { foreach ($n in $r.PSObject.Properties.Name) { if (-not $cols.Contains($n)) { $cols.Add($n) } } }

$containerRows | Export-Csv (Join-Path $OutputFolder 'containers.csv') -NoTypeInformation -Encoding UTF8
if ($aceRows.Count) { $aceRows | Select-Object -Property @($cols) | Export-Csv (Join-Path $OutputFolder 'security.csv') -NoTypeInformation -Encoding UTF8 }
$secText.ToString() | Set-Content (Join-Path $OutputFolder 'security.txt') -Encoding UTF8
$apText.ToString()  | Set-Content (Join-Path $OutputFolder 'approvals.txt') -Encoding UTF8
if ($rawApprovalRows.Count) { $rawApprovalRows | Export-Csv (Join-Path $OutputFolder 'approvals-raw.csv') -NoTypeInformation -Encoding UTF8 }
if ($approvalRows.Count)    { $approvalRows    | Export-Csv (Join-Path $OutputFolder 'approvals.csv')     -NoTypeInformation -Encoding UTF8 }
try { $rawSecurity  | Export-Clixml (Join-Path $OutputFolder 'raw-security.xml') -Depth 4 } catch { Write-Warning "raw-security.xml: $($_.Exception.Message)" }
try { $rawApprovals | Export-Clixml (Join-Path $OutputFolder 'raw-approvals.xml') -Depth 4 } catch { Write-Warning "raw-approvals.xml: $($_.Exception.Message)" }

Write-Host "Role assignments exported: $($aceRows.Count)   Approval actions checked: $($actions.Count)"
Write-Host "Output: $OutputFolder"
