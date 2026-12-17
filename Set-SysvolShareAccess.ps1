<#
.SYNOPSIS
  Grants (or reports/revokes) share-level access on SYSVOL (and optionally NETLOGON)
  for an account on every domain controller, discovered dynamically.

.DESCRIPTION
  Share permissions are stored per DC and are NOT replicated, so this enumerates the
  domain's DCs at run time and applies the change to each one over CIM.
  No RSAT/ActiveDirectory module is required.

  Run from a jump box as a Domain Admin (or anyone who is an Administrator on the DCs).

.EXAMPLE
  # Report only - changes nothing
  .\Set-SysvolShareAccess.ps1 -Account 'SCDOR\SVC.GPOADMIN.APP' -ReportOnly

.EXAMPLE
  # Preview, then apply Full on SYSVOL on all DCs
  .\Set-SysvolShareAccess.ps1 -Account 'SCDOR\SVC.GPOADMIN.APP' -WhatIf
  .\Set-SysvolShareAccess.ps1 -Account 'SCDOR\SVC.GPOADMIN.APP'

.EXAMPLE
  # Include NETLOGON, use DCOM if WinRM to the DCs is blocked
  .\Set-SysvolShareAccess.ps1 -Account 'SCDOR\SVC.GPOADMIN.APP' -Shares SYSVOL,NETLOGON -UseDcom

.EXAMPLE
  # Remove the grant again
  .\Set-SysvolShareAccess.ps1 -Account 'SCDOR\SVC.GPOADMIN.APP' -Revoke
#>
[CmdletBinding(SupportsShouldProcess)]
param(
    [Parameter(Mandatory)][string]$Account,                 # DOMAIN\name (user or group)
    [string[]]$Shares = @('SYSVOL'),
    [ValidateSet('Full', 'Change', 'Read')][string]$AccessRight = 'Full',
    [string]$DomainName,                                     # default: current domain
    [string[]]$ComputerName,                                 # override DC discovery
    [switch]$ReportOnly,
    [switch]$Revoke,
    [switch]$UseDcom                                         # use DCOM instead of WinRM
)

# --- Discover DCs (no RSAT needed) ---
if (-not $ComputerName) {
    if ($DomainName) {
        $ctx = New-Object System.DirectoryServices.ActiveDirectory.DirectoryContext('Domain', $DomainName)
        $domain = [System.DirectoryServices.ActiveDirectory.Domain]::GetDomain($ctx)
    } else {
        $domain = [System.DirectoryServices.ActiveDirectory.Domain]::GetCurrentDomain()
    }
    $ComputerName = $domain.DomainControllers | ForEach-Object { $_.Name } | Sort-Object
    Write-Host "Domain $($domain.Name): found $($ComputerName.Count) DC(s): $($ComputerName -join ', ')" -ForegroundColor Cyan
}

$sessionOption = if ($UseDcom) { New-CimSessionOption -Protocol Dcom } else { New-CimSessionOption -Protocol Wsman }
$results = @()

foreach ($dc in $ComputerName) {
    Write-Host "`n=== $dc ===" -ForegroundColor Cyan
    $session = $null
    try {
        $session = New-CimSession -ComputerName $dc -SessionOption $sessionOption -ErrorAction Stop

        foreach ($share in $Shares) {
            $before = Get-SmbShareAccess -Name $share -CimSession $session -ErrorAction Stop
            $existing = $before | Where-Object { $_.AccountName -eq $Account -and $_.AccessControlType -eq 'Allow' }
            $status = 'NoChange'

            if (-not $ReportOnly) {
                if ($Revoke) {
                    if ($existing -and $PSCmdlet.ShouldProcess("$dc\$share", "Revoke share access for $Account")) {
                        Revoke-SmbShareAccess -Name $share -AccountName $Account -CimSession $session -Force -ErrorAction Stop | Out-Null
                        $status = 'Revoked'
                    }
                }
                elseif (-not $existing -or $existing.AccessRight -ne $AccessRight) {
                    if ($PSCmdlet.ShouldProcess("$dc\$share", "Grant $AccessRight share access to $Account")) {
                        Grant-SmbShareAccess -Name $share -AccountName $Account -AccessRight $AccessRight -CimSession $session -Force -ErrorAction Stop | Out-Null
                        $status = 'Granted'
                    }
                }
            }

            $after = Get-SmbShareAccess -Name $share -CimSession $session
            $after | Format-Table AccountName, AccessControlType, AccessRight -AutoSize | Out-String | Write-Host
            $current = $after | Where-Object { $_.AccountName -eq $Account -and $_.AccessControlType -eq 'Allow' }
            $results += [pscustomobject]@{
                DC          = $dc
                Share       = $share
                Action      = if ($ReportOnly) { 'Report' } else { $status }
                AccountHas  = if ($current) { $current.AccessRight } else { '(none)' }
            }
        }
    }
    catch {
        Write-Warning "$dc : $($_.Exception.Message)"
        $results += [pscustomobject]@{ DC = $dc; Share = ($Shares -join ','); Action = 'ERROR'; AccountHas = $_.Exception.Message }
    }
    finally {
        if ($session) { Remove-CimSession $session }
    }
}

Write-Host "`n=== Summary for $Account ===" -ForegroundColor Cyan
$results | Format-Table -AutoSize
