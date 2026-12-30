# Homeostat — santé des disques physiques (valeurs numériques : indépendantes de la langue)
$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'
[Console]::OutputEncoding = [System.Text.Encoding]::UTF8

function Num($o, $name) {
    if ($null -eq $o) { return $null }
    $p = $o.CimInstanceProperties[$name]
    if ($null -eq $p -or $null -eq $p.Value) { return $null }
    return [long]$p.Value
}

$list = New-Object System.Collections.ArrayList
foreach ($d in @(Get-PhysicalDisk)) {
    $bus = Num $d 'BusType'
    # 14 virtuel, 15 fichier monté, 16 espaces de stockage, 9 iSCSI
    if (@(9, 14, 15, 16) -contains $bus) { continue }
    $c = $null
    try { $c = $d | Get-StorageReliabilityCounter -ErrorAction Stop } catch {}
    $errors = $null
    foreach ($n in 'ReadErrorsUncorrected', 'WriteErrorsUncorrected') {
        $v = Num $c $n
        if ($null -ne $v) { $errors = [long]$errors + $v }
    }
    [void]$list.Add([pscustomobject]@{
        device      = [string]$d.DeviceId
        model       = [string]$d.FriendlyName
        serial      = [string]$d.SerialNumber
        bus         = $bus
        media       = Num $d 'MediaType'
        size        = Num $d 'Size'
        health      = Num $d 'HealthStatus'
        temperature = Num $c 'Temperature'
        hours       = Num $c 'PowerOnHours'
        wear        = Num $c 'Wear'
        uncorrected = $errors
    })
}
$payload = [pscustomobject]@{ disks = @($list) }
Write-Output ('##PW_JSON##' + ($payload | ConvertTo-Json -Depth 4 -Compress))
