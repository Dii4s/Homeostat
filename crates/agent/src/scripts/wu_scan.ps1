# Patchwarden — recherche des mises à jour Windows Update (API Windows Update Agent)
$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'
[Console]::OutputEncoding = [System.Text.Encoding]::UTF8

# GUID de catégories (indépendants de la langue)
$SecurityCat = '0fa1201d-4330-4fa8-8ae9-b877473b6441'
$CriticalCat = 'e6cf1350-c01b-414d-a61f-263d14d133b4'

$session = New-Object -ComObject Microsoft.Update.Session
$session.ClientApplicationID = 'Patchwarden'
$searcher = $session.CreateUpdateSearcher()
$searcher.Online = $true
$result = $searcher.Search("IsInstalled=0 and IsHidden=0 and Type='Software'")

$list = New-Object System.Collections.ArrayList
foreach ($u in $result.Updates) {
    $catIds = @($u.Categories | ForEach-Object { $_.CategoryID })
    $isSec = ($catIds -contains $SecurityCat) -or ($catIds -contains $CriticalCat) -or (-not [string]::IsNullOrEmpty($u.MsrcSeverity))
    $kbs = @($u.KBArticleIDs | ForEach-Object { "KB$_" }) -join ','
    [void]$list.Add([pscustomobject]@{
        id       = [string]$u.Identity.UpdateID
        title    = [string]$u.Title
        kb       = $kbs
        severity = [string]$u.MsrcSeverity
        security = [bool]$isSec
    })
}

$reboot = $false
try { $reboot = [bool](New-Object -ComObject Microsoft.Update.SystemInfo).RebootRequired } catch {}

$payload = [pscustomobject]@{ updates = @($list); reboot_required = $reboot }
Write-Output ('##PW_JSON##' + ($payload | ConvertTo-Json -Depth 4 -Compress))
