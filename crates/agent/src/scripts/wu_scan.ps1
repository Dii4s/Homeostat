# Homeostat — recherche des mises à jour Windows Update (API Windows Update Agent)
$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'
[Console]::OutputEncoding = [System.Text.Encoding]::UTF8

# GUID de catégories (indépendants de la langue)
$SecurityCat = '0fa1201d-4330-4fa8-8ae9-b877473b6441'
$CriticalCat = 'e6cf1350-c01b-414d-a61f-263d14d133b4'
# Définitions antivirus (Defender)
$DefinitionsCat = 'e0789628-ce08-4437-be74-2495b842f43b'
$UpgradesCat = '3689bdc8-b205-4af4-8d4a-a63924c5e9d5'   # mises à niveau de fonctionnalité
# Titres des préversions / mises à jour de fonctionnalité (anglais + français)
$PreviewRx = '(?i)\bpreview\b|pr[ée]version|version pr[ée]liminaire|aper[çc]u'
$UpgradeRx = '(?i)feature update|mise [àa] jour des fonctionnalit[ée]s|mise [àa] niveau de fonctionnalit[ée]'

$session = New-Object -ComObject Microsoft.Update.Session
$session.ClientApplicationID = 'Homeostat'
$searcher = $session.CreateUpdateSearcher()
$searcher.Online = $true
# Logiciels ET pilotes (Type 2) : les pilotes sont classés « driver » et bannissables.
$result = $searcher.Search("IsInstalled=0 and IsHidden=0")

$list = New-Object System.Collections.ArrayList
foreach ($u in $result.Updates) {
    $catIds = @($u.Categories | ForEach-Object { $_.CategoryID })
    $isSec = ($catIds -contains $SecurityCat) -or ($catIds -contains $CriticalCat) -or ($catIds -contains $DefinitionsCat) -or (-not [string]::IsNullOrEmpty($u.MsrcSeverity))
    $kbs = @($u.KBArticleIDs | ForEach-Object { "KB$_" }) -join ','
    $cat = ''
    if ([int]$u.Type -eq 2) { $cat = 'driver' }
    elseif (($catIds -contains $UpgradesCat) -or ($u.Title -match $UpgradeRx)) { $cat = 'upgrade' }
    elseif (($u.Title -match $PreviewRx) -or ([bool]$u.BrowseOnly -and -not $isSec)) { $cat = 'preview' }
    [void]$list.Add([pscustomobject]@{
        id       = [string]$u.Identity.UpdateID
        title    = [string]$u.Title
        kb       = $kbs
        severity = [string]$u.MsrcSeverity
        security = [bool]$isSec
        category = $cat
    })
}

$reboot = $false
try { $reboot = [bool](New-Object -ComObject Microsoft.Update.SystemInfo).RebootRequired } catch {}

$payload = [pscustomobject]@{ updates = @($list); reboot_required = $reboot }
Write-Output ('##PW_JSON##' + ($payload | ConvertTo-Json -Depth 4 -Compress))
