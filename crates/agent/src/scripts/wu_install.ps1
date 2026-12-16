# Homeostat — installation de mises à jour Windows Update ciblées
# Le paramètre $PW (injecté par l'agent) contient : ids = UpdateID à installer.
$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'
[Console]::OutputEncoding = [System.Text.Encoding]::UTF8

$ids = @($PW.ids)
$session = New-Object -ComObject Microsoft.Update.Session
$session.ClientApplicationID = 'Homeostat'
$searcher = $session.CreateUpdateSearcher()
# Logiciels ET pilotes : le filtrage (bannissements, sélection) est fait par l'agent via $PW.ids
$result = $searcher.Search("IsInstalled=0 and IsHidden=0")

$toDownload = New-Object -ComObject Microsoft.Update.UpdateColl
foreach ($u in $result.Updates) {
    if ($ids -contains [string]$u.Identity.UpdateID) {
        if (-not $u.EulaAccepted) { $u.AcceptEula() }
        [void]$toDownload.Add($u)
        Write-Output ("[WU] sélectionnée : " + $u.Title)
    }
}

$results = New-Object System.Collections.ArrayList
if ($toDownload.Count -gt 0) {
    $downloader = $session.CreateUpdateDownloader()
    $downloader.Updates = $toDownload
    $d = $downloader.Download()
    Write-Output ("[WU] téléchargement terminé (ResultCode={0})" -f [int]$d.ResultCode)

    $toInstall = New-Object -ComObject Microsoft.Update.UpdateColl
    foreach ($u in $toDownload) {
        if ($u.IsDownloaded) { [void]$toInstall.Add($u) }
        else {
            Write-Output ("[WU] non téléchargée : " + $u.Title)
            [void]$results.Add([pscustomobject]@{ id = [string]$u.Identity.UpdateID; title = [string]$u.Title; code = 4; hresult = 0 })
        }
    }
    if ($toInstall.Count -gt 0) {
        $installer = $session.CreateUpdateInstaller()
        $installer.Updates = $toInstall
        $r = $installer.Install()
        Write-Output ("[WU] installation terminée (ResultCode={0}, RebootRequired={1})" -f [int]$r.ResultCode, $r.RebootRequired)
        for ($i = 0; $i -lt $toInstall.Count; $i++) {
            $ur = $r.GetUpdateResult($i)
            $u = $toInstall.Item($i)
            # 2 = réussi, 3 = réussi avec erreurs, 4 = échec, 5 = annulé
            Write-Output ("[WU] {0} -> {1} (0x{2:X8})" -f $u.Title, [int]$ur.ResultCode, $ur.HResult)
            [void]$results.Add([pscustomobject]@{ id = [string]$u.Identity.UpdateID; title = [string]$u.Title; code = [int]$ur.ResultCode; hresult = [int64]$ur.HResult })
        }
    }
} else {
    Write-Output "[WU] aucune mise à jour correspondante (déjà installée ?)"
}

$reboot = $false
try { $reboot = [bool](New-Object -ComObject Microsoft.Update.SystemInfo).RebootRequired } catch {}
$payload = [pscustomobject]@{ results = @($results); reboot_required = $reboot }
Write-Output ('##PW_JSON##' + ($payload | ConvertTo-Json -Depth 4 -Compress))
