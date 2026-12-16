# =============================================================================
#  Homeostat — installation de l'agent Windows
#  Servi par le serveur sur https://<serveur>:7171/install.ps1 et chargé par la
#  commande générée dans l'interface (Hosts -> Ajouter -> Windows), qui épingle
#  le certificat du serveur avant le téléchargement.
#  Utilisation manuelle (PowerShell administrateur) :
#    . .\install-agent.ps1
#    Install-HomeostatAgent -Server https://srv:7171 -Token XXX -CaFingerprint sha256:...
# =============================================================================

function Install-HomeostatAgent {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)] [string] $Server,
        [Parameter(Mandatory)] [string] $Token,
        [Parameter(Mandatory)] [string] $CaFingerprint,
        # Binaire local (installation hors ligne) au lieu du téléchargement
        [string] $ExePath
    )
    $ErrorActionPreference = 'Stop'
    $ProgressPreference = 'SilentlyContinue'

    $principal = New-Object Security.Principal.WindowsPrincipal([Security.Principal.WindowsIdentity]::GetCurrent())
    if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
        throw 'Lancez PowerShell en tant qu''administrateur.'
    }

    $svcName = 'HomeostatAgent'
    $bin = Join-Path $env:ProgramFiles 'Homeostat'
    $data = Join-Path $env:ProgramData 'Homeostat'
    $exe = Join-Path $bin 'homeostat-agent.exe'

    New-Item -ItemType Directory -Force -Path $bin, $data, (Join-Path $data 'logs') | Out-Null
    # Données (clé privée, certificats) : SYSTEM + Administrateurs uniquement (SID indépendants de la langue)
    & icacls.exe $data /inheritance:r /grant:r '*S-1-5-18:(OI)(CI)F' '*S-1-5-32-544:(OI)(CI)F' | Out-Null

    $existing = Get-Service -Name $svcName -ErrorAction SilentlyContinue
    if ($existing -and $existing.Status -ne 'Stopped') {
        Write-Host '[homeostat] arrêt du service existant'
        Stop-Service -Name $svcName -Force
        Start-Sleep -Seconds 2
    }

    if ($ExePath) {
        Copy-Item -Force $ExePath $exe
    } else {
        $url = "$($Server.TrimEnd('/'))/downloads/homeostat-agent-windows-amd64.exe"
        Write-Host "[homeostat] téléchargement de $url"
        (New-Object Net.WebClient).DownloadFile($url, $exe)
    }
    Unblock-File -Path $exe -ErrorAction SilentlyContinue

    Write-Host '[homeostat] enrôlement auprès du serveur'
    # Jeton passé par variable d'environnement : absent de la ligne de commande visible.
    $env:HOMEOSTAT_ENROLL_TOKEN = $Token
    try { & $exe enroll --force --server $Server --ca-fingerprint $CaFingerprint }
    finally { Remove-Item Env:\HOMEOSTAT_ENROLL_TOKEN -ErrorAction SilentlyContinue }
    if ($LASTEXITCODE -ne 0) { throw "Échec de l'enrôlement (code $LASTEXITCODE)" }

    if (-not $existing) {
        & $exe service install
        if ($LASTEXITCODE -ne 0) { throw "Échec de l'installation du service (code $LASTEXITCODE)" }
    }
    Start-Service -Name $svcName
    Start-Sleep -Seconds 2
    $s = Get-Service -Name $svcName
    if ($s.Status -eq 'Running') {
        Write-Host "[homeostat] agent installé et démarré. Journaux : $data\logs" -ForegroundColor Green
    } else {
        throw "Le service $svcName ne démarre pas (état : $($s.Status)). Consultez $data\logs"
    }
}

function Uninstall-HomeostatAgent {
    $ErrorActionPreference = 'Stop'
    $exe = Join-Path $env:ProgramFiles 'Homeostat\homeostat-agent.exe'
    if (Test-Path $exe) { & $exe service uninstall }
    Remove-Item -Recurse -Force (Join-Path $env:ProgramFiles 'Homeostat') -ErrorAction SilentlyContinue
    Write-Host '[homeostat] agent désinstallé (données conservées dans ProgramData\Homeostat)'
}
