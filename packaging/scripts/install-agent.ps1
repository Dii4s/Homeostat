# =============================================================================
#  Patchwarden — installation de l'agent Windows
#  Servi par le serveur sur https://<serveur>:7171/install.ps1 et chargé par la
#  commande générée dans l'interface (Hosts -> Ajouter -> Windows), qui épingle
#  le certificat du serveur avant le téléchargement.
#  Utilisation manuelle (PowerShell administrateur) :
#    . .\install-agent.ps1
#    Install-PatchwardenAgent -Server https://srv:7171 -Token XXX -CaFingerprint sha256:...
# =============================================================================

function Install-PatchwardenAgent {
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

    $svcName = 'PatchwardenAgent'
    $bin = Join-Path $env:ProgramFiles 'Patchwarden'
    $data = Join-Path $env:ProgramData 'Patchwarden'
    $exe = Join-Path $bin 'patchwarden-agent.exe'

    New-Item -ItemType Directory -Force -Path $bin, $data, (Join-Path $data 'logs') | Out-Null
    # Données (clé privée, certificats) : SYSTEM + Administrateurs uniquement (SID indépendants de la langue)
    & icacls.exe $data /inheritance:r /grant:r '*S-1-5-18:(OI)(CI)F' '*S-1-5-32-544:(OI)(CI)F' | Out-Null

    $existing = Get-Service -Name $svcName -ErrorAction SilentlyContinue
    if ($existing -and $existing.Status -ne 'Stopped') {
        Write-Host '[patchwarden] arrêt du service existant'
        Stop-Service -Name $svcName -Force
        Start-Sleep -Seconds 2
    }

    if ($ExePath) {
        Copy-Item -Force $ExePath $exe
    } else {
        $url = "$($Server.TrimEnd('/'))/downloads/patchwarden-agent-windows-amd64.exe"
        Write-Host "[patchwarden] téléchargement de $url"
        (New-Object Net.WebClient).DownloadFile($url, $exe)
    }
    Unblock-File -Path $exe -ErrorAction SilentlyContinue

    Write-Host '[patchwarden] enrôlement auprès du serveur'
    & $exe enroll --force --server $Server --token $Token --ca-fingerprint $CaFingerprint
    if ($LASTEXITCODE -ne 0) { throw "Échec de l'enrôlement (code $LASTEXITCODE)" }

    if (-not $existing) {
        & $exe service install
        if ($LASTEXITCODE -ne 0) { throw "Échec de l'installation du service (code $LASTEXITCODE)" }
    }
    Start-Service -Name $svcName
    Start-Sleep -Seconds 2
    $s = Get-Service -Name $svcName
    if ($s.Status -eq 'Running') {
        Write-Host "[patchwarden] agent installé et démarré. Journaux : $data\logs" -ForegroundColor Green
    } else {
        throw "Le service $svcName ne démarre pas (état : $($s.Status)). Consultez $data\logs"
    }
}

function Uninstall-PatchwardenAgent {
    $ErrorActionPreference = 'Stop'
    $exe = Join-Path $env:ProgramFiles 'Patchwarden\patchwarden-agent.exe'
    if (Test-Path $exe) { & $exe service uninstall }
    Remove-Item -Recurse -Force (Join-Path $env:ProgramFiles 'Patchwarden') -ErrorAction SilentlyContinue
    Write-Host '[patchwarden] agent désinstallé (données conservées dans ProgramData\Patchwarden)'
}
