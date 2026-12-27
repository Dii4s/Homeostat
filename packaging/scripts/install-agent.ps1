# =============================================================================
#  Homeostat — installation de l'agent Windows
#  Servi par le serveur sur https://<serveur>:7171/install.ps1 et chargé par la
#  commande générée dans l'interface (Hosts -> Ajouter -> Windows), qui épingle
#  le certificat du serveur avant le téléchargement.
#  Utilisation manuelle (PowerShell administrateur) :
#    . .\install-agent.ps1
#    Install-HomeostatAgent -Server https://srv:7171 -Token XXX -CaFingerprint sha256:...
# =============================================================================

# Lance « --version » : renvoie '' si l'exe répond, sinon la raison. Un exe bloqué, abîmé ou qui
# plante est ainsi vu avant de toucher à l'agent en place.
function Test-HomeostatExe([string] $Path) {
    try {
        $global:LASTEXITCODE = 0
        $out = (& $Path --version) -join ' '
        if ($LASTEXITCODE -ne 0) { return ('code {0} (0x{0:X8})' -f $LASTEXITCODE) }
        if ($out -notmatch '^homeostat-agent \d') { return "réponse inattendue : $out" }
        return ''
    } catch { return $_.Exception.GetBaseException().Message.TrimEnd('.', ' ') }
}

function Stop-HomeostatService([string] $Name) {
    $s = Get-Service -Name $Name -ErrorAction SilentlyContinue
    if ($s -and $s.Status -ne 'Stopped') {
        Stop-Service -Name $Name -Force
        $s.WaitForStatus('Stopped', [TimeSpan]::FromSeconds(30))
    }
}

# Démarre le service et vérifie qu'il tient quelques secondes.
function Start-HomeostatService([string] $Name) {
    Start-Service -Name $Name
    foreach ($i in 1..5) {
        Start-Sleep -Seconds 1
        $state = (Get-Service -Name $Name).Status
        if ($state -ne 'Running') { throw "Le service $Name ne reste pas démarré (état : $state)" }
    }
}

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
    $new = Join-Path $bin 'homeostat-agent.new.exe'
    $old = Join-Path $bin 'homeostat-agent.old.exe'

    New-Item -ItemType Directory -Force -Path $bin, $data, (Join-Path $data 'logs') | Out-Null
    # Données (clé privée, certificats) : SYSTEM + Administrateurs uniquement (SID indépendants de la langue)
    & icacls.exe $data /inheritance:r /grant:r '*S-1-5-18:(OI)(CI)F' '*S-1-5-32-544:(OI)(CI)F' | Out-Null

    # Installation précédente coupée entre les deux renommages : l'ancien exe reprend sa place.
    if ((Test-Path $old) -and -not (Test-Path $exe)) { Move-Item -Force $old $exe }
    Remove-Item -Force $new, $old -ErrorAction SilentlyContinue

    # 1. Nouvel exe à côté de l'ancien, essayé pendant que l'agent en place tourne encore.
    if ($ExePath) {
        Copy-Item -Force $ExePath $new
    } else {
        $url = "$($Server.TrimEnd('/'))/downloads/homeostat-agent-windows-amd64.exe"
        Write-Host "[homeostat] téléchargement de $url"
        (New-Object Net.WebClient).DownloadFile($url, $new)
    }
    Unblock-File -Path $new -ErrorAction SilentlyContinue
    $why = Test-HomeostatExe $new
    if ($why) {
        Remove-Item -Force $new -ErrorAction SilentlyContinue
        throw "Le nouvel agent ne démarre pas sur cette machine : $why. Rien n'a été changé."
    }

    # 2. Remplacement ; au moindre échec ensuite, l'ancien exe revient.
    $service = Get-Service -Name $svcName -ErrorAction SilentlyContinue
    $wasRunning = $service -and $service.Status -ne 'Stopped'
    $swapped = $false
    try {
        if ($wasRunning) { Write-Host '[homeostat] arrêt du service existant' }
        Stop-HomeostatService $svcName
        if (Test-Path $exe) { Move-Item -Force $exe $old }
        $swapped = $true
        Move-Item -Force $new $exe

        Write-Host '[homeostat] enrôlement auprès du serveur'
        # Jeton passé par variable d'environnement : absent de la ligne de commande visible.
        $env:HOMEOSTAT_ENROLL_TOKEN = $Token
        try { & $exe enroll --force --server $Server --ca-fingerprint $CaFingerprint }
        finally { Remove-Item Env:\HOMEOSTAT_ENROLL_TOKEN -ErrorAction SilentlyContinue }
        if ($LASTEXITCODE -ne 0) { throw "Échec de l'enrôlement (code $LASTEXITCODE)" }

        if (-not $service) {
            & $exe service install
            if ($LASTEXITCODE -ne 0) { throw "Échec de l'installation du service (code $LASTEXITCODE)" }
        }
        Start-HomeostatService $svcName
    } catch {
        $failure = $_.Exception.Message
        $state = "Consultez $data\logs"
        try {
            if ($swapped -and (Test-Path $old)) {
                Stop-HomeostatService $svcName
                Move-Item -Force $old $exe
                $state = 'L''ancien agent a été remis en place'
            }
            if ($wasRunning) {
                Start-HomeostatService $svcName
                $state += ', son service tourne'
            }
        } catch { $state += ", mais son service ne démarre pas : $($_.Exception.Message)" }
        throw "$failure. $state."
    } finally {
        Remove-Item -Force $new -ErrorAction SilentlyContinue
    }
    Remove-Item -Force $old -ErrorAction SilentlyContinue
    Write-Host "[homeostat] agent installé et démarré. Journaux : $data\logs" -ForegroundColor Green
}

function Uninstall-HomeostatAgent {
    $ErrorActionPreference = 'Stop'
    $exe = Join-Path $env:ProgramFiles 'Homeostat\homeostat-agent.exe'
    if (Test-Path $exe) { & $exe service uninstall }
    Remove-Item -Recurse -Force (Join-Path $env:ProgramFiles 'Homeostat') -ErrorAction SilentlyContinue
    Write-Host '[homeostat] agent désinstallé (données conservées dans ProgramData\Homeostat)'
}
