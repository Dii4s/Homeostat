# =============================================================================
#  Essai réel de l'agent et de install-agent.ps1 sous Windows (PowerShell 5.1, administrateur).
#  Lancé par la CI sur windows-latest ; MACHINE JETABLE UNIQUEMENT : installe, casse et
#  désinstalle le service HomeostatAgent.
#    -Agent      exe à essayer
#    -ServerExe  serveur compilé pour Windows (pour l'essai seulement)
#    -Old        le même agent dans une version antérieure, à mettre à jour depuis l'interface
#    -Previous   exe d'une version publiée, pour essayer la mise à jour
# =============================================================================
param(
    [Parameter(Mandatory)] [string] $Agent,
    [Parameter(Mandatory)] [string] $ServerExe,
    [string] $Previous,
    [Parameter(Mandatory)] [string] $Old
)
$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'
$exe = Join-Path $env:ProgramFiles 'Homeostat\homeostat-agent.exe'
if (Get-Service HomeostatAgent -ErrorAction SilentlyContinue) { throw 'Un agent est déjà installé ici : essai refusé.' }

function Step([string] $t) { Write-Host "`n== $t" -ForegroundColor Cyan }
function Check([bool] $ok, [string] $what) {
    if (-not $ok) { throw "ÉCHEC : $what" }
    Write-Host "  ok  $what"
}
function Hash([string] $p) { (Get-FileHash $p -Algorithm SHA256).Hash }
function Running { (Get-Service HomeostatAgent -ErrorAction SilentlyContinue).Status -eq 'Running' }

Step "L'exe démarre (3 fois)"
$version = ''
foreach ($i in 1..3) {
    $version = (& $Agent --version) -join ' '
    Check ($LASTEXITCODE -eq 0 -and $version -match '^homeostat-agent \d') "--version : « $version », code $LASTEXITCODE"
}
$version = $version.Split(' ')[1]

# --- Serveur local ------------------------------------------------------------
$work = Join-Path $env:TEMP ('homeostat-essai-' + [guid]::NewGuid().ToString('N'))
$served = Join-Path $work 'agents\homeostat-agent-windows-amd64.exe'
New-Item -ItemType Directory -Force "$work\data", "$work\log", "$work\agents" | Out-Null
$env:HOMEOSTAT_CONFIG = "$work\absent.toml"
$env:HOMEOSTAT_SERVER__DATA_DIR = "$work\data"
$env:HOMEOSTAT_SERVER__DOWNLOADS_DIR = "$work\agents"
$env:HOMEOSTAT_SERVER__PUBLIC_HOST = 'localhost'
$env:HOMEOSTAT_SERVER__WEB_LISTEN = '127.0.0.1:7272'
$env:HOMEOSTAT_LOG__DIR = "$work\log"
$env:HOMEOSTAT_WEB__TLS = 'off'
$server = Start-Process $ServerExe run -PassThru -NoNewWindow -RedirectStandardOutput "$work\out.txt" -RedirectStandardError "$work\err.txt"
$null = $server.Handle

$api = 'http://127.0.0.1:7272/api'
function Api([string] $method, [string] $path, $body) {
    $a = @{ Method = $method; Uri = "$api$path"; WebSession = $script:web; Headers = @{ 'X-CSRF-Token' = $script:csrf }; UseBasicParsing = $true }
    if ($body) { $a.Body = [Text.Encoding]::UTF8.GetBytes(($body | ConvertTo-Json)); $a.ContentType = 'application/json' }
    Invoke-RestMethod @a
}
function Login([string] $password) {
    $script:csrf = ''
    $script:web = New-Object Microsoft.PowerShell.Commands.WebRequestSession
    $script:csrf = (Api POST '/auth/login' @{ username = 'admin'; password = $password }).csrf
}
# Attend un signe de vie du host postérieur à la dernière installation, avec la version voulue.
function Wait-Online([string] $id, [string] $v) {
    foreach ($i in 1..100) {
        $h = (Api GET "/hosts/$id").host
        if ($h.last_seen -and [DateTimeOffset]::Parse($h.last_seen) -gt $script:since -and $h.agent_version -eq $v) { return $true }
        Start-Sleep 1
    }
    Write-Host "  vu le $($h.last_seen), installation finie le $($script:since.ToString('o')), version $($h.agent_version)"
    return $false
}
# Lance la commande affichée par l'interface, dans un nouveau PowerShell, comme un administrateur.
function Install([string] $command) {
    # Message sur une seule ligne : PowerShell coupe les erreurs à la largeur de la console.
    Set-Content "$work\cmd.ps1" "try { $command } catch { Write-Output `$_.Exception.Message; exit 1 }" -Encoding UTF8
    $ErrorActionPreference = 'Continue'
    $out = & powershell.exe -NoProfile -ExecutionPolicy Bypass -File "$work\cmd.ps1" 2>&1 | ForEach-Object { "$_" }
    $code = $LASTEXITCODE
    $script:since = [DateTimeOffset]::UtcNow
    $out | ForEach-Object { Write-Host "  | $_" }
    return @{ ok = ($code -eq 0); text = ($out -join ' ') -replace '\s+', ' ' }
}
# Après un échec : même exe, service démarré, aucun reste.
function Check-Kept([string] $hash, [string] $id, [string] $v) {
    Check ((Hash $exe) -eq $hash) "l'ancien exe est en place"
    Check (Running) 'son service tourne'
    Check (@(Get-ChildItem (Split-Path $exe)).Count -eq 1) 'aucun fichier de travail ne reste'
    Check (Wait-Online $id $v) "le host est en ligne en $v"
}

try {
    foreach ($i in 1..60) {
        try { Invoke-RestMethod 'http://127.0.0.1:7272/healthz' -UseBasicParsing | Out-Null; break } catch { Start-Sleep 1 }
    }
    $first = (Get-Content "$work\data\initial-admin-password" -Raw).Trim()
    Login $first
    $password = 'Essai-' + [guid]::NewGuid().ToString('N')
    Api POST '/me/password' @{ current = $first; new = $password } | Out-Null
    Login $password
    $r = Api POST '/hosts' @{ name = 'essai-windows'; os = 'windows' }
    $id = $r.host.id
    $command = $r.enroll.commands[0].windows

    Step 'Exe défectueux sur une machine sans agent'
    Set-Content $served 'ceci n''est pas un programme'
    $r = Install $command
    Check (-not $r.ok) "l'installation échoue"
    Check ($r.text -match 'pas sur cette machine') 'le message donne la raison'
    Check (-not (Test-Path $exe)) 'rien n''est installé'

    $start = $version
    if ($Previous) {
        Copy-Item -Force $Previous $served
        $start = ((& $Previous --version) -join ' ').Split(' ')[1]
    } else { Copy-Item -Force $Agent $served }

    Step "Première installation ($start)"
    $r = Install $command
    Check $r.ok "l'installation réussit"
    Check (Running) 'le service tourne'
    Check (Wait-Online $id $start) "le host est en ligne en $start"
    $hash = Hash $exe

    Step 'Mise à jour avec un exe illisible'
    Set-Content $served 'ceci n''est pas un programme'
    $r = Install $command
    Check (-not $r.ok) "l'installation échoue"
    Check-Kept $hash $id $start

    Step 'Mise à jour avec un exe qui s''arrête sur une erreur'
    Add-Type -OutputType ConsoleApplication -OutputAssembly "$work\plante.exe" -TypeDefinition 'class P { static int Main(string[] a) { return -1073741819; } }'
    Copy-Item -Force "$work\plante.exe" $served
    $r = Install $command
    Check (-not $r.ok) "l'installation échoue"
    Check ($r.text -match '0xC0000005') 'le code d''erreur est affiché'
    Check-Kept $hash $id $start

    Step 'Mise à jour avec un exe qui répond, mais dont le service ne démarre pas'
    Add-Type -OutputType ConsoleApplication -OutputAssembly "$work\creux.exe" -TypeDefinition 'class Q { static int Main(string[] a) { if (a.Length > 0 && a[0] == "--version") System.Console.WriteLine("homeostat-agent 9.9.9"); return 0; } }'
    Copy-Item -Force "$work\creux.exe" $served
    $r = Install $command
    Check (-not $r.ok) "l'installation échoue"
    Check ($r.text -match 'ancien agent a .t. remis en place') 'le message le dit'
    Check-Kept $hash $id $start

    Step "Mise à jour vers la $version avec un jeton refusé"
    Copy-Item -Force $Agent $served
    $token = [regex]::Match($command, "-Token '([^']+)'").Groups[1].Value
    $r = Install $command.Replace($token, 'jeton-invalide')
    Check (-not $r.ok) "l'installation échoue"
    Check-Kept $hash $id $start

    Step "Mise à jour vers la $version"
    $r = Install $command
    Check $r.ok "l'installation réussit"
    Check ((Hash $exe) -eq (Hash $Agent)) 'le nouvel exe est en place'
    Check (@(Get-ChildItem (Split-Path $exe)).Count -eq 1) 'aucun fichier de travail ne reste'
    Check (Running) 'le service tourne'
    Check (Wait-Online $id $version) "le host est en ligne en $version"

    Step 'Réparation : exe en place qui plante, service arrêté (cas laissé par la 0.3.6)'
    Stop-Service HomeostatAgent -Force
    Start-Sleep 2
    Copy-Item -Force "$work\plante.exe" $exe
    $r = Install $command
    Check $r.ok "l'installation réussit"
    Check ((Hash $exe) -eq (Hash $Agent)) 'le nouvel exe est en place'
    Check (Running) 'le service tourne'
    Check (Wait-Online $id $version) "le host est en ligne en $version"

    Step "Fichiers d'installation refermés une fois l'agent installé"
    function Served { (@('install.ps1', 'api/v1/downloads', 'downloads/homeostat-agent-windows-amd64.exe') | ForEach-Object { & curl.exe -sk -o NUL -w '%{http_code}' "https://localhost:7171/$_" }) -join ' ' }
    $got = Served
    Check ($got -eq '200 200 200') "installation récente : $got"
    Set-Content "$work\ferme.py" "import sqlite3,sys; c=sqlite3.connect(sys.argv[1],timeout=20); c.execute('UPDATE hosts SET enrolled_at = ?', ('2026-01-01T00:00:00Z',)); c.commit()"
    & python "$work\ferme.py" "$work\data\homeostat.db"
    $got = Served
    Check ($got -eq '404 404 404') "ensuite : $got"

    # Fichiers fermés : seul le certificat de l'agent les ouvre.
    Step "Mise à jour depuis l'interface"
    $was = ((& $Old --version) -join ' ').Split(' ')[1]
    Stop-Service HomeostatAgent -Force
    Start-Sleep 2
    Copy-Item -Force $Old $exe
    $hash = Hash $exe
    Start-Service HomeostatAgent
    # Connu du serveur au premier inventaire (Windows Update : parfois plusieurs minutes).
    foreach ($i in 1..300) { $h = (Api GET "/hosts/$id").host; if ($h.agent_version -eq $was) { break }; Start-Sleep 2 }
    Check ($h.agent_version -eq $was -and $h.self_update -and $h.agent_old) "le host est en $was, à mettre à jour"
    function Update-Agent([string] $wanted) {
        $job = (Api POST "/hosts/$id/actions" @{ action = 'agent' }).job_id
        foreach ($i in 1..360) { $j = Api GET "/jobs/$job"; if ($j.status -in 'success', 'failed', 'cancelled') { break }; Start-Sleep 2 }
        "$($j.error)`n$($j.output)" -split "`n" | ForEach-Object { Write-Host "  | $_" }
        Check ($j.status -eq $wanted) "bilan : $($j.status)"
        return $j
    }
    Add-Type -OutputType ConsoleApplication -OutputAssembly "$work\muet.exe" -TypeDefinition ('class R { static int Main(string[] a) { if (a.Length > 0 && a[0] == "--version") System.Console.WriteLine("homeostat-agent VERSION"); return 0; } }'.Replace('VERSION', $version))
    Copy-Item -Force "$work\muet.exe" $served
    $j = Update-Agent 'failed'
    # Sans les accents : PowerShell 5.1 ne lit pas les réponses en UTF-8.
    Check ($j.error -match "l'agent $([regex]::Escape($was)) a .+ remis en place") 'le message le dit'
    $script:since = [DateTimeOffset]::UtcNow
    Check-Kept $hash $id $was

    Copy-Item -Force $Agent $served
    $j = Update-Agent 'success'
    $script:since = [DateTimeOffset]::UtcNow
    Check ((Hash $exe) -eq (Hash $Agent)) 'le nouvel exe est en place'
    Check (Running) 'le service tourne'
    foreach ($i in 1..300) { if ((Api GET "/hosts/$id").host.agent_version -eq $version) { break }; Start-Sleep 2 }
    Check (Wait-Online $id $version) "le host est en ligne en $version"
    foreach ($i in 1..30) { if (-not (Test-Path "$env:ProgramData\Homeostat\update")) { break }; Start-Sleep 1 }
    Check (-not (Test-Path "$env:ProgramData\Homeostat\update")) 'aucun fichier de travail ne reste'
    Check (@(Get-ChildItem (Split-Path $exe)).Count -eq 1) 'l''ancien exe est retiré'

    Step 'Inventaire (indicatif : dépend de Windows Update sur la machine)'
    foreach ($i in 1..90) {
        $h = (Api GET "/hosts/$id").host
        if ($h.last_inventory_at) { break }
        Start-Sleep 2
    }
    if ($h.last_inventory_at) {
        Write-Host "  $($h.os_name) $($h.os_version) : $($h.package_count) applications, $($h.pending_updates) MAJ"
        $hw = $h.hardware | ConvertFrom-Json
        Write-Host "  $($h.hardware)"
        Check ($hw.threads -eq [Environment]::ProcessorCount -and $hw.cores -ge 1 -and $hw.cpu) 'le processeur est relevé'
        Check ($hw.memory_bytes -gt 1GB -and $hw.memory_available_bytes -lt $hw.memory_bytes) 'la mémoire est relevée'
        Write-Host "  avertissements : $($h.warnings) $($h.update_error)"
    } else { Write-Host '  pas encore reçu après 3 minutes' }

    Step 'Désinstallation'
    . (Join-Path $PSScriptRoot '..\scripts\install-agent.ps1')
    Uninstall-HomeostatAgent
    Check (-not (Get-Service HomeostatAgent -ErrorAction SilentlyContinue)) 'le service est supprimé'
    Check (-not (Test-Path $exe)) 'l''exe est supprimé'
    Write-Host "`nTout est bon." -ForegroundColor Green
} catch {
    Write-Host "`n$_" -ForegroundColor Red
    foreach ($f in @("$work\out.txt", "$work\err.txt") + @(Get-ChildItem "$env:ProgramData\Homeostat\logs" -ErrorAction SilentlyContinue | ForEach-Object FullName)) {
        Write-Host "--- $f"; Get-Content $f -Tail 25 -Encoding UTF8 -ErrorAction SilentlyContinue
    }
    exit 1
} finally {
    if (-not $server.HasExited) { $server.Kill() }
}
