<#
.SYNOPSIS
    Fuehrt den kompletten Vergleich mit PingCastle in einem Schritt aus.

.DESCRIPTION
    1. Prueft, ob der Domain Controller erreichbar ist (LDAP, Port 389).
    2. Startet Run-Audit.ps1 (Bericht als CSV und HTML in reports\).
    3. Startet den PingCastle-Healthcheck. Ohne -PingCastleExe wird die neueste
       Version von GitHub nach reports\pingcastle\ heruntergeladen.
    4. Startet Compare-PingCastle.ps1 mit -Export.

    Alle Ergebnisse landen in reports\ und werden nicht ins Git-Repo uebernommen.

.PARAMETER Server
    DC oder Domaene. Ohne Angabe: die Domaene des angemeldeten Benutzers (z. B. direkt auf dem DC).

.PARAMETER Credential
    Optionale Anmeldedaten, wenn der Rechner nicht in der Domaene ist.

.PARAMETER PingCastleExe
    Pfad zu einer vorhandenen PingCastle.exe. Ohne Angabe wird PingCastle heruntergeladen.

.PARAMETER PingCastleVersion
    Release-Tag von PingCastle auf GitHub (siehe github.com/netwrix/pingcastle/releases). Ohne Angabe: das neueste Release.
    Fuer wiederholbare Tests eine feste Version angeben.

.PARAMETER PingCastleSha256
    Optional: erwarteter SHA256-Hash der ZIP-Datei. Stimmt er nicht, bricht das Skript ab.
    Der Hash jedes Downloads wird angezeigt und in reports\pingcastle\download.txt gespeichert.

    Zusaetzlich wird immer die digitale Signatur (Authenticode) von PingCastle.exe geprueft.

.EXAMPLE
    # Direkt auf einem Rechner in der Domaene (z. B. ueber die Proxmox-Konsole)
    .\Start-Vergleichstest.ps1

.EXAMPLE
    .\Start-Vergleichstest.ps1 -Server dc01.example.local -Credential (Get-Credential)
#>
[CmdletBinding()]
param(
    [string]$Server,
    [pscredential]$Credential,
    [string]$PingCastleExe,
    [string]$PingCastleVersion,
    [string]$PingCastleSha256
)

# Keine Fortschrittsbalken: In einer Sitzung ohne echte Konsole (z. B. vagrant powershell, WinRM, SSH)
# bricht der Balken von Import-Module ActiveDirectory sonst mit "Access is denied 0x5 ... console output buffer" ab.
$ProgressPreference = 'SilentlyContinue'

$reports = Join-Path $PSScriptRoot 'reports'
New-Item -ItemType Directory -Path $reports -Force | Out-Null

function Write-Schritt([string]$Text) {
    Write-Host ''
    Write-Host "=== $Text ===" -ForegroundColor Cyan
}

$adParameter = @{}
if ($Server)     { $adParameter['Server']     = $Server }
if ($Credential) { $adParameter['Credential'] = $Credential }

# Ziel fuer die Pruefungen: angegebener Server oder die eigene Domaene
$ziel = if ($Server) { $Server } elseif ($env:USERDNSDOMAIN) { $env:USERDNSDOMAIN } else { $null }
if (-not $ziel) { throw 'Kein Server angegeben und der Rechner ist in keiner Domaene. Bitte -Server angeben.' }

# --- 1. DC erreichbar? ---------------------------------------------------------
Write-Schritt "1/4 Verbindung zu $ziel pruefen"
$client = New-Object System.Net.Sockets.TcpClient
try {
    $verbunden = $client.ConnectAsync($ziel, 389).Wait(5000) -and $client.Connected
} catch {
    $verbunden = $false
} finally {
    $client.Dispose()
}
if (-not $verbunden) {
    throw "$ziel ist auf Port 389 (LDAP) nicht erreichbar. Laeuft der DC? Stimmt die Adresse?"
}
Write-Host "OK: $ziel antwortet auf Port 389."

# --- 2. Unsere Skripte ---------------------------------------------------------
Write-Schritt '2/4 Run-Audit'
$start = Get-Date
$global:LASTEXITCODE = 0
& (Join-Path $PSScriptRoot 'Run-Audit.ps1') @adParameter
if ($LASTEXITCODE -eq 1) {
    Write-Warning 'Mindestens ein Skript ist fehlgeschlagen (siehe Fehlerzeile im Bericht). Der Vergleich laeuft trotzdem weiter.'
}

# --- 3. PingCastle -------------------------------------------------------------
Write-Schritt '3/4 PingCastle-Healthcheck'
if (-not $PingCastleExe) {
    $pcOrdner = Join-Path $reports 'pingcastle'
    $PingCastleExe = Get-ChildItem $pcOrdner -Filter 'PingCastle.exe' -Recurse -ErrorAction SilentlyContinue |
        Select-Object -First 1 -ExpandProperty FullName
    if ($PingCastleExe -and ($PingCastleVersion -or $PingCastleSha256)) {
        # Version und Hash gelten nur fuer einen neuen Download
        Write-Warning "Es wird das schon vorhandene PingCastle in $pcOrdner verwendet (siehe download.txt). -PingCastleVersion und -PingCastleSha256 gelten nur fuer einen neuen Download. Fuer eine andere Version den Ordner loeschen."
    }
    if (-not $PingCastleExe) {
        Write-Host 'PingCastle wird von GitHub heruntergeladen ...'
        [Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12
        $api = if ($PingCastleVersion) { "https://api.github.com/repos/netwrix/pingcastle/releases/tags/$PingCastleVersion" }
               else { 'https://api.github.com/repos/netwrix/pingcastle/releases/latest' }
        $release = Invoke-RestMethod $api -ErrorAction Stop
        if (-not $PingCastleVersion) {
            Write-Warning "Keine -PingCastleVersion angegeben, verwende das neueste Release $($release.tag_name). Fuer wiederholbare Tests eine feste Version angeben."
        }
        $asset   = $release.assets | Where-Object { $_.name -like '*.zip' } | Select-Object -First 1
        if (-not $asset) { throw "Im PingCastle-Release $($release.tag_name) wurde keine ZIP-Datei gefunden." }
        $zip = Join-Path $reports 'pingcastle.zip'
        Invoke-WebRequest $asset.browser_download_url -OutFile $zip -UseBasicParsing -ErrorAction Stop

        # Hash anzeigen und, falls angegeben, pruefen
        $hash = (Get-FileHash $zip -Algorithm SHA256).Hash
        Write-Host "SHA256 von $($asset.name): $hash"
        if ($PingCastleSha256 -and $hash -ne $PingCastleSha256.Trim().ToUpperInvariant()) {
            Remove-Item $zip
            throw "SHA256 stimmt nicht: erwartet $PingCastleSha256, erhalten $hash. Download verworfen."
        }
        Expand-Archive $zip -DestinationPath $pcOrdner -Force -ErrorAction Stop
        Remove-Item $zip
        "Release: $($release.tag_name)`r`nDatei: $($asset.name)`r`nSHA256: $hash`r`nGeladen: $(Get-Date -Format 's')" |
            Out-File (Join-Path $pcOrdner 'download.txt') -Encoding utf8
        $PingCastleExe = Get-ChildItem $pcOrdner -Filter 'PingCastle.exe' -Recurse |
            Select-Object -First 1 -ExpandProperty FullName
        if (-not $PingCastleExe) {
            throw 'PingCastle.exe fehlt nach dem Entpacken. Hat der Virenschutz sie entfernt? Dann PingCastle von der Netwrix-Webseite laden und mit -PingCastleExe angeben.'
        }
        Write-Host "PingCastle $($release.tag_name) liegt in $pcOrdner"
    }
}
if (-not (Test-Path $PingCastleExe)) { throw "PingCastle.exe nicht gefunden: $PingCastleExe" }

# Digitale Signatur pruefen, bevor die Datei gestartet wird
$signatur = Get-AuthenticodeSignature -FilePath $PingCastleExe
if ($signatur.Status -ne 'Valid') {
    throw "Die Signatur von $PingCastleExe ist nicht gueltig ($($signatur.Status)). PingCastle wird nicht gestartet."
}
Write-Host "Signatur gueltig: $($signatur.SignerCertificate.Subject)"

$pcArgs = @('--healthcheck', '--server', $ziel)
if ($Credential) {
    # PingCastle nimmt das Passwort nur als Befehlszeilen-Argument an
    Write-Warning 'Das Passwort wird PingCastle auf der Befehlszeile uebergeben und ist waehrend des Laufs in der Prozessliste sichtbar. Besser auf einem Rechner in der Domaene ohne -Credential starten.'
    $pcArgs += @('--user', $Credential.UserName, '--password', $Credential.GetNetworkCredential().Password)
}

$vorher = Get-Date
Push-Location $reports
try {
    & $PingCastleExe @pcArgs
} finally {
    Pop-Location
}

$xml = Get-ChildItem $reports -Filter 'ad_hc_*.xml' |
    Where-Object { $_.LastWriteTime -ge $vorher.AddMinutes(-1) } |
    Sort-Object LastWriteTime -Descending | Select-Object -First 1
if (-not $xml) { throw "PingCastle hat keinen XML-Bericht (ad_hc_*.xml) in $reports erzeugt." }
Write-Host "PingCastle-Bericht: $($xml.Name)"

# --- 4. Vergleich ----------------------------------------------------------------
Write-Schritt '4/4 Vergleich mit PingCastle'
# Den CSV-Bericht von Schritt 2 wiederverwenden, statt das AD ein zweites Mal abzufragen
$csv = Get-ChildItem $reports -Filter 'audit_*.csv' |
    Where-Object { $_.LastWriteTime -ge $start.AddSeconds(-5) } |
    Sort-Object LastWriteTime -Descending | Select-Object -First 1
if (-not $csv) { throw 'Der CSV-Bericht von Run-Audit wurde nicht gefunden.' }
& (Join-Path $PSScriptRoot 'Compare-PingCastle.ps1') -PingCastleXml $xml.FullName -AuditCsv $csv.FullName -Export |
    Format-Table Regel, Ergebnis, Skript, SkriptAnzahl, PingCastle, PingCastleAnzahl -AutoSize

Write-Host ''
Write-Host "Fertig. Alle Berichte liegen in $reports" -ForegroundColor Green
