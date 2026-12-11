<#
.SYNOPSIS
    Startet alle Pruef-Skripte und speichert den Bericht als CSV und HTML in reports\.

.PARAMETER Testmodus
    Alle Skripte laufen mit Dummy-Daten, ohne AD.

.PARAMETER Server
    DC oder Domaene, wird an alle Skripte weitergereicht.

.PARAMETER Credential
    Anmeldedaten, werden an alle Skripte weitergereicht.

.PARAMETER Einfach
    Schlichter HTML-Bericht ohne Design (z. B. zum Ausdrucken).

.EXAMPLE
    .\Run-Audit.ps1 -Testmodus

.EXAMPLE
    .\Run-Audit.ps1 -Server dc01.example.local -Credential (Get-Credential)
#>
[CmdletBinding()]
param(
    [switch]$Einfach,
    [switch]$Testmodus,
    [string]$Server,
    [pscredential]$Credential
)

# Keine Fortschrittsbalken: In einer Sitzung ohne echte Konsole (z. B. vagrant powershell, WinRM, SSH)
# bricht der Balken von Import-Module ActiveDirectory sonst mit "Access is denied 0x5 ... console output buffer" ab.
$ProgressPreference = 'SilentlyContinue'

# =====================================================================
# Koffer fuer die AD-Befehle packen (Splatting)
# Nur hineinlegen, was beim Aufruf angegeben wurde.
# =====================================================================
$adParameter = @{}
if ($Server) {
    $adParameter["Server"] = $Server
}
if ($Credential) {
    $adParameter["Credential"] = $Credential
}

# 1. Befunde aller Pruef-Skripte auffangen
#    Jedes Skript laeuft fuer sich. Bricht eines ab, kommt eine Fehlerzeile
#    in den Bericht und die anderen Skripte laufen trotzdem weiter.
# Jeder Fehler haelt an, damit try/catch ihn faengt (keine stillen Fehler)
$ErrorActionPreference = 'Stop'
$skripte = @(
    'Skript1-Benutzerkonten.ps1'
    'Skript2-PrivilegierteGruppen.ps1'
    'Skript3-Kerberoasting-Delegation.ps1'
    'Skript4-PasswortRichtlinie.ps1'
    'Skript5-DomaenenHaertung.ps1'
)
$befunde = New-Object System.Collections.Generic.List[object]
$fehler  = 0

foreach ($skript in $skripte) {
    $pfad = Join-Path (Join-Path $PSScriptRoot 'scripts') $skript
    try {
        $ergebnis = & $pfad @adParameter -Testmodus:$Testmodus
        foreach ($b in @($ergebnis)) {
            if ($null -ne $b) { $befunde.Add($b) }
        }
    }
    catch {
        $fehler++
        Write-Warning "$skript ist fehlgeschlagen: $($_.Exception.Message)"
        $befunde.Add([PSCustomObject]@{
            Check           = 'Fehler'
            Objekt          = $skript
            Risiko          = 'Fehler'
            Beschreibung    = "Skript konnte nicht ausgefuehrt werden: $($_.Exception.Message)"
            PingCastleRegel = '-'
        })
    }
}

# Kopfzeile fuer den HTML-Bericht: Domaene, Datum, Anzahl nach Risiko
$domaene = if ($Testmodus) { 'Testmodus (Dummy-Daten)' }
           elseif ($Server) { $Server }
           elseif ($env:USERDNSDOMAIN) { $env:USERDNSDOMAIN }
           else { 'unbekannt' }
$anzahl = @{}
foreach ($stufe in 'Hoch', 'Mittel', 'Niedrig', 'Fehler') {
    $anzahl[$stufe] = @($befunde | Where-Object { $_.Risiko -eq $stufe }).Count
}
$kopf = "<h1>AD-Audit-Bericht</h1>" +
        "<p>Domaene: $([System.Net.WebUtility]::HtmlEncode($domaene)) | Erstellt am $(Get-Date -Format 'dd.MM.yyyy HH:mm')</p>" +
        "<p>$($befunde.Count) Befunde: Hoch $($anzahl['Hoch']), Mittel $($anzahl['Mittel']), Niedrig $($anzahl['Niedrig'])"
if ($fehler -gt 0) { $kopf += ", Fehler $fehler" }
$kopf += "</p>"

# 2. Ordner reports anlegen
$reportsOrdner = Join-Path $PSScriptRoot 'reports'
New-Item -ItemType Directory -Path $reportsOrdner -Force | Out-Null

# 3. Datum als Text in $datum legen
$datum = Get-Date -Format "yyyy-MM-dd_HH-mm"

# 4. Befunde als CSV speichern
# PowerShell 7: utf8BOM, -NoTypeInformation ist dort veraltet (Warnung).
# Windows PowerShell 5.1: UTF8 (mit BOM), -NoTypeInformation noetig.
$csvParameter = @{ Delimiter = ';' }
if ($PSVersionTable.PSVersion.Major -ge 6) { $csvParameter['Encoding'] = 'utf8BOM' }
else { $csvParameter['Encoding'] = 'UTF8'; $csvParameter['NoTypeInformation'] = $true }
$befunde | Export-Csv -Path (Join-Path $reportsOrdner "audit_$datum.csv") @csvParameter

# 5. Befunde als HTML speichern
$style = @'
<meta charset="utf-8">
<title>AD-Audit-Bericht</title>
<style>
  body  { font-family: "Segoe UI", Arial, sans-serif; color: #eadbc3; margin: 0; padding: 48px;
          min-height: 100vh;
          background: radial-gradient(ellipse at top, #2a1f19 0%, #1a1310 55%, #120c09 100%) fixed; }
      h1    { font-family: "Arial Rounded MT Bold", "Segoe UI", sans-serif; font-weight: 700; font-size: 34px; color: #da9a24; margin: 0 0 6px; letter-spacing: 0.02em; text-shadow: 0 2px 14px rgba(218,154,36,0.35); }
  p     { color: #f4e3c2; margin: 0 0 24px; }
  table { border-collapse: separate; border-spacing: 0; width: 100%;
          background: #241a15; border: 1px solid #4a372b; border-radius: 14px; overflow: hidden;
          box-shadow: 0 8px 24px rgba(0,0,0,0.45); }
  th    { background: #2d221c; color: #da9a24; text-align: left; padding: 12px 16px;
          font-size: 13px; text-transform: uppercase; letter-spacing: 0.05em; }
  td    { padding: 12px 16px; border-top: 1px solid #3a2b22; vertical-align: top; }
  tr:nth-child(even) td { background: #2a1f19; }
   tr { transition: transform 0.15s ease; }
  td { transition: background 0.15s ease, color 0.15s ease; }
  tr:not(:first-child):hover { transform: scale(1.01); }
    tr:not(:first-child):hover td { background: #3a2b22; color: #da9a24; }
      .badge   { display: inline-block; padding: 3px 12px; border-radius: 999px; font-size: 13px; font-weight: 600; }
  .hoch    { background: rgba(201,96,79,0.20);  color: #e58b7a; border: 1px solid rgba(201,96,79,0.5); }
  .mittel  { background: rgba(218,154,36,0.18); color: #e6b34f; border: 1px solid rgba(218,154,36,0.5); }
  .niedrig { background: rgba(127,166,111,0.18); color: #9cc28c; border: 1px solid rgba(127,166,111,0.5); }
</style>
'@

if ($Einfach) {
    # Schlichter Bericht: nur Ueberschrift und Tabelle, ohne Design
    $befunde | ConvertTo-Html -Head '<meta charset="utf-8"><title>AD-Audit-Bericht</title>' -PreContent $kopf | Out-File (Join-Path $reportsOrdner "audit_$datum.html") -Encoding utf8
}
else {
    # Schicker Bericht: mit Design und farbigen Risiko-Badges
    $html = $befunde | ConvertTo-Html -Head $style -PreContent $kopf
    $html = $html -replace '<td>Hoch</td>',    '<td><span class="badge hoch">Hoch</span></td>'
    $html = $html -replace '<td>Mittel</td>',  '<td><span class="badge mittel">Mittel</span></td>'
    $html = $html -replace '<td>Niedrig</td>', '<td><span class="badge niedrig">Niedrig</span></td>'
    $html | Out-File (Join-Path $reportsOrdner "audit_$datum.html") -Encoding utf8
}

Write-Host ("Bericht gespeichert in {0} (.csv / .html): {1} Befunde" -f (Join-Path $reportsOrdner "audit_$datum"), $befunde.Count)

# Exit-Code fuer automatische Aufrufe: 1, wenn ein Skript fehlgeschlagen ist
if ($fehler -gt 0) { exit 1 }
