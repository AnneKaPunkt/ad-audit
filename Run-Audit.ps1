# Run-Audit.ps1
# Startet alle Pruef-Skripte und speichert den Bericht in reports\
#
# Aufruf mit Dummy-Daten:  .\Run-Audit.ps1 -Testmodus

param(
    [switch]$Einfach,
    [switch]$Testmodus,
    [string]$Server,
    [pscredential]$Credential
)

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

# 1. Befunde von Skript 1 und Skript 2 auffangen
$befunde  = @( & "$PSScriptRoot\scripts\Skript1-Benutzerkonten.ps1" @adParameter -Testmodus:$Testmodus )
$befunde += @( & "$PSScriptRoot\scripts\Skript2-PrivilegierteGruppen.ps1" @adParameter -Testmodus:$Testmodus )

# 2. Ordner reports anlegen
New-Item -ItemType Directory -Path "$PSScriptRoot\reports" -Force | Out-Null

# 3. Datum als Text in $datum legen
$datum = Get-Date -Format "yyyy-MM-dd_HH-mm"

# 4. Befunde als CSV speichern
$encoding = if ($PSVersionTable.PSVersion.Major -ge 6) { 'utf8BOM' } else { 'UTF8' }
$befunde | Export-Csv -Path "$PSScriptRoot\reports\audit_$datum.csv" -NoTypeInformation -Encoding $encoding -Delimiter ';'

# 5. Befunde als HTML speichern
$style = @'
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
    $befunde | ConvertTo-Html -Title "AD-Audit-Bericht" -PreContent "<h1>AD-Audit-Bericht</h1><p>Erstellt am $(Get-Date -Format 'dd.MM.yyyy HH:mm')</p>" | Out-File "$PSScriptRoot\reports\audit_$datum.html"
}
else {
    # Schicker Bericht: mit Design und farbigen Risiko-Badges
    $html = $befunde | ConvertTo-Html -Head $style -PreContent "<h1>AD-Audit-Bericht</h1><p>Erstellt am $(Get-Date -Format 'dd.MM.yyyy HH:mm')</p>"
    $html = $html -replace '<td>Hoch</td>',    '<td><span class="badge hoch">Hoch</span></td>'
    $html = $html -replace '<td>Mittel</td>',  '<td><span class="badge mittel">Mittel</span></td>'
    $html = $html -replace '<td>Niedrig</td>', '<td><span class="badge niedrig">Niedrig</span></td>'
    $html | Out-File "$PSScriptRoot\reports\audit_$datum.html"
}