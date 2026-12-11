<#
.SYNOPSIS
    Vergleicht die Befunde unserer Skripte mit einem PingCastle-Bericht (XML).

.DESCRIPTION
    Liest den XML-Bericht von PingCastle (ad_hc_<domaene>.xml) und die Befunde
    aller Pruef-Skripte. Fuer jede PingCastle-Regel, die unsere Skripte abdecken, wird geprueft:

      Uebereinstimmung   beide melden die Regel, oder beide melden sie nicht
      Nur PingCastle     PingCastle meldet die Regel, unser Skript nicht
      Nur Skript         unser Skript meldet die Regel, PingCastle nicht
      Nicht geprueft     das zustaendige Skript ist abgebrochen, die Regel zaehlt nicht mit

    Die Zusammenfassung trennt die Uebereinstimmungen in "beide melden" und
    "beide melden nicht", weil Letzteres allein wenig aussagt.

    Regeln, die unsere Skripte nicht pruefen, werden ignoriert
    (Vergleich nur fuer den jeweils geprueften Teilbereich).

.PARAMETER PingCastleXml
    Pfad zum XML-Bericht von PingCastle.

.PARAMETER AuditCsv
    Optional: ein vorhandener CSV-Bericht von Run-Audit.ps1 (Trennzeichen ;).
    Ohne Angabe werden alle Pruef-Skripte direkt ausgefuehrt.

.PARAMETER Server
    DC oder Domaene, wird an die Skripte weitergereicht.

.PARAMETER Credential
    Anmeldedaten, werden an die Skripte weitergereicht.

.PARAMETER Testmodus
    Verwendet die Dummy-Daten der Skripte und einen eingebauten Beispiel-Bericht von PingCastle.

.PARAMETER Export
    Speichert das Ergebnis zusaetzlich als CSV und HTML in reports\.
    Pro Regel stehen dort unsere Befunde (Anzahl, Befund, Objekte) und die von PingCastle
    (Anzahl, Punkte, Begruendung, Objekte) nebeneinander.

.EXAMPLE
    .\Compare-PingCastle.ps1 -Testmodus

.EXAMPLE
    .\Compare-PingCastle.ps1 -PingCastleXml .\ad_hc_example.local.xml -Server dc01.example.local -Credential (Get-Credential) -Export
#>
[CmdletBinding()]
param(
    [string]$PingCastleXml,
    [string]$AuditCsv,
    [string]$Server,
    [pscredential]$Credential,
    [switch]$Testmodus,
    [switch]$Export
)

# Keine Fortschrittsbalken: In einer Sitzung ohne echte Konsole (z. B. vagrant powershell, WinRM, SSH)
# bricht der Balken von Import-Module ActiveDirectory sonst mit "Access is denied 0x5 ... console output buffer" ab.
$ProgressPreference = 'SilentlyContinue'

# Pruef-Skripte und die PingCastle-Regeln, die sie pruefen
$regelnProSkript = [ordered]@{
    'Skript1-Benutzerkonten.ps1'           = @('S-PwdNeverExpires', 'S-PwdNotRequired', 'S-Reversible', 'S-DesEnabled',
                                               'S-NoPreAuth', 'S-NoPreAuthAdmin', 'S-PrimaryGroup', 'S-Inactive')
    'Skript2-PrivilegierteGruppen.ps1'     = @('P-ServiceDomainAdmin', 'P-SchemaAdmin', 'P-OperatorsEmpty')
    'Skript3-Kerberoasting-Delegation.ps1' = @('P-Kerberoasting', 'P-UnconstrainedDelegation', 'P-Delegated')
    'Skript4-PasswortRichtlinie.ps1'       = @('A-MinPwdLen', 'A-ReversiblePwd', 'A-Guest', 'A-Krbtgt')
    'Skript5-DomaenenHaertung.ps1'         = @('P-RecycleBin', 'A-LAPS-Not-Installed', 'A-DsHeuristicsAnonymous',
                                               'A-DsHeuristicsAllowAnonNSPI', 'A-DsHeuristicsDoNotVerifyUniqueness')
}
$skripte          = @($regelnProSkript.Keys)
$abgedeckteRegeln = @($regelnProSkript.Values | ForEach-Object { $_ })

# Beispiel-Bericht fuer den Testmodus (gleicher Aufbau wie der echte PingCastle-XML-Bericht).
# P-OperatorsEmpty fehlt absichtlich, damit man sieht, wie eine Abweichung aussieht.
$beispielXml = @'
<?xml version="1.0" encoding="utf-8"?>
<HealthcheckData>
  <DomainFQDN>example.local</DomainFQDN>
  <EngineVersion>Beispiel</EngineVersion>
  <RiskRules>
    <HealthcheckRiskRule><Points>1</Points><Category>StaleObjects</Category><RiskId>S-PwdNeverExpires</RiskId><Rationale>Presence of accounts with non expiring passwords = 1</Rationale></HealthcheckRiskRule>
    <HealthcheckRiskRule><Points>15</Points><Category>StaleObjects</Category><RiskId>S-PwdNotRequired</RiskId><Rationale>Presence of accounts with password not required = 1</Rationale></HealthcheckRiskRule>
    <HealthcheckRiskRule><Points>5</Points><Category>StaleObjects</Category><RiskId>S-Reversible</RiskId><Rationale>Presence of accounts with reversible encryption = 1</Rationale></HealthcheckRiskRule>
    <HealthcheckRiskRule><Points>15</Points><Category>StaleObjects</Category><RiskId>S-DesEnabled</RiskId><Rationale>Presence of accounts with DES enabled = 1</Rationale></HealthcheckRiskRule>
    <HealthcheckRiskRule><Points>5</Points><Category>StaleObjects</Category><RiskId>S-NoPreAuth</RiskId><Rationale>Presence of accounts without kerberos preauthentication = 1</Rationale></HealthcheckRiskRule>
    <HealthcheckRiskRule><Points>5</Points><Category>StaleObjects</Category><RiskId>S-NoPreAuthAdmin</RiskId><Rationale>Presence of admin accounts without kerberos preauthentication = 1</Rationale></HealthcheckRiskRule>
    <HealthcheckRiskRule><Points>15</Points><Category>StaleObjects</Category><RiskId>S-PrimaryGroup</RiskId><Rationale>Presence of wrong primary group for users = 1</Rationale></HealthcheckRiskRule>
    <HealthcheckRiskRule><Points>10</Points><Category>StaleObjects</Category><RiskId>S-Inactive</RiskId><Rationale>Presence of inactive accounts = 61</Rationale></HealthcheckRiskRule>
    <HealthcheckRiskRule><Points>20</Points><Category>PrivilegedAccounts</Category><RiskId>P-ServiceDomainAdmin</RiskId><Rationale>Presence of service accounts in the domain admin group = 1</Rationale></HealthcheckRiskRule>
    <HealthcheckRiskRule><Points>10</Points><Category>PrivilegedAccounts</Category><RiskId>P-SchemaAdmin</RiskId><Rationale>Presence of accounts in the Schema Admins group = 1</Rationale></HealthcheckRiskRule>
    <HealthcheckRiskRule><Points>5</Points><Category>PrivilegedAccounts</Category><RiskId>P-Kerberoasting</RiskId><Rationale>Presence of Admin accounts which have a password older than 40 days and a SPN = 2</Rationale></HealthcheckRiskRule>
    <HealthcheckRiskRule><Points>10</Points><Category>PrivilegedAccounts</Category><RiskId>P-UnconstrainedDelegation</RiskId><Rationale>Presence of unconstrained delegation = 2</Rationale></HealthcheckRiskRule>
    <HealthcheckRiskRule><Points>20</Points><Category>PrivilegedAccounts</Category><RiskId>P-Delegated</RiskId><Rationale>Presence of Admin accounts which do not have the flag "this account is sensitive and cannot be delegated" = 1</Rationale></HealthcheckRiskRule>
    <HealthcheckRiskRule><Points>10</Points><Category>Anomalies</Category><RiskId>A-MinPwdLen</RiskId><Rationale>Password policy with less than 8 characters</Rationale></HealthcheckRiskRule>
    <HealthcheckRiskRule><Points>10</Points><Category>Anomalies</Category><RiskId>A-ReversiblePwd</RiskId><Rationale>Reversible encryption enabled in a password policy</Rationale></HealthcheckRiskRule>
    <HealthcheckRiskRule><Points>15</Points><Category>Anomalies</Category><RiskId>A-Guest</RiskId><Rationale>Guest account is enabled</Rationale></HealthcheckRiskRule>
    <HealthcheckRiskRule><Points>20</Points><Category>Anomalies</Category><RiskId>A-Krbtgt</RiskId><Rationale>Last change of the Kerberos password: 400 days</Rationale></HealthcheckRiskRule>
    <HealthcheckRiskRule><Points>10</Points><Category>PrivilegedAccounts</Category><RiskId>P-RecycleBin</RiskId><Rationale>Recycle Bin is not enabled</Rationale></HealthcheckRiskRule>
    <HealthcheckRiskRule><Points>15</Points><Category>Anomalies</Category><RiskId>A-LAPS-Not-Installed</RiskId><Rationale>LAPS is not installed</Rationale></HealthcheckRiskRule>
    <HealthcheckRiskRule><Points>5</Points><Category>Anomalies</Category><RiskId>A-DsHeuristicsAnonymous</RiskId><Rationale>Anonymous access is enabled forest wide</Rationale></HealthcheckRiskRule>
    <HealthcheckRiskRule><Points>5</Points><Category>Anomalies</Category><RiskId>A-DsHeuristicsDoNotVerifyUniqueness</RiskId><Rationale>UPN and SPN uniqueness checks are disabled</Rationale></HealthcheckRiskRule>
    <HealthcheckRiskRule><Points>10</Points><Category>Anomalies</Category><RiskId>A-NotEnoughDC</RiskId><Rationale>Only one DC</Rationale></HealthcheckRiskRule>
  </RiskRules>
</HealthcheckData>
'@

# --- 1. PingCastle-Bericht lesen ---------------------------------------------
if ($Testmodus) {
    [xml]$pcXml = $beispielXml
} else {
    if (-not $PingCastleXml) { throw 'Bitte -PingCastleXml angeben (oder -Testmodus verwenden).' }
    if (-not (Test-Path $PingCastleXml)) { throw "Datei nicht gefunden: $PingCastleXml" }
    [xml]$pcXml = Get-Content -Path $PingCastleXml -Raw -Encoding UTF8
}

$pcRegeln = @{}
foreach ($knoten in $pcXml.SelectNodes('//*[local-name()="HealthcheckRiskRule"]')) {
    $id = [string]$knoten.RiskId
    if (-not $id) { continue }
    $begruendung = [string]$knoten.Rationale
    # Die Anzahl steht bei vielen Regeln am Ende der Begruendung, z. B. "... = 61"
    $anzahl = if ($begruendung -match '=\s*(\d+)\s*$') { [int]$Matches[1] } else { $null }
    # Neuere PingCastle-Versionen schreiben betroffene Objekte unter <Details>
    $details = @($knoten.SelectNodes('*[local-name()="Details"]/*') | ForEach-Object { $_.InnerText.Trim() } | Where-Object { $_ })
    $pcRegeln[$id] = [PSCustomObject]@{
        Begruendung = $begruendung
        Punkte      = [string]$knoten.Points
        Anzahl      = $anzahl
        Details     = $details
    }
}
if ($pcRegeln.Count -eq 0) {
    Write-Warning 'Im PingCastle-Bericht wurden keine Regeln (HealthcheckRiskRule) gefunden. Ist es der XML-Bericht von PingCastle?'
}

# --- 2. Befunde unserer Skripte holen -----------------------------------------
# Abgebrochene Skripte merken: ihre Regeln werden nicht verglichen
$fehlgeschlagen = New-Object System.Collections.Generic.List[string]

if ($AuditCsv) {
    if (-not (Test-Path $AuditCsv)) { throw "Datei nicht gefunden: $AuditCsv" }
    $befunde = @(Import-Csv -Path $AuditCsv -Delimiter ';')
    # Run-Audit schreibt fuer ein abgebrochenes Skript eine Zeile mit Risiko "Fehler"
    foreach ($zeile in @($befunde | Where-Object { $_.Risiko -eq 'Fehler' })) {
        $fehlgeschlagen.Add([string]$zeile.Objekt)
    }
} else {
    $adParameter = @{}
    if ($Server)     { $adParameter['Server']     = $Server }
    if ($Credential) { $adParameter['Credential'] = $Credential }

    $skriptOrdner = Join-Path $PSScriptRoot 'scripts'
    $befunde = @(foreach ($skript in $skripte) {
        try {
            # Jeder Fehler bricht das Skript ab (auch z. B. "Zugriff verweigert" bei Get-ADGroup).
            # Sonst liefert es still weniger Befunde, und "beide melden nichts" saehe wie eine
            # Uebereinstimmung aus, obwohl gar nicht vollstaendig geprueft wurde.
            & {
                $ErrorActionPreference = 'Stop'
                & (Join-Path $skriptOrdner $skript) @adParameter -Testmodus:$Testmodus
            }
        } catch {
            Write-Warning "$skript ist fehlgeschlagen: $($_.Exception.Message)"
            $fehlgeschlagen.Add($skript)
        }
    })
}

$nichtGeprueft = @(foreach ($skript in $fehlgeschlagen) {
    if ($regelnProSkript.Contains($skript)) { $regelnProSkript[$skript] }
})
if ($nichtGeprueft.Count -gt 0) {
    Write-Warning ("Nicht verglichen, weil das Skript abgebrochen ist: {0}" -f ($nichtGeprueft -join ', '))
}

# --- 3. Vergleichen -----------------------------------------------------------
$ergebnis = foreach ($regel in $abgedeckteRegeln) {
    $treffer    = @($befunde | Where-Object { $_.PingCastleRegel -eq $regel })
    $imSkript   = $treffer.Count -gt 0
    $inPC       = $pcRegeln.ContainsKey($regel)

    if ($nichtGeprueft -contains $regel) { $status = 'Nicht geprueft' }
    elseif ($imSkript -eq $inPC)         { $status = 'Uebereinstimmung' }
    elseif ($inPC)                       { $status = 'Nur PingCastle' }
    else                                 { $status = 'Nur Skript' }

    $objekte = ($treffer | Select-Object -ExpandProperty Objekt -Unique | Sort-Object) -join ', '
    # Was unser Skript meldet, z. B. "Inaktives Konto (Mittel)"
    $befund  = ($treffer | ForEach-Object { '{0} ({1})' -f $_.Check, $_.Risiko } | Select-Object -Unique) -join '; '
    $pc      = if ($inPC) { $pcRegeln[$regel] } else { $null }

    # Reihenfolge der Spalten: erst unser Skript, dann PingCastle, damit man sie nebeneinander vergleicht
    [PSCustomObject]@{
        Regel             = $regel
        Ergebnis          = $status
        Skript            = if ($imSkript) { 'Ja' } else { 'Nein' }
        SkriptAnzahl      = $treffer.Count
        SkriptBefund      = $befund
        SkriptObjekte     = $objekte
        PingCastle        = if ($inPC) { 'Ja' } else { 'Nein' }
        PingCastleAnzahl  = if ($pc) { $pc.Anzahl } else { $null }
        PingCastlePunkte  = if ($pc) { $pc.Punkte } else { '' }
        PingCastleDetails = if ($pc) { $pc.Begruendung } else { '' }
        PingCastleObjekte = if ($pc) { $pc.Details -join ' | ' } else { '' }
    }
}

# --- 4. Ausgabe ---------------------------------------------------------------
$gleich        = @($ergebnis | Where-Object { $_.Ergebnis -eq 'Uebereinstimmung' }).Count
$beideMelden   = @($ergebnis | Where-Object { $_.Ergebnis -eq 'Uebereinstimmung' -and $_.PingCastle -eq 'Ja' }).Count
$beideNicht    = $gleich - $beideMelden
$geprueft      = @($ergebnis | Where-Object { $_.Ergebnis -ne 'Nicht geprueft' }).Count
$zusammenfassung = "{0} von {1} geprueften Regeln stimmen ueberein ({2} melden beide, {3} meldet keiner)." -f $gleich, $geprueft, $beideMelden, $beideNicht
if ($geprueft -lt $ergebnis.Count) {
    $zusammenfassung += " {0} Regeln nicht geprueft, weil ein Skript abgebrochen ist." -f ($ergebnis.Count - $geprueft)
}
Write-Host ''
Write-Host "Vergleich mit PingCastle: $zusammenfassung"
if ($Testmodus) { Write-Host '(Testmodus: Beispiel-Bericht, P-OperatorsEmpty fehlt dort absichtlich.)' }
Write-Host ''

if ($Export) {
    $ordner = Join-Path $PSScriptRoot 'reports'
    New-Item -ItemType Directory -Path $ordner -Force | Out-Null
    $datum    = Get-Date -Format 'yyyy-MM-dd_HH-mm'
    # PowerShell 7: utf8BOM, -NoTypeInformation ist dort veraltet (Warnung).
    # Windows PowerShell 5.1: UTF8 (mit BOM), -NoTypeInformation noetig.
    $csvParameter = @{ Delimiter = ';' }
    if ($PSVersionTable.PSVersion.Major -ge 6) { $csvParameter['Encoding'] = 'utf8BOM' }
    else { $csvParameter['Encoding'] = 'UTF8'; $csvParameter['NoTypeInformation'] = $true }

    $ergebnis | Export-Csv -Path (Join-Path $ordner "vergleich_$datum.csv") @csvParameter

    $style = @'
<meta charset="utf-8">
<style>
  body  { font-family: "Segoe UI", Arial, sans-serif; margin: 32px; }
  table { border-collapse: collapse; width: 100%; }
  th, td { border: 1px solid #ccc; padding: 8px 12px; text-align: left; vertical-align: top; }
  th    { background: #f0f0f0; }
  th.audit, td.audit { background-color: #f3f7fd; }
  th.pc,    td.pc    { background-color: #fdf6ec; }
  th.audit { background: #dce8f8; }
  th.pc    { background: #f8e6cc; }
  td.trenner, th.trenner { border-left: 3px solid #666; }
  td.zahl  { text-align: right; white-space: nowrap; }
  td.erg   { font-weight: 600; white-space: nowrap; }
  .beide   td.erg { background: #b7e1b0; color: #1e5a1a; }
  .keiner  td.erg { background: #e3f2df; color: #3d6b38; }
  .nurpc   td.erg { background: #f4b6ab; color: #7a1d0f; }
  .nurskr  td.erg { background: #fbd9a5; color: #7a4a00; }
  .offen   td     { background: #eeeeee; color: #666666; }
  .legende { margin-top: 16px; border-collapse: collapse; width: auto; }
  .legende td { border: none; padding: 4px 10px 4px 0; }
  .farbe   { display: inline-block; width: 14px; height: 14px; border: 1px solid #999; vertical-align: middle; }
  ul    { margin: 0; padding-left: 18px; }
  summary { cursor: pointer; }
  .leer { color: #999; }
</style>
'@
    $enc = { param($t) [System.Net.WebUtility]::HtmlEncode([string]$t) }
    # Objektliste: kurz direkt, lang zum Aufklappen
    $liste = {
        param($eintraege)
        $eintraege = @($eintraege | Where-Object { $_ })
        if ($eintraege.Count -eq 0) { return '<span class="leer">-</span>' }
        $li = ($eintraege | ForEach-Object { '<li>' + (& $enc $_) + '</li>' }) -join ''
        if ($eintraege.Count -le 5) { return "<ul>$li</ul>" }
        return "<details><summary>$($eintraege.Count) Objekte</summary><ul>$li</ul></details>"
    }

    $zeilen = foreach ($z in $ergebnis) {
        # Farbe der Zeile: siehe Legende unter der Tabelle
        $klasse = switch ($z.Ergebnis) {
            'Uebereinstimmung' { if ($z.PingCastle -eq 'Ja') { 'beide' } else { 'keiner' } }
            'Nur PingCastle'   { 'nurpc' }
            'Nur Skript'       { 'nurskr' }
            default            { 'offen' }
        }
        $treffer   = @($befunde | Where-Object { $_.PingCastleRegel -eq $z.Regel })
        $skriptObj = @($treffer | Select-Object -ExpandProperty Objekt -Unique | Sort-Object)
        $pcObj     = if ($pcRegeln.ContainsKey($z.Regel)) { $pcRegeln[$z.Regel].Details } else { @() }
        $skriptGemeldet = if ($z.Skript -eq 'Ja') { "Ja ($($z.SkriptAnzahl))" } else { 'Nein' }
        $pcGemeldet     = if ($z.PingCastle -eq 'Ja') { if ($null -ne $z.PingCastleAnzahl) { "Ja ($($z.PingCastleAnzahl))" } else { 'Ja' } } else { 'Nein' }
        $skriptBefund   = if ($z.SkriptBefund) { & $enc $z.SkriptBefund } else { '<span class="leer">-</span>' }
        $pcBegruendung  = if ($z.PingCastleDetails) { & $enc $z.PingCastleDetails } else { '<span class="leer">-</span>' }
        $pcPunkte       = if ($z.PingCastlePunkte) { & $enc $z.PingCastlePunkte } else { '<span class="leer">-</span>' }

        "<tr class=""$klasse""><td><b>$(& $enc $z.Regel)</b></td><td class=""erg"">$(& $enc $z.Ergebnis)</td>" +
        "<td class=""audit trenner zahl"">$skriptGemeldet</td><td class=""audit"">$skriptBefund</td><td class=""audit"">$(& $liste $skriptObj)</td>" +
        "<td class=""pc trenner zahl"">$pcGemeldet</td><td class=""pc zahl"">$pcPunkte</td><td class=""pc"">$pcBegruendung</td><td class=""pc"">$(& $liste $pcObj)</td></tr>"
    }

    $quelle = if ($Testmodus) { 'Testmodus (Beispiel-Bericht)' } else { & $enc (Split-Path $PingCastleXml -Leaf) }
    $html = @"
<!DOCTYPE html>
<html><head><title>Vergleich mit PingCastle</title>
$style
</head><body>
<h1>Vergleich mit PingCastle</h1>
<p>$(& $enc $zusammenfassung) Erstellt am $(Get-Date -Format 'dd.MM.yyyy HH:mm')</p>
<p>PingCastle-Bericht: $quelle. Links stehen die Befunde unserer Skripte (AD-Audit), rechts die von PingCastle. Die Zahl in Klammern ist die Anzahl der Objekte.</p>
<table>
<thead>
<tr><th rowspan="2">Regel</th><th rowspan="2">Ergebnis</th><th colspan="3" class="audit trenner">AD-Audit (unsere Skripte)</th><th colspan="4" class="pc trenner">PingCastle</th></tr>
<tr><th class="audit trenner">Gemeldet</th><th class="audit">Befund</th><th class="audit">Objekte</th><th class="pc trenner">Gemeldet</th><th class="pc">Punkte</th><th class="pc">Begruendung</th><th class="pc">Objekte</th></tr>
</thead>
<tbody>
$($zeilen -join "`r`n")
</tbody>
</table>
<h3>Was bedeuten die Farben?</h3>
<table class="legende">
<tr><td><span class="farbe" style="background:#b7e1b0"></span></td><td><b>Uebereinstimmung, beide melden</b>: Unser Skript und PingCastle melden die Regel.</td></tr>
<tr><td><span class="farbe" style="background:#e3f2df"></span></td><td><b>Uebereinstimmung, keiner meldet</b>: Beide melden nichts. Sagt weniger aus, weil der Testfall in der AD fehlen kann.</td></tr>
<tr><td><span class="farbe" style="background:#f4b6ab"></span></td><td><b>Nur PingCastle</b>: PingCastle meldet die Regel, unser Skript nicht. Unser Skript uebersieht etwas.</td></tr>
<tr><td><span class="farbe" style="background:#fbd9a5"></span></td><td><b>Nur Skript</b>: Unser Skript meldet die Regel, PingCastle nicht. Moeglicher Fehlalarm in unserem Skript.</td></tr>
<tr><td><span class="farbe" style="background:#eeeeee"></span></td><td><b>Nicht geprueft</b>: Das zustaendige Skript ist abgebrochen, die Regel zaehlt nicht mit.</td></tr>
</table>
</body></html>
"@
    $html | Out-File -FilePath (Join-Path $ordner "vergleich_$datum.html") -Encoding UTF8

    Write-Host "Gespeichert in $ordner (vergleich_$datum.csv / .html)"
}

$ergebnis
