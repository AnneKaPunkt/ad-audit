# AD-Audit Version 2 - Startskript
# Aufruf im Testmodus:  .\Invoke-ADAudit.ps1 -Testmodus

param(
    [switch]$Testmodus
)

# Kern laden (Dot-Sourcing)
. "$PSScriptRoot\kern\Risikomatrix.ps1"
. "$PSScriptRoot\kern\Befund.ps1"

# 1. Sammeln: AD-Daten holen
if ($Testmodus) {
    $ad = Get-Content "$PSScriptRoot\testdaten\beispiel-ad.json" -Raw | ConvertFrom-Json
}
else {
    throw 'Die echte AD kommt in Schritt 5 (LDAP). Bitte vorerst -Testmodus benutzen.'
}

# 2. Pruefen: jede Regel-Datei laden und pruefen
$befunde = @()

$regelDateien = @(Get-ChildItem "$PSScriptRoot\regeln\*.ps1")

foreach ($datei in $regelDateien) {
    $regel   = & $datei.FullName
    $objekte = @(& $regel.Pruefung $ad)

    # nur wenn mindestens 1 Objekt gefunden wurde: Befund bauen und anhaengen
    if ($objekte.Count -ge 1) {
        $befunde += New-Befund -Regel $regel -Objekte $objekte
    }
}

# 3. Ausgeben: Bericht zusammenbauen und als JSON speichern
$befunde = @($befunde | Sort-Object Score -Descending)   # schlimmster Befund zuerst

$bericht = [ordered]@{
    Programm  = 'AD-Audit'
    Version   = '2.0.0'
    Zeitpunkt = Get-Date -Format 's'
    Domaene   = $ad.Domaene.Name

    Zusammenfassung = [ordered]@{
        Kritisch       = @($befunde | Where-Object Stufe -eq 'Kritisch').Count
        Hoch           = @($befunde | Where-Object Stufe -eq 'Hoch').Count
        Mittel         = @($befunde | Where-Object Stufe -eq 'Mittel').Count
        Niedrig        = @($befunde | Where-Object Stufe -eq 'Niedrig').Count
        

        HoechsterScore = [int]($befunde | Measure-Object Score -Maximum).Maximum
        GeprueftRegeln = $regelDateien.Count
    }

    Befunde = $befunde
}

# Datei schreiben: reports\audit_<Datum>.json
$ordner = Join-Path $PSScriptRoot 'reports'
New-Item -ItemType Directory $ordner -Force | Out-Null
$datei = Join-Path $ordner ("audit_{0}.json" -f (Get-Date -Format 'yyyy-MM-dd_HH-mm'))

# -Depth 5: sonst schreibt ConvertTo-Json verschachtelte Teile nur abgekuerzt
$bericht | ConvertTo-Json -Depth 5 | Out-File $datei -Encoding utf8

Write-Host "Bericht gespeichert: $datei ($($befunde.Count) Befunde)"
