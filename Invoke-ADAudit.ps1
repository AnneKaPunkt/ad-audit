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

foreach ($datei in Get-ChildItem "$PSScriptRoot\regeln\*.ps1") {
    $regel   = & $datei.FullName
    $objekte = @(& $regel.Pruefung $ad)

    # LUECKE 1: nur wenn mindestens 1 Objekt gefunden wurde ...
    if ($objekte.Count -ge 1) {
        # LUECKE 2: ... einen Befund bauen und an $befunde anhaengen
        $befunde += New-Befund -Regel $regel -Objekte $objekte

    }
}

# vorerst: Befunde anzeigen (Teil 2: Zusammenfassung + JSON)
$befunde
