# Baut aus einer Regel und ihren betroffenen Objekten einen Befund im V2-Format.
# Braucht die Funktion Get-Risiko aus kern\Risikomatrix.ps1.

function New-Befund {
    param(
        [hashtable]$Regel,      # die Regel (Inhalt einer Datei aus regeln\)
        [object[]]$Objekte      # was die Pruefung gefunden hat
    )

    # Score und Stufe mit der Risikomatrix ausrechnen
    $risiko = Get-Risiko -Schwere $Regel.Schwere -Wahrscheinlichkeit $Regel.Wahrscheinlichkeit

    [PSCustomObject]@{
        Regel              = $Regel.Regel
        Kategorie          = $Regel.Kategorie
        Titel              = $Regel.Titel
        Schwere            = $Regel.Schwere
        Wahrscheinlichkeit = $Regel.Wahrscheinlichkeit

        # LUECKE 1: Score aus $risiko holen
        Score              = $risiko.Score

        # LUECKE 2: Stufe aus $risiko holen
        Stufe              = $risiko.Stufe

        # LUECKE 3: wie viele Objekte wurden gefunden?
        Anzahl             = $Objekte.Count

        Objekte            = $Objekte
        Beschreibung       = $Regel.Beschreibung
        PingCastleRegel    = $Regel.PingCastleRegel
        PingCastlePunkte   = $Regel.PingCastlePunkte
    }
}
