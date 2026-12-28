# Regel P-RecycleBin: Der AD-Papierkorb (Active Directory Recycle Bin) ist nicht aktiviert.
# Ohne Papierkorb lassen sich geloeschte Benutzer, Gruppen oder Computer
# nur muehsam (aus einer Sicherung) oder gar nicht wiederherstellen.
# Der Papierkorb gilt fuer den ganzen Forest.

@{
    Regel              = 'P-RecycleBin'
    Kategorie          = 'Privilegierte Konten'
    Titel              = 'AD-Papierkorb ist nicht aktiviert'
    Beschreibung       = 'Der AD-Papierkorb ist nicht aktiviert. Geloeschte Objekte lassen sich nur muehsam oder gar nicht wiederherstellen.'

    # Schwere und Wahrscheinlichkeit nach dem Bewertungsschema eintragen
    Schwere            = 2
    Wahrscheinlichkeit = 2

    PingCastleRegel    = 'P-RecycleBin'
    PingCastlePunkte   = 10

    Pruefung = {
        param($AD)

        # Bedingung "der Papierkorb ist NICHT aktiv"
        if (-not $AD.Forest.PapierkorbAktiv) {
            # dann den Forest als betroffenes Objekt zurueckgeben
            $AD.Forest.Name
        }
    }
}
