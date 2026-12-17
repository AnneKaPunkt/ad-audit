# Regel P-SchemaAdmin: Die Gruppe Schema Admins hat Mitglieder.
# Eine Regel-Datei gibt eine Hashtable zurueck:
#   - oben die festen Angaben zur Regel (Metadaten)
#   - unten "Pruefung": ein Skriptblock, der die AD-Daten bekommt
#     und die betroffenen Objekte zurueckgibt (leer = kein Befund)

@{
    Regel              = 'P-SchemaAdmin'
    Kategorie          = 'Privilegierte Konten'
    Titel              = 'Schema Admins hat Mitglieder'
    Beschreibung       = 'Die Gruppe Schema Admins sollte leer sein. Man braucht sie nur kurz fuer Schema-Aenderungen.'

    # LUECKE 1: Schwere und Wahrscheinlichkeit aus unserer Tabelle eintragen
    Schwere            = 4
    Wahrscheinlichkeit = 2

    PingCastleRegel    = 'P-SchemaAdmin'
    PingCastlePunkte   = 10

    Pruefung = {
        param($AD)

        # Gruppe ueber die SID finden: Domaenen-SID + "-518"
        $gruppe = $AD.Gruppen | Where-Object { $_.SID -eq "$($AD.Domaene.SID)-518" }

        # LUECKE 2: die Mitglieder der Gruppe zurueckgeben
        $gruppe.Mitglieder

    }
}
