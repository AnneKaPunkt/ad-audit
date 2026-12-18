# Regel P-OperatorsEmpty: Account Operators oder Server Operators haben Mitglieder.
# Diese alten Builtin-Gruppen haben versteckt hohe Rechte auf den Domain Controllern
# und sollten leer sein.

@{
    Regel              = 'P-OperatorsEmpty'
    Kategorie          = 'Privilegierte Konten'
    Titel              = 'Account Operators oder Server Operators haben Mitglieder'
    Beschreibung       = 'Account Operators und Server Operators sollten leer sein. Ihre Mitglieder koennen sich ueber Umwege Domain-Admin-Rechte verschaffen.'

    
    Schwere            = 4
    Wahrscheinlichkeit = 2

    PingCastleRegel    = 'P-OperatorsEmpty'
    PingCastlePunkte   = 0

    Pruefung = {
        param($AD)

        # Beide Gruppen ueber ihre festen SIDs finden.
        # -in heisst: "ist die SID eine von diesen?"
        
        $gruppen = $AD.Gruppen | Where-Object { $_.SID -in 'S-1-5-32-548', 'S-1-5-32-549' }

        # die Mitglieder der Guppen zurück geben
        $gruppen.Mitglieder

    }
}
