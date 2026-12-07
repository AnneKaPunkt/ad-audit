# Skript2-PrivilegierteGruppen.ps1
# Aufruf von aussen gegen einen DC: .\scripts\Skript2-PrivilegierteGruppen.ps1 -Server <DC> -Credential (Get-Credential)
# Prueft die privilegierten Gruppen im Active Directory.
#
# Aufruf mit Dummy-Daten (ohne AD):  .\scripts\02-Privilegierte-Gruppen.ps1 -Testmodus
# Aufruf in der echten AD:           .\scripts\02-Privilegierte-Gruppen.ps1

param(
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

# =====================================================================
# Vorbereitung: SID der Domaene und des Forests holen
# =====================================================================
if ($Testmodus) {
    # Erfundene SID zum Ueben ohne AD
    $domainSID = "S-1-5-21-1111111111-2222222222-3333333333"
    $forestSID = $domainSID
}
else {
    Import-Module ActiveDirectory
    $domainSID = (Get-ADDomain @adParameter).DomainSID.Value
    $forestSID = (Get-ADDomain @adParameter  (Get-ADForest @adParameter).RootDomain).DomainSID.Value
}

# Die vier privilegierten Gruppen mit ihrer SID
$gruppen = @{
    "Domain Admins"     = "$domainSID-512"
    "Schema Admins"     = "$forestSID-518"
    "Enterprise Admins" = "$forestSID-519"
    "Administrators"    = "S-1-5-32-544"
}

# =====================================================================
# Regel 1: P-ServiceDomainAdmin
# Laut PingCastle-Quellcode: Domain Admins mit "Passwort laeuft nie ab".
# Ausnahme: Passwort wurde in den letzten 30 Tagen geaendert.
# Befund erst ab 2 Konten.
# =====================================================================

# Mitglieder holen
if ($Testmodus) {
    # Erfundene Mitglieder, mit absichtlichen "Fehlern"
    $heute = Get-Date
    $domainAdmins = @(
        [PSCustomObject]@{ Name = "Administrator";  PasswordNeverExpires = $false; PasswordLastSet = $heute.AddDays(-200) }
        [PSCustomObject]@{ Name = "Max Mustermann"; PasswordNeverExpires = $true;  PasswordLastSet = $heute.AddDays(-400) }
        [PSCustomObject]@{ Name = "SQL Dienst";     PasswordNeverExpires = $true;  PasswordLastSet = $heute.AddDays(-900) }
        [PSCustomObject]@{ Name = "Neuer Dienst";   PasswordNeverExpires = $true;  PasswordLastSet = $heute.AddDays(-5) }
    )
}
else {
    # Alle Benutzer in Domain Admins (auch aus verschachtelten Gruppen),
    # dann zu jedem Benutzer die Passwort-Eigenschaften nachladen
    $domainAdmins = @(
        Get-ADGroupMember @adParameter -Identity $gruppen["Domain Admins"] -Recursive |
            Where-Object objectClass -eq "user" |
            Get-ADUser @adParameter -Properties PasswordNeverExpires, PasswordLastSet
    )
}

# Pruefen
$grenze  = (Get-Date).AddDays(-30)
$treffer = @()
foreach ($m in $domainAdmins) {
    if ($m.PasswordNeverExpires -and $m.PasswordLastSet -lt $grenze) {
        $treffer += $m
    }
}

# Ergebnis im gemeinsamen Format ausgeben
if ($treffer.Count -ge 2) {
    [PSCustomObject]@{
        Check           = "Privilegierte Gruppen"
        Objekt          = $treffer.Name -join ", "
        Risiko          = "Hoch"
        Beschreibung    = "$($treffer.Count) Domain Admins mit 'Passwort laeuft nie ab'"
        PingCastleRegel = "P-ServiceDomainAdmin"
    }
}

# =====================================================================
# Regel 2: P-SchemaAdmin
# Laut PingCastle-Quellcode: Befund, sobald Schema Admins
# mindestens 1 Mitglied hat.
# =====================================================================

# Mitglieder holen
if ($Testmodus) {
    $schemaAdmins = @(
        [PSCustomObject]@{ Name = "Administrator" }
    )
}
else {
    $schemaAdmins = @(
        Get-ADGroupMember @adParameter -Identity $gruppen["Schema Admins"] -Recursive
    )
}

# Pruefen und Ergebnis ausgeben
if ($schemaAdmins.Count -ge 1) {
    [PSCustomObject]@{
        Check           = "Privilegierte Gruppen"
        Objekt          = $schemaAdmins.Name -join ", "
        Risiko          = "Mittel"
        Beschreibung    = "Schema Admins hat $($schemaAdmins.Count) Mitglied(er)"
        PingCastleRegel = "P-SchemaAdmin"
    }
}

# =====================================================================
# Regel 3: P-OperatorsEmpty
# Laut PingCastle-Quellcode: Hinweis, wenn Account Operators oder
# Server Operators Mitglieder haben. Nur Info (0 Punkte) -> Risiko Niedrig.
# Beide Gruppen haben eine feste SID (Well-known SID).
# =====================================================================

# Mitglieder holen: je Gruppe ein Fach mit einem Stapel Mitglieder
if ($Testmodus) {
    $operatoren = @{
        "Account Operators" = @( [PSCustomObject]@{ Name = "Praktikant" } )
        "Server Operators"  = @()
    }
}
else {
    $operatoren = @{
        "Account Operators" = @( Get-ADGroupMember @adParameter -Identity "S-1-5-32-548" -Recursive )
        "Server Operators"  = @( Get-ADGroupMember @adParameter -Identity "S-1-5-32-549" -Recursive )
    }
}

# Pruefen und Ergebnis ausgeben, fuer jede Gruppe einzeln
foreach ($gruppe in $operatoren.Keys) {
    $mitglieder = $operatoren[$gruppe]
    if ($mitglieder.Count -ge 1) {
        [PSCustomObject]@{
            Check           = "Privilegierte Gruppen"
            Objekt          = $mitglieder.Name -join ", "
            Risiko          = "Niedrig"
            Beschreibung    = "$gruppe hat $($mitglieder.Count) Mitglied(er), sollte leer sein"
            PingCastleRegel = "P-OperatorsEmpty"
        }
    }
}

# =====================================================================
# Regel 4: Verschachtelte Gruppen (keine PingCastle-Regel, nur Info)
# Sucht Gruppen, die direkt in einer der 4 Admin-Gruppen stecken.
# Dafuer OHNE -Recursive abfragen, sonst tauchen Gruppen nicht auf.
# Ausnahme: Die Admin-Gruppen selbst (z. B. Domain Admins in
# Administrators) sind von Haus aus verschachtelt -> kein Befund.
# =====================================================================

# Direkte Mitglieder holen: je Admin-Gruppe ein Fach mit einem Stapel
if ($Testmodus) {
    $direkteMitglieder = @{
        "Administrators" = @(
            [PSCustomObject]@{ Name = "Domain Admins";     objectClass = "group"; SID = "$domainSID-512" }
            [PSCustomObject]@{ Name = "Enterprise Admins"; objectClass = "group"; SID = "$forestSID-519" }
        )
        "Domain Admins" = @(
            [PSCustomObject]@{ Name = "Administrator"; objectClass = "user";  SID = "$domainSID-500" }
            [PSCustomObject]@{ Name = "IT-Support";    objectClass = "group"; SID = "$domainSID-1105" }
        )
    }
}
else {
    $direkteMitglieder = @{}
    foreach ($gruppe in $gruppen.Keys) {
        $direkteMitglieder[$gruppe] = @( Get-ADGroupMember @adParameter -Identity $gruppen[$gruppe] )
    }
}

# Pruefen und Ergebnis ausgeben: aeussere Schleife = Fach, innere = Karte
foreach ($gruppe in $direkteMitglieder.Keys) {
    foreach ($m in $direkteMitglieder[$gruppe]) {
        if ($m.objectClass -eq "group" -and $gruppen.Values -notcontains $m.SID) {
            [PSCustomObject]@{
                Check           = "Privilegierte Gruppen"
                Objekt          = $m.Name
                Risiko          = "Niedrig"
                Beschreibung    = "Gruppe $($m.Name) steckt in $gruppe"
                PingCastleRegel = "-"
            }
        }
    }
}
