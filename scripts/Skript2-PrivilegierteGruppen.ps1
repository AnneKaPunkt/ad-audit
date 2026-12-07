<#
.SYNOPSIS
    Skript 2 - Privilegierte Gruppen (AD-Audit, orientiert an PingCastle).

.DESCRIPTION
    Prueft die privilegierten Gruppen im Active Directory nur lesend:
    P-ServiceDomainAdmin, P-SchemaAdmin, P-OperatorsEmpty und verschachtelte Gruppen.

    Mitglieder werden per LDAP-Abfrage mit der Regel LDAP_MATCHING_RULE_IN_CHAIN
    (1.2.840.113556.1.4.1941) geholt. Anders als Get-ADGroupMember funktioniert das
    auch bei Gruppen mit mehr als 5000 Mitgliedern und bei Mitgliedern aus vertrauten
    Domaenen (Foreign Security Principals).

.EXAMPLE
    .\scripts\Skript2-PrivilegierteGruppen.ps1 -Testmodus

.EXAMPLE
    .\scripts\Skript2-PrivilegierteGruppen.ps1 -Server <DC> -Credential (Get-Credential)
#>
[CmdletBinding()]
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
    Import-Module ActiveDirectory -ErrorAction Stop
    $domaene   = Get-ADDomain @adParameter
    $domainSID = $domaene.DomainSID.Value
    $forest    = Get-ADForest @adParameter
    $forestSID = if ($forest.RootDomain -eq $domaene.DNSRoot) { $domainSID }
                 else { (Get-ADDomain @adParameter -Identity $forest.RootDomain).DomainSID.Value }

    # Alle Mitglieder einer Gruppe, auch aus verschachtelten Gruppen (rekursiv).
    # Wie Get-ADGroupMember -Recursive: nur Konten, keine Gruppen.
    function Get-MitgliederRekursiv {
        param([string]$GruppenSid, [string]$LdapFilter = '(!(objectClass=group))', [string[]]$Properties = @())
        $dn = (Get-ADGroup @adParameter -Identity $GruppenSid).DistinguishedName
        Get-ADObject @adParameter -LDAPFilter "(&$LdapFilter(memberOf:1.2.840.113556.1.4.1941:=$dn))" -Properties $Properties
    }

    # Nur die direkten Mitglieder einer Gruppe
    function Get-MitgliederDirekt {
        param([string]$GruppenSid)
        $dn = (Get-ADGroup @adParameter -Identity $GruppenSid).DistinguishedName
        Get-ADObject @adParameter -LDAPFilter "(memberOf=$dn)" -Properties objectSid |
            ForEach-Object {
                [PSCustomObject]@{ Name = $_.Name; objectClass = $_.ObjectClass; SID = [string]$_.objectSid }
            }
    }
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
        Get-MitgliederRekursiv -GruppenSid $gruppen["Domain Admins"] -LdapFilter '(objectCategory=person)(objectClass=user)' |
            ForEach-Object { Get-ADUser @adParameter -Identity $_.DistinguishedName -Properties PasswordNeverExpires, PasswordLastSet }
    )
}

# Pruefen
$grenze  = (Get-Date).AddDays(-30)
$treffer = @(foreach ($m in $domainAdmins) {
    if ($m.PasswordNeverExpires -and $m.PasswordLastSet -lt $grenze) { $m }
})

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
        Get-MitgliederRekursiv -GruppenSid $gruppen["Schema Admins"]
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
    $operatoren = [ordered]@{
        "Account Operators" = @( [PSCustomObject]@{ Name = "Praktikant" } )
        "Server Operators"  = @()
    }
}
else {
    $operatoren = [ordered]@{
        "Account Operators" = @( Get-MitgliederRekursiv -GruppenSid "S-1-5-32-548" )
        "Server Operators"  = @( Get-MitgliederRekursiv -GruppenSid "S-1-5-32-549" )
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
        $direkteMitglieder[$gruppe] = @( Get-MitgliederDirekt -GruppenSid $gruppen[$gruppe] )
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
