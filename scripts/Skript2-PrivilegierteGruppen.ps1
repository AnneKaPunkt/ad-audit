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

    Wie PingCastle (ReportGenerator.cs):
      - Konten, deren primaere Gruppe die Gruppe ist (primaryGroupID), zaehlen als Mitglieder.
      - Computer zaehlen nicht als Mitglieder.
      - Schema Admins und Enterprise Admins werden mit der SID der eigenen Domaene gesucht.
        In einer untergeordneten Domaene gibt es sie nicht, dann werden sie uebersprungen.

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
# Vorbereitung: SID der Domaene holen
# =====================================================================
if ($Testmodus) {
    # Erfundene SID zum Ueben ohne AD
    $domainSID = "S-1-5-21-1111111111-2222222222-3333333333"
}
else {
    # Ohne Fortschrittsbalken, siehe Run-Audit.ps1 (Fehler 0x5 ohne echte Konsole)
    $ProgressPreference = 'SilentlyContinue'
    Import-Module ActiveDirectory -ErrorAction Stop
    $domainSID = (Get-ADDomain @adParameter).DomainSID.Value

    # DN einer Gruppe ueber ihre SID, $null wenn es sie in dieser Domaene nicht gibt
    function Get-GruppenDn {
        param([string]$GruppenSid)
        $g = Get-ADGroup @adParameter -Filter "objectSid -eq '$GruppenSid'"
        if ($g) { $g.DistinguishedName } else { $null }
    }

    # Wert fuer einen LDAP-Filter maskieren (RFC 4515), z. B. Klammern im DN
    function ConvertTo-LdapFilterWert {
        param([string]$Wert)
        $Wert.Replace('\', '\5c').Replace('*', '\2a').Replace('(', '\28').Replace(')', '\29')
    }

    # Alle Mitglieder einer Gruppe, auch aus verschachtelten Gruppen (rekursiv) und
    # ueber die primaere Gruppe. Wie PingCastle: keine Gruppen und keine Computer.
    function Get-MitgliederRekursiv {
        param([string]$GruppenSid, [string[]]$Properties = @('Name'))
        $dn = Get-GruppenDn $GruppenSid
        if (-not $dn) { return }
        $kette = "(memberOf:1.2.840.113556.1.4.1941:=$(ConvertTo-LdapFilterWert $dn))"
        if ($GruppenSid.StartsWith("$domainSID-")) {
            $rid = $GruppenSid.Split('-')[-1]
            $kette = "(|$kette(primaryGroupID=$rid))"
        }
        Get-ADObject @adParameter -LDAPFilter "(&(!(objectCategory=group))(!(objectCategory=computer))$kette)" -Properties $Properties
    }

    # Nur die direkten Mitglieder einer Gruppe
    function Get-MitgliederDirekt {
        param([string]$GruppenSid)
        $dn = Get-GruppenDn $GruppenSid
        if (-not $dn) { return }
        Get-ADObject @adParameter -LDAPFilter "(memberOf=$(ConvertTo-LdapFilterWert $dn))" -Properties objectSid |
            ForEach-Object {
                [PSCustomObject]@{ Name = $_.Name; objectClass = $_.ObjectClass; SID = [string]$_.objectSid }
            }
    }
}

# Die vier privilegierten Gruppen mit ihrer SID.
# Wie PingCastle (GraphObjectReference.cs): Schema und Enterprise Admins mit der Domaenen-SID.
# In einer untergeordneten Domaene gibt es diese Gruppen nicht, sie werden dann uebersprungen.
$gruppen = @{
    "Domain Admins"     = "$domainSID-512"
    "Schema Admins"     = "$domainSID-518"
    "Enterprise Admins" = "$domainSID-519"
    "Administrators"    = "S-1-5-32-544"
}

# =====================================================================
# Regel 1: P-ServiceDomainAdmin
# Laut PingCastle-Quellcode: Domain Admins mit "Passwort laeuft nie ab".
# Ausnahme: Passwort wurde in den letzten 30 Tagen geaendert.
# Befund erst ab 2 Konten. Deaktivierte Konten zaehlen mit (wie PingCastle).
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
    # Alle Konten in Domain Admins (auch verschachtelt und ueber die primaere Gruppe)
    # mit den Passwort-Eigenschaften in einer einzigen Abfrage
    $domainAdmins = @(
        Get-MitgliederRekursiv -GruppenSid $gruppen["Domain Admins"] -Properties userAccountControl, pwdLastSet |
            ForEach-Object {
                $pwdWert = [int64]$_.pwdLastSet
                [PSCustomObject]@{
                    Name                 = $_.Name
                    PasswordNeverExpires = [bool]([int]$_.userAccountControl -band 0x10000)
                    PasswordLastSet      = if ($pwdWert -gt 0) { [DateTime]::FromFileTime($pwdWert) } else { [DateTime]::MinValue }
                }
            }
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
            [PSCustomObject]@{ Name = "Enterprise Admins"; objectClass = "group"; SID = "$domainSID-519" }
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
