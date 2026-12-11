<#
.SYNOPSIS
    Skript 3 - Kerberoasting und Delegation (AD-Audit, orientiert an PingCastle).

.DESCRIPTION
    Prueft das Active Directory nur lesend auf drei PingCastle-Regeln:
      - P-Kerberoasting: aktive Mitglieder von Domain Admins, Enterprise Admins,
        Schema Admins oder Administrators mit SPN und Passwort aelter als 40 Tage.
      - P-UnconstrainedDelegation: Benutzer und Computer mit uneingeschraenkter
        Delegation (TRUSTED_FOR_DELEGATION), Domain Controller ausgenommen.
      - P-Delegated: aktive Mitglieder privilegierter Gruppen ohne
        "Konto ist vertraulich und kann nicht delegiert werden" und nicht in
        Protected Users. gMSA sind ausgenommen.

    Mitglieder werden wie in Skript 2 per LDAP_MATCHING_RULE_IN_CHAIN geholt
    (Get-MitgliederRekursiv), auch ueber verschachtelte Gruppen und primaryGroupID.

.PARAMETER Testmodus
    Dummy-Daten statt AD-Verbindung.

.PARAMETER Server
    DC oder Domaene, an die die AD-Befehle gehen.

.PARAMETER Credential
    Anmeldedaten, wenn der Rechner nicht in der Domaene ist.

.EXAMPLE
    .\scripts\Skript3-Kerberoasting-Delegation.ps1 -Testmodus

.EXAMPLE
    .\scripts\Skript3-Kerberoasting-Delegation.ps1 -Server <DC> -Credential (Get-Credential)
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
# Regel 1: P-Kerberoasting
# Laut PingCastle-Quellcode: aktive Mitglieder der 4 Admin-Gruppen
# mit SPN (Dienst-Namensschild), Passwort aelter als 40 Tage.
# =====================================================================

# Mitglieder holen
if ($Testmodus) {
    $heute  = Get-Date
    $admins = @(
        [PSCustomObject]@{ Name = "Administrator"; Enabled = $true;  ServicePrincipalNames = @();                     PasswordLastSet = $heute.AddDays(-200) }
        [PSCustomObject]@{ Name = "svc_sql";       Enabled = $true;  ServicePrincipalNames = @("MSSQLSvc/sql01:1433"); PasswordLastSet = $heute.AddDays(-400) }
        [PSCustomObject]@{ Name = "svc_neu";       Enabled = $true;  ServicePrincipalNames = @("HTTP/web01");         PasswordLastSet = $heute.AddDays(-10) }
        [PSCustomObject]@{ Name = "svc_backup";    Enabled = $true;  ServicePrincipalNames = @("CIFS/backup01");      PasswordLastSet = $heute.AddDays(-100) }
        [PSCustomObject]@{ Name = "svc_alt";       Enabled = $false; ServicePrincipalNames = @("HTTP/alt01");         PasswordLastSet = $heute.AddDays(-900) }
    )
}
else {
    # 1. Alle Konten aus den 4 Admin-Gruppen einsammeln (auch verschachtelt),
    #    gleich mit den Eigenschaften, die wir brauchen
    $roh = @(
        foreach ($sid in $gruppen.Values) {
            Get-MitgliederRekursiv -GruppenSid $sid -Properties userAccountControl, pwdLastSet, servicePrincipalName
        }
    )

    # 2. Doppelte entfernen (Administrator steckt oft in mehreren Gruppen)
    $roh = $roh | Sort-Object DistinguishedName -Unique

    # 3. In dieselbe Form bringen wie im Testmodus
    $admins = @(
        foreach ($m in $roh) {
            $pwdWert = [int64]$m.pwdLastSet
            [PSCustomObject]@{
                Name                  = $m.Name
                Enabled               = -not ([int]$m.userAccountControl -band 0x2)
                ServicePrincipalNames = @($m.servicePrincipalName | Where-Object { $_ })
                PasswordLastSet       = if ($pwdWert -gt 0) { [DateTime]::FromFileTime($pwdWert) } else { [DateTime]::MinValue }
            }
        }
    )
}

# Pruefen und Ergebnis ausgeben, fuer jedes Konto einzeln
$grenze = (Get-Date).AddDays(-40)
foreach ($m in $admins) {
    if ($m.Enabled -and $m.ServicePrincipalNames.Count -ge 1 -and $m.PasswordLastSet -lt $grenze) {
        [PSCustomObject]@{
            Check           = "Kerberoasting und Delegation"
            Objekt          = $m.Name
            Risiko          = "Mittel"
            Beschreibung    = "Admin-Konto mit SPN, Passwort aelter als 40 Tage"
            PingCastleRegel = "P-Kerberoasting"
        }
    }
}

# =====================================================================
# Regel 2: P-UnconstrainedDelegation
# Laut PingCastle-Quellcode: alle Benutzer und Computer mit
# uneingeschraenkter Delegation (auch deaktivierte).
# Ausnahme: Domain Controller (Primary Group ID 516).
# =====================================================================

# Konten holen
if ($Testmodus) {
    $konten = @(
        [PSCustomObject]@{ Name = "DC01";     PrimaryGroupID = 516 }
        [PSCustomObject]@{ Name = "WEB01";    PrimaryGroupID = 515 }
        [PSCustomObject]@{ Name = "svc_web";  PrimaryGroupID = 513 }
    )
}
else {
    $konten = @(
        Get-ADUser     @adParameter -Filter 'TrustedForDelegation -eq $true' -Properties PrimaryGroupID
        Get-ADComputer @adParameter -Filter 'TrustedForDelegation -eq $true' -Properties PrimaryGroupID
    )
}

# Pruefen und Ergebnis ausgeben
foreach ($k in $konten) {
    if ($k.PrimaryGroupID -ne 516) {
        [PSCustomObject]@{
            Check           = "Kerberoasting und Delegation"
            Objekt          = $k.Name
            Risiko          = "Mittel"
            Beschreibung    = "Uneingeschraenkte Delegation aktiv"
            PingCastleRegel = "P-UnconstrainedDelegation"
        }
    }
}

# =====================================================================
# Regel 3: P-Delegated
# Laut PingCastle-Quellcode: aktive Mitglieder privilegierter Gruppen,
# die delegiert werden duerfen.
# Geschuetzt ist, wer das Haekchen "Konto ist vertraulich" hat
# ODER in der Gruppe Protected Users ist.
# =====================================================================

# Konten holen
if ($Testmodus) {
    $privKonten = @(
        [PSCustomObject]@{ Name = "Administrator";    DistinguishedName = "CN=Administrator,CN=Users,DC=test";    Enabled = $true;  AccountNotDelegated = $false }
        [PSCustomObject]@{ Name = "admin.sicher";     DistinguishedName = "CN=admin.sicher,CN=Users,DC=test";     Enabled = $true;  AccountNotDelegated = $true }
        [PSCustomObject]@{ Name = "admin.geschuetzt"; DistinguishedName = "CN=admin.geschuetzt,CN=Users,DC=test"; Enabled = $true;  AccountNotDelegated = $false }
        [PSCustomObject]@{ Name = "admin.alt";        DistinguishedName = "CN=admin.alt,CN=Users,DC=test";        Enabled = $false; AccountNotDelegated = $false }
    )
    # Mitglieder von Protected Users
    $geschuetzt = @( "CN=admin.geschuetzt,CN=Users,DC=test" )
}
else {
    # Alle privilegierten Gruppen laut PingCastle (GraphObjectReference.cs)
    $privGruppen = @(
        "S-1-5-32-544"     # Administrators
        "S-1-5-32-548"     # Account Operators
        "S-1-5-32-549"     # Server Operators
        "S-1-5-32-550"     # Print Operators
        "S-1-5-32-551"     # Backup Operators
        "S-1-5-32-569"     # Cryptographic Operators
        "S-1-5-32-552"     # Replicator
        "$domainSID-512"   # Domain Admins
        "$domainSID-517"   # Cert Publishers
        "$domainSID-518"   # Schema Admins
        "$domainSID-519"   # Enterprise Admins
        "$domainSID-526"   # Key Admins
        "$domainSID-527"   # Enterprise Key Admins
    )

    # 1. Alle Konten aus diesen Gruppen einsammeln (auch verschachtelt)
    $roh = @(
        foreach ($sid in $privGruppen) {
            Get-MitgliederRekursiv -GruppenSid $sid -Properties userAccountControl
        }
    )

    # 2. Doppelte entfernen, gMSA-Dienstkonten auslassen (wie PingCastle)
    $roh = $roh | Sort-Object DistinguishedName -Unique |
        Where-Object ObjectClass -ne "msDS-GroupManagedServiceAccount"

    # 3. In dieselbe Form bringen wie im Testmodus
    $privKonten = @(
        foreach ($m in $roh) {
            [PSCustomObject]@{
                Name                = $m.Name
                DistinguishedName   = $m.DistinguishedName
                Enabled             = -not ([int]$m.userAccountControl -band 0x2)
                AccountNotDelegated = [bool]([int]$m.userAccountControl -band 0x100000)
            }
        }
    )

    # 4. Mitglieder von Protected Users (Domaenen-SID -525)
    $geschuetzt = @( Get-MitgliederRekursiv -GruppenSid "$domainSID-525" ).DistinguishedName
}

# Pruefen und Ergebnis ausgeben
foreach ($k in $privKonten) {
    if ($k.Enabled -and -not $k.AccountNotDelegated -and $geschuetzt -notcontains $k.DistinguishedName) {
        [PSCustomObject]@{
            Check           = "Kerberoasting und Delegation"
            Objekt          = $k.Name
            Risiko          = "Hoch"
            Beschreibung    = "Admin-Konto darf delegiert werden (nicht vertraulich, nicht in Protected Users)"
            PingCastleRegel = "P-Delegated"
        }
    }
}