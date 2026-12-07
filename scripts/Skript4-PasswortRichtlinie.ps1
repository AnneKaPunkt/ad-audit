<#
.SYNOPSIS
    Skript 4 - Passwort-Richtlinie und Standardkonten (AD-Audit, orientiert an PingCastle).

.DESCRIPTION
    Prueft nur lesend (LDAP) diese PingCastle-Regeln:

      A-MinPwdLen      Mindestlaenge des Passworts in der Domaenen-Richtlinie unter 8 Zeichen   (10 Punkte)
      A-ReversiblePwd  Umkehrbare Verschluesselung fuer die ganze Domaene eingeschaltet         (10 Punkte)
      A-Guest          Gastkonto (RID 501) ist aktiviert                                        (15 Punkte)
      A-Krbtgt         Passwort von krbtgt seit 366 Tagen oder laenger nicht geaendert          (20-50 Punkte)

    Die Werte kommen aus dem Domaenen-Objekt (minPwdLength, pwdProperties) und aus den
    Konten Gast und krbtgt. Das Gastkonto wird ueber seine SID gesucht, weil der Name
    je nach Sprache anders ist (Guest, Gast, Invité ...).

    Ausgabe: [PSCustomObject] mit Check, Objekt, Risiko, Beschreibung, PingCastleRegel.
    Das Skript schreibt selbst keine Datei.

.PARAMETER Server
    Domain Controller oder Domaene. Ohne Angabe: die Domaene des angemeldeten Benutzers.

.PARAMETER Credential
    Optionale Anmeldedaten.

.PARAMETER Testmodus
    Verwendet Dummy-Daten statt einer AD-Verbindung.

.EXAMPLE
    .\Skript4-PasswortRichtlinie.ps1 -Testmodus
#>
[CmdletBinding()]
param(
    [string]$Server,
    [pscredential]$Credential,
    [switch]$Testmodus
)

$UAC_ACCOUNTDISABLE           = 0x2
$DOMAIN_PASSWORD_STORE_CLEARTEXT = 0x10

function New-Befund {
    param($Check, $Objekt, $Risiko, $Beschreibung, $Regel)
    [PSCustomObject]@{
        Check           = $Check
        Objekt          = $Objekt
        Risiko          = $Risiko
        Beschreibung    = $Beschreibung
        PingCastleRegel = $Regel
    }
}

function New-LdapEintrag {
    param([string]$Pfad)
    $voll = if ($Server) { "LDAP://$Server/$Pfad" } else { "LDAP://$Pfad" }
    if ($Credential) {
        New-Object System.DirectoryServices.DirectoryEntry($voll, $Credential.UserName, $Credential.GetNetworkCredential().Password)
    } else {
        New-Object System.DirectoryServices.DirectoryEntry($voll)
    }
}

function Find-EinEintrag {
    param($Basis, [string]$Filter, [string[]]$Attribute)
    $suche = New-Object System.DirectoryServices.DirectorySearcher($Basis)
    $suche.Filter = $Filter
    foreach ($a in $Attribute) { [void]$suche.PropertiesToLoad.Add($a) }
    $suche.FindOne()
}

# --- Daten holen ----------------------------------------------------------------
if ($Testmodus) {
    $daten = [PSCustomObject]@{
        Domaene         = 'example.local'
        MinPwdLength    = 7
        PwdProperties   = 0x1 -bor $DOMAIN_PASSWORD_STORE_CLEARTEXT
        GastName        = 'Guest'
        GastUAC         = 0x200
        KrbtgtPwdLastSet = (Get-Date).AddDays(-400)
    }
}
else {
    $rootDse = New-LdapEintrag 'RootDSE'
    $baseDn  = [string]$rootDse.Properties['defaultNamingContext'][0]
    if (-not $baseDn) { throw 'Keine Verbindung zum AD (RootDSE).' }

    $domaenenObjekt = New-LdapEintrag $baseDn
    $sidBytes = [byte[]]$domaenenObjekt.Properties['objectSid'][0]
    $domainSid = New-Object System.Security.Principal.SecurityIdentifier($sidBytes, 0)

    # SID des Gastkontos (RID 501) als LDAP-Filter: jedes Byte als \xx
    $gastSid = New-Object System.Security.Principal.SecurityIdentifier("$($domainSid.Value)-501")
    $gastBytes = New-Object byte[] $gastSid.BinaryLength
    $gastSid.GetBinaryForm($gastBytes, 0)
    $gastFilter = '(objectSid=' + (($gastBytes | ForEach-Object { '\{0:x2}' -f $_ }) -join '') + ')'

    $gast   = Find-EinEintrag $domaenenObjekt $gastFilter @('samaccountname', 'useraccountcontrol')
    $krbtgt = Find-EinEintrag $domaenenObjekt '(&(objectClass=user)(sAMAccountName=krbtgt))' @('pwdlastset')

    $krbtgtDatum = $null
    if ($krbtgt -and $krbtgt.Properties['pwdlastset'].Count -gt 0) {
        $krbtgtDatum = [DateTime]::FromFileTime([int64]$krbtgt.Properties['pwdlastset'][0])
    }

    $daten = [PSCustomObject]@{
        Domaene          = ($baseDn -replace '^DC=', '' -replace ',DC=', '.')
        MinPwdLength     = [int]$domaenenObjekt.Properties['minPwdLength'][0]
        PwdProperties    = [int]$domaenenObjekt.Properties['pwdProperties'][0]
        GastName         = if ($gast) { [string]$gast.Properties['samaccountname'][0] } else { $null }
        GastUAC          = if ($gast) { [int]$gast.Properties['useraccountcontrol'][0] } else { $null }
        KrbtgtPwdLastSet = $krbtgtDatum
    }
}

# --- Pruefungen -----------------------------------------------------------------

# A-MinPwdLen
if ($daten.MinPwdLength -lt 8) {
    New-Befund 'Passwort-Mindestlaenge' $daten.Domaene 'Mittel' `
        "Die Domaenen-Richtlinie verlangt nur $($daten.MinPwdLength) Zeichen (empfohlen: mindestens 8, besser 12 oder mehr)." 'A-MinPwdLen'
}

# A-ReversiblePwd
if ($daten.PwdProperties -band $DOMAIN_PASSWORD_STORE_CLEARTEXT) {
    New-Befund 'Umkehrbare Verschluesselung (Domaene)' $daten.Domaene 'Mittel' `
        'Die Domaenen-Richtlinie speichert Passwoerter umkehrbar. Sie lassen sich z. B. per DCSync im Klartext auslesen.' 'A-ReversiblePwd'
}

# A-Guest
if ($null -ne $daten.GastUAC -and -not ($daten.GastUAC -band $UAC_ACCOUNTDISABLE)) {
    New-Befund 'Gastkonto aktiviert' $daten.GastName 'Hoch' `
        'Das eingebaute Gastkonto ist aktiviert. Damit ist ein Zugriff ohne eigenes Konto moeglich.' 'A-Guest'
}

# A-Krbtgt
if ($daten.KrbtgtPwdLastSet) {
    $tage = [int]((Get-Date) - $daten.KrbtgtPwdLastSet).TotalDays
    if ($tage -ge 366) {
        New-Befund 'krbtgt-Passwort zu alt' 'krbtgt' 'Hoch' `
            "Das Passwort von krbtgt wurde seit $tage Tagen nicht geaendert. Ein gestohlener krbtgt-Hash (Golden Ticket) bleibt so lange gueltig." 'A-Krbtgt'
    }
}
