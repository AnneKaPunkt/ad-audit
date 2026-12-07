<#
.SYNOPSIS
    Skript 5 - Domaenen-Haertung (AD-Audit, orientiert an PingCastle).

.DESCRIPTION
    Prueft nur lesend (LDAP) diese PingCastle-Regeln:

      P-RecycleBin                         AD-Papierkorb ist nicht aktiviert                        (10 Punkte)
      A-LAPS-Not-Installed                 LAPS ist nicht installiert (weder alt noch neu)          (15 Punkte)
      A-DsHeuristicsAnonymous              dsHeuristics Zeichen 7 = 2: anonymer Zugriff im Forest   (5 Punkte)
      A-DsHeuristicsAllowAnonNSPI          dsHeuristics Zeichen 8 ungleich 0: anonymes NSPI         (5 Punkte)
      A-DsHeuristicsDoNotVerifyUniqueness  dsHeuristics Zeichen 21 ungleich 0: keine UPN/SPN-Pruefung (5 Punkte)

    Quellen:
      - Papierkorb: CN=Recycle Bin Feature,CN=Optional Features,... (msDS-EnabledFeatureBL)
      - LAPS: Schema-Attribute ms-Mcs-AdmPwd (Legacy LAPS) und msLAPS-Password (Windows LAPS)
      - dsHeuristics: CN=Directory Service,CN=Windows NT,CN=Services,<Configuration>

    Ausgabe: [PSCustomObject] mit Check, Objekt, Risiko, Beschreibung, PingCastleRegel.
    Das Skript schreibt selbst keine Datei.

.PARAMETER Server
    Domain Controller oder Domaene. Ohne Angabe: die Domaene des angemeldeten Benutzers.

.PARAMETER Credential
    Optionale Anmeldedaten.

.PARAMETER Testmodus
    Verwendet Dummy-Daten statt einer AD-Verbindung.

.EXAMPLE
    .\Skript5-DomaenenHaertung.ps1 -Testmodus
#>
[CmdletBinding()]
param(
    [string]$Server,
    [pscredential]$Credential,
    [switch]$Testmodus
)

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

# Liest ein Attribut eines Objekts. Gibt $null zurueck, wenn es das Objekt oder Attribut nicht gibt.
function Get-LdapWert {
    param([string]$Pfad, [string]$Attribut)
    try {
        $eintrag = New-LdapEintrag $Pfad
        $werte = $eintrag.Properties[$Attribut]
        if ($werte -and $werte.Count -gt 0) { return @($werte) }
        return $null
    } catch [System.Runtime.InteropServices.COMException] {
        # 0x80072030 = Objekt existiert nicht
        if ($_.Exception.ErrorCode -eq -2147016656) { return $null }
        throw
    }
}

# --- Daten holen ----------------------------------------------------------------
if ($Testmodus) {
    $zeichen = ('0' * 21).ToCharArray()
    $zeichen[6]  = '2'   # anonymer Zugriff erlaubt
    $zeichen[20] = '1'   # UPN/SPN-Eindeutigkeit wird nicht geprueft
    $daten = [PSCustomObject]@{
        Forest            = 'example.local'
        PapierkorbAktiv   = $false
        LegacyLaps        = $false
        WindowsLaps       = $false
        DsHeuristics      = -join $zeichen
    }
}
else {
    $rootDse = New-LdapEintrag 'RootDSE'
    $configDn = [string]$rootDse.Properties['configurationNamingContext'][0]
    $schemaDn = [string]$rootDse.Properties['schemaNamingContext'][0]
    if (-not $configDn) { throw 'Keine Verbindung zum AD (RootDSE).' }

    $dsDn = "CN=Directory Service,CN=Windows NT,CN=Services,$configDn"

    $papierkorb = Get-LdapWert "CN=Recycle Bin Feature,CN=Optional Features,$dsDn" 'msDS-EnabledFeatureBL'
    $legacy     = Get-LdapWert "CN=ms-Mcs-AdmPwd,$schemaDn" 'lDAPDisplayName'
    $neu        = Get-LdapWert "CN=ms-LAPS-Password,$schemaDn" 'lDAPDisplayName'
    $heuristik  = Get-LdapWert $dsDn 'dSHeuristics'

    $daten = [PSCustomObject]@{
        Forest          = ($configDn -replace '^CN=Configuration,DC=', '' -replace ',DC=', '.')
        PapierkorbAktiv = [bool]$papierkorb
        LegacyLaps      = [bool]$legacy
        WindowsLaps     = [bool]$neu
        DsHeuristics    = if ($heuristik) { [string]$heuristik[0] } else { '' }
    }
}

# --- Pruefungen -----------------------------------------------------------------

# P-RecycleBin
if (-not $daten.PapierkorbAktiv) {
    New-Befund 'AD-Papierkorb' $daten.Forest 'Mittel' `
        'Der AD-Papierkorb ist nicht aktiviert. Geloeschte Objekte lassen sich nur muehsam oder gar nicht wiederherstellen.' 'P-RecycleBin'
}

# A-LAPS-Not-Installed
if (-not $daten.LegacyLaps -and -not $daten.WindowsLaps) {
    New-Befund 'LAPS nicht installiert' $daten.Forest 'Hoch' `
        'Weder Legacy LAPS noch Windows LAPS ist im Schema vorhanden. Lokale Admin-Passwoerter sind wahrscheinlich auf vielen Rechnern gleich.' 'A-LAPS-Not-Installed'
}

# dsHeuristics: Zeichen werden ab 1 gezaehlt
$h = $daten.DsHeuristics
if ($h.Length -ge 7 -and $h[6] -eq '2') {
    New-Befund 'dsHeuristics: anonymer Zugriff' $daten.Forest 'Mittel' `
        'Zeichen 7 von dsHeuristics ist 2: Anonyme Benutzer duerfen im ganzen Forest LDAP-Abfragen machen.' 'A-DsHeuristicsAnonymous'
}
if ($h.Length -ge 8 -and $h[7] -ne '0') {
    New-Befund 'dsHeuristics: anonymes NSPI' $daten.Forest 'Mittel' `
        'Zeichen 8 von dsHeuristics ist nicht 0: Anonyme NSPI-Abfragen (Adressbuch) sind erlaubt.' 'A-DsHeuristicsAllowAnonNSPI'
}
if ($h.Length -ge 21 -and $h[20] -ne '0') {
    New-Befund 'dsHeuristics: keine Eindeutigkeitspruefung' $daten.Forest 'Mittel' `
        'Zeichen 21 von dsHeuristics ist nicht 0: Doppelte UPNs und SPNs werden nicht verhindert.' 'A-DsHeuristicsDoNotVerifyUniqueness'
}
