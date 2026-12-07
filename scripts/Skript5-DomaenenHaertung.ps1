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

    Quellen (wie PingCastle, HealthcheckAnalyzer.cs und LAPSAnalyzer.cs):
      - Papierkorb: msDS-EnabledFeature am Objekt CN=Partitions,<Configuration>
      - LAPS: Schema-Objekte mit name=ms-*-AdmPwd (Legacy LAPS) oder name=ms-LAPS-Password (Windows LAPS)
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

# Sucht unter $Pfad (Bereich Base oder OneLevel) und gibt die Werte von $Attribut zurueck.
# Gibt es kein passendes Objekt, kommt $null zurueck, ohne Fehler.
# Ein Fehler beim Verbinden (DC nicht erreichbar, Zugriff verweigert) wird weitergereicht.
function Get-LdapWert {
    param([string]$Pfad, [string]$Attribut, [string]$Filter = '(objectClass=*)', [string]$Bereich = 'Base')
    $suche = New-Object System.DirectoryServices.DirectorySearcher((New-LdapEintrag $Pfad))
    $suche.Filter      = $Filter
    $suche.SearchScope = $Bereich
    [void]$suche.PropertiesToLoad.Add($Attribut)
    $treffer = $suche.FindOne()
    if ($treffer -and $treffer.Properties[$Attribut].Count -gt 0) { return @($treffer.Properties[$Attribut]) }
    return $null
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

    $features   = Get-LdapWert "CN=Partitions,$configDn" 'msDS-EnabledFeature'
    $papierkorb = @($features | Where-Object { [string]$_ -like 'CN=Recycle Bin Feature,*' }).Count -gt 0
    # Legacy LAPS: PingCastle sucht ms-*-AdmPwd, weil manche Installationen den Namen angepasst haben
    $legacy     = Get-LdapWert $schemaDn 'name' '(name=ms-*-AdmPwd)' 'OneLevel'
    $neu        = Get-LdapWert $schemaDn 'name' '(name=ms-LAPS-Password)' 'OneLevel'
    $heuristik  = Get-LdapWert $dsDn 'dSHeuristics'

    $daten = [PSCustomObject]@{
        Forest          = ($configDn -replace '^CN=Configuration,DC=', '' -replace ',DC=', '.')
        PapierkorbAktiv = $papierkorb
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
