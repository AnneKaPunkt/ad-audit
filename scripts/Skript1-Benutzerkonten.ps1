<#
.SYNOPSIS
    Skript 1 - Benutzerkonten (AD-Audit, orientiert an PingCastle "Stale Objects").

.DESCRIPTION
    Prueft Konten im Active Directory nur lesend (LDAP) auf diese PingCastle-Regeln.
    Die Logik folgt dem PingCastle-Quellcode (AccountDataProcessor.cs und die Regeln
    HeatlcheckRuleStaled*.cs, github.com/netwrix/pingcastle):

      S-PwdNeverExpires   Passwort laeuft nie ab (UAC 0x10000), Passwort aelter als 30 Tage.
                          Ausnahme: HealthMailbox-Konten mit Passwort juenger als 40 Tage.
      S-PwdNotRequired    Kein Passwort erforderlich (UAC 0x20), ausser Exchange-Monitoring-Postfaecher
      S-Reversible        Umkehrbare Passwortverschluesselung (UAC 0x80)
      S-DesEnabled        Kerberos mit DES (UAC 0x200000 oder DES-Bits in msDS-SupportedEncryptionTypes),
                          Benutzer UND Computer
      S-NoPreAuth         Keine Kerberos-Vorauthentifizierung (UAC 0x400000), Benutzer und Computer
      S-NoPreAuthAdmin    dasselbe fuer Mitglieder privilegierter Gruppen (rekursiv, wie PingCastle)
      S-PrimaryGroup      primaryGroupID nicht 513/514 (ausser Gastkonto und gMSA/MSA mit 515)
      S-Inactive          Anteil inaktiver Konten an allen Konten >= 25 Prozent (und mehr als 10 aktive Konten).
                          Inaktiv = aktiviert, aber seit 6 Monaten weder angemeldet, noch Passwort
                          geaendert, noch erstellt.

    Wie bei PingCastle werden nur aktivierte Konten gemeldet, Vertrauensstellungs-Konten
    (Name endet auf $, UAC 0x800) werden ignoriert.
    Das Skript gibt die Befunde als [PSCustomObject] mit den Feldern
    Check, Objekt, Risiko, Beschreibung, PingCastleRegel aus. Es schreibt selbst keine Datei,
    das uebernimmt Run-Audit.ps1.

.PARAMETER Server
    Domain Controller oder Domaene, z. B. dc01.example.local.
    Ohne Angabe wird die Domaene des angemeldeten Benutzers verwendet.

.PARAMETER Credential
    Optionale Anmeldedaten (z. B. von einem Rechner, der nicht in der Domaene ist).

.PARAMETER InaktivProzent
    Ab welchem Anteil inaktiver Konten (in Prozent aller Benutzerkonten) S-Inactive ausloest.
    Standard 25, wie PingCastle.

.PARAMETER Testmodus
    Verwendet Dummy-Daten statt einer AD-Verbindung.

.EXAMPLE
    .\Skript1-Benutzerkonten.ps1 -Testmodus

.EXAMPLE
    .\Skript1-Benutzerkonten.ps1 -Server dc01.example.local -Credential (Get-Credential DOMAENE\benutzer)
#>
[CmdletBinding()]
param(
    [string]$Server,
    [System.Management.Automation.PSCredential]$Credential,
    [ValidateRange(1, 100)]
    [int]$InaktivProzent = 25,
    [switch]$Testmodus
)

# --- UserAccountControl-Flags -------------------------------------------------
$UAC_ACCOUNTDISABLE          = 0x2
$UAC_PASSWD_NOTREQD          = 0x20
$UAC_ENCRYPTED_TEXT_PWD      = 0x80
$UAC_INTERDOMAIN_TRUST       = 0x800
$UAC_DONT_EXPIRE_PASSWORD    = 0x10000
$UAC_USE_DES_KEY_ONLY        = 0x200000
$UAC_DONT_REQ_PREAUTH        = 0x400000

# Privilegierte Gruppen wie in PingCastle (GraphObjectReference.cs, "PrivilegedAccount").
# RIDs ohne Praefix gehoeren zur eigenen Domaene.
$PRIVILEGIERTE_GRUPPEN = @(
    'S-1-5-32-544'   # Administrators
    'S-1-5-32-548'   # Account Operators
    'S-1-5-32-549'   # Server Operators
    'S-1-5-32-550'   # Print Operators
    'S-1-5-32-551'   # Backup Operators
    'S-1-5-32-569'   # Certificate Service DCOM Access
    'S-1-5-32-552'   # Replicator
    '512'            # Domain Admins
    '517'            # Cert Publishers
    '518'            # Schema Admins
    '519'            # Enterprise Admins
    '526'            # Key Admins
    '527'            # Enterprise Key Admins
)

# --- Hilfsfunktion fuer einheitliche Befunde ----------------------------------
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

# --- Testdaten ------------------------------------------------------------------
function New-TestKonto {
    param(
        [string]$Name, [int]$UAC = 0x200, $EncTypes = $null, [int]$PrimaryGroupID = 513,
        [string]$Klasse = 'user', [string]$Ou = 'CN=Users', [int]$Rid = 1000,
        [int]$LetzteAnmeldungTage = 1, [int]$PasswortTage = 60, [int]$ErstelltTage = 400
    )
    $jetzt = Get-Date
    [PSCustomObject]@{
        Name           = $Name
        DN             = "CN=$Name,$Ou,DC=example,DC=local"
        Klasse         = $Klasse
        UAC            = $UAC
        EncTypes       = $EncTypes
        PrimaryGroupID = $PrimaryGroupID
        Rid            = $Rid
        LastLogon      = if ($LetzteAnmeldungTage -ge 0) { $jetzt.AddDays(-$LetzteAnmeldungTage) } else { $null }
        PwdLastSet     = $jetzt.AddDays(-$PasswortTage)
        Created        = $jetzt.AddDays(-$ErstelltTage)
    }
}

function Get-TestDaten {
    $benutzer = @(
        New-TestKonto 'svc_backup'        -UAC (0x200 -bor $UAC_DONT_EXPIRE_PASSWORD) -PasswortTage 200
        New-TestKonto 'svc_neu'           -UAC (0x200 -bor $UAC_DONT_EXPIRE_PASSWORD) -PasswortTage 5      # juenger als 30 Tage
        New-TestKonto 'HealthMailbox1a2b' -UAC (0x200 -bor $UAC_DONT_EXPIRE_PASSWORD) -PasswortTage 35     # Exchange-Ausnahme
        New-TestKonto 'test.user'         -UAC (0x200 -bor $UAC_PASSWD_NOTREQD)
        New-TestKonto 'SM_monitoring'     -UAC (0x200 -bor $UAC_PASSWD_NOTREQD) -Ou 'CN=Monitoring Mailboxes,CN=Microsoft Exchange System Objects'
        New-TestKonto 'PARTNER$'            -UAC (0x20 -bor $UAC_INTERDOMAIN_TRUST)                         # Vertrauensstellung
        New-TestKonto 'legacy.app'        -UAC (0x200 -bor $UAC_ENCRYPTED_TEXT_PWD)
        New-TestKonto 'old.unix'          -UAC (0x200 -bor $UAC_USE_DES_KEY_ONLY)
        New-TestKonto 'brandon'           -UAC (0x200 -bor $UAC_DONT_REQ_PREAUTH)
        New-TestKonto 'adm.noauth'        -UAC (0x200 -bor $UAC_DONT_REQ_PREAUTH)                         # Mitglied in Domain Admins
        New-TestKonto 'ex.admin'          -UAC (0x200 -bor $UAC_DONT_REQ_PREAUTH)                         # adminCount=1, aber kein Admin mehr
        New-TestKonto 'hidden.user'       -PrimaryGroupID 512
        New-TestKonto 'gmsa_web$'         -PrimaryGroupID 515 -Klasse 'msDS-GroupManagedServiceAccount'
        New-TestKonto 'Guest'             -UAC (0x200 -bor $UAC_ACCOUNTDISABLE) -PrimaryGroupID 514 -Rid 501
        New-TestKonto 'normal.user'       -EncTypes 24
        New-TestKonto 'disabled.pw'       -UAC (0x200 -bor $UAC_ACCOUNTDISABLE -bor $UAC_PASSWD_NOTREQD) -PrimaryGroupID 514 -LetzteAnmeldungTage -1 -ErstelltTage 1500
    )
    # 26 inaktive Konten (von 42 Benutzerkonten ohne Vertrauensstellung = 61 %), damit S-Inactive im Testmodus ausloest
    $benutzer += 1..26 | ForEach-Object {
        New-TestKonto "inaktiv$_" -LetzteAnmeldungTage 400 -PasswortTage 400 -ErstelltTage 1000
    }
    # Ein neues Konto, das sich nie angemeldet hat, gilt 6 Monate lang als aktiv
    $benutzer += New-TestKonto 'neu.ohne.anmeldung' -LetzteAnmeldungTage -1 -PasswortTage 10 -ErstelltTage 10

    $computer = @(
        New-TestKonto 'WS01$'   -UAC (0x1000 -bor $UAC_USE_DES_KEY_ONLY) -Klasse 'computer' -Ou 'CN=Computers' -PrimaryGroupID 515
        New-TestKonto 'SRV01$'  -UAC 0x1000 -EncTypes 28 -Klasse 'computer' -Ou 'CN=Computers' -PrimaryGroupID 515
    )

    [PSCustomObject]@{
        Benutzer     = $benutzer
        Computer     = $computer
        Privilegiert = @('CN=adm.noauth,CN=Users,DC=example,DC=local')
    }
}

# --- LDAP ---------------------------------------------------------------------
function New-LdapEintrag {
    param([string]$Pfad)
    $voll = if ($Server) { "LDAP://$Server/$Pfad" } else { "LDAP://$Pfad" }
    if ($Credential) {
        New-Object System.DirectoryServices.DirectoryEntry($voll, $Credential.UserName, $Credential.GetNetworkCredential().Password)
    } else {
        New-Object System.DirectoryServices.DirectoryEntry($voll)
    }
}

function Find-LdapAlle {
    param($Basis, [string]$Filter, [string[]]$Attribute)
    $suche = New-Object System.DirectoryServices.DirectorySearcher($Basis)
    $suche.Filter   = $Filter
    $suche.PageSize = 1000
    foreach ($a in $Attribute) { [void]$suche.PropertiesToLoad.Add($a) }
    $ergebnisse = $suche.FindAll()
    try {
        foreach ($e in $ergebnisse) { $e }
    } finally {
        $ergebnisse.Dispose()
    }
}

# Wert fuer einen LDAP-Filter maskieren (RFC 4515)
function ConvertTo-LdapFilterWert {
    param([string]$Wert)
    $Wert.Replace('\', '\5c').Replace('*', '\2a').Replace('(', '\28').Replace(')', '\29').Replace("`0", '\00')
}

# SID als LDAP-Filterwert: jedes Byte als \xx
function ConvertTo-LdapSid {
    param([string]$Sid)
    $s = New-Object System.Security.Principal.SecurityIdentifier($Sid)
    $bytes = New-Object byte[] $s.BinaryLength
    $s.GetBinaryForm($bytes, 0)
    ($bytes | ForEach-Object { '\{0:x2}' -f $_ }) -join ''
}

function ConvertFrom-FileTime {
    param($Wert)
    if ($null -eq $Wert) { return $null }
    $zahl = [int64]$Wert
    if ($zahl -le 0 -or $zahl -ge [DateTime]::MaxValue.ToFileTime()) { return $null }
    [DateTime]::FromFileTime($zahl)
}

function Get-ADDaten {
    $rootDse = New-LdapEintrag 'RootDSE'
    $baseDn = [string]$rootDse.Properties['defaultNamingContext'][0]
    if (-not $baseDn) { throw "Keine Verbindung zum AD (RootDSE, Server: $Server)." }

    $basis = New-LdapEintrag $baseDn
    $domainSid = (New-Object System.Security.Principal.SecurityIdentifier([byte[]]$basis.Properties['objectSid'][0], 0)).Value

    $attribute = @('samaccountname', 'distinguishedname', 'objectclass', 'objectsid', 'useraccountcontrol',
                   'msds-supportedencryptiontypes', 'primarygroupid', 'lastlogontimestamp', 'pwdlastset', 'whencreated')

    $umwandeln = {
        param($e)
        $p = $e.Properties
        $sid = if ($p['objectsid'].Count) { New-Object System.Security.Principal.SecurityIdentifier([byte[]]$p['objectsid'][0], 0) } else { $null }
        $erstellt = if ($p['whencreated'].Count) { [DateTime]$p['whencreated'][0] } else { [DateTime]::MinValue }
        [PSCustomObject]@{
            Name           = [string]$p['samaccountname'][0]
            DN             = [string]$p['distinguishedname'][0]
            Klasse         = [string]$p['objectclass'][$p['objectclass'].Count - 1]
            UAC            = if ($p['useraccountcontrol'].Count) { [int]$p['useraccountcontrol'][0] } else { 0 }
            EncTypes       = if ($p['msds-supportedencryptiontypes'].Count) { [int]$p['msds-supportedencryptiontypes'][0] } else { $null }
            PrimaryGroupID = if ($p['primarygroupid'].Count) { [int]$p['primarygroupid'][0] } else { 0 }
            Rid            = if ($sid) { [int]($sid.Value.Split('-')[-1]) } else { 0 }
            LastLogon      = if ($p['lastlogontimestamp'].Count) { ConvertFrom-FileTime $p['lastlogontimestamp'][0] } else { $null }
            PwdLastSet     = if ($p['pwdlastset'].Count) { ConvertFrom-FileTime $p['pwdlastset'][0] } else { $null }
            Created        = $erstellt
        }
    }

    # Derselbe Filter wie PingCastle (HealthcheckAnalyzer.userFilter)
    $userFilter = '(|(&(objectClass=user)(objectCategory=person))(objectClass=inetOrgPerson)' +
                  '(objectCategory=msDS-GroupManagedServiceAccount)(objectCategory=msDS-ManagedServiceAccount)' +
                  '(objectCategory=msDS-DelegatedManagedServiceAccount)(objectClass=msDS-ShadowPrincipal))'
    $benutzer = @(Find-LdapAlle $basis $userFilter $attribute | ForEach-Object { & $umwandeln $_ })
    $computer = @(Find-LdapAlle $basis '(objectCategory=computer)' $attribute | ForEach-Object { & $umwandeln $_ })

    # Mitglieder der privilegierten Gruppen (rekursiv, inklusive primaryGroupID), ohne Computer
    $privilegiert = New-Object 'System.Collections.Generic.HashSet[string]' ([StringComparer]::OrdinalIgnoreCase)
    foreach ($eintrag in $PRIVILEGIERTE_GRUPPEN) {
        $gruppenSid = if ($eintrag.StartsWith('S-')) { $eintrag } else { "$domainSid-$eintrag" }
        $gruppe = Find-LdapAlle $basis "(objectSid=$(ConvertTo-LdapSid $gruppenSid))" @('distinguishedname') | Select-Object -First 1
        if (-not $gruppe) {
            # z. B. Schema/Enterprise Admins in einer untergeordneten Domaene: dort gibt es sie nicht (wie PingCastle)
            Write-Verbose "Gruppe $gruppenSid nicht gefunden, wird uebersprungen."
            continue
        }
        $gruppenDn = ConvertTo-LdapFilterWert ([string]$gruppe.Properties['distinguishedname'][0])
        $mitglied  = "(memberOf:1.2.840.113556.1.4.1941:=$gruppenDn)"
        if (-not $eintrag.StartsWith('S-')) { $mitglied = "(|$mitglied(primaryGroupID=$eintrag))" }
        foreach ($m in Find-LdapAlle $basis "(&(!(objectCategory=group))(!(objectCategory=computer))$mitglied)" @('distinguishedname')) {
            [void]$privilegiert.Add([string]$m.Properties['distinguishedname'][0])
        }
    }

    [PSCustomObject]@{
        Benutzer     = $benutzer
        Computer     = $computer
        Privilegiert = @($privilegiert)
    }
}

# --- Daten holen --------------------------------------------------------------
$daten = if ($Testmodus) {
    Write-Verbose 'Testmodus: verwende Dummy-Daten.'
    Get-TestDaten
} else {
    Get-ADDaten
}
$admins = New-Object 'System.Collections.Generic.HashSet[string]' ([StringComparer]::OrdinalIgnoreCase)
foreach ($dn in $daten.Privilegiert) { [void]$admins.Add($dn) }

# Vertrauensstellungs-Konten ignoriert PingCastle komplett
$benutzer = @($daten.Benutzer | Where-Object { -not ($_.Name.EndsWith('$') -and ($_.UAC -band $UAC_INTERDOMAIN_TRUST)) })
$computer = @($daten.Computer)

$jetzt        = Get-Date
$inaktiv      = New-Object System.Collections.Generic.List[object]
$anzahlAktiv  = 0

# Gemeinsame Pruefungen fuer Benutzer und Computer: DES und Vorauthentifizierung
function Test-KerberosRegeln {
    param($k)
    $desBits = ($null -ne $k.EncTypes) -and ($k.EncTypes -band 0x3)
    if (($k.UAC -band $UAC_USE_DES_KEY_ONLY) -or $desBits) {
        New-Befund 'Kerberos mit DES' $k.Name 'Hoch' `
            'Fuer das Konto ist DES erlaubt. DES-verschluesselte Tickets lassen sich leicht knacken.' 'S-DesEnabled'
    }
    if ($k.UAC -band $UAC_DONT_REQ_PREAUTH) {
        if ($admins.Contains($k.DN)) {
            New-Befund 'Keine Kerberos-Vorauthentifizierung (Admin)' $k.Name 'Hoch' `
                'Admin-Konto ohne Vorauthentifizierung: Der Passwort-Hash kann ohne Anmeldung angefordert und offline geknackt werden (AS-REP Roasting).' 'S-NoPreAuthAdmin'
        } else {
            New-Befund 'Keine Kerberos-Vorauthentifizierung' $k.Name 'Mittel' `
                'Ohne Vorauthentifizierung kann der Passwort-Hash ohne Anmeldung angefordert und offline geknackt werden (AS-REP Roasting).' 'S-NoPreAuth'
        }
    }
}

# --- Pruefungen Benutzer ----------------------------------------------------------
foreach ($k in $benutzer) {
    # UAC 0 = keine Leserechte auf das Konto (PingCastle zaehlt es mit, prueft es aber nicht)
    if ($k.UAC -eq 0) { continue }
    # Wie PingCastle: nur aktivierte Konten
    if ($k.UAC -band $UAC_ACCOUNTDISABLE) { continue }

    # Aktiv, wenn in den letzten 6 Monaten erstellt, angemeldet oder Passwort geaendert
    $grenze = $jetzt.AddMonths(-6)
    if (($k.Created -gt $grenze) -or ($k.LastLogon -and $k.LastLogon -gt $grenze) -or ($k.PwdLastSet -and $k.PwdLastSet -gt $grenze)) {
        $anzahlAktiv++
    } else {
        $inaktiv.Add($k)
    }

    if ($k.UAC -band $UAC_DONT_EXPIRE_PASSWORD) {
        $pwdDatum = if ($k.PwdLastSet) { $k.PwdLastSet } else { [DateTime]::MinValue }
        $healthMailbox = $k.Name -like 'HealthMailbox*' -and $pwdDatum.AddDays(40) -gt $jetzt
        if (-not $healthMailbox -and $pwdDatum -le $jetzt.AddDays(-30)) {
            New-Befund 'Passwort laeuft nie ab' $k.Name 'Niedrig' `
                'Das Passwort laeuft nie ab. Wird es kompromittiert, bleibt der Zugriff dauerhaft bestehen.' 'S-PwdNeverExpires'
        }
    }

    if (($k.UAC -band $UAC_PASSWD_NOTREQD) -and $k.DN -notlike '*,CN=Monitoring Mailboxes,*') {
        New-Befund 'Kein Passwort erforderlich' $k.Name 'Hoch' `
            'PASSWD_NOTREQD ist gesetzt. Das Konto kann ein leeres Passwort haben.' 'S-PwdNotRequired'
    }

    if ($k.UAC -band $UAC_ENCRYPTED_TEXT_PWD) {
        New-Befund 'Umkehrbare Verschluesselung' $k.Name 'Mittel' `
            'Das Passwort wird umkehrbar gespeichert und kann z. B. per DCSync im Klartext ausgelesen werden.' 'S-Reversible'
    }

    Test-KerberosRegeln $k

    $istGast = $k.Rid -eq 501
    $istMsa  = $k.PrimaryGroupID -eq 515 -and $k.Klasse -in @('msDS-GroupManagedServiceAccount', 'msDS-ManagedServiceAccount')
    if ($k.PrimaryGroupID -ne 513 -and $k.PrimaryGroupID -ne 514 -and -not $istGast -and -not $istMsa) {
        New-Befund 'Ungewoehnliche primaere Gruppe' $k.Name 'Hoch' `
            "primaryGroupID ist $($k.PrimaryGroupID) statt 513/514. Damit kann eine Gruppenmitgliedschaft versteckt werden." 'S-PrimaryGroup'
    }
}

# --- Pruefungen Computer (nur DES und Vorauthentifizierung, wie PingCastle) --------
foreach ($k in $computer) {
    if ($k.UAC -eq 0 -or ($k.UAC -band $UAC_ACCOUNTDISABLE)) { continue }
    Test-KerberosRegeln $k
}

# --- S-Inactive: Anteil inaktiver Konten an allen Benutzerkonten -------------------
# PingCastle: erst bei mehr als 10 aktiven Konten, Prozent = 100 * inaktiv / alle (ganzzahlig)
$alle = $benutzer.Count
$prozent = if ($alle -gt 0) { [math]::Floor(100 * $inaktiv.Count / $alle) } else { 0 }
if ($anzahlAktiv -gt 10 -and $prozent -ge $InaktivProzent) {
    foreach ($k in $inaktiv) {
        $wann = if ($k.LastLogon) { $k.LastLogon.ToString('yyyy-MM-dd') } else { 'nie' }
        New-Befund 'Inaktives Konto' $k.Name 'Mittel' `
            "Aktiviertes Konto seit mehr als 6 Monaten ohne Anmeldung und ohne Passwortaenderung (letzte Anmeldung: $wann). $($inaktiv.Count) von $alle Konten ($prozent %) sind inaktiv." 'S-Inactive'
    }
} else {
    Write-Verbose ("S-Inactive: {0} von {1} Konten inaktiv ({2} %), {3} aktiv. Loest erst ab {4} % und mehr als 10 aktiven Konten aus." -f $inaktiv.Count, $alle, $prozent, $anzahlAktiv, $InaktivProzent)
}
