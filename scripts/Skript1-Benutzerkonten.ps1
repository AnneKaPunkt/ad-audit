<#
.SYNOPSIS
    Skript 1 - Benutzerkonten (AD-Audit, orientiert an PingCastle "Stale Objects").

.DESCRIPTION
    Prueft Benutzerkonten im Active Directory nur lesend (LDAP) auf diese PingCastle-Regeln:

      S-PwdNeverExpires   Passwort laeuft nie ab                (UAC 0x10000)
      S-PwdNotRequired    Kein Passwort erforderlich            (UAC 0x20)
      S-Reversible        Umkehrbare Passwortverschluesselung   (UAC 0x80)
      S-DesEnabled        Kerberos mit DES                      (UAC 0x200000 oder DES-Bits in msDS-SupportedEncryptionTypes)
      S-NoPreAuth         Keine Kerberos-Vorauthentifizierung   (UAC 0x400000)
      S-NoPreAuthAdmin    dasselbe fuer Admin-Konten (adminCount=1)
      S-PrimaryGroup      Ungewoehnliche primaryGroupID (nicht 513/514)
      S-Inactive          Inaktive Konten (> InaktivTage), PingCastle meldet erst ab 25 Konten

    Wie bei PingCastle werden nur aktivierte Konten betrachtet.
    Das Skript gibt die Befunde als [PSCustomObject] mit den Feldern
    Check, Objekt, Risiko, Beschreibung, PingCastleRegel aus. Es schreibt selbst keine Datei,
    das uebernimmt Run-Audit.ps1.

.PARAMETER Server
    Domain Controller oder Domaene, z. B. dc01.example.local.
    Ohne Angabe wird die Domaene des angemeldeten Benutzers verwendet.

.PARAMETER Credential
    Optionale Anmeldedaten (z. B. von einem Rechner, der nicht in der Domaene ist).

.PARAMETER InaktivTage
    Ab wie vielen Tagen ohne Anmeldung ein Konto als inaktiv gilt (Standard 180).

.PARAMETER InaktivSchwelle
    Ab wie vielen inaktiven Konten die Regel ausloest (Standard 25, wie PingCastle).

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
    [int]$InaktivTage = 180,
    [int]$InaktivSchwelle = 25,
    [switch]$Testmodus
)

# --- UserAccountControl-Flags -------------------------------------------------
$UAC_ACCOUNTDISABLE        = 0x2
$UAC_PASSWD_NOTREQD        = 0x20
$UAC_ENCRYPTED_TEXT_PWD    = 0x80
$UAC_DONT_EXPIRE_PASSWORD  = 0x10000
$UAC_USE_DES_KEY_ONLY      = 0x200000
$UAC_DONT_REQ_PREAUTH      = 0x400000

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

# --- Daten holen --------------------------------------------------------------
function Get-TestKonten {
    $jetzt = Get-Date
    @(
        [PSCustomObject]@{ Name='svc_backup';  UAC=0x200 -bor $UAC_DONT_EXPIRE_PASSWORD; EncTypes=$null; PrimaryGroupID=513; AdminCount=0; LastLogon=$jetzt.AddDays(-3);   Created=$jetzt.AddYears(-2) }
        [PSCustomObject]@{ Name='test.user';   UAC=0x200 -bor $UAC_PASSWD_NOTREQD;       EncTypes=$null; PrimaryGroupID=513; AdminCount=0; LastLogon=$jetzt.AddDays(-10);  Created=$jetzt.AddYears(-1) }
        [PSCustomObject]@{ Name='legacy.app';  UAC=0x200 -bor $UAC_ENCRYPTED_TEXT_PWD;   EncTypes=$null; PrimaryGroupID=513; AdminCount=0; LastLogon=$jetzt.AddDays(-20);  Created=$jetzt.AddYears(-3) }
        [PSCustomObject]@{ Name='old.unix';    UAC=0x200 -bor $UAC_USE_DES_KEY_ONLY;     EncTypes=$null; PrimaryGroupID=513; AdminCount=0; LastLogon=$jetzt.AddDays(-1);   Created=$jetzt.AddYears(-5) }
        [PSCustomObject]@{ Name='brandon';     UAC=0x200 -bor $UAC_DONT_REQ_PREAUTH;     EncTypes=$null; PrimaryGroupID=513; AdminCount=0; LastLogon=$jetzt.AddDays(-2);   Created=$jetzt.AddYears(-1) }
        [PSCustomObject]@{ Name='adm.noauth';  UAC=0x200 -bor $UAC_DONT_REQ_PREAUTH;     EncTypes=$null; PrimaryGroupID=513; AdminCount=1; LastLogon=$jetzt.AddDays(-2);   Created=$jetzt.AddYears(-1) }
        [PSCustomObject]@{ Name='hidden.user'; UAC=0x200;                                EncTypes=$null; PrimaryGroupID=512; AdminCount=0; LastLogon=$jetzt.AddDays(-5);   Created=$jetzt.AddYears(-1) }
        [PSCustomObject]@{ Name='normal.user'; UAC=0x200;                                EncTypes=24;    PrimaryGroupID=513; AdminCount=0; LastLogon=$jetzt.AddDays(-1);   Created=$jetzt.AddYears(-1) }
        [PSCustomObject]@{ Name='disabled.pw'; UAC=0x200 -bor $UAC_ACCOUNTDISABLE -bor $UAC_PASSWD_NOTREQD; EncTypes=$null; PrimaryGroupID=514; AdminCount=0; LastLogon=$null; Created=$jetzt.AddYears(-4) }
    ) + (1..26 | ForEach-Object {
        # 26 inaktive Konten, damit S-Inactive im Testmodus ausloest
        [PSCustomObject]@{ Name="inaktiv$_"; UAC=0x200; EncTypes=$null; PrimaryGroupID=513; AdminCount=0; LastLogon=$jetzt.AddDays(-400); Created=$jetzt.AddYears(-3) }
    })
}

function Get-ADKonten {
    param([string]$Server, [System.Management.Automation.PSCredential]$Credential)

    $pfad = if ($Server) { "LDAP://$Server/RootDSE" } else { 'LDAP://RootDSE' }
    $rootDse = if ($Credential) {
        New-Object System.DirectoryServices.DirectoryEntry($pfad, $Credential.UserName, $Credential.GetNetworkCredential().Password)
    } else {
        New-Object System.DirectoryServices.DirectoryEntry($pfad)
    }
    $baseDn = $rootDse.Properties['defaultNamingContext'][0]
    if (-not $baseDn) { throw "Keine Verbindung zum AD ($pfad)." }

    $basisPfad = if ($Server) { "LDAP://$Server/$baseDn" } else { "LDAP://$baseDn" }
    $basis = if ($Credential) {
        New-Object System.DirectoryServices.DirectoryEntry($basisPfad, $Credential.UserName, $Credential.GetNetworkCredential().Password)
    } else {
        New-Object System.DirectoryServices.DirectoryEntry($basisPfad)
    }

    $suche = New-Object System.DirectoryServices.DirectorySearcher($basis)
    $suche.Filter   = '(&(objectCategory=person)(objectClass=user))'
    $suche.PageSize = 1000
    foreach ($a in 'samaccountname','useraccountcontrol','msds-supportedencryptiontypes',
                   'primarygroupid','admincount','lastlogontimestamp','whencreated') {
        [void]$suche.PropertiesToLoad.Add($a)
    }

    $ergebnisse = $suche.FindAll()
    try {
        foreach ($e in $ergebnisse) {
            $p = $e.Properties
            $lastLogon = $null
            if ($p['lastlogontimestamp'].Count -gt 0 -and [int64]$p['lastlogontimestamp'][0] -gt 0) {
                $lastLogon = [DateTime]::FromFileTime([int64]$p['lastlogontimestamp'][0])
            }
            [PSCustomObject]@{
                Name           = [string]$p['samaccountname'][0]
                UAC            = [int]$p['useraccountcontrol'][0]
                EncTypes       = if ($p['msds-supportedencryptiontypes'].Count) { [int]$p['msds-supportedencryptiontypes'][0] } else { $null }
                PrimaryGroupID = [int]$p['primarygroupid'][0]
                AdminCount     = if ($p['admincount'].Count) { [int]$p['admincount'][0] } else { 0 }
                LastLogon      = $lastLogon
                Created        = [DateTime]$p['whencreated'][0]
            }
        }
    } finally {
        $ergebnisse.Dispose()
    }
}

# --- Pruefungen ---------------------------------------------------------------
$konten = if ($Testmodus) {
    Write-Verbose 'Testmodus: verwende Dummy-Daten.'
    Get-TestKonten
} else {
    Get-ADKonten -Server $Server -Credential $Credential
}

# Wie PingCastle: nur aktivierte Konten
$aktiv = @($konten | Where-Object { -not ($_.UAC -band $UAC_ACCOUNTDISABLE) })
Write-Verbose ("{0} Konten gesamt, {1} aktiviert." -f @($konten).Count, $aktiv.Count)

$grenze = (Get-Date).AddDays(-$InaktivTage)
$inaktiv = New-Object System.Collections.Generic.List[object]

foreach ($k in $aktiv) {

    if ($k.UAC -band $UAC_DONT_EXPIRE_PASSWORD) {
        New-Befund 'Passwort laeuft nie ab' $k.Name 'Niedrig' `
            'Das Passwort laeuft nie ab. Wird es kompromittiert, bleibt der Zugriff dauerhaft bestehen.' 'S-PwdNeverExpires'
    }

    if ($k.UAC -band $UAC_PASSWD_NOTREQD) {
        New-Befund 'Kein Passwort erforderlich' $k.Name 'Hoch' `
            'PASSWD_NOTREQD ist gesetzt. Das Konto kann ein leeres Passwort haben.' 'S-PwdNotRequired'
    }

    if ($k.UAC -band $UAC_ENCRYPTED_TEXT_PWD) {
        New-Befund 'Umkehrbare Verschluesselung' $k.Name 'Mittel' `
            'Das Passwort wird umkehrbar gespeichert und kann z. B. per DCSync im Klartext ausgelesen werden.' 'S-Reversible'
    }

    $desBits = ($null -ne $k.EncTypes) -and ($k.EncTypes -band 0x3)
    if (($k.UAC -band $UAC_USE_DES_KEY_ONLY) -or $desBits) {
        New-Befund 'Kerberos mit DES' $k.Name 'Hoch' `
            'Fuer das Konto ist DES erlaubt. DES-verschluesselte Tickets lassen sich leicht knacken.' 'S-DesEnabled'
    }

    if ($k.UAC -band $UAC_DONT_REQ_PREAUTH) {
        if ($k.AdminCount -eq 1) {
            New-Befund 'Keine Kerberos-Vorauthentifizierung (Admin)' $k.Name 'Hoch' `
                'Admin-Konto ohne Vorauthentifizierung: Der Passwort-Hash kann ohne Anmeldung angefordert und offline geknackt werden (AS-REP Roasting).' 'S-NoPreAuthAdmin'
        } else {
            New-Befund 'Keine Kerberos-Vorauthentifizierung' $k.Name 'Mittel' `
                'Ohne Vorauthentifizierung kann der Passwort-Hash ohne Anmeldung angefordert und offline geknackt werden (AS-REP Roasting).' 'S-NoPreAuth'
        }
    }

    if ($k.PrimaryGroupID -ne 513 -and $k.PrimaryGroupID -ne 514) {
        New-Befund 'Ungewoehnliche primaere Gruppe' $k.Name 'Hoch' `
            "primaryGroupID ist $($k.PrimaryGroupID) statt 513/514. Damit kann eine Gruppenmitgliedschaft versteckt werden." 'S-PrimaryGroup'
    }

    # Inaktiv: letzte Anmeldung vor der Grenze, oder nie angemeldet und vor der Grenze erstellt
    $letzte = if ($k.LastLogon) { $k.LastLogon } else { $k.Created }
    if ($letzte -lt $grenze) { $inaktiv.Add($k) }
}

if ($inaktiv.Count -ge $InaktivSchwelle) {
    foreach ($k in $inaktiv) {
        $wann = if ($k.LastLogon) { $k.LastLogon.ToString('yyyy-MM-dd') } else { 'nie' }
        New-Befund 'Inaktives Konto' $k.Name 'Mittel' `
            "Aktiviertes Konto ohne Anmeldung seit mehr als $InaktivTage Tagen (letzte Anmeldung: $wann). Insgesamt $($inaktiv.Count) inaktive Konten." 'S-Inactive'
    }
} else {
    Write-Verbose ("S-Inactive: {0} inaktive Konten, unter der PingCastle-Schwelle von {1}." -f $inaktiv.Count, $InaktivSchwelle)
}
