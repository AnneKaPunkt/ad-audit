<#
.SYNOPSIS
    Skript 4 - Passwort-Richtlinie und Standardkonten (AD-Audit, orientiert an PingCastle).

.DESCRIPTION
    Prueft nur lesend diese PingCastle-Regeln:

      A-MinPwdLen      Eine verknuepfte, aktive GPO oder eine PSO verlangt weniger als 8 Zeichen   (10 Punkte)
      A-ReversiblePwd  Eine aktive GPO oder eine PSO speichert Passwoerter umkehrbar               (10 Punkte)
      A-Guest          Gastkonto (RID 501) ist aktiviert                                           (15 Punkte)
      A-Krbtgt         Passwort von krbtgt seit 366 Tagen oder laenger nicht geaendert             (20-50 Punkte)

    Wie PingCastle (HealthcheckAnalyzer.cs) werden die Passwort-Richtlinien aus den GPOs
    (GptTmpl.inf in SYSVOL) und aus den Fine-Grained Password Policies (PSO) gelesen.
    Ist SYSVOL nicht erreichbar, nimmt das Skript ersatzweise die Werte am Domaenen-Objekt
    (minPwdLength, pwdProperties) und gibt eine Warnung aus.

    Das Gastkonto wird ueber seine SID gesucht, weil der Name je nach Sprache anders ist
    (Guest, Gast, Invite ...).

    Ausgabe: [PSCustomObject] mit Check, Objekt, Risiko, Beschreibung, PingCastleRegel.
    Das Skript schreibt selbst keine Datei.

.PARAMETER Server
    Domain Controller oder Domaene. Ohne Angabe: die Domaene des angemeldeten Benutzers.

.PARAMETER Credential
    Optionale Anmeldedaten. Werden auch fuer den Zugriff auf SYSVOL verwendet.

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

$UAC_ACCOUNTDISABLE              = 0x2
$DOMAIN_PASSWORD_STORE_CLEARTEXT = 0x10
$GPO_DEAKTIVIERT                 = 3      # flags = 3: Benutzer- und Computerteil deaktiviert
$GPTTMPL                         = 'Machine\Microsoft\Windows NT\SecEdit\GptTmpl.inf'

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

function New-Richtlinie {
    param([string]$Name, [string]$Art, [bool]$Verknuepft, [bool]$Deaktiviert, $MinPwdLength, $ClearText)
    [PSCustomObject]@{
        Name         = $Name
        Art          = $Art            # GPO, PSO oder Domaene
        Verknuepft   = $Verknuepft
        Deaktiviert  = $Deaktiviert
        MinPwdLength = $MinPwdLength   # $null = in dieser Richtlinie nicht gesetzt
        ClearText    = $ClearText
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

function Get-LdapWert {
    param($Ergebnis, [string]$Attribut)
    if ($Ergebnis.Properties[$Attribut].Count -gt 0) { $Ergebnis.Properties[$Attribut][0] } else { $null }
}

# Liest MinimumPasswordLength und ClearTextPassword aus einer GptTmpl.inf
function Read-GptTmpl {
    param([string]$Pfad)
    $werte = @{ MinPwdLength = $null; ClearText = $null }
    foreach ($zeile in Get-Content -LiteralPath $Pfad -ErrorAction Stop) {
        if ($zeile -match '^\s*MinimumPasswordLength\s*=\s*(\d+)') { $werte.MinPwdLength = [int]$Matches[1] }
        if ($zeile -match '^\s*ClearTextPassword\s*=\s*(\d+)')     { $werte.ClearText    = [int]$Matches[1] }
    }
    $werte
}

# --- Daten holen ----------------------------------------------------------------
if ($Testmodus) {
    $daten = [PSCustomObject]@{
        Domaene          = 'example.local'
        Richtlinien      = @(
            New-Richtlinie 'Default Domain Policy' 'GPO' $true  $false 7 0
            New-Richtlinie 'Alte Test-GPO'         'GPO' $false $false 4 1      # nicht verknuepft
            New-Richtlinie 'Abgeschaltete GPO'     'GPO' $true  $true  4 1      # deaktiviert
            New-Richtlinie 'PSO:Dienstkonten'      'PSO' $true  $false 6 0
        )
        GastName         = 'Guest'
        GastUAC          = 0x200
        KrbtgtPwdLastSet = (Get-Date).AddDays(-400)
    }
}
else {
    $rootDse = New-LdapEintrag 'RootDSE'
    $baseDn   = [string]$rootDse.Properties['defaultNamingContext'][0]
    $configDn = [string]$rootDse.Properties['configurationNamingContext'][0]
    if (-not $baseDn) { throw "Keine Verbindung zum AD (RootDSE, Server: $Server)." }

    $domaenenObjekt = New-LdapEintrag $baseDn
    $domainSid = New-Object System.Security.Principal.SecurityIdentifier([byte[]]$domaenenObjekt.Properties['objectSid'][0], 0)
    $domaene   = ($baseDn -replace '^DC=', '' -replace ',DC=', '.')

    # --- Gast und krbtgt ---
    # SID des Gastkontos (RID 501) als LDAP-Filter: jedes Byte als \xx
    $gastSid = New-Object System.Security.Principal.SecurityIdentifier("$($domainSid.Value)-501")
    $gastBytes = New-Object byte[] $gastSid.BinaryLength
    $gastSid.GetBinaryForm($gastBytes, 0)
    $gastFilter = '(objectSid=' + (($gastBytes | ForEach-Object { '\{0:x2}' -f $_ }) -join '') + ')'

    $gast   = Find-LdapAlle $domaenenObjekt $gastFilter @('samaccountname', 'useraccountcontrol') | Select-Object -First 1
    $krbtgt = Find-LdapAlle $domaenenObjekt '(&(objectClass=user)(sAMAccountName=krbtgt))' @('pwdlastset') | Select-Object -First 1

    $krbtgtDatum = $null
    if ($krbtgt -and (Get-LdapWert $krbtgt 'pwdlastset')) {
        $krbtgtDatum = [DateTime]::FromFileTime([int64](Get-LdapWert $krbtgt 'pwdlastset'))
    }

    # --- Passwort-Richtlinien ---
    $richtlinien = New-Object System.Collections.Generic.List[object]

    # PSOs, die auf jemanden angewendet werden
    foreach ($pso in Find-LdapAlle $domaenenObjekt '(&(objectClass=msDS-PasswordSettings)(msDS-PSOAppliesTo=*))' `
                         @('name', 'msds-minimumpasswordlength', 'msds-passwordreversibleencryptionenabled')) {
        $umkehrbar = [string](Get-LdapWert $pso 'msds-passwordreversibleencryptionenabled') -eq 'True'
        $richtlinien.Add((New-Richtlinie "PSO:$(Get-LdapWert $pso 'name')" 'PSO' $true $false `
            ([int](Get-LdapWert $pso 'msds-minimumpasswordlength')) ([int]$umkehrbar)))
    }

    # GPOs und wo sie verknuepft sind (gPLink in der Domaene und an Standorten)
    $gpos = @(Find-LdapAlle $domaenenObjekt '(objectClass=groupPolicyContainer)' @('distinguishedname', 'displayname', 'flags', 'gpcfilesyspath'))
    $verknuepft = New-Object 'System.Collections.Generic.HashSet[string]' ([StringComparer]::OrdinalIgnoreCase)
    $linkQuellen = @($domaenenObjekt)
    if ($configDn) { $linkQuellen += New-LdapEintrag "CN=Sites,$configDn" }
    foreach ($quelle in $linkQuellen) {
        foreach ($obj in Find-LdapAlle $quelle '(gPLink=*)' @('gplink')) {
            # Format: [LDAP://cn={GUID},cn=policies,...;0][LDAP://...;2]  (1 = Verknuepfung deaktiviert)
            foreach ($m in [regex]::Matches([string](Get-LdapWert $obj 'gplink'), '\[LDAP://([^;\]]+);(\d+)\]', 'IgnoreCase')) {
                if ($m.Groups[2].Value -ne '1') { [void]$verknuepft.Add($m.Groups[1].Value) }
            }
        }
    }

    # GptTmpl.inf aus SYSVOL lesen (mit -Credential ueber ein temporaeres Laufwerk)
    # Eine einzelne unlesbare GPO wird uebersprungen (mit Warnung), die anderen zaehlen weiter.
    # Ist gar kein GPO-Ordner erreichbar, gilt SYSVOL als nicht erreichbar (Ersatz unten).
    $laufwerk     = $null
    $sysvolFehler = $null
    $mitOrdner    = 0
    $nichtLesbar  = New-Object System.Collections.Generic.List[string]
    try {
        foreach ($gpo in $gpos) {
            $dn    = [string](Get-LdapWert $gpo 'distinguishedname')
            $name  = [string](Get-LdapWert $gpo 'displayname')
            $flags = [int](Get-LdapWert $gpo 'flags')
            $pfad  = [string](Get-LdapWert $gpo 'gpcfilesyspath')
            if (-not $pfad) { continue }

            # \\domaene\SysVol\...  ->  ueber -Server (falls angegeben) lesen
            if ($pfad -match '^\\\\([^\\]+)\\([^\\]+)\\(.*)$') {
                $hostName = if ($Server) { $Server } else { $Matches[1] }
                $freigabe = $Matches[2]
                $rest     = $Matches[3]
                if ($Credential) {
                    if (-not $laufwerk) {
                        $laufwerk = New-PSDrive -Name "ADAuditSysvol$PID" -PSProvider FileSystem `
                            -Root "\\$hostName\$freigabe" -Credential $Credential -ErrorAction Stop
                    }
                    $pfad = "$($laufwerk.Name):\$rest"
                } else {
                    $pfad = "\\$hostName\$freigabe\$rest"
                }
            }

            $mitOrdner++
            if (-not (Test-Path -LiteralPath $pfad)) { $nichtLesbar.Add($name); continue }
            $inf = Join-Path $pfad $GPTTMPL
            if (-not (Test-Path -LiteralPath $inf)) { continue }   # GPO ohne Sicherheitseinstellungen
            try {
                $werte = Read-GptTmpl $inf
            } catch {
                $nichtLesbar.Add($name)
                continue
            }
            if ($null -eq $werte.MinPwdLength -and $null -eq $werte.ClearText) { continue }
            $richtlinien.Add((New-Richtlinie $name 'GPO' $verknuepft.Contains($dn) ($flags -eq $GPO_DEAKTIVIERT) `
                $werte.MinPwdLength $werte.ClearText))
        }
    } catch {
        $sysvolFehler = $_.Exception.Message
    } finally {
        if ($laufwerk) { Remove-PSDrive -Name $laufwerk.Name -ErrorAction SilentlyContinue }
    }

    if (-not $sysvolFehler -and $mitOrdner -gt 0 -and $nichtLesbar.Count -eq $mitOrdner) {
        $sysvolFehler = 'kein GPO-Ordner erreichbar'
    }
    elseif (-not $sysvolFehler -and $nichtLesbar.Count -gt 0) {
        Write-Warning ("Diese GPOs konnten in SYSVOL nicht gelesen werden und fehlen in A-MinPwdLen/A-ReversiblePwd: {0}" -f ($nichtLesbar -join ', '))
    }

    if ($sysvolFehler) {
        # Ersatz: die wirksame Richtlinie am Domaenen-Objekt
        Write-Warning "SYSVOL konnte nicht gelesen werden ($sysvolFehler). A-MinPwdLen und A-ReversiblePwd werden aus dem Domaenen-Objekt gelesen und koennen von PingCastle abweichen."
        [void]$richtlinien.RemoveAll([Predicate[object]]{ param($r) $r.Art -eq 'GPO' })
        $richtlinien.Add((New-Richtlinie 'Domaenen-Objekt' 'Domaene' $true $false `
            ([int]$domaenenObjekt.Properties['minPwdLength'][0]) `
            ([int](([int]$domaenenObjekt.Properties['pwdProperties'][0] -band $DOMAIN_PASSWORD_STORE_CLEARTEXT) -ne 0))))
    }

    $daten = [PSCustomObject]@{
        Domaene          = $domaene
        Richtlinien      = $richtlinien
        GastName         = if ($gast) { [string](Get-LdapWert $gast 'samaccountname') } else { $null }
        GastUAC          = if ($gast) { [int](Get-LdapWert $gast 'useraccountcontrol') } else { $null }
        KrbtgtPwdLastSet = $krbtgtDatum
    }
}

# --- Pruefungen -----------------------------------------------------------------

# A-MinPwdLen: PSOs immer, GPOs nur wenn aktiv und verknuepft (wie PingCastle)
foreach ($r in $daten.Richtlinien) {
    if ($r.Art -eq 'GPO' -and ($r.Deaktiviert -or -not $r.Verknuepft)) { continue }
    if ($null -ne $r.MinPwdLength -and $r.MinPwdLength -lt 8) {
        New-Befund 'Passwort-Mindestlaenge' $r.Name 'Mittel' `
            "Die Richtlinie verlangt nur $($r.MinPwdLength) Zeichen (empfohlen: mindestens 8, besser 12 oder mehr)." 'A-MinPwdLen'
    }
}

# A-ReversiblePwd: jede aktive GPO (auch unverknuepft) und jede PSO (wie PingCastle)
foreach ($r in $daten.Richtlinien) {
    if ($r.Art -eq 'GPO' -and $r.Deaktiviert) { continue }
    if ($null -ne $r.ClearText -and $r.ClearText -gt 0) {
        New-Befund 'Umkehrbare Verschluesselung (Richtlinie)' $r.Name 'Mittel' `
            'Die Richtlinie speichert Passwoerter umkehrbar. Sie lassen sich z. B. per DCSync im Klartext auslesen.' 'A-ReversiblePwd'
    }
}

# A-Guest
if ($null -ne $daten.GastUAC -and $daten.GastUAC -ne 0 -and -not ($daten.GastUAC -band $UAC_ACCOUNTDISABLE)) {
    New-Befund 'Gastkonto aktiviert' $daten.GastName 'Hoch' `
        'Das eingebaute Gastkonto ist aktiviert. Damit ist ein Zugriff ohne eigenes Konto moeglich.' 'A-Guest'
}

# A-Krbtgt: volle Tage, abgeschnitten wie in PingCastle ((int)TotalDays)
if ($daten.KrbtgtPwdLastSet) {
    $tage = [int][math]::Truncate(((Get-Date) - $daten.KrbtgtPwdLastSet).TotalDays)
    if ($tage -ge 366) {
        New-Befund 'krbtgt-Passwort zu alt' 'krbtgt' 'Hoch' `
            "Das Passwort von krbtgt wurde seit $tage Tagen nicht geaendert. Ein gestohlener krbtgt-Hash (Golden Ticket) bleibt so lange gueltig." 'A-Krbtgt'
    }
}
