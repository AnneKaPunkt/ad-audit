# Pester-Tests (Pester 5) fuer das AD-Audit.
# Alle Tests laufen im Testmodus mit Dummy-Daten und brauchen kein AD.
#
# Aufruf:  Invoke-Pester .\tests -Output Detailed

BeforeAll {
    $root   = Split-Path $PSScriptRoot -Parent
    $felder = @('Check', 'Objekt', 'Risiko', 'Beschreibung', 'PingCastleRegel')
    $risikoStufen = @('Hoch', 'Mittel', 'Niedrig')
}

Describe 'Skript 1 - Benutzerkonten (Testmodus)' {

    BeforeAll {
        $befunde = @(& "$root/scripts/Skript1-Benutzerkonten.ps1" -Testmodus)
    }

    It 'liefert Befunde im gemeinsamen Format' {
        $befunde.Count | Should -BeGreaterThan 0
        foreach ($b in $befunde) {
            @($b.PSObject.Properties.Name) | Should -Be $felder
            $b.Risiko | Should -BeIn $risikoStufen
        }
    }

    It 'meldet <Regel> fuer <Objekt>' -TestCases @(
        @{ Regel = 'S-PwdNeverExpires'; Objekt = 'svc_backup' }
        @{ Regel = 'S-PwdNotRequired';  Objekt = 'test.user' }
        @{ Regel = 'S-Reversible';      Objekt = 'legacy.app' }
        @{ Regel = 'S-DesEnabled';      Objekt = 'old.unix' }
        @{ Regel = 'S-DesEnabled';      Objekt = 'WS01$' }
        @{ Regel = 'S-NoPreAuth';       Objekt = 'no.preauth' }
        @{ Regel = 'S-NoPreAuth';       Objekt = 'ex.admin' }
        @{ Regel = 'S-NoPreAuthAdmin';  Objekt = 'adm.noauth' }
        @{ Regel = 'S-PrimaryGroup';    Objekt = 'hidden.user' }
    ) {
        @($befunde | Where-Object { $_.PingCastleRegel -eq $Regel -and $_.Objekt -eq $Objekt }).Count | Should -Be 1
    }

    It 'meldet Admin-Konten ohne Vorauthentifizierung nicht zusaetzlich als S-NoPreAuth' {
        @($befunde | Where-Object { $_.PingCastleRegel -eq 'S-NoPreAuth' -and $_.Objekt -eq 'adm.noauth' }).Count | Should -Be 0
    }

    It 'ignoriert deaktivierte Konten' {
        $befunde.Objekt | Should -Not -Contain 'disabled.pw'
    }

    It 'meldet unauffaellige Konten nicht' {
        $befunde.Objekt | Should -Not -Contain 'normal.user'
        $befunde.Objekt | Should -Not -Contain 'SRV01$'
    }

    It 'ignoriert <Objekt> wie PingCastle (<Grund>)' -TestCases @(
        @{ Objekt = 'PARTNER$';          Grund = 'Vertrauensstellung' }
        @{ Objekt = 'svc_neu';           Grund = 'Passwort juenger als 30 Tage' }
        @{ Objekt = 'HealthMailbox1a2b'; Grund = 'Exchange-HealthMailbox' }
        @{ Objekt = 'SM_monitoring';     Grund = 'Exchange-Monitoring-Postfach' }
        @{ Objekt = 'gmsa_web$';         Grund = 'gMSA mit primaryGroupID 515' }
        @{ Objekt = 'Guest';             Grund = 'deaktiviertes Gastkonto' }
    ) {
        $befunde.Objekt | Should -Not -Contain $Objekt
    }

    It 'meldet S-Inactive ab 25 Prozent inaktiver Konten (26 von 42)' {
        @($befunde | Where-Object { $_.PingCastleRegel -eq 'S-Inactive' }).Count | Should -Be 26
    }

    It 'zaehlt neue Konten ohne Anmeldung nicht als inaktiv' {
        @($befunde | Where-Object { $_.PingCastleRegel -eq 'S-Inactive' }).Objekt | Should -Not -Contain 'neu.ohne.anmeldung'
    }

    It 'meldet S-Inactive nicht unter der Schwelle' {
        $ohne = @(& "$root/scripts/Skript1-Benutzerkonten.ps1" -Testmodus -InaktivProzent 70)
        @($ohne | Where-Object { $_.PingCastleRegel -eq 'S-Inactive' }).Count | Should -Be 0
    }

    It 'liefert insgesamt 35 Befunde' {
        $befunde.Count | Should -Be 35
    }
}

Describe 'Skript 2 - Privilegierte Gruppen (Testmodus)' {

    BeforeAll {
        $befunde = @(& "$root/scripts/Skript2-PrivilegierteGruppen.ps1" -Testmodus)
    }

    It 'liefert Befunde im gemeinsamen Format' {
        $befunde.Count | Should -BeGreaterThan 0
        foreach ($b in $befunde) {
            @($b.PSObject.Properties.Name) | Should -Be $felder
            $b.Risiko | Should -BeIn $risikoStufen
        }
    }

    It 'meldet <Regel>' -TestCases @(
        @{ Regel = 'P-ServiceDomainAdmin' }
        @{ Regel = 'P-SchemaAdmin' }
        @{ Regel = 'P-OperatorsEmpty' }
    ) {
        @($befunde | Where-Object { $_.PingCastleRegel -eq $Regel }).Count | Should -BeGreaterThan 0
    }

    It 'nimmt Domain Admins mit kuerzlich geaendertem Passwort aus' {
        $treffer = $befunde | Where-Object { $_.PingCastleRegel -eq 'P-ServiceDomainAdmin' }
        $treffer.Objekt | Should -Match 'Max Mustermann'
        $treffer.Objekt | Should -Not -Match 'Neuer Dienst'
    }

    It 'meldet verschachtelte Gruppen, aber nicht die Standard-Verschachtelung' {
        $nested = @($befunde | Where-Object { $_.PingCastleRegel -eq '-' })
        $nested.Objekt | Should -Contain 'IT-Support'
        $nested.Objekt | Should -Not -Contain 'Domain Admins'
    }

    It 'liefert insgesamt 4 Befunde' {
        $befunde.Count | Should -Be 4
    }
}

Describe 'Skript 3 - Kerberoasting und Delegation (Testmodus)' {

    BeforeAll {
        $befunde = @(& "$root/scripts/Skript3-Kerberoasting-Delegation.ps1" -Testmodus)
    }

    It 'liefert Befunde im gemeinsamen Format' {
        $befunde.Count | Should -BeGreaterThan 0
        foreach ($b in $befunde) {
            @($b.PSObject.Properties.Name) | Should -Be $felder
            $b.Risiko | Should -BeIn $risikoStufen
        }
    }

    It 'meldet <Regel> fuer <Objekt> genau einmal' -TestCases @(
        @{ Regel = 'P-Kerberoasting';           Objekt = 'svc_sql' }
        @{ Regel = 'P-Kerberoasting';           Objekt = 'svc_backup' }
        @{ Regel = 'P-UnconstrainedDelegation'; Objekt = 'WEB01' }
        @{ Regel = 'P-UnconstrainedDelegation'; Objekt = 'svc_web' }
        @{ Regel = 'P-Delegated';               Objekt = 'Administrator' }
    ) {
        @($befunde | Where-Object { $_.PingCastleRegel -eq $Regel -and $_.Objekt -eq $Objekt }).Count | Should -Be 1
    }

    It 'meldet <Objekt> nicht (<Grund>)' -TestCases @(
        @{ Objekt = 'svc_neu';          Grund = 'Passwort juenger als 40 Tage' }
        @{ Objekt = 'svc_alt';          Grund = 'deaktiviert' }
        @{ Objekt = 'DC01';             Grund = 'Domain Controller' }
        @{ Objekt = 'admin.sicher';     Grund = 'Konto ist vertraulich' }
        @{ Objekt = 'admin.geschuetzt'; Grund = 'Protected Users' }
        @{ Objekt = 'admin.alt';        Grund = 'deaktiviert' }
    ) {
        $befunde.Objekt | Should -Not -Contain $Objekt
    }

    It 'liefert insgesamt 5 Befunde (keine doppelten bei mehreren Kerberoasting-Konten)' {
        $befunde.Count | Should -Be 5
    }
}

Describe 'Skript 4 - Passwort-Richtlinie und Standardkonten (Testmodus)' {

    BeforeAll {
        $befunde = @(& "$root/scripts/Skript4-PasswortRichtlinie.ps1" -Testmodus)
    }

    It 'liefert Befunde im gemeinsamen Format' {
        $befunde.Count | Should -BeGreaterThan 0
        foreach ($b in $befunde) {
            @($b.PSObject.Properties.Name) | Should -Be $felder
            $b.Risiko | Should -BeIn $risikoStufen
        }
    }

    It 'meldet <Regel> fuer <Objekt>' -TestCases @(
        @{ Regel = 'A-MinPwdLen';     Objekt = 'Default Domain Policy' }
        @{ Regel = 'A-MinPwdLen';     Objekt = 'PSO:Dienstkonten' }
        @{ Regel = 'A-ReversiblePwd'; Objekt = 'Alte Test-GPO' }
        @{ Regel = 'A-Guest';         Objekt = 'Guest' }
        @{ Regel = 'A-Krbtgt';        Objekt = 'krbtgt' }
    ) {
        @($befunde | Where-Object { $_.PingCastleRegel -eq $Regel -and $_.Objekt -eq $Objekt }).Count | Should -Be 1
    }

    It 'prueft A-MinPwdLen nur fuer verknuepfte GPOs' {
        @($befunde | Where-Object { $_.PingCastleRegel -eq 'A-MinPwdLen' }).Objekt | Should -Not -Contain 'Alte Test-GPO'
    }

    It 'ignoriert deaktivierte GPOs' {
        $befunde.Objekt | Should -Not -Contain 'Abgeschaltete GPO'
    }

    It 'nennt das Alter des krbtgt-Passworts' {
        ($befunde | Where-Object PingCastleRegel -eq 'A-Krbtgt').Beschreibung | Should -Match '400 Tagen'
    }

    It 'liefert insgesamt 5 Befunde' {
        $befunde.Count | Should -Be 5
    }
}

Describe 'Skript 5 - Domaenen-Haertung (Testmodus)' {

    BeforeAll {
        $befunde = @(& "$root/scripts/Skript5-DomaenenHaertung.ps1" -Testmodus)
    }

    It 'liefert Befunde im gemeinsamen Format' {
        $befunde.Count | Should -BeGreaterThan 0
        foreach ($b in $befunde) {
            @($b.PSObject.Properties.Name) | Should -Be $felder
            $b.Risiko | Should -BeIn $risikoStufen
        }
    }

    It 'meldet <Regel>' -TestCases @(
        @{ Regel = 'P-RecycleBin' }
        @{ Regel = 'A-LAPS-Not-Installed' }
        @{ Regel = 'A-DsHeuristicsAnonymous' }
        @{ Regel = 'A-DsHeuristicsDoNotVerifyUniqueness' }
    ) {
        @($befunde | Where-Object { $_.PingCastleRegel -eq $Regel }).Count | Should -Be 1
    }

    It 'meldet A-DsHeuristicsAllowAnonNSPI nicht, wenn Zeichen 8 gleich 0 ist' {
        $befunde.PingCastleRegel | Should -Not -Contain 'A-DsHeuristicsAllowAnonNSPI'
    }

    It 'liefert insgesamt 4 Befunde' {
        $befunde.Count | Should -Be 4
    }
}

Describe 'Run-Audit (Testmodus)' {

    BeforeAll {
        $reports = Join-Path $root 'reports'
        $vorher  = @(Get-ChildItem $reports -Filter 'audit_*' -ErrorAction SilentlyContinue | ForEach-Object FullName)
        & "$root/Run-Audit.ps1" -Testmodus | Out-Null
        $neu = @(Get-ChildItem $reports -Filter 'audit_*' | Where-Object { $vorher -notcontains $_.FullName })
    }

    AfterAll {
        $neu | Remove-Item -ErrorAction SilentlyContinue
    }

    It 'erstellt einen CSV- und einen HTML-Bericht' {
        @($neu | Where-Object Extension -eq '.csv').Count  | Should -Be 1
        @($neu | Where-Object Extension -eq '.html').Count | Should -Be 1
    }

    It 'schreibt alle 53 Befunde mit Semikolon in die CSV' {
        $csv = $neu | Where-Object Extension -eq '.csv'
        $zeilen = @(Import-Csv $csv.FullName -Delimiter ';')
        $zeilen.Count | Should -Be 53
        @($zeilen[0].PSObject.Properties.Name) | Should -Be $felder
    }

    It 'hat eine Zusammenfassung im HTML-Bericht' {
        $html = Get-Content ($neu | Where-Object Extension -eq '.html').FullName -Raw
        $html | Should -Match 'Testmodus'
        $html | Should -Match '53 Befunde'
    }
}

Describe 'Run-Audit (Fehlerbehandlung)' {

    BeforeAll {
        $reports = Join-Path $root 'reports'
        $vorher  = @(Get-ChildItem $reports -Filter 'audit_*' -ErrorAction SilentlyContinue | ForEach-Object FullName)
        # Absichtlich ein Server, den es nicht gibt: alle Skripte muessen scheitern
        & "$root/Run-Audit.ps1" -Server 'gibt-es-nicht.invalid' 3>$null 2>$null | Out-Null
        $exitCode = $LASTEXITCODE
        $neu = @(Get-ChildItem $reports -Filter 'audit_*' | Where-Object { $vorher -notcontains $_.FullName })
    }

    AfterAll {
        $neu | Remove-Item -ErrorAction SilentlyContinue
    }

    It 'bricht nicht ab, sondern schreibt trotzdem einen Bericht' {
        @($neu | Where-Object Extension -eq '.csv').Count | Should -Be 1
    }

    It 'schreibt fuer das fehlgeschlagene Skript 1 eine Fehlerzeile' {
        $zeilen = @(Import-Csv ($neu | Where-Object Extension -eq '.csv').FullName -Delimiter ';')
        @($zeilen | Where-Object { $_.Risiko -eq 'Fehler' -and $_.Objekt -eq 'Skript1-Benutzerkonten.ps1' }).Count | Should -Be 1
    }

    It 'endet mit Exit-Code 1' {
        $exitCode | Should -Be 1
    }
}

Describe 'Compare-PingCastle (Testmodus)' {

    BeforeAll {
        $vergleich = @(& "$root/Compare-PingCastle.ps1" -Testmodus 6>$null)
    }

    It 'vergleicht alle 20 abgedeckten Regeln' {
        $vergleich.Count | Should -Be 23
    }

    It 'findet 22 Uebereinstimmungen' {
        @($vergleich | Where-Object Ergebnis -eq 'Uebereinstimmung').Count | Should -Be 22
    }

    It 'erkennt die absichtliche Abweichung bei P-OperatorsEmpty' {
        ($vergleich | Where-Object Regel -eq 'P-OperatorsEmpty').Ergebnis | Should -Be 'Nur Skript'
    }

    It 'ignoriert Regeln, die unsere Skripte nicht pruefen' {
        $vergleich.Regel | Should -Not -Contain 'A-NotEnoughDC'
    }

    It 'trennt Uebereinstimmungen in "beide melden" und "beide melden nicht"' {
        $text = & "$root/Compare-PingCastle.ps1" -Testmodus 6>&1 | Where-Object { $_ -is [System.Management.Automation.InformationRecord] } | Out-String
        $text | Should -Match '22 von 23 geprueften Regeln stimmen ueberein \(21 melden beide, 1 meldet keiner\)'
    }
}

Describe 'Compare-PingCastle (abgebrochenes Skript)' {

    BeforeAll {
        # CSV wie von Run-Audit, aber Skript 5 ist abgebrochen
        $befunde = @(
            & "$root/scripts/Skript1-Benutzerkonten.ps1" -Testmodus
            & "$root/scripts/Skript2-PrivilegierteGruppen.ps1" -Testmodus
            & "$root/scripts/Skript3-Kerberoasting-Delegation.ps1" -Testmodus
            & "$root/scripts/Skript4-PasswortRichtlinie.ps1" -Testmodus
            [PSCustomObject]@{ Check = 'Fehler'; Objekt = 'Skript5-DomaenenHaertung.ps1'; Risiko = 'Fehler'
                               Beschreibung = 'DC nicht erreichbar'; PingCastleRegel = '-' }
        )
        $csv = Join-Path $TestDrive 'audit.csv'
        $befunde | Export-Csv -Path $csv -Delimiter ';' -NoTypeInformation -Encoding UTF8
        $vergleich = @(& "$root/Compare-PingCastle.ps1" -Testmodus -AuditCsv $csv 6>$null 3>$null)
    }

    It 'markiert die Regeln des abgebrochenen Skripts als "Nicht geprueft"' {
        $offen = @($vergleich | Where-Object Ergebnis -eq 'Nicht geprueft')
        $offen.Count | Should -Be 5
        $offen.Regel | Should -Contain 'P-RecycleBin'
        $offen.Regel | Should -Contain 'A-DsHeuristicsAllowAnonNSPI'
    }

    It 'zaehlt sie nicht als Uebereinstimmung' {
        @($vergleich | Where-Object Ergebnis -eq 'Uebereinstimmung').Count | Should -Be 17
    }
}

Describe 'Compare-PingCastle (Fehler ohne Abbruch)' {

    BeforeAll {
        # Kopie des Projekts, in der Skript 5 nur einen Fehler schreibt (wie "Zugriff verweigert"),
        # aber nicht abbricht und keine Befunde liefert
        $kopie = Join-Path $TestDrive 'projekt'
        New-Item -ItemType Directory -Path (Join-Path $kopie 'scripts') -Force | Out-Null
        Copy-Item (Join-Path $root 'Compare-PingCastle.ps1') $kopie
        Copy-Item (Join-Path $root 'scripts/*.ps1') (Join-Path $kopie 'scripts')
        Set-Content -Path (Join-Path $kopie 'scripts/Skript5-DomaenenHaertung.ps1') -Value @'
param([string]$Server, [pscredential]$Credential, [switch]$Testmodus)
Write-Error 'Zugriff verweigert'
'@
        $vergleich = @(& (Join-Path $kopie 'Compare-PingCastle.ps1') -Testmodus 6>$null 3>$null 2>$null)
    }

    It 'wertet einen Fehler ohne Abbruch als abgebrochenes Skript' {
        $offen = @($vergleich | Where-Object Ergebnis -eq 'Nicht geprueft')
        $offen.Count | Should -Be 5
        $offen.Regel | Should -Contain 'P-RecycleBin'
    }

    It 'zaehlt die Regeln des Skripts nicht als Uebereinstimmung' {
        @($vergleich | Where-Object { $_.Regel -eq 'A-DsHeuristicsAllowAnonNSPI' }).Ergebnis | Should -Be 'Nicht geprueft'
    }
}

Describe 'Run-Audit (Fehler ohne Abbruch)' {

    BeforeAll {
        # Kopie des Projekts, in der Skript 5 nur einen Fehler schreibt (wie "Zugriff verweigert"),
        # aber nicht abbricht und keine Befunde liefert
        $kopie = Join-Path $TestDrive 'projekt'
        New-Item -ItemType Directory -Path (Join-Path $kopie 'scripts') -Force | Out-Null
        Copy-Item (Join-Path $root 'Run-Audit.ps1') $kopie
        Copy-Item (Join-Path $root 'scripts/*.ps1') (Join-Path $kopie 'scripts')
        Set-Content -Path (Join-Path $kopie 'scripts/Skript5-DomaenenHaertung.ps1') -Value @'
param([string]$Server, [pscredential]$Credential, [switch]$Testmodus)
Write-Error 'Zugriff verweigert'
'@
        & (Join-Path $kopie 'Run-Audit.ps1') -Testmodus 6>$null 3>$null 2>$null | Out-Null
        $exitCode = $LASTEXITCODE
        $csv = Get-ChildItem (Join-Path $kopie 'reports') -Filter 'audit_*.csv' | Select-Object -First 1
        $zeilen = @(Import-Csv $csv.FullName -Delimiter ';')
    }

    It 'schreibt fuer das Skript eine Fehlerzeile' {
        @($zeilen | Where-Object { $_.Risiko -eq 'Fehler' -and $_.Objekt -eq 'Skript5-DomaenenHaertung.ps1' }).Count | Should -Be 1
    }

    It 'endet mit Exit-Code 1' {
        $exitCode | Should -Be 1
    }

    It 'laesst die anderen Skripte weiterlaufen' {
        @($zeilen | Where-Object { $_.PingCastleRegel -eq 'A-MinPwdLen' }).Count | Should -BeGreaterThan 0
    }
}
