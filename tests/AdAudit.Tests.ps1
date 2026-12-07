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
        @{ Regel = 'S-NoPreAuth';       Objekt = 'brandon' }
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
    }

    It 'meldet S-Inactive ab der Schwelle (26 inaktive Konten)' {
        @($befunde | Where-Object { $_.PingCastleRegel -eq 'S-Inactive' }).Count | Should -Be 26
    }

    It 'meldet S-Inactive nicht unter der Schwelle' {
        $ohne = @(& "$root/scripts/Skript1-Benutzerkonten.ps1" -Testmodus -InaktivSchwelle 30)
        @($ohne | Where-Object { $_.PingCastleRegel -eq 'S-Inactive' }).Count | Should -Be 0
    }

    It 'liefert insgesamt 33 Befunde' {
        $befunde.Count | Should -Be 33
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

    It 'meldet <Regel>' -TestCases @(
        @{ Regel = 'A-MinPwdLen' }
        @{ Regel = 'A-ReversiblePwd' }
        @{ Regel = 'A-Guest' }
        @{ Regel = 'A-Krbtgt' }
    ) {
        @($befunde | Where-Object { $_.PingCastleRegel -eq $Regel }).Count | Should -Be 1
    }

    It 'nennt das Alter des krbtgt-Passworts' {
        ($befunde | Where-Object PingCastleRegel -eq 'A-Krbtgt').Beschreibung | Should -Match '400 Tagen'
    }

    It 'liefert insgesamt 4 Befunde' {
        $befunde.Count | Should -Be 4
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

    It 'schreibt alle 45 Befunde mit Semikolon in die CSV' {
        $csv = $neu | Where-Object Extension -eq '.csv'
        $zeilen = @(Import-Csv $csv.FullName -Delimiter ';')
        $zeilen.Count | Should -Be 45
        @($zeilen[0].PSObject.Properties.Name) | Should -Be $felder
    }

    It 'hat eine Zusammenfassung im HTML-Bericht' {
        $html = Get-Content ($neu | Where-Object Extension -eq '.html').FullName -Raw
        $html | Should -Match 'Testmodus'
        $html | Should -Match '45 Befunde'
    }
}

Describe 'Run-Audit (Fehlerbehandlung)' {

    BeforeAll {
        $reports = Join-Path $root 'reports'
        $vorher  = @(Get-ChildItem $reports -Filter 'audit_*' -ErrorAction SilentlyContinue | ForEach-Object FullName)
        # Absichtlich ein Server, den es nicht gibt: beide Skripte muessen scheitern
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
        $vergleich.Count | Should -Be 20
    }

    It 'findet 19 Uebereinstimmungen' {
        @($vergleich | Where-Object Ergebnis -eq 'Uebereinstimmung').Count | Should -Be 19
    }

    It 'erkennt die absichtliche Abweichung bei P-OperatorsEmpty' {
        ($vergleich | Where-Object Regel -eq 'P-OperatorsEmpty').Ergebnis | Should -Be 'Nur Skript'
    }

    It 'ignoriert Regeln, die unsere Skripte nicht pruefen' {
        $vergleich.Regel | Should -Not -Contain 'A-NotEnoughDC'
    }
}
