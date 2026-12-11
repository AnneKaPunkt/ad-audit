# AD-Audit mit PowerShell

[![Tests](https://github.com/Elahe-Musawi/ad-audit/actions/workflows/tests.yml/badge.svg)](https://github.com/Elahe-Musawi/ad-audit/actions/workflows/tests.yml)

Schlanke, portable PowerShell-Skripte, die ein Active Directory nur lesend prüfen. Die Checks orientieren sich an PingCastle.
Das Ziel ist, dass die Skripte für den jeweils geprüften Teilbereich dieselben Befunde liefern wie PingCastle.

## Aufbau

| Datei | Inhalt | Verantwortlich |
|---|---|---|
| `Run-Audit.ps1` | Ruft die Skripte auf und speichert den Bericht als CSV und HTML in `reports\` | Anne |
| `scripts/Skript1-Benutzerkonten.ps1` | Benutzerkonten (S-PwdNeverExpires, S-PwdNotRequired, S-Reversible, S-DesEnabled, S-NoPreAuth, S-NoPreAuthAdmin, S-PrimaryGroup, S-Inactive) | Elahe |
| `scripts/Skript2-PrivilegierteGruppen.ps1` | Privilegierte Gruppen (P-ServiceDomainAdmin, P-SchemaAdmin, P-OperatorsEmpty, verschachtelte Gruppen) | Anne |
| `scripts/Skript3-Kerberoasting-Delegation.ps1` | Kerberoasting und Delegation (P-Kerberoasting, P-UnconstrainedDelegation, P-Delegated) | Anne |
| `scripts/Skript4-PasswortRichtlinie.ps1` | Passwort-Richtlinie und Standardkonten (A-MinPwdLen, A-ReversiblePwd, A-Guest, A-Krbtgt) | Elahe |
| `scripts/Skript5-DomaenenHaertung.ps1` | Domänen-Härtung (P-RecycleBin, A-LAPS-Not-Installed, A-DsHeuristicsAnonymous, A-DsHeuristicsAllowAnonNSPI, A-DsHeuristicsDoNotVerifyUniqueness) | Elahe |
| `Compare-PingCastle.ps1` | Vergleicht die Befunde automatisch mit dem XML-Bericht von PingCastle | Elahe |
| `Start-Vergleichstest.ps1` | Echter Test in einem Schritt: Run-Audit, PingCastle und Vergleich | Elahe |
| `tests/AdAudit.Tests.ps1` | Automatische Tests (Pester) im Testmodus | Elahe |
| `.github/workflows/tests.yml` | Startet bei jedem Push PSScriptAnalyzer und die Tests in PowerShell 5.1 und 7 | Elahe |

## Vergleich mit PingCastle

```powershell
# Ausprobieren mit Dummy-Daten und Beispiel-Bericht
.\Compare-PingCastle.ps1 -Testmodus | Format-Table

# Gegen die Test-AD, Ergebnis als CSV/HTML in reports\
.\Compare-PingCastle.ps1 -PingCastleXml .\ad_hc_<domäne>.xml -Server <DC> -Credential (Get-Credential) -Export
```

Für jede Regel, die unsere Skripte prüfen, zeigt das Skript: Übereinstimmung, Nur PingCastle, Nur Skript oder Nicht geprüft (wenn das zuständige Skript abgebrochen ist).
Die Zusammenfassung trennt die Übereinstimmungen in „beide melden“ und „keiner meldet“, z. B. `22 von 23 geprüften Regeln stimmen überein (21 melden beide, 1 meldet keiner)`.
Im HTML-Bericht (`reports\vergleich_*.html`) stehen pro Regel links unsere Befunde (Anzahl, Befund, Objekte) und rechts die von PingCastle (Anzahl, Punkte, Begründung, Objekte) nebeneinander. Lange Objektlisten lassen sich aufklappen.
Details: `docs/Vergleich-PingCastle-Skript1.md` und `docs/Vergleich-PingCastle.md`.

Ergebnis in der Test-AD (Root-Domäne, 08.12.2026): **23 von 23 Regeln stimmen mit PingCastle überein**, siehe `docs/Testbericht-Test-AD.md`.

## Echter Test gegen die AD (ein Befehl)

Auf einem Windows-Rechner in der Domäne (oder mit `-Server` und `-Credential` von außen):

```powershell
Set-ExecutionPolicy -Scope Process Bypass -Force
.\Start-Vergleichstest.ps1
```

Das Skript prüft die Verbindung zum DC, startet Run-Audit, lädt PingCastle bei Bedarf von GitHub, prüft die digitale Signatur von `PingCastle.exe`, startet den Healthcheck und vergleicht beides. Alle Ergebnisse landen in `reports\` und werden nicht ins Repo übernommen.

Für wiederholbare Tests eine feste Version angeben, optional mit dem SHA256 der ZIP-Datei (er wird bei jedem Download angezeigt):

```powershell
.\Start-Vergleichstest.ps1 -PingCastleVersion <Release-Tag> -PingCastleSha256 <Hash>
```

## Grundlage: PingCastle

Die Prüflogik (Schwellenwerte, Ausnahmen, welche Konten zählen) ist aus dem öffentlichen Quellcode von
[PingCastle](https://github.com/netwrix/pingcastle) abgeleitet und in PowerShell neu geschrieben. Es wird kein Code von PingCastle übernommen.
PingCastle steht unter der *Non-Profit Open Software License 3.0*. Die freie Version von PingCastle selbst ist nicht für die kommerzielle Nutzung freigegeben.
Unsere Skripte decken 23 der rund 200 Regeln von PingCastle ab.

## Ausgabeformat

Jedes Skript gibt seine Befunde als `[PSCustomObject]` mit diesen Feldern aus:

`Check`, `Objekt`, `Risiko`, `Beschreibung`, `PingCastleRegel`

Die Skripte schreiben selbst keine Dateien, das übernimmt `Run-Audit.ps1`.

## Gemeinsame Parameter

| Parameter | Bedeutung |
|---|---|
| `-Testmodus` | Dummy-Daten statt AD-Verbindung |
| `-Server` | DC oder Domäne, z. B. `dc01.example.local` |
| `-Credential` | Anmeldedaten, wenn der Rechner nicht in der Domäne ist |

## Testumgebung

Test-AD im Proxmox-Lab. Server und Zugangsdaten stehen **nicht** im Repo.

## Voraussetzungen

Windows PowerShell 5.1 oder PowerShell 7.

- Skript 1, 4 und 5 brauchen kein RSAT, sie fragen das AD direkt per LDAP ab.
- Skript 2 und 3 brauchen das ActiveDirectory-Modul (RSAT).
- Skript 4 liest die Passwort-Richtlinien wie PingCastle aus den GPOs in SYSVOL. Ist SYSVOL nicht erreichbar, nimmt es die Werte am Domänen-Objekt und gibt eine Warnung aus. Das Ergebnis kann dann von PingCastle abweichen. Das Konto für `-Credential` sollte deshalb SYSVOL der Ziel-Domäne lesen dürfen.
- Start über SSH ohne echtes Terminal (`ssh … powershell`): Vorher `$ProgressPreference = 'SilentlyContinue'` setzen. Sonst kann der Fortschrittsbalken beim Laden des ActiveDirectory-Moduls Skript 2 oder 3 abbrechen („Access is denied … console output buffer“).

## Tests

Die Tests laufen im Testmodus mit Dummy-Daten und brauchen kein AD.

```powershell
Install-Module Pester -MinimumVersion 5.5.0 -Scope CurrentUser -SkipPublisherCheck   # einmalig
Invoke-Pester .\tests -Output Detailed
```

Geprüft wird unter anderem:

- Alle Skripte liefern das gemeinsame Format (Check, Objekt, Risiko, Beschreibung, PingCastleRegel).
- Jede Regel von Skript 1 bis 5 erkennt ihren Testfall, deaktivierte und unauffällige Konten werden nicht gemeldet.
- Die Ausnahmen von PingCastle gelten auch bei uns (z. B. Vertrauensstellungs-Konten, gMSA, Exchange-Postfächer, unverknüpfte GPOs).
- Run-Audit erstellt CSV und HTML. Fällt ein Skript aus, steht eine Fehlerzeile im Bericht und der Exit-Code ist 1.
- Compare-PingCastle erkennt Übereinstimmungen und Abweichungen und zählt Regeln eines abgebrochenen Skripts nicht mit.

### Zwei Testarten

| Testart | Was wird geprüft | Wer |
|---|---|---|
| Automatische Tests (Pester, Testmodus) | Logik jeder Regel mit Dummy-Daten, auch Fälle, die es in der Test-AD nicht gibt | Elahe |
| Echter Test in der Test-AD mit PingCastle | Liefern unsere Skripte in einer echten AD dieselben Regeln wie PingCastle? | Elahe und Anne |

Echte Tests in der Test-AD (Details: `docs/Testbericht-Test-AD.md`):

- Erste Test-AD (eine Domäne, 08.12.2026):
  - Elahe: alle Skripte mit PingCastle 3.5.1.31, **23 von 23 Regeln stimmen überein**.
  - Anne: zuerst mit `Start-Vergleichstest.ps1` und PingCastle 4.1.2.0 (Skript 3: 3 von 3), am Abend mit dem korrigierten Skript 3 erneut: **23 von 23 Regeln stimmen überein** (`docs/Skript3-Kerberoasting-Delegation.md`).
- Neu aufgebaute Test-AD (zwei Forests, drei Domänen, Dezember 2026), jeweils mit PingCastle 4.1.2.0:
  - Anne: Root-Domäne, **23 von 23 Regeln stimmen überein**.
  - Elahe: Root-Domäne des zweiten Forests, **23 von 23 Regeln stimmen überein**, auch der Negativtest für LAPS.
  - Elahe: Child-Domäne, Run-Audit ohne Fehler, der Vergleich mit PingCastle steht noch aus.

Run-Audit kann mehr Befunde zeigen als der Vergleich zählt: Die Prüfung „verschachtelte Gruppen“ in Skript 2 hat keine passende PingCastle-Regel (`PingCastleRegel` = `-`).

Bei jedem Push laufen PSScriptAnalyzer und die Tests automatisch auf GitHub (Reiter „Actions“), in Windows PowerShell 5.1 und PowerShell 7.

## Fehlerbehandlung

Run-Audit führt jedes Skript einzeln aus. Bricht ein Skript ab (z. B. DC nicht erreichbar), laufen die anderen weiter. Der Bericht enthält dann eine Zeile mit Risiko „Fehler“, und Run-Audit endet mit Exit-Code 1.

Auch Fehler, die ein Skript nicht selbst abbrechen (z. B. „Zugriff verweigert“ bei einer einzelnen Abfrage), gelten als Abbruch. Sonst würde das Skript still weniger Befunde liefern, und im Vergleich mit PingCastle sähe „beide melden nichts“ wie eine Übereinstimmung aus.
