# Testbericht: Vergleich mit PingCastle in der Test-AD

## Ergebnis

**23 von 23 geprüften Regeln stimmen mit PingCastle überein.**
Bei 7 Regeln melden beide Werkzeuge einen Befund, bei 16 Regeln melden beide keinen.
Es gab keine Abweichung und kein abgebrochenes Skript.

## Testumgebung

| | |
|---|---|
| Datum | 08.12.2026 |
| PingCastle | 3.5.1.31 (Free Edition), Modus `--healthcheck --level Full` |
| Test-AD | Übungs-AD „GOAD“, Root-Domäne (ca. 200 Objekte) |
| Rechner | Domain Controller der Root-Domäne, angemeldet als Domänen-Administrator |
| PowerShell | Windows PowerShell 5.1 |
| Skripte | Stand `main` vom 08.12.2026 (Skript 1 bis 5) |

Namen von Konten aus der Test-AD stehen absichtlich nicht in diesem Bericht, nur die Anzahl.
Die vollständigen Ergebnisse liegen lokal in `reports\` und werden nicht ins Repository übernommen.

## Vorgehen

1. PingCastle direkt vor dem Vergleich neu ausgeführt, damit beide Werkzeuge denselben Stand der AD sehen:
   ```powershell
   .\PingCastle.exe --healthcheck --level Full
   ```
2. Den automatischen Vergleich mit dem neuen XML-Bericht gestartet:
   ```powershell
   .\Compare-PingCastle.ps1 -PingCastleXml .\ad_hc_<domäne>.xml -Export
   ```
3. Für Skript 4 zusätzlich die Werte direkt in der AD kontrolliert (GPOs mit `GptTmpl.inf`, GPO-Verknüpfungen, PSOs,
   Gastkonto, Datum des krbtgt-Passworts), siehe unten.

**Erster Versuch:** Der erste Vergleich lief versehentlich gegen einen alten PingCastle-Bericht vom Juli 2026.
PingCastle speichert den Bericht im Ordner, aus dem es gestartet wird, nicht im Programmordner.
Das Ergebnis war ebenfalls 23 von 23, gezählt wird aber nur der Vergleich mit dem neuen Bericht vom Testtag.

## Ergebnisse

„Befunde Skript“ ist die Anzahl der Zeilen, die unser Skript für die Regel ausgibt.
Der Vergleich prüft pro Regel, ob beide Werkzeuge sie melden oder beide nicht.

| Skript | Regel | Befunde Skript | PingCastle meldet | Ergebnis |
|---|---|---|---|---|
| 1 | S-PwdNeverExpires | 14 | ja | gleich |
| 1 | S-PwdNotRequired | 0 | nein | gleich |
| 1 | S-Reversible | 0 | nein | gleich |
| 1 | S-DesEnabled | 0 | nein | gleich |
| 1 | S-NoPreAuth | 0 | nein | gleich |
| 1 | S-NoPreAuthAdmin | 0 | nein | gleich |
| 1 | S-PrimaryGroup | 0 | nein | gleich |
| 1 | S-Inactive | 0 | nein | gleich |
| 2 | P-ServiceDomainAdmin | 1 | ja | gleich |
| 2 | P-SchemaAdmin | 1 | ja | gleich |
| 2 | P-OperatorsEmpty | 0 | nein | gleich |
| 3 | P-Kerberoasting | 0 | nein | gleich |
| 3 | P-UnconstrainedDelegation | 0 | nein | gleich |
| 3 | P-Delegated | 5 | ja | gleich |
| 4 | A-MinPwdLen | 1 | ja | gleich |
| 4 | A-ReversiblePwd | 0 | nein | gleich |
| 4 | A-Guest | 0 | nein | gleich |
| 4 | A-Krbtgt | 0 | nein | gleich |
| 5 | P-RecycleBin | 1 | ja | gleich |
| 5 | A-LAPS-Not-Installed | 1 | ja | gleich |
| 5 | A-DsHeuristicsAnonymous | 0 | nein | gleich |
| 5 | A-DsHeuristicsAllowAnonNSPI | 0 | nein | gleich |
| 5 | A-DsHeuristicsDoNotVerifyUniqueness | 0 | nein | gleich |

P-ServiceDomainAdmin ist ein einzelner Befund, der zwei Konten nennt: Die Regel meldet erst ab zwei Dienstkonten in Domain Admins.

## Kontrolle Skript 4 mit den Werten aus der AD

| Regel | Wert in der AD | Erwartet | Skript 4 |
|---|---|---|---|
| A-MinPwdLen | Default Domain Policy: aktiv, mit der Domäne verknüpft, `MinimumPasswordLength = 5` | Befund | Befund „Default Domain Policy, 5 Zeichen“ |
| A-ReversiblePwd | `ClearTextPassword = 0`, keine PSO vorhanden | kein Befund | kein Befund |
| A-Guest | Gastkonto deaktiviert | kein Befund | kein Befund |
| A-Krbtgt | Passwort zuletzt am 27.05.2026 geändert (195 Tage) | kein Befund (Grenze 366 Tage) | kein Befund |

Skript 4 hat keine Warnung ausgegeben. Die Passwort-Richtlinie wurde also wie bei PingCastle aus der GPO in SYSVOL gelesen
und nicht ersatzweise aus dem Domänen-Objekt.
Das Datum des krbtgt-Passworts ist in `pwdLastSet` und in den Replikations-Metadaten gleich.

## Grenzen dieses Tests

* **Vergleich pro Regel, nicht pro Konto.** Der automatische Vergleich prüft nur, ob eine Regel gemeldet wird.
  Ob beide Werkzeuge bei S-PwdNeverExpires dieselben 14 Konten nennen, zeigt er nicht. Das lässt sich im HTML-Bericht
  von PingCastle nachzählen (`docs/Vergleich-PingCastle-Skript1.md`).
* **16 der 23 Übereinstimmungen sind „beide melden nichts“.** Das zeigt, dass unsere Skripte in dieser AD keine
  Fehlalarme liefern. Ob sie diese Regeln auch erkennen, wenn das Problem vorhanden ist, zeigen die automatischen
  Tests im Testmodus (`tests/AdAudit.Tests.ps1`), nicht dieser Test.
* **Nur die Root-Domäne.** Die Child-Domain und der zweite Wald der Test-AD sind noch nicht getestet.
  Dort sind andere Ergebnisse zu erwarten, z. B. bei P-SchemaAdmin (Schema Admins gibt es nur in der Root-Domäne).

## Nächste Schritte

1. Denselben Test in der Child-Domain mit `-Server` wiederholen.
2. Denselben Test im zweiten Wald wiederholen.
3. Für die 7 gemeldeten Regeln die Konten mit dem HTML-Bericht von PingCastle vergleichen.
