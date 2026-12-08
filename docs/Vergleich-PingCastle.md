# Vergleich mit PingCastle – Skript 2: Privilegierte Gruppen

## Testumgebung
| | |
|---|---|
| Datum | 08.12.2026 |
| PingCastle-Version | 4.1.2.0 (digitale Signatur geprüft, SHA256 in reports\pingcastle\download.txt notiert) |
| Test-AD | Übungs-AD „GOAD“, Root-Domäne |
| PowerShell-Version | Windows PowerShell 5.1 |
| Getestet von | Anne |

## Vorgehen
1. Beide Werkzeuge laufen auf demselben Rechner (Domain Controller der Root-Domäne) in derselben Test-AD, direkt nacheinander.
   So sehen beide denselben Stand.
2. Der ganze Test läuft mit einem Befehl:
   ```powershell
   .\Start-Vergleichstest.ps1 -PingCastleVersion 4.1.2.0
   ```
   Das Skript startet `Run-Audit.ps1` (ohne Testmodus), dann PingCastle im Modus „Healthcheck“, und vergleicht beide Berichte mit `Compare-PingCastle.ps1`.
3. Der Vergleich prüft pro Regel, ob beide Werkzeuge sie melden oder beide nicht.
   Alle Berichte liegen in `reports\` und werden nicht ins Repository übernommen.

Der Test wurde zweimal gemacht: mittags und abends mit dem neuesten Stand der Skripte. Beide Male stimmten alle Regeln von Skript 2 überein.

## Ergebnisse
| Regel | Unser Skript findet … | PingCastle meldet die Regel | Gleich? | Bemerkung |
|---|---|---|---|---|
| P-ServiceDomainAdmin | 1 Befund (2 Konten) | ja | ja | Die Regel meldet erst ab 2 Konten, deshalb ein Befund, der beide Konten nennt. |
| P-SchemaAdmin | 1 Befund | ja | ja | |
| P-OperatorsEmpty | 0 | nein | ja | |
| Verschachtelte Gruppen (keine Regel) | 1 Gruppe | – | nicht verglichen | Keine PingCastle-Regel, nur zur Information. |

Namen von Konten aus der Test-AD stehen absichtlich nicht in diesem Bericht, nur die Anzahl.

## Nicht verglichen
| Regel | Grund |
|---|---|
| P-AdminNum | PingCastle prüft erst ab mehr als 100 aktiven Benutzern. |
| P-Inactive | PingCastle prüft erst ab mehr als 20 Admin-Konten. |
| Verschachtelte Gruppen | Dafür gibt es keine eigene PingCastle-Regel. |

## Fazit
**3 von 3 Regeln von Skript 2 stimmen in der Root-Domäne mit PingCastle überein** (Gesamtergebnis aller Skripte: `docs/Testbericht-Test-AD.md`).
Verglichen wurde pro Regel, nicht pro Konto.
