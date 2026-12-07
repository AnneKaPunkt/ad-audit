# Vergleich mit PingCastle – Skript 2: Privilegierte Gruppen

## Testumgebung
| | |
|---|---|
| Datum | (am Testtag eintragen) |
| PingCastle-Version | (am Testtag eintragen) |
| Test-AD | Übungs-AD „GOAD“, Domäne: (eintragen) |
| PowerShell-Version | (eintragen) |
| Getestet von | Anne |

## Vorgehen
1. Beide Werkzeuge laufen auf demselben Rechner in derselben Test-AD, direkt nacheinander.
   So sehen beide denselben Stand.
2. Unser Skript wird ohne Testmodus gestartet: `.\Run-Audit.ps1`.
   Der Bericht wird in `reports\` gespeichert.
3. PingCastle wird im Modus „Healthcheck“ gestartet.
   Die Version wird oben in der Tabelle „Testumgebung“ notiert.
4. Im PingCastle-Bericht wird der Bereich „Privileged Accounts“ geöffnet.
   Für jede Regel aus unserer Tabelle wird geprüft:
   Meldet PingCastle die Regel, und nennt es dieselben Konten oder Gruppen wie unser Skript?
5. Unterschiede werden in der Spalte „Bemerkung“ erklärt.

## Ergebnisse
| Regel | Unser Skript findet … | PingCastle findet … | Gleich? | Bemerkung |
|---|---|---|---|---|
| P-ServiceDomainAdmin | | | | |
| P-SchemaAdmin | | | | |
| P-OperatorsEmpty | | | | |
| Verschachtelte Gruppen (keine Regel) | | | | |

## Nicht verglichen
| Regel | Grund |
|---|---|
| P-AdminNum | PingCastle prüft erst ab mehr als 100 aktiven Benutzern. |
| P-Inactive | PingCastle prüft erst ab mehr als 20 Admin-Konten. |

## Fazit
(am Testtag eintragen)