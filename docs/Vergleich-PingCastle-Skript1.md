# Vergleich mit PingCastle – Skript 1: Benutzerkonten

## Testumgebung
| | |
|---|---|
| Datum | (am Testtag eintragen) |
| PingCastle-Version | (am Testtag eintragen) |
| Test-AD | Übungs-AD „GOAD“, Domäne: (eintragen) |
| PowerShell-Version | (eintragen) |
| Getestet von | Elahe |

## Vorgehen
1. PingCastle und unsere Skripte laufen auf demselben Rechner gegen dieselbe Test-AD, direkt nacheinander.
2. PingCastle im Modus „Healthcheck“ starten. Es erzeugt einen HTML- und einen XML-Bericht (`ad_hc_<domäne>.xml`).
3. Den automatischen Vergleich starten:
   ```powershell
   .\Compare-PingCastle.ps1 -PingCastleXml .\ad_hc_<domäne>.xml -Server <DC> -Credential (Get-Credential) -Export
   ```
   Das Skript führt Skript 1 und 2 aus, liest den PingCastle-Bericht und speichert eine Vergleichstabelle in `reports\`.
4. Für jede Regel, die nicht übereinstimmt, im HTML-Bericht von PingCastle („Stale Objects“) nachsehen, welche Konten PingCastle nennt, und den Grund unten eintragen.

## Ergebnisse
| Regel | Unser Skript findet … | PingCastle findet … | Gleich? | Bemerkung |
|---|---|---|---|---|
| S-PwdNeverExpires | | | | |
| S-PwdNotRequired | | | | |
| S-Reversible | | | | |
| S-DesEnabled | | | | |
| S-NoPreAuth | | | | |
| S-NoPreAuthAdmin | | | | Admins über adminCount=1, PingCastle nutzt eine eigene Admin-Liste |
| S-PrimaryGroup | | | | |
| S-Inactive | | | | löst erst ab 25 inaktiven Konten aus |

## Mögliche Gründe für Abweichungen
- PingCastle prüft nur aktivierte Konten. Das macht unser Skript genauso.
- Inaktiv = mehr als 180 Tage ohne Anmeldung (lastLogonTimestamp). Das Attribut wird vom DC nur alle 9–14 Tage aktualisiert.
- Für S-NoPreAuthAdmin erkennt unser Skript Admins über adminCount=1. PingCastle ermittelt Admins über die Mitgliedschaft in privilegierten Gruppen.

## Fazit
(am Testtag eintragen)
