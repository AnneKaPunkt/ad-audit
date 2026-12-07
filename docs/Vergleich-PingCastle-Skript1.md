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
   Das Skript führt alle Prüf-Skripte aus (1, 2, 4 und 5), liest den PingCastle-Bericht und speichert eine Vergleichstabelle in `reports\`.
   Bricht ein Skript ab, stehen seine Regeln als „Nicht geprüft“ in der Tabelle und zählen nicht mit.
4. Für jede Regel, die nicht übereinstimmt, im HTML-Bericht von PingCastle („Stale Objects“) nachsehen, welche Konten PingCastle nennt, und den Grund unten eintragen.

## Ergebnisse
| Regel | Unser Skript findet … | PingCastle findet … | Gleich? | Bemerkung |
|---|---|---|---|---|
| S-PwdNeverExpires | | | | |
| S-PwdNotRequired | | | | |
| S-Reversible | | | | |
| S-DesEnabled | | | | |
| S-NoPreAuth | | | | |
| S-NoPreAuthAdmin | | | | Admins über Mitgliedschaft in privilegierten Gruppen, wie PingCastle |
| S-PrimaryGroup | | | | |
| S-Inactive | | | | löst erst ab 25 % inaktiver Konten aus |

## Mögliche Gründe für Abweichungen
- PingCastle prüft nur aktivierte Konten. Das macht unser Skript genauso.
- Inaktiv = seit 6 Monaten weder angemeldet (lastLogonTimestamp), noch Passwort geändert, noch erstellt. lastLogonTimestamp wird vom DC nur alle 9–14 Tage aktualisiert.
- PingCastle läuft ein paar Minuten vor oder nach unseren Skripten. Konten, die genau an einer Grenze liegen (30 Tage, 6 Monate), können deshalb abweichen.

## Fazit
(am Testtag eintragen)
