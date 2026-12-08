# Vergleich mit PingCastle – Skript 1: Benutzerkonten

## Testumgebung
| | |
|---|---|
| Datum | 08.12.2026 |
| PingCastle-Version | 3.5.1.31 (Free Edition) |
| Test-AD | Übungs-AD „GOAD“, Root-Domäne |
| PowerShell-Version | Windows PowerShell 5.1 |
| Getestet von | Elahe |

## Vorgehen
1. PingCastle und unsere Skripte laufen auf demselben Rechner gegen dieselbe Test-AD, direkt nacheinander.
2. PingCastle im Modus „Healthcheck“ starten. Es erzeugt einen HTML- und einen XML-Bericht (`ad_hc_<domäne>.xml`).
3. Den automatischen Vergleich starten:
   ```powershell
   .\Compare-PingCastle.ps1 -PingCastleXml .\ad_hc_<domäne>.xml -Server <DC> -Credential (Get-Credential) -Export
   ```
   Das Skript führt alle Prüf-Skripte aus (1 bis 5), liest den PingCastle-Bericht und speichert eine Vergleichstabelle in `reports\`.
   Bricht ein Skript ab, stehen seine Regeln als „Nicht geprüft“ in der Tabelle und zählen nicht mit.
4. Für jede Regel, die nicht übereinstimmt, im HTML-Bericht von PingCastle („Stale Objects“) nachsehen, welche Konten PingCastle nennt, und den Grund unten eintragen.

## Ergebnisse
Der automatische Vergleich prüft pro Regel, ob beide Werkzeuge sie melden. Welche Konten PingCastle genau nennt, ist noch nicht verglichen (siehe Fazit).

| Regel | Unser Skript findet … | PingCastle meldet die Regel | Gleich? | Bemerkung |
|---|---|---|---|---|
| S-PwdNeverExpires | 14 Konten | ja | ja | |
| S-PwdNotRequired | 0 | nein | ja | |
| S-Reversible | 0 | nein | ja | |
| S-DesEnabled | 0 | nein | ja | |
| S-NoPreAuth | 0 | nein | ja | |
| S-NoPreAuthAdmin | 0 | nein | ja | Admins über Mitgliedschaft in privilegierten Gruppen, wie PingCastle |
| S-PrimaryGroup | 0 | nein | ja | |
| S-Inactive | 0 | nein | ja | löst erst ab 25 % inaktiver Konten aus |

## Mögliche Gründe für Abweichungen
- PingCastle prüft nur aktivierte Konten. Das macht unser Skript genauso.
- Inaktiv = seit 6 Monaten weder angemeldet (lastLogonTimestamp), noch Passwort geändert, noch erstellt. lastLogonTimestamp wird vom DC nur alle 9–14 Tage aktualisiert.
- PingCastle läuft ein paar Minuten vor oder nach unseren Skripten. Konten, die genau an einer Grenze liegen (30 Tage, 6 Monate), können deshalb abweichen.

## Fazit
Alle 8 Regeln von Skript 1 stimmen in der Root-Domäne mit PingCastle überein (Gesamtergebnis aller Skripte: `docs/Testbericht-Test-AD.md`).
Offen: für S-PwdNeverExpires die 14 Konten mit der Liste im HTML-Bericht von PingCastle („Stale Objects“) abgleichen, und der Test in der Child-Domain.
