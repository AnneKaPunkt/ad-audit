# AD-Audit – Prüfung privilegierter Gruppen

## Worum geht es?

Das Active Directory ist eine Zentrale Verwaltung für:

 * Alle Benutzer
 * Alle Computer
 * Alle Gruppen und Rechte

Unser Script ist ein Prüfwerkzeug für das AD, nach dem Vorbild von PingCastle.
Es prüft, wer Admin-Rechte hat, sucht nach Sicherheitslücken und schreibt am Ende einen Bericht.
Es verändert nichts, sondern liest nur.

## Aufruf

 * Windows Powershell 5.1 oder PowerShell 7
 * Modul **ActiveDirectory** (auf dem Domain Controller vorhanden, sonst über RSAT) - nur die echte Prüfung nötig
 * ein Domänen-Konto (normale Leserechte reichen)

Test mit Dummy-Daten, ohne Active Directory:
```powershell
.\Run-Audit.ps1 -Testmodus
```
Echte Prüfung in Active Directory:
```powershell
.\Run-Audit.ps1  
```
**Hinweis:** Blockiert Windows den Start („Ausführung von Skripts ist deaktiviert“),
kann man das Skript für einen einzelnen Lauf so starten:

```powershell
powershell -ExecutionPolicy Bypass -File .\Run-Audit.ps1 -Testmodus
```

Schlichter Bericht ohne Design:
```powershell
.\Run-Audit.ps1 -Einfach
```

## Was wird geprüft?

| Regel | Was wird geprüft? | Risiko |
|---|---|---|
| P-ServiceDomainAdmin | Mindestens 2 Domain Admins mit „Passwort läuft nie ab“ (Passwort älter als 30 Tage) | Hoch |
| P-SchemaAdmin | Die Gruppe Schema Admins hat mindestens 1 Mitglied | Mittel |
| P-OperatorsEmpty | Account Operators oder Server Operators haben Mitglieder | Niedrig |
| (keine) | Eine fremde Gruppe steckt direkt in einer Admin-Gruppe | Niedrig |

## Was wird nicht geprüft – und warum?

| Regel | Grund |
|---|---|
| P-AdminNum (zu viele Admins) | PingCastle prüft das erst ab mehr als 100 aktiven Benutzern. In unserer kleinen Test-AD löst die Regel nie aus. |
| P-Inactive (inaktive Admins) | PingCastle prüft das erst ab mehr als 20 Admin-Konten. In unserer kleinen Test-AD löst die Regel nie aus. |

Außerdem zeigt das Skript nicht den kompletten Weg, über welche Gruppen jemand Admin-Rechte bekommt. Es meldet nur die Gruppe, die direkt in einer Admin-Gruppe steckt.

## Wie werden Mitglieder gezählt?

Wie bei PingCastle:

* Mitglieder werden rekursiv geholt (auch über verschachtelte Gruppen), per LDAP-Abfrage mit `LDAP_MATCHING_RULE_IN_CHAIN`. Das funktioniert auch bei mehr als 5000 Mitgliedern.
* Konten, deren primäre Gruppe die Admin-Gruppe ist (`primaryGroupID`), zählen als Mitglieder. Diese Mitgliedschaft steht nicht im Attribut `member` und wird sonst leicht übersehen.
* Computer zählen nicht als Mitglieder.
* Deaktivierte Konten zählen bei P-ServiceDomainAdmin mit.
* Schema Admins und Enterprise Admins werden mit der SID der eigenen Domäne gesucht. In einer untergeordneten Domäne (z. B. `north.sevenkingdoms.local` in GOAD) gibt es sie nicht. Dann werden sie übersprungen, und P-SchemaAdmin wird dort nicht gemeldet (bei PingCastle auch nicht).

Quelle für die Regeln: PingCastle-Quellcode (github.com/netwrix/pingcastle), Stand Dezember 2026.

## Ausgabe

Der Bericht wird im Ordner `reports\` gespeichert, als CSV und als HTML.
Der Dateiname enthält Datum und Uhrzeit, z. B. `audit_2026-12-06_01-15.html`.

Jeder Befund hat diese Spalten:

| Spalte | Bedeutung |
|---|---|
| Check | Prüfbereich (hier: Privilegierte Gruppen) |
| Objekt | betroffenes Konto oder betroffene Gruppe |
| Risiko | Hoch, Mittel oder Niedrig |
| Beschreibung | Was ist das Problem? |
| PingCastleRegel | passende Regel-ID aus PingCastle, zum Vergleichen |

**Achtung:** Berichte aus einer echten AD enthalten vertrauliche Daten.
Der Ordner `reports\` gehört deshalb in die `.gitignore` und darf nicht ins Git-Repo.

