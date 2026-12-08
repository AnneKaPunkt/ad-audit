# Skript 1 – Benutzerkonten

Prüft aktivierte Konten nur lesend per LDAP. Es braucht kein RSAT bzw. kein ActiveDirectory-Modul.
Die Logik folgt dem PingCastle-Quellcode (`AccountDataProcessor.cs` und die Regeln `HeatlcheckRuleStaled*.cs`).

| PingCastle-Regel | Prüfung | Ausnahmen wie PingCastle |
|---|---|---|
| S-PwdNeverExpires | Passwort läuft nie ab (UAC 0x10000) | Passwort jünger als 30 Tage; HealthMailbox-Konten mit Passwort jünger als 40 Tage |
| S-PwdNotRequired | Kein Passwort erforderlich (UAC 0x20) | Exchange-Postfächer unter „Monitoring Mailboxes“ |
| S-Reversible | Umkehrbare Verschlüsselung (UAC 0x80) | – |
| S-DesEnabled | DES erlaubt (UAC 0x200000 oder DES-Bits in msDS-SupportedEncryptionTypes) | – (Benutzer **und** Computer) |
| S-NoPreAuth | Keine Kerberos-Vorauthentifizierung (UAC 0x400000) | Benutzer und Computer, ohne Admins |
| S-NoPreAuthAdmin | dasselbe für Mitglieder privilegierter Gruppen | Admin = Mitglied (rekursiv oder über primaryGroupID) einer der 13 privilegierten Gruppen von PingCastle |
| S-PrimaryGroup | primaryGroupID nicht 513/514 | Gastkonto; gMSA/MSA mit 515 |
| S-Inactive | Aktiviert, aber seit 6 Monaten weder angemeldet, noch Passwort geändert, noch erstellt | löst erst aus, wenn mindestens 25 % aller Benutzerkonten (auch deaktivierter) inaktiv sind und es mehr als 10 aktive Konten gibt |

Vertrauensstellungs-Konten (Name endet auf `$`, UAC 0x800) werden wie bei PingCastle komplett ignoriert.

## Aufruf

```powershell
# Ohne AD, mit Dummy-Daten
.\scripts\Skript1-Benutzerkonten.ps1 -Testmodus | Format-Table

# Gegen die Test-AD (Rechner nicht in der Domäne)
$cred = Get-Credential 'DOMAENE\benutzer'
.\scripts\Skript1-Benutzerkonten.ps1 -Server dc01.example.local -Credential $cred -Verbose
```

Ausgabe: `[PSCustomObject]` mit den Feldern Check, Objekt, Risiko, Beschreibung, PingCastleRegel. Das Skript schreibt keine Datei, das übernimmt Run-Audit.ps1.

## Vergleich mit PingCastle

Am einfachsten mit `.\Start-Vergleichstest.ps1` (siehe README). Von Hand:

```powershell
.\PingCastle.exe --healthcheck --server dc01.example.local
.\Compare-PingCastle.ps1 -PingCastleXml .\ad_hc_<domäne>.xml -Export
```

PingCastle möglichst auf einem Rechner in der Domäne starten. Mit `--user` und `--password` steht das Passwort während des Laufs in der Prozessliste.
Ergebnis in der Test-AD: `docs/Vergleich-PingCastle-Skript1.md`.

## Hinweise

- Wie PingCastle werden nur aktivierte Konten geprüft.
- Admin-Konten werden wie bei PingCastle über die Mitgliedschaft in privilegierten Gruppen erkannt, nicht über adminCount (das bleibt nach dem Entfernen aus einer Admin-Gruppe stehen).
- S-Inactive ist bei PingCastle ein Prozentwert, keine feste Anzahl. Mit `-InaktivProzent` lässt sich die Schwelle ändern.
- S-PwdNeverExpires gilt für alle aktivierten Benutzerkonten (nicht für Computer). P-ServiceDomainAdmin aus Skript 2 prüft nur Domain Admins. Das sind zwei getrennte PingCastle-Regeln, deshalb kann ein Admin-Konto in beiden Berichten auftauchen.
