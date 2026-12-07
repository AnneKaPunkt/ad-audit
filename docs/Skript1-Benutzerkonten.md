# Skript 1 – Benutzerkonten

Prüft aktivierte Benutzerkonten nur lesend per LDAP. Es braucht kein RSAT bzw. kein ActiveDirectory-Modul.

| PingCastle-Regel | Prüfung | Löst aus bei |
|---|---|---|
| S-PwdNeverExpires | Passwort läuft nie ab (UAC 0x10000) | jedem Konto |
| S-PwdNotRequired | Kein Passwort erforderlich (UAC 0x20) | jedem Konto |
| S-Reversible | Umkehrbare Verschlüsselung (UAC 0x80) | jedem Konto |
| S-DesEnabled | DES erlaubt (UAC 0x200000 oder DES-Bits in msDS-SupportedEncryptionTypes) | jedem Konto |
| S-NoPreAuth / S-NoPreAuthAdmin | Keine Kerberos-Vorauthentifizierung (UAC 0x400000), Admin = adminCount 1 | jedem Konto |
| S-PrimaryGroup | primaryGroupID nicht 513/514 | jedem Konto |
| S-Inactive | > 180 Tage keine Anmeldung | erst ab 25 inaktiven Konten |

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

```powershell
.\PingCastle.exe --healthcheck --server dc01.example.local --user DOMAENE\benutzer --password <Passwort>
```

Danach vergleicht man im PingCastle-Bericht unter „Stale Objects“ die S-Regeln oben mit der Ausgabe des Skripts.

## Hinweise

- Wie PingCastle werden nur aktivierte Konten geprüft.
- Admin-Konten werden über adminCount=1 erkannt. PingCastle nutzt eine eigene Admin-Liste, deshalb kann es bei S-NoPreAuthAdmin kleine Abweichungen geben.
- S-PwdNeverExpires gilt für alle Konten. P-ServiceDomainAdmin aus Skript 2 prüft nur Domain Admins. Das sind zwei getrennte PingCastle-Regeln, deshalb kann ein Admin-Konto in beiden Berichten auftauchen.
