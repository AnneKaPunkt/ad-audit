# AD-Audit mit PowerShell

Schlanke, portable PowerShell-Skripte, die ein Active Directory nur lesend prüfen. Die Checks orientieren sich an PingCastle.
Das Ziel ist, dass die Skripte für den jeweils geprüften Teilbereich dieselben Befunde liefern wie PingCastle.

## Aufbau

| Datei | Inhalt | Verantwortlich |
|---|---|---|
| `Run-Audit.ps1` | Ruft die Skripte auf und speichert den Bericht als CSV und HTML in `reports\` | Anne |
| `scripts/Skript1-Benutzerkonten.ps1` | Benutzerkonten (S-PwdNeverExpires, S-PwdNotRequired, S-Reversible, S-DesEnabled, S-NoPreAuth, S-PrimaryGroup, S-Inactive) | Elahe |
| `scripts/Skript2-PrivilegierteGruppen.ps1` | Privilegierte Gruppen (P-ServiceDomainAdmin, P-SchemaAdmin, P-OperatorsEmpty, verschachtelte Gruppen) | Anne |
| `scripts/Skript3-Kerberoasting-Delegation.ps1` | optional | offen |

Die Dateinamen von Anne bitte beim Hochladen anpassen, falls sie anders heißen.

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

- Skript 1 braucht kein RSAT, es fragt das AD direkt per LDAP ab.
- Skript 2 braucht das ActiveDirectory-Modul (RSAT).
