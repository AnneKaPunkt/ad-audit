# AD-Audit – Kerberoasting und Delegation

## Worum geht es?

Skript 3 prüft zwei Angriffswege im Active Directory: Kerberoasting und Delegation.

Beim Kerberoasting kann jeder Benutzer für ein Konto mit SPN ein Ticket
anfordern und das Passwort darin zu Hause offline knacken.
Gefährlich ist das vor allem bei Admin-Konten mit altem Passwort.

Bei der Delegation darf ein Server mit dem Ausweis eines Benutzers
woanders hingehen. Wird so ein Server gehackt, kann sich der Angreifer
als dieser Benutzer ausgeben.

Das Skript verändert nichts, sondern liest nur.

## Aufruf

Skript 3 läuft automatisch mit, wenn man `Run-Audit.ps1` startet. Einzeln:

```powershell
# Test mit Dummy-Daten, ohne Active Directory
.\scripts\Skript3-Kerberoasting-Delegation.ps1 -Testmodus

# Echte Prüfung von außen gegen einen DC
.\scripts\Skript3-Kerberoasting-Delegation.ps1 -Server <DC> -Credential (Get-Credential)
```

Voraussetzung: Modul **ActiveDirectory** (auf dem Domain Controller vorhanden, sonst über RSAT), wie bei Skript 2.

## Was wird geprüft?

| Regel | Was wird geprüft? | Risiko |
|---|---|---|
| P-Kerberoasting | Ein aktives Mitglied von Domain Admins, Enterprise Admins, Schema Admins oder Administrators hat einen SPN, und sein Passwort ist älter als 40 Tage | Mittel |
| P-UnconstrainedDelegation | Ein Benutzer oder Computer hat uneingeschränkte Delegation (auch deaktivierte Konten). Domain Controller sind ausgenommen | Mittel |
| P-Delegated | Ein aktives Mitglied einer privilegierten Gruppe darf delegiert werden: kein Häkchen „Konto ist vertraulich und kann nicht delegiert werden“ und nicht in der Gruppe Protected Users | Hoch |

Jedes betroffene Konto ist ein eigener Befund.
Risiko nach den Punkten im PingCastle-Quellcode: P-Delegated 20 Punkte (Hoch), P-Kerberoasting und P-UnconstrainedDelegation je 5 Punkte pro Konto (Mittel).

## Einfach erklärt

* **SPN (Service Principal Name):** ein „Dienst-Namensschild“ an einem Konto. Für jedes Konto mit SPN darf jeder Benutzer ein Kerberos-Ticket anfordern, das mit dem Passwort des Kontos verschlüsselt ist. Ein Angreifer kann dieses Ticket offline knacken (**Kerberoasting**). Bei Admin-Konten mit altem Passwort ist das besonders gefährlich.
* **Delegation:** Ein Server darf mit der Identität eines Benutzers auf andere Dienste zugreifen. Bei **uneingeschränkter Delegation** darf er das überall. Wird so ein Server übernommen, kann der Angreifer die Identität aller Benutzer nutzen, die sich dort angemeldet haben.
* **Schutz für Admins:** das Häkchen „Konto ist vertraulich und kann nicht delegiert werden“ (`userAccountControl`-Flag `0x100000`) oder die Gruppe **Protected Users**.

## Wie wird gezählt?

Wie bei PingCastle:

* Mitglieder werden rekursiv geholt (auch über verschachtelte Gruppen und die primäre Gruppe), mit derselben LDAP-Abfrage wie in Skript 2 (`Get-MitgliederRekursiv`). Computer zählen dabei nicht als Mitglieder.
* Steckt ein Konto in mehreren Gruppen, wird es nur einmal gemeldet (Duplikate werden entfernt).
* P-Delegated prüft alle privilegierten Gruppen von PingCastle: Administrators, Account Operators, Server Operators, Print Operators, Backup Operators, Cryptographic Operators, Replicator, Domain Admins, Cert Publishers, Schema Admins, Enterprise Admins, Key Admins und Enterprise Key Admins. Gruppen, die es in der Domäne nicht gibt, werden übersprungen.
* Gruppenverwaltete Dienstkonten (gMSA) sind bei P-Delegated ausgenommen.
* Domain Controller werden bei P-UnconstrainedDelegation an der primären Gruppe 516 (Domain Controllers) erkannt.
* Schema Admins und Enterprise Admins werden mit der SID der eigenen Domäne gesucht, wie in Skript 2.

## Was wird nicht geprüft – und warum?

| Thema | Grund |
|---|---|
| Honeypot-Konten | PingCastle kann einzelne Konten als „Falle“ markieren und dann nicht melden. Diese Einstellung gibt es bei uns nicht. Ohne Honeypot-Liste melden beide dasselbe. |
| Eingeschränkte Delegation (z. B. P-DelegationDCt2a4d) | Andere PingCastle-Regeln, nicht Teil dieses Skripts. |

## Vergleich mit PingCastle

Test am 08.12.2026 in der Test-AD mit PingCastle 4.1.2.0 (`Start-Vergleichstest.ps1`):

| Regel | Skript 3 | PingCastle | Ergebnis |
|---|---|---|---|
| P-Delegated | 5 Konten | 5 Konten | Übereinstimmung |
| P-Kerberoasting | kein Befund | kein Befund | Übereinstimmung |
| P-UnconstrainedDelegation | kein Befund | kein Befund | Übereinstimmung |

**3 von 3 Regeln stimmen überein.**

Der Test wurde am Abend mit der korrigierten Version wiederholt (nach einem Klammer-Fehler, durch den P-UnconstrainedDelegation im ersten Lauf nicht geprüft wurde). Diesmal lief der Vergleich automatisch mit `Compare-PingCastle.ps1`: **23 von 23 Regeln aller Skripte stimmen überein**. Der Domain Controller selbst hat uneingeschränkte Delegation und wird, wie bei PingCastle, richtig ausgenommen.

Die Test-AD hat nur eine Domäne (keine Child-Domain, keine Vertrauensstellung). Ein Test in einer untergeordneten Domäne war deshalb nicht möglich.

Quelle für die Regeln: PingCastle-Quellcode (github.com/netwrix/pingcastle), Dateien `HeatlcheckRulePrivilegedKerberoasting.cs`, `HeatlcheckRulePrivilegedUnconstrainedDelegation.cs` und `HeatlcheckRulePrivilegedDelegated.cs`, Stand Dezember 2026.
