# Testbericht: Vergleich mit PingCastle in der Test-AD

## Ergebnis

**In jedem vollständigen Vergleich stimmen 23 von 23 Regeln mit PingCastle überein.**

| Test | Test-AD | PingCastle | Ergebnis |
|---|---|---|---|
| 08.12.2026, Elahe | erste Test-AD, Root-Domäne (einzige Domäne) | 3.5.1.31 | 23 von 23 (7 melden beide, 16 keiner) |
| 08.12.2026, Anne | erste Test-AD, Root-Domäne | 4.1.2.0 | 23 von 23 |
| Dezember 2026, Anne | neu aufgebaute Test-AD, Root-Domäne | 4.1.2.0 | 23 von 23 |
| 11.12.2026, Elahe | neu aufgebaute Test-AD, Root-Domäne des zweiten Forests | 4.1.2.0 | 23 von 23 (5 melden beide, 18 keiner) |
| 11.12.2026, Elahe | neu aufgebaute Test-AD, Child-Domäne (north) | 4.1.2.0 | 23 von 23 (5 melden beide, 18 keiner) |

Es gab keine Abweichung zwischen unseren Skripten und PingCastle.
Zwei Läufe waren zuerst unvollständig, aus Gründen der Umgebung und nicht wegen eines Fehlers in den Regeln
(fehlender SYSVOL-Zugriff, Start über SSH), siehe Abschnitt „Neu aufgebaute Test-AD“.

Die Abschnitte bis „Wiederholung“ beschreiben den ersten Test vom 08.12.2026.

> **Hinweis für den Einsatz: SYSVOL-Zugriff**
> Das Konto, mit dem die Skripte laufen (bei anderen Domänen das Konto für `-Credential`), muss den SYSVOL-Ordner
> der Ziel-Domäne lesen dürfen. Skript 4 liest A-MinPwdLen und A-ReversiblePwd wie PingCastle aus den GPOs in SYSVOL.
> Ohne Zugriff gibt Skript 4 eine Warnung aus und nimmt ersatzweise die Werte am Domänen-Objekt. Das Ergebnis kann
> dann von PingCastle abweichen, so wie im ersten Lauf in der Root-Domäne der neu aufgebauten Test-AD (22 von 23).
> Erscheint die Warnung, den Lauf mit einem Konto wiederholen, das SYSVOL lesen darf.

## Testumgebung

| | |
|---|---|
| Datum | 08.12.2026 |
| PingCastle | 3.5.1.31 (Free Edition), Modus `--healthcheck --level Full` |
| Test-AD | Übungs-AD „GOAD“, Root-Domäne (ca. 200 Objekte) |
| Rechner | Domain Controller der Root-Domäne, angemeldet als Domänen-Administrator |
| PowerShell | Windows PowerShell 5.1 |
| Skripte | Stand `main` vom 08.12.2026 (Skript 1 bis 5) |

Namen von Konten aus der Test-AD stehen absichtlich nicht in diesem Bericht, nur die Anzahl.
Die vollständigen Ergebnisse liegen lokal in `reports\` und werden nicht ins Repository übernommen.

## Vorgehen

1. PingCastle direkt vor dem Vergleich neu ausgeführt, damit beide Werkzeuge denselben Stand der AD sehen:
   ```powershell
   .\PingCastle.exe --healthcheck --level Full
   ```
2. Den automatischen Vergleich mit dem neuen XML-Bericht gestartet:
   ```powershell
   .\Compare-PingCastle.ps1 -PingCastleXml .\ad_hc_<domäne>.xml -Export
   ```
3. Für Skript 4 zusätzlich die Werte direkt in der AD kontrolliert (GPOs mit `GptTmpl.inf`, GPO-Verknüpfungen, PSOs,
   Gastkonto, Datum des krbtgt-Passworts), siehe unten.

**Erster Versuch:** Der erste Vergleich lief versehentlich gegen einen alten PingCastle-Bericht vom Juli 2026.
PingCastle speichert den Bericht im Ordner, aus dem es gestartet wird, nicht im Programmordner.
Das Ergebnis war ebenfalls 23 von 23, gezählt wird aber nur der Vergleich mit dem neuen Bericht vom Testtag.

## Ergebnisse

„Befunde Skript“ ist die Anzahl der Zeilen, die unser Skript für die Regel ausgibt.
Der Vergleich prüft pro Regel, ob beide Werkzeuge sie melden oder beide nicht.

| Skript | Regel | Befunde Skript | PingCastle meldet | Ergebnis |
|---|---|---|---|---|
| 1 | S-PwdNeverExpires | 14 | ja | gleich |
| 1 | S-PwdNotRequired | 0 | nein | gleich |
| 1 | S-Reversible | 0 | nein | gleich |
| 1 | S-DesEnabled | 0 | nein | gleich |
| 1 | S-NoPreAuth | 0 | nein | gleich |
| 1 | S-NoPreAuthAdmin | 0 | nein | gleich |
| 1 | S-PrimaryGroup | 0 | nein | gleich |
| 1 | S-Inactive | 0 | nein | gleich |
| 2 | P-ServiceDomainAdmin | 1 | ja | gleich |
| 2 | P-SchemaAdmin | 1 | ja | gleich |
| 2 | P-OperatorsEmpty | 0 | nein | gleich |
| 3 | P-Kerberoasting | 0 | nein | gleich |
| 3 | P-UnconstrainedDelegation | 0 | nein | gleich |
| 3 | P-Delegated | 5 | ja | gleich |
| 4 | A-MinPwdLen | 1 | ja | gleich |
| 4 | A-ReversiblePwd | 0 | nein | gleich |
| 4 | A-Guest | 0 | nein | gleich |
| 4 | A-Krbtgt | 0 | nein | gleich |
| 5 | P-RecycleBin | 1 | ja | gleich |
| 5 | A-LAPS-Not-Installed | 1 | ja | gleich |
| 5 | A-DsHeuristicsAnonymous | 0 | nein | gleich |
| 5 | A-DsHeuristicsAllowAnonNSPI | 0 | nein | gleich |
| 5 | A-DsHeuristicsDoNotVerifyUniqueness | 0 | nein | gleich |

P-ServiceDomainAdmin ist ein einzelner Befund, der zwei Konten nennt: Die Regel meldet erst ab zwei Dienstkonten in Domain Admins.

## Kontrolle Skript 4 mit den Werten aus der AD

| Regel | Wert in der AD | Erwartet | Skript 4 |
|---|---|---|---|
| A-MinPwdLen | Default Domain Policy: aktiv, mit der Domäne verknüpft, `MinimumPasswordLength = 5` | Befund | Befund „Default Domain Policy, 5 Zeichen“ |
| A-ReversiblePwd | `ClearTextPassword = 0`, keine PSO vorhanden | kein Befund | kein Befund |
| A-Guest | Gastkonto deaktiviert | kein Befund | kein Befund |
| A-Krbtgt | Passwort zuletzt am 27.05.2026 geändert (195 Tage) | kein Befund (Grenze 366 Tage) | kein Befund |

Skript 4 hat keine Warnung ausgegeben. Die Passwort-Richtlinie wurde also wie bei PingCastle aus der GPO in SYSVOL gelesen
und nicht ersatzweise aus dem Domänen-Objekt.
Das Datum des krbtgt-Passworts ist in `pwdLastSet` und in den Replikations-Metadaten gleich.

## Grenzen dieses Tests

* **Vergleich pro Regel, nicht pro Konto.** Der automatische Vergleich prüft nur, ob eine Regel gemeldet wird.
  Ob beide Werkzeuge bei S-PwdNeverExpires dieselben 14 Konten nennen, zeigt er nicht. Das lässt sich im HTML-Bericht
  von PingCastle nachzählen (`docs/Vergleich-PingCastle-Skript1.md`).
* **16 der 23 Übereinstimmungen sind „beide melden nichts“.** Das zeigt, dass unsere Skripte in dieser AD keine
  Fehlalarme liefern. Ob sie diese Regeln auch erkennen, wenn das Problem vorhanden ist, zeigen die automatischen
  Tests im Testmodus (`tests/AdAudit.Tests.ps1`), nicht dieser Test.
* **Erste Test-AD: nur eine Domäne.** Die erste Test-AD hatte nur eine Domäne (`(Get-ADForest).Domains` zeigte eine Domäne,
  `Get-ADTrust` war leer). Mehrere Domänen und Vertrauensstellungen wurden erst in der neu aufgebauten Test-AD
  getestet (siehe unten). Vertrauensstellungs-Konten sind weiterhin nur im Testmodus gezielt getestet.

## Wiederholung

Anne hat den Test am Abend des 08.12.2026 in derselben Root-Domäne wiederholt, mit dem korrigierten Skript 3
(vorher lag P-UnconstrainedDelegation durch einen Klammerfehler innerhalb der Schleife von P-Kerberoasting).
Der Vergleich lief automatisch mit `Compare-PingCastle.ps1`.

| | |
|---|---|
| PingCastle | 4.1.2.0 (`Start-Vergleichstest.ps1 -PingCastleVersion 4.1.2.0`) |
| Ergebnis | **23 von 23 Regeln stimmen überein** |
| Skript 3 | P-Delegated 5 = 5, P-Kerberoasting 0 = 0, P-UnconstrainedDelegation 0 = 0 |
| Domain Controller | hat uneingeschränkte Delegation und wird wie bei PingCastle richtig ausgenommen |

Mit dem korrigierten Skript läuft P-UnconstrainedDelegation in jedem Fall. In dieser AD hat nur der DC uneingeschränkte Delegation, und der wird wie bei PingCastle ausgenommen, deshalb melden beide 0.
Details: `docs/Skript3-Kerberoasting-Delegation.md`.

## Neu aufgebaute Test-AD (Dezember 2026)

Die Test-AD wurde im Dezember 2026 neu und größer aufgebaut: **zwei Forests mit drei Domänen**
(Root-Domäne mit einer Child-Domäne, dazu die Root-Domäne eines zweiten Forests) und Vertrauensstellungen dazwischen.
Das Test-Netz hat keinen Internetzugang. Das Projekt wurde deshalb als ZIP kopiert, PingCastle lag schon auf dem Rechner.
Alle Läufe starteten auf dem Domain Controller der Child-Domäne, für die anderen Domänen mit `-Server` und `-Credential`.

### Root-Domäne (Anne)

| | |
|---|---|
| PingCastle | 4.1.2.0 |
| Aufruf | `Start-Vergleichstest.ps1 -Server <DC der Root-Domäne> -Credential …` |
| Ergebnis | **23 von 23 Regeln stimmen überein** |

Der erste Lauf ergab 22 von 23: Das verwendete Konto durfte den SYSVOL-Ordner der Root-Domäne nicht lesen.
Skript 4 gibt in diesem Fall eine Warnung aus und liest A-MinPwdLen und A-ReversiblePwd ersatzweise aus dem
Domänen-Objekt. Das Ergebnis kann dann von PingCastle abweichen, PingCastle liest die GPO in SYSVOL.
Mit einem Administrator-Konto der Root-Domäne ergab der Lauf 23 von 23. Das ist das erwartete Verhalten und kein Fehler.
**Wichtig für den Einsatz:** Das Konto für `-Credential` muss SYSVOL der Ziel-Domäne lesen dürfen.

### Root-Domäne des zweiten Forests (Elahe, 11.12.2026)

| | |
|---|---|
| PingCastle | 4.1.2.0 (Free Edition) |
| Aufruf | `Start-Vergleichstest.ps1 -Server <DC> -Credential … -PingCastleExe …` |
| Domäne | ca. 260 Objekte, LAPS ist im Schema vorhanden |
| Ergebnis | **23 von 23 Regeln stimmen überein** (5 melden beide, 18 meldet keiner) |

| Skript | Regel | Befunde Skript | PingCastle meldet |
|---|---|---|---|
| 1 | S-NoPreAuth | 1 | ja |
| 2 | P-SchemaAdmin | 1 | ja |
| 3 | P-Delegated | 5 | ja |
| 4 | A-MinPwdLen | 1 | ja |
| 5 | P-RecycleBin | 1 | ja |
| 1–5 | alle anderen 18 Regeln | 0 | nein |

* **Negativtest LAPS:** In dieser Domäne ist LAPS installiert. Skript 5 meldet A-LAPS-Not-Installed richtig nicht,
  PingCastle auch nicht. In der ersten Test-AD (ohne LAPS) haben beide die Regel gemeldet.
* **Befunde ohne PingCastle-Regel:** Run-Audit zeigte 11 Befunde, im Vergleich zählen 9. Die übrigen 2 kommen aus der
  zusätzlichen Prüfung „verschachtelte Gruppen“ in Skript 2 (`PingCastleRegel` = `-`). Für sie gibt es keine passende
  PingCastle-Regel, deshalb zählen sie im Vergleich nicht mit. Dasselbe gilt für die erste Test-AD (25 Befunde, 24 im Vergleich).
* **Erster Lauf über SSH abgebrochen:** Der Rechner war per `ssh … powershell` ohne echtes Terminal verbunden.
  Beim ersten Laden des Moduls ActiveDirectory zeigt PowerShell einen Fortschrittsbalken. Ohne Konsole schlägt das
  mit „Access is denied … reading the console output buffer“ fehl, und Skript 2 brach ab.
  Run-Audit hat den Fehler richtig abgefangen: Fehlerzeile im Bericht, die anderen Skripte liefen weiter,
  die 3 Regeln von Skript 2 wurden als „Nicht geprüft“ gezählt (20 von 20).
  Mit `$ProgressPreference = 'SilentlyContinue'` vor dem Aufruf lief alles durch.

### Child-Domäne (Elahe, 11.12.2026)

| | |
|---|---|
| PingCastle | 4.1.2.0 (Free Edition) |
| Aufruf | `Start-Vergleichstest.ps1 -Server localhost -PingCastleExe …` (direkt auf dem DC der Child-Domäne, ohne `-Credential`) |
| Domäne | `north` (Child-Domäne der ersten Root-Domäne), ca. 190 Objekte |
| Ergebnis | **23 von 23 Regeln stimmen überein** (5 melden beide, 18 meldet keiner) |

| Skript | Regel | Befunde Skript | PingCastle meldet |
|---|---|---|---|
| 1 | S-NoPreAuth | 1 | ja |
| 3 | P-Delegated | 6 | ja |
| 4 | A-MinPwdLen | 1 | ja |
| 5 | P-RecycleBin | 1 | ja |
| 5 | A-LAPS-Not-Installed | 1 | ja |
| 1–5 | alle anderen 18 Regeln | 0 | nein |

* **Regeln auf Forest-Ebene:** P-RecycleBin und A-LAPS-Not-Installed werden für den ganzen Forest geprüft.
  Beide Werkzeuge melden sie auch in der Child-Domäne, also wie in der Root-Domäne desselben Forests.
* **Alle Befunde zählen im Vergleich:** Run-Audit zeigte 10 Befunde, im Vergleich zählen ebenfalls 10.
  Anders als in der Root-Domäne des zweiten Forests gab es keine Befunde aus der Prüfung „verschachtelte Gruppen“.
* **Keine Warnung von Skript 4:** Der Lauf ging mit dem angemeldeten Konto direkt auf dem DC, SYSVOL war lesbar.
  A-MinPwdLen wurde also wie bei PingCastle aus der GPO gelesen.
* **Ohne Fehler über SSH:** `$ProgressPreference = 'SilentlyContinue'` war vor dem Aufruf gesetzt, alle Skripte liefen durch.
* Ein Teil der Befunde betrifft Konten, die nur zum Aufbau der Test-AD dienen und in einer echten AD nicht vorkommen.

Damit ist der vollständige Vergleich in allen drei Domänen der neu aufgebauten Test-AD gelaufen, jeweils mit 23 von 23.

## Nächste Schritte

1. Für die gemeldeten Regeln die Konten mit dem HTML-Bericht von PingCastle vergleichen.
