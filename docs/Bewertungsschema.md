# Bewertungsschema (Risikomatrix)

Jeder Befund bekommt zwei Werte von 1 bis 5. Damit die Werte nicht vom Bauchgefühl abhängen, gelten feste Kriterien.

**Score = Schwere × Wahrscheinlichkeit** (1 bis 25)

| Score | Stufe |
|---|---|
| 20–25 | Kritisch |
| 10–16 | Hoch |
| 5–9 | Mittel |
| 1–4 | Niedrig |

## Schwere (Auswirkung)

Frage: **Was kann ein Angreifer erreichen, wenn er diese Schwachstelle ausnutzt?**

| Wert | Kriterium | Beispiel |
|---|---|---|
| 5 | Übernahme der **ganzen Domäne oder des Forests** (Domain-Admin-Rechte oder gleichwertig) | Passwort eines Domain Admins, krbtgt-Hash (Golden Ticket) |
| 4 | **Weg zu Domain-Admin** über einen Zwischenschritt, oder hohe Rechte auf Domain Controllern | Schema Admins, Account/Server Operators |
| 3 | Übernahme **einzelner Konten oder Server** | normales Benutzerkonto, Mitgliedsserver |
| 2 | **Begrenzter Schaden**, zum Beispiel weniger sensible Daten oder schlechtere Wiederherstellung | AD-Papierkorb nicht aktiviert |
| 1 | **Kaum Schaden**, Empfehlung für gute Praxis | Hinweis ohne direkten Angriffsweg |

**Faustregel 5 oder 4:** Kann der Angreifer mit diesem Recht **sofort** alles (jedes Passwort ändern, sich als Admin an jedem DC anmelden)? → **5**. Muss er erst **noch etwas umbauen**, bevor er alles hat? → **4**.

## Wahrscheinlichkeit (Ausnutzbarkeit)

Frage: **Wie leicht kommt ein Angreifer daran?**

| Wert | Kriterium |
|---|---|
| 5 | **Ohne Konto oder mit jedem normalen Domänenkonto**, sofort, mit frei verfügbaren Werkzeugen |
| 4 | **Jedes normale Domänenkonto** reicht, aber es gibt eine **Zusatzbedingung** (zum Beispiel ein schwaches Passwort, das erst offline geknackt werden muss) |
| 3 | Der Angreifer muss zuerst **ein bestimmtes, normales System oder Konto übernehmen** (zum Beispiel einen Server mit Delegation) |
| 2 | Der Angreifer muss zuerst **ein privilegiertes Konto übernehmen** oder Zugriff auf einen Domain Controller haben |
| 1 | Nur mit **Admin-Rechten** möglich oder nur theoretisch |

## Woher die Kriterien kommen

- **CVSS 4.0** (Common Vulnerability Scoring System, FIRST): Standard zur Bewertung von Sicherheitslücken. Unsere Wahrscheinlichkeit folgt seinen Fragen: Braucht der Angreifer schon Rechte (*Privileges Required*)? Gibt es Zusatzbedingungen (*Attack Requirements*)? Wie kompliziert ist der Angriff (*Attack Complexity*)?
  https://www.first.org/cvss/v4.0/specification-document
- **MITRE ATT&CK**: öffentliche Sammlung echter Angriffstechniken. Ist eine Technik dort beschrieben und gibt es frei verfügbare Werkzeuge, ist die Ausnutzung leichter. Beispiel: Kerberoasting = Technik **T1558.003**.
  https://attack.mitre.org/techniques/T1558/003/
- **Risikomatrix** aus dem Risikomanagement (zum Beispiel BSI-Standard 200-3): Risiko = Auswirkung × Eintrittswahrscheinlichkeit.

## So wird ein Wert vergeben

1. Schwere: Tabelle von **oben nach unten** lesen, die **erste** passende Zeile nehmen.
2. Wahrscheinlichkeit: genauso.
3. Begründung in einem Satz in die Tabelle unten schreiben.
4. Die **Anzahl** betroffener Objekte ändert den Score nicht. Sie steht als eigenes Feld im Befund.

## Bewertung der Regeln

| Regel | Schwere | Begründung Schwere | Wahrsch. | Begründung Wahrscheinlichkeit | Score | Stufe |
|---|---|---|---|---|---|---|
| P-SchemaAdmin | 4 | Schema Admins können das Schema des ganzen Forests ändern, das ist ein Weg zu Domain-Admin-Rechten. | 2 | Der Angreifer muss zuerst ein Mitglied übernehmen, also ein privilegiertes Konto. | 8 | Mittel |
| P-OperatorsEmpty | 4 |Mitglieder haben versteckt hohe Rechte auf den Domain Controllern und können sich darüber auf Umwegen Domain-Admin-Rechte verschaffen, aber nicht sofort.| 2 | Der Angreifer muss zuerst ein Konto übernehmen, das Mitglied der Gruppe ist, also ein privilegiertes Konto. | 8 | Mittel |
| P-RecycleBin | 2 | wenn der Papierkorb nicht aktiviert ist und versehentlich Benutzer, Gruppen oder Computer gelöscht werden sind diese verloren oder nur schwer wiederherzustellen. Ein Angreifer bekommt dadurch aber keine höheren Rechte. | 2 | Nur privilegierte Konten dürfen löschen, oder Admins löschen sie versehentlich.| 4 | Niedrig |
