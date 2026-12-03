# <Projekt> — Application-Security-Nachweis

**Stand / geprüft am:** <ISO-Zeit> · **Quell-SHA:** <exakte SHA> · **Issue:** <Link>  
**Standard:** [Application Security](../standards/application-security.md) / <adoptierte Version>. Diese Vorlage ist ein Hilfsmittel; im Zielprojekt auf die tatsächliche versionierte Governance und den kanonischen Projektstatus verweisen.

## 1. Scope und Zielniveau

- Umfang, Datenklassen, Vertrauensgrenzen, Rollen/Mandanten, APIs, externe Dienste, Artefakte und Zielumgebungen: <belegte Inventur oder unbekannt>.
- Risikoprofil / ASVS-Version und Ziel-Level: <Entscheidung + Begründung>.
- Ausgeschlossene Funktionen/Umgebungen: <Grund>; bestehende strengere Verträge: <Links>.
- Verantwortliche technische Prüfung / zuständige Risikoentscheidung / nächster Prüfanlass: <Rollen, Datum oder Ereignis>.
- Nachweisgrenze: <welche Quelle, Umgebung, Version und Prüfungen nicht zugänglich sind>.

## 2. Anforderungsevidenz

Die vollständige offizielle ASVS-Anforderungsliste für den gewählten Umfang (einschließlich niedrigerer Levels) einzeln erfassen; ergänzende lokale und technologiespezifische Anforderungen hinzufügen. Die folgende Zeile ist eine Platzhalterzeile, kein Prüfergebnis. Bei Nicht-Web-Software passenden Referenzkatalog benennen.

| Versionierte Anforderungs-ID | Anwendbarkeit / Grund | Status | Test/Review und Ergebnis | SHA/Artefakt, Umgebung, Datum | Finding / nächste Aktion |
| --- | --- | --- | --- | --- | --- |
| <v5.0.0-x.y.z oder lokale ID> | <ja/nein/unbekannt + Begründung> | <unbekannt> | <Nachweis oder keiner> | <Identität, Umgebung, Datum> | <Link/Schritt> |

Zulässige Status: **bestanden**, **nicht bestanden**, **nicht anwendbar** (begründet), **nicht geprüft/unbekannt**. Eine Ausnahme ändert den Prüfstatus nicht. Testname, Dokumentation, Scan ohne vollständige Evidenz oder allgemeines grünes CI sind allein kein Nachweis. Getrennte Umgebungsevidenz für Source, Build, Test, Staging und Produktion.

## 3. Prüfläufe

| Methode | Tool/Version, Konfiguration und Umfang | Datum, SHA und Umgebung | Tatsächliches Ergebnis / nicht geprüft | Beleg |
| --- | --- | --- | --- | --- |
| <SAST/SCA/Secrets/Regression/Review/DAST/Betrieb> | <Version, Ausschlüsse, Datenquelle> | <Werte> | <Ergebnis, Coverage-Grenzen, Fehler> | <privater Nachweis> |

## 4. Findings und Ausnahmen

| ID | Anforderung, betroffene Grenze | Schweregrad / Auswirkung / Ausnutzbarkeit | Maßnahme / Issue | Status / Verantwortliche / Nachprüfung |
| --- | --- | --- | --- | --- |
| <ID> | <Bezug> | <begründet> | <sicherer privater Link> | <Werte> |

Bei einer zulässigen befristeten Ausnahme: <Owner-Entscheidung, Datum, Restrisiko, kompensierende Maßnahmen, Ablauf, erneute Prüfung>. Keine Ausnahme für bestätigte hohe/kritische Risiken oder ungeprüfte wesentliche Sicherheitsgrenzen im betroffenen Release gemäß zentralem Standard.

## 5. Freigabe und nächste Aktion

- Erfasste Anforderungen: <Anzahl je Status einschließlich unbekannt; Summe mit offiziellem Zielumfang abgleichen>.
- Verifizierter Umfang / offene wesentliche Grenzen / blockierende Findings: <konkret>.
- Freigabestatus: <offen/blockiert/für den geprüften Scope freigegeben>; kein pauschales Konformitätsversprechen.
- Belege: <lokal, Branch-CI, PR-CI, Merge-Tree, separate Paket-/Deployment-Tests soweit anwendbar>.
- Nächste erlaubte Aktion: <Schritt + Abhängigkeit>; Projektstatus-/Issue-Link: <Link>.

Sensible Details bleiben in kontrollierten privaten Evidenzquellen; in öffentliche Issues nur redigierte, nicht ausnutzbare Zusammenfassungen. Ein aus dieser Vorlage erzeugtes Dokument ist noch kein Audit.
