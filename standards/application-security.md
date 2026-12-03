# Verbindlicher Standard: Application Security

**Version:** 2026-12-03 · **Geltung:** beauftragte erstparteiliche Software nach Integration und projektspezifischer Adoption. **Art:** technischer Arbeits- und Nachweisstandard, keine Zertifizierung.

Ergänzt [Projektführung](project-steering.md), Repository-Schutz und [WordPress-Standard](wordpress-plugin.md). Strengere lokale Sicherheits-, Produkt-, CI- und Release-Verträge gelten weiterhin. Keine automatische Änderung an Forks, fremden Systemen, produktiven Installationen oder Rulesets.

## 1. Referenzen und Risikoprofil

- [OWASP ASVS 5.0.0](https://asvs.owasp.org/downloads/): überprüfbare Anforderungen für Webanwendungen und -dienste; versionierte Referenzen, z. B. `v5.0.0-1.2.5`. Vollständige offizielle Anforderungsliste verwenden, nicht nur diese Zusammenfassung.
- [OWASP Top 10:2025](https://top10.owasp.org/2025/): Risikoorientierung, kein vollständiger Prüfkatalog.
- [OWASP API Security Top 10:2023](https://owasp.org/www-project-api-security/): ergänzende API-Risiken.
- [OWASP WSTG](https://wstg.owasp.org/): Testmethodik; konkret verwendete Version dokumentieren.
- [OWASP Cheat Sheet Series](https://cheatsheetseries.owasp.org/): Implementierungshilfe.

Versionen bewusst wählen; Änderungen am Prüfkatalog mit dokumentierter Differenzprüfung übernehmen.

Vor Adoption bzw. Implementierung: Angriffsfläche, Datenklassen, Identitäten/Rollen, Mandanten, externe Schnittstellen, Vertrauensgrenzen, Abhängigkeiten, Deployment und wirtschaftlichen Missbrauch erfassen. Technical Lead begründet das Profil im privaten Projektkontext:

- **Einfach:** statische oder gering exponierte Anwendungen; anwendbare ASVS-Level-1-Anforderungen und vorhandene serverseitige Funktionen prüfen. Keine künstliche Authentifizierung oder Datenbank voraussetzen.
- **Anwendung:** Standardziel ASVS Level 2 bei Konten, vertraulichen Geschäfts- oder personenbezogenen Daten, Mandantentrennung oder finanziellen Abläufen.
- **Erhöht:** Level 3 oder gezielt zusätzliche Level-3-Anforderungen bei besonders hohem Schutzbedarf; vollständiges Level 3 nur bei vollständiger entsprechender Prüfung.
- **Nicht-Web-Software:** übertragbare Kontrollen und passende technologiespezifische Anforderungen dokumentieren; kein unpassendes ASVS-Konformitätsversprechen.

Ein Zielniveau ist kein bestandenes Audit. Für den gewählten ASVS-Umfang jede Anforderung des entsprechenden Levels einschließlich niedrigerer Levels einzeln erfassen und Anwendbarkeit begründen. Nicht vorhandene Funktionen sind begründet nicht anwendbar; fehlende Evidenz ist unbekannt, nicht bestanden.

## 2. Gemeinsame Mindestkontrollen

Diese eigenen Kontrollfamilien dienen der Orientierung. Sie ersetzen weder ASVS-Einzelanforderungen noch lokale strengere Regeln.

| ID | Kontrollfamilie | Mindestnachweis, soweit anwendbar |
| --- | --- | --- |
| SEC-01 | Zugriff und Mandanten | Serverseitige standardmäßig verweigernde Berechtigungen für Aktionen, Objekte und Felder; negative HTTP/API- und Datenbanktests für fremde Mandanten, Rollen, direkte Objektzugriffe und alternative Pfade. Browser, Middleware, IDs und UI-Sichtbarkeit sind keine alleinige Autorisierung. |
| SEC-02 | Identität und Sitzung | Sichere Registrierung, Identitätsbindung, Kontoübernahmeprävention, Login, Session-Invalidierung, Passwortreset, Tokenprüfung und Missbrauchsschutz; konsistente Antworten und angemessene zeitliche/sonstige Seitensignalbehandlung gegen User Enumeration; Rate Limits gegen Credential Stuffing und Missbrauch kostenpflichtiger Nachrichtendienste. |
| SEC-03 | Eingaben und Ausgabe | Parametrisierte Datenbankabfragen, kontextgerechtes Escaping, serverseitige Validierung, sichere Deserialisierung; Negativtests für Injection und XSS; CSRF-Schutz bei cookie-basierten zustandsändernden Aktionen. |
| SEC-04 | Dateien und Speicher | Pfad-/Objektgrenzen, restriktive Uploadtypen und -größen, private Ablage und autorisierter Download, keine Ausführung von Uploads; Negativtests für unzulässige Pfade und fremde Objekte, einschließlich Backups und externer Storage-Dienste. |
| SEC-05 | Netzwerk und Schnittstellen | Inventar der APIs/Webhooks, Authentifizierung und Autorisierung pro Endpunkt, Größen-/Zeit-/Verbrauchsgrenzen, Signatur-/Replay-Schutz soweit nötig; SSRF-Schutz an ausgehenden Abrufen, kontrollierte Redirect-Ziele. |
| SEC-06 | Fachlogik und Integrität | Preis, Währung, Eigentümer, Zustände und Berechtigungen serverseitig ableiten bzw. validieren; parallele Vorgänge, Wiederholungen, Idempotenz, Transaktionen und Rollback mit Datenbank-/Integrationstests prüfen. |
| SEC-07 | Kryptografie und Secrets | Etablierte Bibliotheken, sichere Schlüssel-/Tokenverwaltung, angemessener Transportschutz, keine echten Secrets in Git, Logs oder ausgelieferten Artefakten; Rotation bei bestätigter Offenlegung; Zugriff und Lebenszyklus dokumentieren. |
| SEC-08 | Konfiguration und Browser | Produktion ohne Debug-/Git-/Backup-/Konfigurationsdateien im Webroot; Datenbank nicht unnötig öffentlich; HTTP-Sicherheitsheader, Cookies, CORS, Framing/Clickjacking und CSP entsprechend Architektur; Source Maps bewusst freigeben, niemals Secrets darin; DNS-/Subdomain-Lebenszyklus prüfen. |
| SEC-09 | Lieferkette und Build | Lockfiles soweit unterstützt, Abhängigkeits-/Advisory- und Secrets-Prüfung, minimale CI-Rechte, vertrauenswürdige und nachvollziehbare Action-/Build-Referenzen; Drittanbieter-Skripte, Herkunft, Updates und Integrität prüfen; Paket-/Signatur-/Update-Gates erhalten. |
| SEC-10 | Fehler, Logging und Recovery | Keine sensiblen Details an unberechtigte Nutzer; kontrollierte Fehlerzustände, sichere Auditlogs ohne Secrets, überprüfbare Warn-/Reaktionswege; Backup-Zugriffe, Wiederherstellung und Integrität separat testen. |
| SEC-11 | KI- und externe Dienste | Nur bei Einsatz: fremde Inhalte und Modellantworten als untrusted input behandeln, Werkzeug- und Datenzugriffe strikt autorisieren, Prompt Injection und Datenabfluss mit Negativtests begrenzen; kostenpflichtige Aktionen absichern. |
| SEC-12 | Betrieb und Offenlegung | Verantwortliche Stelle für Sicherheitsmeldungen und private Triage, Patch-/Abhängigkeitsprozess, Ablauf für kompromittierte Schlüssel, angemessene Überwachung; reale Betriebsprüfungen getrennt vom Quellcode-Nachweis. |

## 3. Prüfablauf und Freigabe

1. **Baseline:** [Nachweismatrix](../templates/SECURITY-VERIFICATION.md) einmalig in vorhandene private Projekt-Evidenz integrieren; keine parallele Statuswahrheit. Offizielle ASVS-Liste für den gewählten Umfang einzeln erfassen, vorhandene Tests/Architektur wiederverwenden, Lücken und Nichtanwendbarkeit dokumentieren.
2. **Pro Änderung:** betroffene Vertrauensgrenzen, Anforderungen und Missbrauchsszenarien bestimmen; sichere Implementierung, gezielte positive und negative Regressionstests, lokale Prüfungen und tatsächlichen finalen Diff reviewen. Änderungen an Auth, Rollen, Daten, externen Schnittstellen und Releasepfad besonders prüfen.
3. **Automatisieren:** Stack-passende statische Codeanalyse, Dependency-/Advisory- und Secrets-Checks nach Anwendbarkeit, plus echte Tests der Geschäftslogik. Werkzeuge, Version, Konfiguration, Umfang, Ausschlüsse und Ergebnis nachweisen. Fehlender/abgebrochener Scan, unbekannte Coverage, übersprungene Tests oder nicht erreichbare Advisory-Quelle sind kein Grün. Keine erfundenen Pflichtchecks; neue CI-Gates erst nach lokalem Nachweis, realem erfolgreichem Branch-/PR-Lauf und gemäß bestehenden Freigaberegeln aktivieren. Keine unnötigen Vollscans je Kleinständerung; erneute Prüfung nach Risikowechsel und vor relevantem Release, plus risikogerecht wiederkehrender Advisory-/Abhängigkeitscheck.
4. **Manuell prüfen:** Architektur, Autorisierung, wirtschaftliche Logik, externe Angriffsfläche und Konfiguration anhand konkreter Evidenz; dynamische Tests nur auf ausdrücklich autorisierten isolierten Testinstanzen mit synthetischen Daten. Keine produktiven Angriffe, unkontrollierten Lasttests, Datenexfiltration oder Veröffentlichung aus einem Auditauftrag ableiten.
5. **Freigabe:** bestätigte kritische/hohe Risiken und ungeprüfte wesentliche Sicherheitsgrenzen blockieren die betroffene Freigabe; bei anderen Findings Schweregrad, Ausnutzbarkeit, Auswirkung und Gegenmaßnahmen dokumentieren. Falschpositive nur mit prüfbarer Begründung ausnehmen. Zeitlich befristete Ausnahme für andere Restrisiken verlangt dokumentierte Owner-Risikoentscheidung, technische Gegenmaßnahmen, Verantwortliche, Ablauf und Nachprüfung. Keine Ausnahme als bestandene Anforderung zählen; strengere lokale Blocker bleiben unverändert.
6. **Belegen:** exakte Quell-SHA, Artefakt-/Konfigurationsidentität soweit relevant, Datum, Umgebung, tatsächliche Testergebnisse, Findings, Restrisiko und nächste zulässige Aktion. Green CI ist kein Beweis für ASVS-Abdeckung, unabhängiges Audit oder produktiven Zustand. Bei sicherheitsrelevanten Änderungen an Quelle/Umgebung Evidenz neu bewerten, bei fehlender Prüfung Status offen halten. Bestehende Branch-/PR-/Merge-/Release-Gates nicht abkürzen.

## 4. Adoption und Nachweisgrenze

Technical Lead pflegt die Matrix und priorisiert konkrete Findings im jeweiligen privaten Projekt. Owner entscheidet über echte Restrisiken und Produkt-/Budgetänderungen; keine Code-Review-Pflicht für den Owner. Public Repositories enthalten portable Standards, keine privaten Inventare, Exploit-Details, Credentials, Kundendaten oder vollständige vertrauliche Findings.

Pilotweise Baseline und Evidenz eines bestehenden erstparteilichen Produkts prüfen; danach pro Repository den geeigneten Scope festlegen. Bestehende Release-Freeze- und Workstream-Grenzen bleiben erhalten. Keine Fleet-weite Konformitätsaussage ohne individuelle verifizierte Abdeckung. Auch eine vollständige interne ASVS-Prüfung ist nicht automatisch eine unabhängige Zertifizierung.
