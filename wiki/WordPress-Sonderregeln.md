# WordPress-Sonderregeln: historische Fälle und Prüfgrenzen

Die Fälle aus [#41](https://github.com/cemfirat/repository-governance/issues/41) erklären, warum eine Standardvorschau zur manuellen Prüfung auffordern kann. Sie sind **keine aktuellen Änderungsaufträge**. Alte Checklisten, Jobnamen und Freigaben nicht wiederverwenden.

## Mehrere Test-Workflows

Die [Nachprüfung vom 22.12.2026](https://github.com/cemfirat/repository-governance/issues/41#issuecomment-7944183917) belegt erfolgreiche Pflichtchecks aus mehreren Workflows für denselben PR-Commit. Daraus folgt keine feste Soll-Liste für künftige Prüfungen.

Bei einer neuen Prüfung zählen nur erfolgreiche Jobs der GitHub-Actions-App auf demselben PR-Commit. Die zugehörigen Workflows müssen auf `main` bereits für `pull_request` eingerichtet sein. Keine Jobs aus verschiedenen Commits mischen, bestehende Pflichtchecks ersetzen oder Platzhalter erfinden.

## Kombiniertes Sonder-Ruleset

Die frühere Migrationsanleitung setzte elf Pflichtchecks, eine persönliche Bypass-Ausnahme und keine Pflicht zum Abschluss von PR-Diskussionen voraus. Der [Lesebefund vom 22.12.2026](https://github.com/cemfirat/repository-governance/issues/41#issuecomment-7947789597) dokumentiert stattdessen zwölf Pflichtchecks, keine Bypass-Akteure und verpflichtend abgeschlossene Diskussionen. Damit ist die alte Anleitung überholt. Die zwölf Checks sind ein datierter Befund, keine neue Vorgabe.

**Keine historische Migration ausführen und keine Standard-Rulesets parallel anlegen.** `PRUEFEN` bedeutet bei abweichenden Regeln nicht automatisch, dass Schutz fehlt. Maßgeblich sind die tatsächlich gespeicherten Regeln, die belegten PR-Checks und ein gesonderter Wirksamkeitsnachweis.

## Grenze der Prüfung

Nur im freigegebenen Umfang lesend beginnen. Bei Abweichungen stoppen und die strengeren Projektregeln beachten. Weder ein Lesebefund noch grüne CI erlauben administrative Änderungen oder einen Merge mit Veröffentlichungsfolgen.
