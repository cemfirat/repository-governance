# GitHub-Repositories prüfen und absichern

## Einmal einrichten

Verwende Git, Bash, Python 3 und die [GitHub CLI](https://cli.github.com/) mit Lesezugriff auf das Ziel, seine Rulesets und Actions. Falls nötig, mit `gh auth login` anmelden. Öffne die vorhandene Arbeitskopie von `repository-governance` oder klone sie einmal mit `git clone https://github.com/cemfirat/repository-governance.git` und wechsle mit `cd repository-governance` hinein.

## 1. GitHub-Repository vorbereiten

Das Ziel kann öffentlich oder privat sein. Für die Standardregeln braucht es `main` als Hauptbranch und eine **echte Projekt-CI für Pull Requests nach `main`**. Keine Platzhalter als Pflichtchecks einrichten.

## 2. Ein Ziel nur lesen

`OWNER/REPO` durch das freigegebene Repository ersetzen:

```bash
./scripts/setup.sh OWNER/REPO --dry-run
```

Sichtbarkeit, Hauptbranch und vorgeschlagene Änderungen prüfen. Falls mehrere Jobs infrage kommen, die Vorschau mit `--check 'Name des echten CI-Jobs'` je belegtem Job wiederholen. Für neue Pflichtchecks müssen erfolgreiche GitHub-Actions-Jobs auf demselben PR-Commit und passende `pull_request`-Workflows auf `main` nachgewiesen sein.

### Wann eine manuelle Prüfung nötig ist

- **Keine echte PR-CI:** zuerst geeignete Projekttests nachweisen. Vor dem PR muss die Branch-CI für den exakten Commit grün sein.
- **Anderer Hauptbranch, Fork, Archiv oder fehlende Rechte:** nicht automatisch umstellen.
- **Sonderregeln, klassische Branch Protection oder verpflichtende Reviews:** vorhandenen Schutz nicht ersetzen oder duplizieren.
- **Geänderter Stand:** Vorschau erneut erstellen, nicht den alten Plan ausführen.

## 3. Nur mit gesonderter Freigabe ändern

Erst mit Verwaltungsrechten und ausdrücklicher Freigabe den geprüften Einzelaufruf ohne `--dry-run` wiederholen. Den angezeigten Plan erneut vergleichen und nur bei Übereinstimmung mit `ja` bestätigen. `--yes` überspringt diese Rückfrage. Danach die gespeicherten Regeln und die tatsächliche Merge-Sperre getrennt prüfen.

**Sammelmodus:** Nur bei entsprechendem Auftrag `./scripts/setup.sh --all` für eine lesende Bestandsaufnahme nutzen. Ergebnisse vertraulich behandeln. `--apply-safe-all --dry-run` zeigt die Sammelvorschau. Ohne `--dry-run` erfordert der Sammelmodus die interaktive Eingabe `ALLE N` für die angezeigte Anzahl, nie `--yes`. Nur `AENDERN` kommt infrage, nicht `OK` oder `PRUEFEN`. Bei Fehlern stoppen; bereits gespeicherte Änderungen bleiben bestehen.

Offline-Tests belegen die Planungslogik, keine wirksame GitHub-Konfiguration.
