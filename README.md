<p align="center">
  <img src="assets/brand-banner.webp" alt="Cem Firat creative consultancy artwork" width="900" />
</p>

<h1 align="center">Repository Governance</h1>

<p align="center">
  Reusable GitHub ruleset templates and a small GitHub CLI helper for protecting a repository's <code>main</code> branch.
</p>

[Projektstand und Abnahme](#projektstand) · [Schnellstart](#schnellstart)

The policy is intentionally split into two rulesets:

- **Hard guardrails** protect `main` from deletion and force-pushes with **no bypass actors**.
- **Merge gates** require pull requests, real passing GitHub Actions CI checks, up-to-date branches and resolved discussions. **No administrator bypass** and **0 mandatory reviewers** for the solo-owner/AI-agent workflow.

Public and private repositories use the same technical protection. Explicit profiles prevent accidentally configuring the wrong visibility.

## Schnellstart

Für ein bestehendes Repository zuerst **nur lesen**. Du brauchst Git, Bash, Python 3 und die angemeldete GitHub CLI (`gh`) mit Lesezugriff auf das Ziel, seine Rulesets und Actions. Die Profilskripte benötigen zusätzlich `jq` und Bash ab Version 4.

Öffne die vorhandene Governance-Arbeitskopie im Terminal. Nur wenn sie fehlt:

```bash
git clone https://github.com/cemfirat/repository-governance.git
cd repository-governance
```

Ersetze `OWNER/REPO` durch genau ein freigegebenes Ziel. Falls die Anmeldung fehlt, verwende zuerst `gh auth login`.

```bash
./scripts/setup.sh OWNER/REPO --dry-run
```

Die Vorschau liest GitHub, ändert aber keine Regeln. Prüfe Hauptbranch, Sichtbarkeit, bestehende Regeln und vorgeschlagene Pflichtchecks. Neue Checks müssen auf demselben PR-Commit erfolgreich gelaufen sein und zu echten GitHub-Actions-Workflows mit `pull_request` auf `main` gehören. Bei Bedarf die Vorschau mit `--check 'Jobname'` pro belegtem Job wiederholen. Keine erfundenen Checks.

Bei fehlenden Nachweisen, Forks oder Sonderregeln stoppen. [Historische Sonderfälle](wiki/WordPress-Sonderregeln.md) sind keine Schreibaufträge. Änderungen benötigen eine eigene Freigabe; mögliche Veröffentlichungen beim Merge separat prüfen. [Anleitung zur Einrichtung und Nachkontrolle](wiki/Neue-Repositories-absichern.md).

## Gemeinsame Projektfuehrung – fuer alle eigenen Repositories

Der [projektuebergreifende Arbeitsstandard](standards/project-steering.md) legt verbindlich fest, wie Agenten und technische Auftragnehmer **Projektziele, bereits beschlossene Entscheidungen, exakte Code-/Release-/Betriebsnachweise und Abnahmen** nachvollziehbar fuehren. Das ist ein eigener Vertrag neben den vorhandenen GitHub-Rulesets: **Gruene CI beweist keine Live-Installation oder Produktabnahme**.

Die [Vorlage fuer einen datierten PROJECT-STATUS](templates/PROJECT-STATUS.md) wird nur nach Pruefung der strengeren projektspezifischen Regeln eingesetzt. Die vollstaendige Inventur aller eigenen Repositories wird **nicht** in diesem oeffentlichen Governance-Repository gespeichert, sondern im privaten Projektportfolio des Owners. Forks und fremde Upstream-Projekte bleiben Referenzen; keine automatische Dateiaenderung in allen Repos.

`python3 scripts/validate-project-status.py README.md` prüft hier die Pflichtabschnitte und getrennten Nachweisfelder. Der Check bestätigt nur die Struktur, nicht Commits, CI, Deployments, Installationen oder Abnahmen.

**Ausfuehrung:** erst die vorhandenen Produkt- und Repo-Regeln lesen; keine PR vor gruener Branch-CI; unabhängige PR-CI; exakte Tree-Pruefung; separat verifiziertes Release, Deployment und sichtbare Abnahme. Bestehende WordPress-Blueprints und Sonder-Rulesets bleiben unveraendert.

## Gemeinsame Anwendungssicherheit

Der [Application-Security-Standard](standards/application-security.md) ergänzt Repository-Schutz und Projektführung mit risikobasierten, versionierten OWASP-Anforderungen. Die [Nachweismatrix](templates/SECURITY-VERIFICATION.md) hilft bei der projektspezifischen Adoption. Ein grüner GitHub-Check, ein Scanner oder eine Vorlage allein belegen keine ASVS-Konformität; lokale strengere Sicherheits- und Release-Gates bleiben erhalten.

### Automatisierte Security-Baseline und Enrollment

Die [wiederverwendbare Security-Baseline](blueprints/application-security/README.md) prüft den kontrolliert eingebundenen Quellstand und unterstützte Lockfiles. Die Caller-Erzeugung und read-only Drift-Inventur sind über `./scripts/setup.sh --security-audit render ...` bzw. `./scripts/setup.sh --security-audit audit ...` verfügbar. Der zentrale Workflow ist kein automatischer Rollout; bestehende Check-/Ruleset- und Projektfreigaben bleiben zwingend.

## Repository layout

- `rulesets/main-protection-hard-guardrails.json`  
  Non-bypassable deletion and force-push protection for `main`.

- `rulesets/main-protection-merge-gates-base.json`  
  Secure PR and mandatory GitHub Actions CI rules with no bypass.

- `profiles/public.json` / `profiles/private.json`  
  Public/private visibility profiles; each requires a real CI check (default `test`).

- `scripts/apply-rulesets.sh`  
  Applies and verifies both rulesets on a matching existing repository.

- `scripts/create-protected-repository.sh`  
  One-command creation from a project-specific GitHub template plus automatic protection.

- `.github/workflows/validate.yml`  
  Validates the templates and helper scripts on every branch push and on pull requests. This keeps the repository aligned with the rule that branch CI must be green before a PR is opened.

- `standards/wordpress-plugin.md`  
  Shared presentation, metadata, licensing, packaging, testing and release baseline for public WordPress plugin repositories.

- `blueprints/wordpress-plugin/`  
  Versioned WordPress plugin profiles, manifest schema, research notes and controlled audit/sync methodology.

- `scripts/wordpress-plugin-blueprint.py`  
  Audits enrolled plugin repositories and synchronizes only explicitly exact-managed files.

- `scripts/wordpress-plugin-scaffold.py`  
  Creates a new simple or application WordPress plugin baseline from the same blueprint metadata and validates it before exposing the generated directory.

- `scripts/wordpress-plugin-fleet.py` / `wordpress-plugin-upgrade-plan.py` / `wordpress-plugin-pr-orchestrator.py`  
  Plan and propagate reviewed blueprint upgrades across enrolled plugin repositories without writing directly to protected `main`.

- `blueprints/wordpress-plugin/plugin-check/`  
  Optional distribution-aware wrapper around the official WordPress Plugin Check action. It runs against built/installable plugin contents and derives the appropriate category set from the plugin manifest.

## Handbook / Wiki

A concise operator handbook is version-controlled in [`wiki/`](wiki/). The handbook explains daily workflows; the technical source of truth remains the standards, blueprints, scripts, rulesets and tests in this repository. New users should start with [`wiki/Erste-Schritte.md`](wiki/Erste-Schritte.md).

`.github/workflows/publish-wiki.yml` mirrors that source to the repository's initialized GitHub Wiki. For matching feature-branch pushes, the workflow validates the handbook and performs an authenticated Wiki clone plus `git push --dry-run` so Git access is proven before a pull request is opened. Actual Wiki publication is restricted to `main`; main changes and Wiki `gollum` events keep the published handbook synchronized.

## Requirements

- Git, Bash and Python 3 for the setup quickstart
- Bash 4+ and `jq` for the profile scripts
- Authenticated GitHub CLI (`gh`) for GitHub reads and writes
- A GitHub account and repository plan that supports the rules you intend to use
- An existing `main` branch in the target repository

Authenticate the GitHub CLI before making live changes:

```bash
gh auth login
```

Before requiring checks, verify the actual GitHub Actions jobs on a successful pull request. Preview the profile with `--dry-run` before any separately authorized write.

## New public or private repository — one command

GitHub *project templates* copy files and workflows, **not repository Settings or Rulesets**. Governance stays the central policy source; your application must come from an actual language/project-specific GitHub template with working CI.

Preview the chosen profile offline in the checked-out `repository-governance` folder:

```bash
bash scripts/create-protected-repository.sh OWNER/new-public --profile public --template OWNER/my-project-template --check test --dry-run
bash scripts/create-protected-repository.sh OWNER/new-private --profile private --template OWNER/my-project-template --check test --dry-run
```

The project template must be marked as a GitHub template, use `main` and contain real Actions workflows with the named test job. Change `--check test` to the real GitHub Actions job/context for your stack. Multiple `--check` arguments are supported. Without an explicit `--check`, `test` is the default. **Never use a dummy green test.**

Without `--dry-run`, the creation wrapper calls `gh repo create` and immediately applies both rulesets. If rule creation fails, the new repository is left in place with a prominent warning; it must not be used until protected.

For an *existing* repository, [inspect the target first](#schnellstart). These offline examples only preview the policies:

```bash
bash scripts/apply-rulesets.sh OWNER/existing-public --profile public --check test --dry-run
bash scripts/apply-rulesets.sh OWNER/existing-private --profile private --check 'unit-tests' --dry-run
```

In write mode, `apply-rulesets.sh` checks the repository's real visibility, requires an existing `main`, **refuses to overwrite an existing ruleset**, and verifies the resulting protection. Review existing rules separately; do not create duplicates.

## Public and private profiles

Both profiles enforce identical security:

- Active hard guardrails on `main`: no deletion or force-push, no bypass.
- Active merge gates: PR required, 0 approvals (no unavailable second human reviewer), resolved discussions and no bypass.
- At least one real passing GitHub Actions required check, bound to the GitHub Actions app (`integration_id: 15368`), with strict up-to-date enforcement.
- The correct CI job depends on the actual application template. Green CI does not replace a Technical Lead review of the final code diff.

The profiles differ only in declared repository visibility. This is deliberate: private source deserves **at least** the same protection as public source. Protecting secrets, release credentials, dependencies and public license/disclosure obligations remain application-specific.

**Automatic for every newly created repository without running a command?** Not from a normal template in a personal `cemfirat/*` account. Use this one-command creation workflow. Alternatively, organization-wide GitHub rulesets can cover newly added repositories automatically when an eligible organization plan and ownership arrangement are chosen.

Official references: [repo templates](https://docs.github.com/en/repositories/creating-and-managing-repositories/creating-a-repository-from-a-template), [repo rulesets](https://docs.github.com/en/repositories/configuring-branches-and-merges-in-your-repository/managing-rulesets/creating-rulesets-for-a-repository), [organization rulesets](https://docs.github.com/en/organizations/managing-organization-settings/creating-rulesets-for-repositories-in-your-organization).

## Safety

The helper performs preflight checks before writing rulesets and attempts to roll back the hard-guardrail ruleset if creation of the merge-gate ruleset fails.

Always review the generated payload with `--dry-run` before applying it to a repository you do not control. The CLI must have repository administration rights; no authentication token is checked into this repository.

Do not store tokens, credentials, private keys, customer data, or internal-only operational details in this repository.

## Contributing

Small, focused pull requests are welcome. See [CONTRIBUTING.md](CONTRIBUTING.md).

## Projektstand

**Stand / geprüft am:** 2026-12-22T16:00:31+01:00 (Europe/Vienna); **belegter Default-Commit:** [`79264badd6bd329e5b31239b1ce62972383b4350`](https://github.com/cemfirat/repository-governance/commit/79264badd6bd329e5b31239b1ce62972383b4350).

**Aktives Issue / Arbeitsauftrag:** [#44 – Projektführung und Nachweise](https://github.com/cemfirat/repository-governance/issues/44). Momentaufnahme dieses Repositories, kein Live-Status anderer Projekte.

## 1. Ziel und geltende Entscheidungen

Wiederverwendbare Schutzregeln, Standards und Prüfwerkzeuge bereitstellen. Strengere Projektregeln gehen vor. Nach dem [Arbeitsstandard](standards/project-steering.md) verantwortet die technische Leitung Prüfung und Nachweise, der Auftraggeber Prioritäten und fachliche Abnahme.

## 2. Nachgewiesener Zustand

| Bereich | Befund zum Prüfzeitpunkt | Beleg vom 22.12.2026 |
| --- | --- | --- |
| Quelle / Default-Branch | `main` am oben verlinkten Commit | [Main-CI grün](https://github.com/cemfirat/repository-governance/actions/runs/51023647225) |
| Implementiert / Test | Die Statusprüfung kontrolliert die Dokumentstruktur. Die Einbindungsprüfung vergleicht die Workflow-Datei mit ihrem Git-Objekt. | [Statusprüfung (#89)](https://github.com/cemfirat/repository-governance/issues/44#issuecomment-7946034701), [Workflow-Prüfung (#90)](https://github.com/cemfirat/repository-governance/issues/48#issuecomment-7946034691) |
| Branch-CI / PR-CI / Merge | `cdaf348315866475788eab4c85ac9b3b3fed62d7`: beide Läufe grün, Dateibaum identisch mit dem Merge | [Branch](https://github.com/cemfirat/repository-governance/actions/runs/51022938299), [PR](https://github.com/cemfirat/repository-governance/actions/runs/51023293777), [Merge #90](https://github.com/cemfirat/repository-governance/pull/90) |
| Veröffentlichung / Signatur | Kein GitHub-Release gelistet; Signatur nicht geprüft | [Releases](https://github.com/cemfirat/repository-governance/releases) |
| Installation / Deployment | Nicht geprüft | Keine Betriebsinventur |
| Backup / Restore / Isolation | Nicht geprüft | Kein Wiederherstellungstest |
| Browser / Rollen / Fachabnahme | Nicht geprüft | Keine Abnahme aus CI abgeleitet |

**Ausdrücklich nicht belegt:** Übernahme in allen Projekten, aktueller Betrieb bei Kunden oder Providern und vollständige Sicherheitsabdeckung.

## 3. Meilensteine und Akzeptanz

**Fertig:** [Projektführung (#45)](https://github.com/cemfirat/repository-governance/pull/45), [Sicherheitsstandard (#47)](https://github.com/cemfirat/repository-governance/pull/47) und [wiederverwendbare Sicherheitsprüfung (#49)](https://github.com/cemfirat/repository-governance/pull/49) sind zentral integriert. Für dieses Repository dokumentiert [#35](https://github.com/cemfirat/repository-governance/issues/35#issuecomment-7947775918) die wirksame Merge-Sperre: [Probe #91](https://github.com/cemfirat/repository-governance/pull/91) wurde bei rotem Pflichtcheck blockiert und ohne Merge geschlossen.

**Offen / Blockiert:** Für [#44](https://github.com/cemfirat/repository-governance/issues/44) fehlen noch projektspezifische Übernahmen und die Gesamtübergabe. Separat offen: [Sonderfälle einzeln abnehmen (#41)](https://github.com/cemfirat/repository-governance/issues/41), [Sicherheitsanforderungen und Nachweise je Projekt prüfen (#46)](https://github.com/cemfirat/repository-governance/issues/46) und [Einbindung und Abweichungen je Ziel belegen (#48)](https://github.com/cemfirat/repository-governance/issues/48).

**Nächste zulässige Aktion:** Für #44 zuerst den Status-Einstieg gegen `main` und die offenen Kriterien prüfen. Für jede freigegebene Übernahme den datierten Nachweis, grüne Branch-CI vor dem PR, separate grüne PR-CI und einen identischen Merge-Tree belegen.

**Nicht verändert:** Dieser Nachweis ändert keine Schutzregeln, Zielprojekte, Releases oder Installationen.

## 4. Pflegevertrag

Vor Arbeitsbeginn Issue und `main` neu prüfen. Nach Entscheidungen, Arbeitspaketen, Merges, Veröffentlichungen und Abnahmen diesen Einstieg mit Beobachtungsdatum und Primärquellen fortschreiben. Während eines Release-Freeze Nachweise zunächst im Issue sichern.

## License

Licensed under the [MIT License](LICENSE).
