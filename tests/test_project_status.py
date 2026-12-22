import importlib.util
import unittest
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]
SCRIPT_PATH = ROOT / "scripts" / "validate-project-status.py"

spec = importlib.util.spec_from_file_location("validate_project_status", SCRIPT_PATH)
validator = importlib.util.module_from_spec(spec)
assert spec and spec.loader
spec.loader.exec_module(validator)


def status_document():
    return "\n".join(
        (
            "# Example project",
            "**Stand / geprüft am:** 2026-01-01",
            "**belegter Default-Commit:** `0123456789abcdef0123456789abcdef01234567`",
            "**Aktives Issue / Arbeitsauftrag:** https://example.invalid/issue/1",
            "## 1. Ziel und geltende Entscheidungen",
            "## 2. Nachgewiesener Zustand",
            "| Schicht | Stand | Beleg |",
            "| --- | --- | --- |",
            "| Quelle / Default-Branch | unknown | source |",
            "| Implementiert / Test | unknown | source |",
            "| Branch-CI / PR-CI / Merge | unknown | source |",
            "| Veröffentlichung / Signatur | unknown | source |",
            "| Installation / Deployment | unknown | source |",
            "| Backup / Restore / Isolation | unknown | source |",
            "| Browser / Rollen / Fachabnahme | unknown | source |",
            "**Ausdrücklich nicht belegt:**",
            "## 3. Meilensteine und Akzeptanz",
            "**Fertig:**",
            "**Offen / Blockiert:**",
            "**Nächste zulässige Aktion:**",
            "**Nicht verändert:**",
            "## 4. Pflegevertrag",
        )
    )


class ProjectStatusValidationTests(unittest.TestCase):
    def test_accepts_complete_structure(self):
        self.assertEqual([], validator.validate_status_text(status_document()))

    def test_rejects_missing_separate_operational_evidence(self):
        text = status_document().replace(
            "| Installation / Deployment | unknown | source |", ""
        )
        errors = validator.validate_status_text(text)
        self.assertIn(
            "missing required status field: | Installation / Deployment |",
            errors,
        )

    def test_rejects_out_of_order_sections(self):
        text = status_document().replace(
            "## 1. Ziel und geltende Entscheidungen\n## 2. Nachgewiesener Zustand",
            "## 2. Nachgewiesener Zustand\n## 1. Ziel und geltende Entscheidungen",
        )
        self.assertIn(
            "required headings are not in the expected order",
            validator.validate_status_text(text),
        )

    def test_rejects_multiple_labels_in_one_row(self):
        text = status_document().replace(
            "| Quelle / Default-Branch | unknown | source |\n"
            "| Implementiert / Test | unknown | source |",
            "| Quelle / Default-Branch | Implementiert / Test | source |",
        )
        self.assertIn(
            "missing required status field: | Implementiert / Test |",
            validator.validate_status_text(text),
        )

    def test_rejects_rows_without_table_header_and_delimiter(self):
        text = status_document().replace(
            "| Schicht | Stand | Beleg |\n| --- | --- | --- |\n", ""
        )
        self.assertIn(
            "missing required status field: | Installation / Deployment |",
            validator.validate_status_text(text),
        )

    def test_rejects_field_label_mentioned_in_prose(self):
        text = status_document().replace(
            "**Offen / Blockiert:**",
            "Im Bericht steht **Offen / Blockiert:**",
        )
        self.assertIn(
            "missing required status field: **Offen / Blockiert:**",
            validator.validate_status_text(text),
        )

    def test_rejects_markers_only_inside_code_fence(self):
        text = f"```markdown\n{status_document()}\n```"
        errors = validator.validate_status_text(text)
        self.assertIn(
            "missing required heading: ## 1. Ziel und geltende Entscheidungen",
            errors,
        )
        self.assertIn(
            "missing required status field: | Installation / Deployment |",
            errors,
        )

    def test_rejects_markers_only_inside_blockquote(self):
        text = "\n".join(f"> {line}" for line in status_document().splitlines())
        errors = validator.validate_status_text(text)
        self.assertIn(
            "missing required heading: ## 1. Ziel und geltende Entscheidungen",
            errors,
        )
        self.assertIn(
            "missing required status field: | Installation / Deployment |",
            errors,
        )

    def test_governance_template_matches_validator(self):
        template = (ROOT / "templates" / "PROJECT-STATUS.md").read_text(
            encoding="utf-8"
        )
        self.assertEqual([], validator.validate_status_text(template))


if __name__ == "__main__":
    unittest.main()
