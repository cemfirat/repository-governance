import json
import os
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
import security_npm_report_json as rawjson


class NpmReportJSONTest(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name).resolve()

    def reject(self, raw, pattern=None):
        with self.assertRaises(rawjson.ReportJSONError) as error:
            rawjson.decode_report(raw)
        if pattern:
            self.assertRegex(str(error.exception), pattern)
        self.assertNotIn("PRIVATE_REPORT_VALUE", str(error.exception))

    def test_valid_report_utf8_types_and_escaped_structure(self):
        report = {"SchemaVersion": 2, "ArtifactName": str(self.root),
                  "Results": [{"Metadata": {"quoted": '\\"[{}]:,\\',
                                           "unicode": "\u00e4\U0001f600", "number": 9.8,
                                           "boolean": True, "null": None}}]}
        for escaped in (True, False):
            raw = json.dumps(report, ensure_ascii=escaped).encode("utf-8")
            decoded = rawjson.decode_report(raw)
            self.assertEqual(decoded, report)
            self.assertIs(type(decoded["SchemaVersion"]), int)
            self.assertIs(type(decoded["Results"][0]["Metadata"]["number"]), float)

    def test_duplicate_keys_at_every_depth_and_escaped_alias(self):
        for raw in (b'{"SchemaVersion":2,"SchemaVersion":2}',
                    b'{"Results":[{"Severity":"LOW","Severity":"HIGH"}]}',
                    b'{"A":1,"\\u0041":2}',
                    b'{"nested":{"PRIVATE_REPORT_VALUE":0,"PRIVATE_REPORT_VALUE":1}}'):
            with self.subTest(raw=raw):
                self.reject(raw, "Duplicate scanner JSON member")
        self.assertEqual(rawjson.decode_report(b'{"a":{"x":1},"b":{"x":2}}'),
                         {"a": {"x": 1}, "b": {"x": 2}})

    def test_invalid_encoding_syntax_and_non_object(self):
        for raw in (b'', b'[]', b'null', b'42', b'{}{}', b'{"x":}', b'{"x":"unterminated',
                    b'{"x":[}', b'{"x":1,}', b'{"x":"\x00"}', b'{"x":"\xff"}',
                    b'\xef\xbb\xbf{}', b'\xff\xfe{\x00}\x00', b'{"x":01}',
                    b'{"x":"PRIVATE_REPORT_VALUE", invalid}', '{}', bytearray(b'{}')):
            with self.subTest(raw=raw):
                self.reject(raw)

    def test_nonstandard_numbers_overflow_and_numeric_length(self):
        for raw in (b'{"x":NaN}', b'{"x":Infinity}', b'{"x":-Infinity}',
                    b'{"x":1e9999}', b'{"x":-1e9999}'):
            self.reject(raw, "(?:Nonstandard|Nonfinite)")
        n = rawjson.MAX_NUMBER_CHARS
        self.assertEqual(rawjson.decode_report(b'{"x":' + b'1' * n + b'}')["x"], int("1" * n))
        self.reject(b'{"x":' + b'1' * (n + 1) + b'}', "number exceeds")
        self.assertIs(type(rawjson.decode_report(b'{"x":0.' + b'1' * (n - 2) + b'}')["x"]), float)
        self.reject(b'{"x":0.' + b'1' * (n - 1) + b'}', "number exceeds")

    def test_unpaired_surrogates_in_values_and_keys(self):
        for raw in (b'{"x":"\\ud800"}', b'{"\\udfff":0}', b'{"x":["\\udc00"]}',
                    b'{"x":"\\ud800\\u0041"}'):
            self.reject(raw, "Unicode scalar")
        self.assertEqual(rawjson.decode_report(b'{"x":"\\ud83d\\ude00"}'), {"x": "\U0001f600"})

    def test_byte_and_depth_boundaries(self):
        n = rawjson.MAX_DEPTH - 1
        nested = b'{"x":' + b'[' * n + b'null' + b']' * n + b'}'
        self.assertIsInstance(rawjson.decode_report(nested), dict)
        self.reject(b'{"x":' + b'[' * (n + 1) + b'null' + b']' * (n + 1) + b'}', "depth exceeds")
        # Exercise the same byte gate at its exact boundary without a 32 MiB
        # allocation in every central unit-test run.
        with patch.object(rawjson, "MAX_BYTES", 64):
            raw = b'{"x":"' + b'a' * 56 + b'"}'
            self.assertEqual(len(raw), 64)
            self.assertEqual(rawjson.decode_report(raw)["x"], "a" * 56)
            self.reject(raw + b' ', "byte size")
            self.reject(b'', "byte size")

    def test_structural_budget_and_string_escape_boundary(self):
        # The top-level object with one named array and three nulls costs 8
        # structural tokens (including the key's opening quote).
        with patch.object(rawjson, "MAX_STRUCTURAL", 8):
            self.assertEqual(rawjson.decode_report(b'{"x":[null,null,null]}'), {"x": [None] * 3})
            self.reject(b'{"x":[null,null,null,null]}', "structural budget")
            value = '\\"' + '[{}]:,' * 200 + '\\'
            self.assertEqual(rawjson.decode_report(json.dumps({"x": value}).encode()), {"x": value})
        with patch.object(rawjson, "MAX_DEPTH", 1):
            self.assertEqual(rawjson.decode_report(b'{"x":"[{}]"}'), {"x": "[{}]"})
            self.reject(b'{"x":[]}', "depth exceeds")

    def test_file_boundaries_and_regular_file_requirement(self):
        path = self.root / "report.json"
        path.write_bytes(b'{"x":1}')
        self.assertEqual(rawjson.read_report(path), {"x": 1})
        with patch.object(rawjson, "MAX_BYTES", 7):
            self.assertEqual(rawjson.read_report(path), {"x": 1})
            path.write_bytes(b'{"x":1} ')
            with self.assertRaisesRegex(rawjson.ReportJSONError, "byte size"):
                rawjson.read_report(path)
        path.write_bytes(b'')
        with self.assertRaisesRegex(rawjson.ReportJSONError, "byte size"):
            rawjson.read_report(path)
        path.write_bytes(b'{}')
        link = self.root / "linked.json"
        link.symlink_to(path)
        hard = self.root / "hard.json"
        os.link(path, hard)
        pipe = self.root / "pipe.json"
        os.mkfifo(pipe)
        for invalid in (self.root / "missing.json", self.root, link, hard, pipe, path):
            with self.subTest(path=invalid), self.assertRaises(rawjson.ReportJSONError):
                rawjson.read_report(invalid)
        hard.unlink()
        self.assertEqual(rawjson.read_report(path), {})

    def test_changed_file_metadata_rejected(self):
        path = self.root / "report.json"
        path.write_bytes(b'{}')
        real_fstat = os.fstat
        calls = []
        def changed(fd):
            info = real_fstat(fd)
            calls.append(fd)
            if len(calls) == 1:
                return info
            from types import SimpleNamespace
            return SimpleNamespace(st_size=info.st_size, st_mtime_ns=info.st_mtime_ns + 1,
                                   st_ctime_ns=info.st_ctime_ns, st_nlink=info.st_nlink)
        with patch.object(rawjson.os, "fstat", side_effect=changed):
            with self.assertRaisesRegex(rawjson.ReportJSONError, "changed during read"):
                rawjson.read_report(path)
        self.assertEqual(len(calls), 2)
        self.assertEqual(calls[0], calls[1])


if __name__ == "__main__":
    unittest.main()
