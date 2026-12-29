import io
import unittest
import zipfile

from codeshield.analyzer import analyze_files
from codeshield.archive import ArchiveError, read_source_archive


class AnalyzerTests(unittest.TestCase):
    def test_findings_include_file_line_evidence_and_remediation(self):
        findings = analyze_files(
            [
                (
                    "app.py",
                    'query = f"SELECT * FROM users WHERE id={user_id}"\n'
                    'cursor.execute(f"SELECT * FROM accounts WHERE id={account_id}")\n'
                    'value = eval(user_input)\n',
                )
            ]
        )
        by_rule = {finding["id"]: finding for finding in findings}
        self.assertIn("python.sql-format", by_rule)
        self.assertEqual(by_rule["python.sql-format"]["file"], "app.py")
        self.assertEqual(by_rule["python.sql-format"]["line"], 2)
        self.assertIn("paramètres liés", by_rule["python.sql-format"]["recommendation"])
        self.assertEqual(by_rule["python.eval"]["line"], 3)

    def test_dependency_manifest_is_reported_as_unverified_not_vulnerable(self):
        findings = analyze_files([("requirements.txt", "example==1.0\n")])
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0]["id"], "dependency.manifest")
        self.assertIn("n’a pas été comparé", findings[0]["explanation"])
        self.assertEqual(findings[0]["severity"], "info")


class ArchiveTests(unittest.TestCase):
    def make_archive(self, path, content):
        output = io.BytesIO()
        with zipfile.ZipFile(output, "w") as archive:
            archive.writestr(path, content)
        return output.getvalue()

    def test_reads_supported_utf8_sources_without_extracting(self):
        files = read_source_archive(self.make_archive("project/main.py", "print('safe')"))
        self.assertEqual(files, [("project/main.py", "print('safe')")])

    def test_rejects_path_traversal(self):
        with self.assertRaises(ArchiveError):
            read_source_archive(self.make_archive("../outside.py", "source"))


if __name__ == "__main__":
    unittest.main()
