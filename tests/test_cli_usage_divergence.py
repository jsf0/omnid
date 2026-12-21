import subprocess
import tempfile
import unittest
from pathlib import Path

TOOL = Path(__file__).resolve().parents[1] / "tools" / "check_cli_usage_divergence.py"
ANCHOR = b"  omnid history                         list config revisions\n"
ADDITIONS = (
    b"  omnid history prune --keep N --archive DIR [--check]\n"
    b"  omnid history restore --archive DIR --replaced DIR\n"
)


class UsageDivergenceTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.reference = Path(self.temp.name) / "reference"
        self.actual = Path(self.temp.name) / "actual"
        self.baseline = b"header\n" + ANCHOR + b"audit\n"

    def tearDown(self):
        self.temp.cleanup()

    def invoke(self, reference, actual):
        self.reference.write_bytes(reference)
        self.actual.write_bytes(actual)
        return subprocess.run(
            ["python3", str(TOOL), str(self.reference), str(self.actual)],
            capture_output=True,
            check=False,
        )

    def test_exact_additions_pass(self):
        expected = self.baseline.replace(ANCHOR, ANCHOR + ADDITIONS, 1)
        result = self.invoke(self.baseline, expected)
        self.assertEqual(result.returncode, 0, result.stdout)

    def test_missing_addition_is_rejected(self):
        result = self.invoke(self.baseline, self.baseline)
        self.assertNotEqual(result.returncode, 0)

    def test_unrelated_change_is_rejected(self):
        expected = self.baseline.replace(ANCHOR, ANCHOR + ADDITIONS, 1)
        result = self.invoke(self.baseline, expected.replace(b"header", b"changed"))
        self.assertNotEqual(result.returncode, 0)

    def test_missing_reference_anchor_is_rejected(self):
        result = self.invoke(b"different usage\n", b"different usage\n")
        self.assertNotEqual(result.returncode, 0)


if __name__ == "__main__":
    unittest.main()
