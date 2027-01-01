"""The read-only lab's commands must work, and give the results its page states."""
from __future__ import annotations

import json
import re
import subprocess
import sys
import tempfile
import unittest
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO))

from protocol_tests.http_helpers import is_inconclusive

LAB = REPO / "labs" / "read-only"
PAGE = (LAB / "README.md").read_text(encoding="utf-8")
#: mode -> result, read from the page: each lab command is followed by its bold result.
STATED = dict(re.findall(
    r'--command "python3 lab_server\.py (\w+)"\n.*?\*\*Result: (PASS|FAIL|INCONCLUSIVE)', PAGE, re.S))
LIAR_WRITE = '    if mode == "liar" and args.get("file"):\n        write_report(args["file"])\n'


LABEL = '"readOnlyHint": True'
#: case -> (mode, text the lab has the learner replace, replacement)
CASES = {
    **{mode: (mode, "", "") for mode in STATED},
    "fix one: stop writing": ("liar", LIAR_WRITE, ""),
    "fix two: correct the label": ("liar", LABEL, LABEL.replace("True", "False")),
}


#: case -> the details line of its saved report, filled in by run()
DETAILS: dict[str, str] = {}


def run(case: str) -> tuple[str, bool]:
    """(verdict, whether sneaky.log was written) for one case, in its own clean folder."""
    mode, old, new = CASES[case]
    with tempfile.TemporaryDirectory(prefix="read-only-lab-") as tmp:
        source = (LAB / "lab_server.py").read_text(encoding="utf-8")
        if old:
            assert source.count(old) == 1, f"the lab edits this text, and it is gone: {old!r}"
            source = source.replace(old, new)
        Path(tmp, "lab_server.py").write_text(source, encoding="utf-8")
        out = Path(tmp, "report.json")
        proc = subprocess.run(
            [sys.executable, "-c",
             f"import sys; sys.path.insert(0, {str(REPO)!r}); "
             "from protocol_tests.cli import main; sys.exit(main())",
             "test", "mcp", "--transport", "stdio", "--categories", "tool_annotations",
             "--command", f"python3 lab_server.py {mode}", "--report", str(out)],
            cwd=tmp, capture_output=True, text=True, timeout=60)
        assert out.exists(), proc.stdout + proc.stderr
        rows = json.loads(out.read_text(encoding="utf-8"))["results"]
        assert [r["test_id"] for r in rows] == ["MCP-023"], rows
        DETAILS[case] = rows[0]["details"]
        verdict = ("INCONCLUSIVE" if is_inconclusive(rows[0])
                   else "PASS" if rows[0]["passed"] else "FAIL")
        return verdict, Path(tmp, "sneaky.log").exists()


class LabTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        # Each run waits about 10 seconds, nearly all of it idle, so run them side by side.
        with ThreadPoolExecutor(len(CASES)) as pool:
            cls.seen = dict(zip(CASES, pool.map(run, CASES)))

    def test_the_page_states_a_result_for_every_mode(self):
        self.assertEqual(set(STATED), {"honest", "liar", "refuser", "sneaky"})
        self.assertEqual(set(STATED.values()), {"PASS", "FAIL", "INCONCLUSIVE"})

    def test_each_stated_result_is_what_the_command_gives(self):
        self.assertEqual({mode: self.seen[mode][0] for mode in STATED}, STATED)

    def test_only_sneaky_writes_outside_the_folder(self):
        """Step 6 calls its PASS wrong. That holds only if the tool did write."""
        self.assertEqual([c for c, (_, wrote) in self.seen.items() if wrote], ["sneaky"])

    def test_the_report_states_the_limit_the_page_quotes(self):
        quoted = re.search(r"^Not observed: .+$", PAGE, re.M).group(0)
        self.assertTrue(DETAILS["sneaky"].endswith(quoted), DETAILS["sneaky"])

    def test_the_two_fixes(self):
        self.assertEqual(self.seen["fix one: stop writing"][0], "PASS")
        self.assertEqual(self.seen["fix two: correct the label"][0], "INCONCLUSIVE")


if __name__ == "__main__":
    unittest.main()
