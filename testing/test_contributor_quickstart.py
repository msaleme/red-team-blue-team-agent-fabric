"""The commands shown to contributors must exist and work as written.

CONTRIBUTING.md and docs/PLUGIN_SPEC.md told contributors to run
`agent-security-harness validate` and `run`. Neither command existed.
"""

from __future__ import annotations

import re
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
DOCS = ("CONTRIBUTING.md", "docs/PLUGIN_SPEC.md")


def _commands(doc: str) -> list[str]:
    text = (REPO_ROOT / doc).read_text(encoding="utf-8")
    return re.findall(r"agent-security(?:-harness)? [^`\n]*", text)


class TestContributorCommands(unittest.TestCase):
    def test_the_docs_show_only_commands_and_flags_that_exist(self) -> None:
        help_text = subprocess.run(
            [sys.executable, "-m", "protocol_tests.community_runner", "--help"],
            cwd=REPO_ROOT, capture_output=True, text=True, timeout=60, check=True).stdout
        declared = set(re.findall(r"--[a-z][a-z-]*", help_text))
        for doc in DOCS:
            commands = _commands(doc)
            self.assertTrue(commands, f"no commands found in {doc}")
            for cmd in commands:
                self.assertRegex(cmd, r"^agent-security test community ", f"{doc}: {cmd}")
                self.assertEqual(set(re.findall(r"--[a-z][a-z-]*", cmd)) - declared, set(),
                                 f"{doc}: {cmd}")

    def test_the_quick_start_command_validates_a_new_pattern(self) -> None:
        """Runs CONTRIBUTING.md's own command on an unregistered pattern."""
        cmd = next(c for c in _commands("CONTRIBUTING.md") if c.endswith("my_attack.yaml"))
        with tempfile.TemporaryDirectory() as tmp:
            shutil.copytree(REPO_ROOT / "community_modules", Path(tmp) / "community_modules")
            example = Path(tmp) / "community_modules/examples/mcp_description_exfil.yaml"
            new = Path(tmp) / "community_modules/contrib/my_attack.yaml"
            text = example.read_text(encoding="utf-8").replace("CP-0002", "CP-9999")
            for body, want in ((text, "1/1"), (text.replace("CP-9999", "CP-XXXX"), "0/1")):
                new.write_text(body, encoding="utf-8")
                r = subprocess.run(
                    [sys.executable, "-c",
                     f"import sys; sys.path.insert(0, {str(REPO_ROOT)!r}); "
                     "from protocol_tests.cli import main; main()", *cmd.split()[1:]],
                    cwd=tmp, capture_output=True, text=True, timeout=60, check=False)
                self.assertIn(f"{want} patterns valid", r.stdout, r.stdout + r.stderr)


if __name__ == "__main__":
    unittest.main()
