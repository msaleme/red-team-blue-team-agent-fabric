"""`server.json` (the MCP Registry listing) must describe the package that ships.

The registry reads three things that live in three files: the manifest, an `mcp-name:`
marker in the README PyPI publishes, and the package version. A client then runs
`uvx [runtimeArguments] <identifier> [packageArguments]`, which executes the console
script named after the package. Each can drift without any other test noticing, and the
failure shows up on a stranger's machine.
"""

from __future__ import annotations

import json
import re
import sys
import unittest
from pathlib import Path
from unittest import mock

REPO_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO_ROOT))

from protocol_tests import cli  # noqa: E402

MANIFEST = json.loads((REPO_ROOT / "server.json").read_text(encoding="utf-8"))
PYPROJECT = (REPO_ROOT / "pyproject.toml").read_text(encoding="utf-8")
README = (REPO_ROOT / "README.md").read_text(encoding="utf-8")


def _field(name: str) -> str:
    return re.search(rf'^{name} = "([^"]+)"', PYPROJECT, re.M).group(1)


class TestRegistryManifest(unittest.TestCase):
    def setUp(self):
        self.assertEqual(len(MANIFEST["packages"]), 1)
        self.package = MANIFEST["packages"][0]

    def test_versions_match_the_package(self):
        version = _field("version")
        self.assertEqual(MANIFEST["version"], version)
        self.assertEqual(self.package["version"], version)

    def test_readme_marker_names_this_server(self):
        # The registry requires a boundary after the name, so compare the whole token.
        self.assertEqual(re.findall(r"mcp-name:\s*(\S+)", README), [MANIFEST["name"]])

    def test_description_fits_the_registry_limit(self):
        self.assertLessEqual(len(MANIFEST["description"]), 100)

    def test_uvx_finds_a_command_named_after_the_package(self):
        self.assertEqual(self.package["identifier"], _field("name"))
        scripts = PYPROJECT.split("[project.scripts]", 1)[1].split("\n[", 1)[0]
        self.assertRegex(
            scripts, rf'(?m)^{re.escape(self.package["identifier"])} = "protocol_tests\.cli:main"$')

    def test_sdk_requirement_matches_the_extra(self):
        extra = re.search(r'^mcp-server = \["([^"]+)"\]', PYPROJECT, re.M).group(1)
        self.assertEqual([a["value"] for a in self.package["runtimeArguments"]], [extra])

    def test_package_arguments_start_the_server(self):
        argv = [a["value"] for a in self.package["packageArguments"]]
        with mock.patch.object(sys, "argv", ["agent-security-harness", *argv]), \
                mock.patch("mcp_server.__main__.main") as server, \
                self.assertRaises(SystemExit) as done:
            cli.main()
        server.assert_called_once_with([])
        self.assertEqual(done.exception.code, 0)


if __name__ == "__main__":
    unittest.main()
