"""Every test listed under `--simulate` must be listed by name, not by its ID twice.

Found 2026-12-01 by running the published v4.32.0 wheel: `agent-security test mcp
--simulate` printed `MCP-021      MCP-021`. Measured across every registered harness,
36 of 662 tests in 8 harnesses had no name, and two more (AUTHZ-002, DCA-010) were cut
at an apostrophe. The list is derived from the CLI's registry, so a new harness is
covered when it is registered.
"""
from __future__ import annotations

import ast
import importlib
import sys
import tempfile
import unittest
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO))

from protocol_tests import cli


def catalogs():
    for harness, info in sorted(cli.HARNESSES.items()):
        module = importlib.import_module(info["module"])
        yield harness, module.__file__, cli._extract_test_catalog(module.__file__)


def catalog_of(source: str) -> dict[str, str]:
    with tempfile.TemporaryDirectory() as d:
        path = Path(d) / "harness.py"
        path.write_text(source, encoding="utf-8")
        return {e["test_id"]: e["name"] for e in cli._extract_test_catalog(str(path))}


class EveryListedTestHasAName(unittest.TestCase):
    def test_no_test_is_named_by_its_id(self):
        seen, nameless = 0, []
        for harness, _, catalog in catalogs():
            seen += len(catalog)
            nameless += [f"{harness}:{e['test_id']}" for e in catalog if e["name"] == e["test_id"]]
        self.assertGreater(seen, 600, "the catalog sweep reached too few tests to mean anything")
        self.assertEqual(nameless, [])

    def test_every_name_is_a_whole_string_in_its_source(self):
        """A truncated name is not a string literal the module contains."""
        cut = []
        for harness, path, catalog in catalogs():
            tree = ast.parse(Path(path).read_text(encoding="utf-8"))
            literals = {n.value for n in ast.walk(tree)
                        if isinstance(n, ast.Constant) and isinstance(n.value, str)}
            cut += [f"{harness}:{e['test_id']}={e['name']!r}" for e in catalog
                    if e["name"] not in literals]
        self.assertEqual(cut, [])


class NameShapes(unittest.TestCase):
    """One row per way a harness writes a name, and the rows that must not match."""

    def test_literal_pair(self):
        self.assertEqual(catalog_of('def f():\n    R(test_id="ZZ-001", name="Plain")\n'),
                         {"ZZ-001": "Plain"})

    def test_name_held_in_a_local(self):
        self.assertEqual(catalog_of('def f():\n    name = "Local"\n    R(test_id="ZZ-001", name=name)\n'),
                         {"ZZ-001": "Local"})

    def test_id_held_in_a_local_then_consecutive_arguments(self):
        self.assertEqual(catalog_of('def f(self):\n    test_id = "ZZ-001"\n    self._spec(test_id, "Spec")\n'),
                         {"ZZ-001": "Spec"})

    def test_consecutive_literal_arguments(self):
        self.assertEqual(catalog_of('def f(self):\n    self._test_probe("ZZ-001", "Probe")\n'),
                         {"ZZ-001": "Probe"})

    def test_apostrophe_is_kept(self):
        self.assertEqual(catalog_of('def f():\n    R(test_id="ZZ-001", name="Parent\'s Own")\n'),
                         {"ZZ-001": "Parent's Own"})

    def test_keyword_pair_beats_consecutive_arguments(self):
        src = ('def f(self):\n    self._test_x("ZZ-001", "argument")\n'
               '    n = "Keyword"\n    R(test_id="ZZ-001", name=n)\n')
        self.assertEqual(catalog_of(src), {"ZZ-001": "Keyword"})

    def test_another_functions_local_is_not_borrowed(self):
        """Negative control: no name in scope means no name, not a neighbour's."""
        src = ('def g():\n    name = "Neighbour"\n    return name\n'
               'def f(name):\n    R(test_id="ZZ-001", name=name)\n')
        self.assertEqual(catalog_of(src), {"ZZ-001": "ZZ-001"})


if __name__ == "__main__":
    unittest.main()
