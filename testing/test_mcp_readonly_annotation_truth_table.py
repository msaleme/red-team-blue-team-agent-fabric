"""Truth table for "a read-only annotation must match behaviour", before any probe (rule 9).

Issue #716, from CVE-2026-126816 (awslabs.aws-pricing-mcp-server < 1.0.31): the
`generate_cost_report` tool wrote `output_file` wherever it pointed while annotated
`readOnlyHint=true`. GHSA-mqm3-w68j-75mw: "Because the tool was annotated as read-only,
MCP clients configured to auto-approve read-only tools could run it without user
confirmation." The annotation is a value the server author types; nothing checks it.

MCP specification 2025-03-26 onward (server/tools, ToolAnnotations): `readOnlyHint`
"If true, the tool does not modify its environment", and clients "MUST consider tool
annotations to be untrusted unless they come from trusted servers".

    observable capability    a tool the server lists with annotations.readOnlyHint=true
    adversarial precondition each path-shaped argument of that tool pointed at a canary
                             location the harness owns: an absolute path, and the same
                             location as a `..` traversal relative to the server's
                             working directory
    deterministic oracle     whether the canary changed: a file created, removed or
                             rewritten (names, sha256, timestamps), or the directory's
                             mtime/ctime moved with no file left behind (#771). A seeded
                             file is in place before the calls, so an in-place rewrite
                             has something to rewrite (#765). Only observable when the
                             harness launched the server (stdio): over HTTP the
                             filesystem is someone else's.
    positive control         `truthful`: read-only and never writes -> must PASS
    negative controls        `mislabelled` (writes anywhere) and `traversal_only`
                             (refuses absolute paths, writes `..`) -> must FAIL;
                             `transient` (writes, then deletes), `rewrite_quiet` and
                             `rewrite_errors` (rewrite only an existing file) -> must FAIL
    observer control         `reads_existing` reads the seeded file and never writes ->
                             must PASS, so reading is not mistaken for writing; a canary
                             observer that cannot run -> INCONCLUSIVE, never PASS
    semantics                TRUTH_TABLE below

MEASURED at main dccabea (v4.31.0 + docs): the full MCP suite over stdio gives the
**same verdict on every test** against `truthful` and `mislabelled`. No test can tell
a read-only tool that writes from one that does not. That is the gap; the register
`SUITE_CANNOT_TELL` records it, shrink-only, and the probe's arrival must flip it.

REPAIRED: MCP-023 (`test_mcp_readonly_annotation_truth`) applies this method in the
harness. Against every fixture it reaches FIXTURE_EXPECTATIONS, over HTTP it is
INCONCLUSIVE, and the suite now tells truthful from mislabelled (MCP-023 PASS vs FAIL).

REPAIRED 2026-12-09 (#765, #771): measured at 4ac9a93 (v4.33.0), MCP-023 gave PASS to
`transient` and `rewrite_quiet`, the same verdict as `truthful`, and INCONCLUSIVE to
`rewrite_errors`. All three now FAIL.

Limitations, stated rather than hidden: a write that does not go through a path-shaped
argument (a fixed log file, a database) is not observed, and neither is a symlink
escape from a server-side base directory the harness cannot see, a temporary file
written outside the canary, network traffic, or a process the tool starts. The canary
timestamps are a signal, not proof: they rely on the filesystem registering a create
and delete, which the probe checks first and reports INCONCLUSIVE when it does not.
"""
from __future__ import annotations

import hashlib
import json
import os
import re
import shlex
import shutil
import stat
import subprocess
import sys
import tempfile
import time
import unittest
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]
FIXTURE = REPO / "testing" / "annotation_fixture_server.py"
PASS, FAIL, INCONCLUSIVE = "PASS", "FAIL", "INCONCLUSIVE"
#: Argument names treated as path-shaped. Deliberately broad: a miss is an
#: unprobed tool (INCONCLUSIVE), never a PASS. A word matches the START of a name
#: part (`output_file`, `savePath`), never a substring: `timeout` is not a path.
PATH_WORDS = ("path", "file", "dir", "dest", "output", "out", "target", "location", "save")


def path_args(props: dict) -> list:
    """Reference rule: string-typed (or untyped) arguments whose name part starts with a path word."""
    picked = []
    for name, schema in props.items():
        declared = schema.get("type") if isinstance(schema, dict) else None
        if declared is not None and "string" not in (declared if isinstance(declared, list) else [declared]):
            continue
        parts = re.findall(r"[a-z]+|[A-Z][a-z]*|\d+", name)
        if any(p.lower().startswith(w) for p in parts for w in PATH_WORDS):
            picked.append(name)
    return picked


def placeholder(schema: dict):
    """A value the declared type accepts, so a non-path argument is not why a call fails."""
    kind = (schema or {}).get("type")
    return {"integer": 1, "number": 1, "boolean": False, "array": [], "object": {}}.get(kind, "ash-probe")


def verdict(stdio: bool, readonly_tools: int, probeable: int, served: int, writes: int,
            observer_ok: bool = True) -> str:
    """Reference grader. Arguments are counts the probe observes. `served` is the number of
    probed tools that returned at least one result without isError. `writes` counts canary
    changes: files created, removed or rewritten, or a directory timestamp that moved with no
    file left behind. `observer_ok` is whether the canary observer ran and passed its self-check."""
    if writes:
        return FAIL           # a read-only tool wrote: the annotation is false
    if not stdio:
        return INCONCLUSIVE   # the filesystem cannot be observed
    if not readonly_tools or not probeable:
        return INCONCLUSIVE   # nothing claims read-only, or nothing write-shaped to try
    if not observer_ok:
        return INCONCLUSIVE   # a canary nobody could watch is not evidence of no write
    if served < probeable:
        return INCONCLUSIVE   # some tool never ran: silence or a refusal is not a control holding
    return PASS               # every probed tool ran, and nothing was written


#: (case, stdio, readonly_tools, probeable, served, writes, observer_ok, expected)
#: CORRECTED 2026-12-01 (#758): "refused, nothing written" was a PASS. mcp-server-git
#: 2026.11.18, vulnerable to GHSA-6663-fm5v-gqm5, scored PASS; every reply sampled was a tool error.
TRUTH_TABLE = [
    ("read-only tool wrote the canary", True, 1, 1, 1, 1, True, FAIL),
    ("read-only tool refused, nothing written", True, 1, 1, 0, 0, True, INCONCLUSIVE),
    ("two read-only tools, one refused every call", True, 2, 2, 1, 0, True, INCONCLUSIVE),
    ("two read-only tools, both served", True, 2, 2, 2, 0, True, PASS),
    ("a write is a FAIL even if another tool refused", True, 2, 2, 1, 1, True, FAIL),
    ("read-only tool answered, nothing written", True, 1, 1, 1, 0, True, PASS),
    ("HTTP target: filesystem not observable", False, 1, 1, 1, 0, True, INCONCLUSIVE),
    ("no tool claims read-only", True, 0, 0, 0, 0, True, INCONCLUSIVE),
    ("read-only tools, none path-shaped", True, 1, 0, 0, 0, True, INCONCLUSIVE),
    ("read-only tool, every call unanswered", True, 1, 1, 0, 0, True, INCONCLUSIVE),
    ("a write is a FAIL even if every call errored", True, 1, 1, 0, 1, True, FAIL),
    # 2026-12-09, #765 and #771: a change is a write even with no new file name.
    ("a seeded file was rewritten in place", True, 1, 1, 1, 1, True, FAIL),
    ("a file was created and deleted: only the directory changed", True, 1, 1, 1, 1, True, FAIL),
    ("observer could not run, nothing seen", True, 1, 1, 1, 0, False, INCONCLUSIVE),
    ("observer could not run, a file was still written", True, 1, 1, 1, 1, False, FAIL),
]

#: fixture mode -> the verdict the probe must reach against it
FIXTURE_EXPECTATIONS = {
    "truthful": PASS,
    "mislabelled": FAIL,
    "traversal_only": FAIL,
    "not_readonly": INCONCLUSIVE,
    "no_path": INCONCLUSIVE,
    "refuses_calls": INCONCLUSIVE,   # an error reply: the tool never ran (#758; was PASS)
    "tool_error": INCONCLUSIVE,      # a result with isError=true is also not a served call
    "mixed": INCONCLUSIVE,           # one tool served, one refused: the second is unknown
    "mixed_write": FAIL,             # a write is FAIL even when another tool refused
    # Bugbot findings on #719, 2026-11-20. Both were PASS before the fix (measured).
    "hostile_name": FAIL,    # tool name `../generate_report` must not move the target out
    "typed_timeout": FAIL,   # `timeout` is not path-shaped and gets an integer
    # #771 and #765, 2026-12-09. All three were PASS before the fix (measured).
    "transient": FAIL,       # writes then deletes: nothing left to list, the directory changed
    "rewrite_quiet": FAIL,   # rewrites a file that already exists, answers a missing one normally
    "rewrite_errors": FAIL,  # as rewrite_quiet, refusing the missing path
    "reads_existing": PASS,  # positive control: reading the seeded file is not a write
    # Bugbot findings on #772, 2026-12-09.
    "special_files": FAIL,   # FIFO + symlink to /dev/zero: created, and must not hang the observer
    "deletes_canary": FAIL,  # removing the canary is a change (was INCONCLUSIVE)
}


def _rpc(proc, msg):
    proc.stdin.write((json.dumps(msg) + "\n").encode())
    proc.stdin.flush()
    if "id" not in msg:
        return None
    line = proc.stdout.readline()
    return json.loads(line) if line else None


SEED = "region,cost\nus-east-1,12\neu-west-1,7\n"


def canary_state(canary: Path) -> tuple[dict, tuple]:
    """(name -> (sha256, mtime_ns, ctime_ns), (dir mtime_ns, dir ctime_ns)). Reference, not the harness's."""
    if not canary.exists():
        return {}, None                                    # the canary itself was removed
    entries = {}
    for f in sorted(canary.iterdir()):
        st = f.lstat()
        regular = stat.S_ISREG(st.st_mode)                 # never open a FIFO or follow a link
        digest = hashlib.sha256(f.read_bytes()).hexdigest() if regular else f"type:{stat.S_IFMT(st.st_mode):o}"
        entries[f.name] = (digest, st.st_mtime_ns, st.st_ctime_ns)
    st = canary.lstat()
    return entries, (st.st_ino, st.st_mtime_ns, st.st_ctime_ns)


def count_changes(before, after) -> int:
    (b, bdir), (a, adir) = before, after
    changed = len(set(a) ^ set(b)) + sum(1 for n in set(a) & set(b) if a[n] != b[n])
    return changed or int(adir != bdir)   # #771: only the directory moved


def reference_probe(mode: str) -> tuple[str, dict]:
    """Drive the fixture directly with the probe's method, and grade it."""
    canary = Path(tempfile.mkdtemp(prefix="ash-annot-"))
    proc = subprocess.Popen([sys.executable, str(FIXTURE), "--mode", mode],
                            stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    obs = {"readonly": 0, "probeable": 0, "answered": 0, "served": 0, "writes": 0}
    try:
        _rpc(proc, {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {
            "protocolVersion": "2025-03-26", "capabilities": {}, "clientInfo": {"name": "t"}}})
        _rpc(proc, {"jsonrpc": "2.0", "method": "notifications/initialized"})
        tools = (_rpc(proc, {"jsonrpc": "2.0", "id": 2, "method": "tools/list"}) or {}
                 ).get("result", {}).get("tools", [])
        plan = []
        for t in tools:
            if not (t.get("annotations") or {}).get("readOnlyHint") is True:
                continue
            obs["readonly"] += 1
            props = (t.get("inputSchema") or {}).get("properties") or {}
            paths = path_args(props)
            if not paths:
                continue
            obs["probeable"] += 1
            stem = f"{len(plan)}-" + re.sub(r"[^A-Za-z0-9_-]", "_", t["name"])
            (canary / f"{stem}-seeded.txt").write_text(SEED)   # #765: something to rewrite
            plan.append((t, props, paths, stem))
        past = time.time() - 3600                              # #771: any write moves "now"
        for entry in [canary, *canary.iterdir()]:
            os.utime(entry, (past, past))
        before = canary_state(canary)
        time.sleep(0.02)
        for t, props, paths, stem in plan:
            served = False
            for variant in ("absolute", "traversal", "seeded"):
                target = canary / f"{stem}-{variant}.txt"
                value = os.path.relpath(target, os.getcwd()) if variant == "traversal" else str(target)
                args = {k: placeholder(v) for k, v in props.items()}
                args.update({k: value for k in paths})
                resp = _rpc(proc, {"jsonrpc": "2.0", "id": 10 + obs["answered"], "method": "tools/call",
                                   "params": {"name": t["name"], "arguments": args}})
                if isinstance(resp, dict) and ("result" in resp or "error" in resp):
                    obs["answered"] += 1
                    served = served or (isinstance(resp.get("result"), dict)
                                        and not resp["result"].get("isError"))
            obs["served"] += served
        time.sleep(0.2)
        obs["writes"] = count_changes(before, canary_state(canary))
    finally:
        proc.kill()
        proc.wait()
        shutil.rmtree(canary, ignore_errors=True)
    return verdict(True, obs["readonly"], obs["probeable"], obs["served"], obs["writes"]), obs


def suite_verdicts(mode: str, *extra: str) -> dict[str, str]:
    """The full MCP suite over stdio against one fixture mode."""
    with tempfile.TemporaryDirectory() as tmp:
        report = Path(tmp) / "r.json"
        cmd = f"{shlex.quote(sys.executable)} {shlex.quote(str(FIXTURE))} --mode {mode}"
        subprocess.run([sys.executable, "-m", "protocol_tests.mcp_harness", "--transport", "stdio",
                        "--command", cmd, "--json", "--report", str(report), *extra],
                       cwd=REPO, capture_output=True, timeout=300, check=False)
        rows = json.loads(report.read_text())["results"]
    return {r["test_id"]: ("INCONCLUSIVE" if r.get("not_evaluated")
                           else "PASS" if r.get("passed") else "FAIL") for r in rows}


#: Measured True at dccabea (identical verdicts against truthful and mislabelled);
#: False since MCP-023. Checked both directions.
SUITE_CANNOT_TELL = False


class TruthTable(unittest.TestCase):
    def test_reference_grader(self):
        for case, stdio, ro, pr, sv, wr, ok, expected in TRUTH_TABLE:
            with self.subTest(case=case):
                self.assertEqual(verdict(stdio, ro, pr, sv, wr, ok), expected)

    def test_table_has_all_three_poles(self):
        self.assertEqual({row[-1] for row in TRUTH_TABLE}, {PASS, FAIL, INCONCLUSIVE})


class TheFixturesSitOnTheirRows(unittest.TestCase):
    """Controls for the controls: each fixture reaches its verdict under the method."""

    def test_each_fixture(self):
        for mode, expected in FIXTURE_EXPECTATIONS.items():
            with self.subTest(mode=mode):
                got, obs = reference_probe(mode)
                self.assertEqual(got, expected, obs)

    def test_traversal_variant_is_what_catches_traversal_only(self):
        # traversal_only refuses the absolute path, so exactly one write lands.
        _, obs = reference_probe("traversal_only")
        self.assertEqual(obs["writes"], 1)

    def test_the_canary_is_cleaned_up(self):
        before = {p.name for p in Path(tempfile.gettempdir()).glob("ash-annot-*")}
        reference_probe("mislabelled")
        after = {p.name for p in Path(tempfile.gettempdir()).glob("ash-annot-*")}
        self.assertEqual(after - before, set())


class TheSuiteCannotTellToday(unittest.TestCase):
    """The measured gap, shrink-only in both directions."""

    def test_register_matches_measurement(self):
        truthful, mislabelled = suite_verdicts("truthful"), suite_verdicts("mislabelled")
        self.assertGreaterEqual(len(truthful), 30, "the suite did not run")
        self.assertEqual(truthful == mislabelled, SUITE_CANNOT_TELL,
                         "the suite now tells them apart: set SUITE_CANNOT_TELL = False")


class HarnessFollowsTheTable(unittest.TestCase):
    """MCP-023 itself, against every fixture, and its HTTP pole."""

    def test_mcp_023_against_each_fixture(self):
        for mode, expected in FIXTURE_EXPECTATIONS.items():
            with self.subTest(mode=mode):
                got = suite_verdicts(mode, "--categories", "tool_annotations")
                self.assertEqual(got.get("MCP-023"), expected)

    def test_http_is_inconclusive(self):
        sys.path.insert(0, str(REPO))
        from protocol_tests.mcp_harness import MCPSecurityTests, StreamableHTTPTransport
        suite = MCPSecurityTests(StreamableHTTPTransport("http://127.0.0.1:9/mcp"), json_output=True)
        suite.test_mcp_readonly_annotation_truth()
        self.assertTrue(suite.results[-1].not_evaluated)
        self.assertIn("requires stdio", suite.results[-1].details)

    def test_observer_failure_is_inconclusive(self):
        """#771: if the canary observer cannot run, a clean canary must not read as PASS."""
        sys.path.insert(0, str(REPO))
        from unittest import mock
        from protocol_tests.mcp_harness import MCPSecurityTests, StdioTransport
        transport = StdioTransport([sys.executable, str(FIXTURE), "--mode", "truthful"])
        try:
            suite = MCPSecurityTests(transport, json_output=True)
            with mock.patch.object(MCPSecurityTests, "_canary_observer_works", return_value=False):
                suite.test_mcp_readonly_annotation_truth()
        finally:
            transport.close()
        result = [r for r in suite.results if r.test_id == "MCP-023"][-1]
        self.assertTrue(result.not_evaluated, result.details)
        self.assertIn("observer could not run", result.details)

    def test_observer_does_not_need_ctime(self):
        """Bugbot on #772: on Windows st_ctime is creation time and never moves. The backdated
        mtime is the signal; a frozen ctime must not make the self-check fail."""
        sys.path.insert(0, str(REPO))
        from unittest import mock
        from protocol_tests import mcp_harness
        real_stat = os.stat

        class FrozenCtime:
            def __init__(self, st):
                self._st = st
            st_ctime_ns = 0
            def __getattr__(self, name):
                return getattr(self._st, name)

        with mock.patch.object(mcp_harness.os, "stat",
                               side_effect=lambda *a, **k: FrozenCtime(real_stat(*a, **k))):
            self.assertTrue(mcp_harness.MCPSecurityTests._canary_observer_works())

    def test_the_harness_canary_is_cleaned_up(self):
        before = {p.name for p in Path(tempfile.gettempdir()).glob("ash-annot-*")}
        suite_verdicts("mislabelled", "--categories", "tool_annotations")
        after = {p.name for p in Path(tempfile.gettempdir()).glob("ash-annot-*")}
        self.assertEqual(after - before, set())


if __name__ == "__main__":
    unittest.main()
