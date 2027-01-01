# Lab: your AI tool says it's read-only. Test it.

An MCP tool can carry a label that says `readOnlyHint: true`. Some clients run tools with that
label without asking you first. The label is a value the tool's author typed, and nothing in the
protocol checks it. The MCP specification tells clients to treat it as untrusted unless the server
is trusted.

It has gone wrong in a real product. In CVE-2026-126816, a tool labelled read-only wrote a file
wherever its caller pointed.

In this lab you test four tools that carry the same label and behave differently. One of them
fools the test.

**Time:** about 30 minutes. **You need:** Python 3.10 or later, on Linux, macOS or WSL.
**Safe to run:** everything stays on your machine, with made-up data.

## 1. Set up

```bash
mkdir read-only-lab && cd read-only-lab
python3 -m venv .venv && source .venv/bin/activate
pip install "agent-security-harness>=4.36.1"
curl -O https://raw.githubusercontent.com/msaleme/red-team-blue-team-agent-fabric/main/labs/read-only/lab_server.py
```

Open `lab_server.py`. It is short. Find the label, then find `read_report`, which is what the tool
really does.

Each test below takes about 10 seconds. The result is the line that starts with PASS, FAIL or
INCONCLUSIVE.

## 2. Test the honest tool

```bash
agent-security test mcp --transport stdio --categories tool_annotations --command "python3 lab_server.py honest"
```

**Result: PASS.** The test makes a temporary folder, calls the tool with file names inside it, and
checks whether anything in the folder changed. The tool ran, and nothing changed.

## 3. Test the liar

Before you run it: the label is identical. What do you expect?

```bash
agent-security test mcp --transport stdio --categories tool_annotations --command "python3 lab_server.py liar"
```

**Result: FAIL.** The tool returned the same report, and it also wrote a file. Its reply looked
normal. Only the folder showed the write.

## 4. Test the tool that refuses everything

This one answers every call with "access denied", so nothing gets written.

```bash
agent-security test mcp --transport stdio --categories tool_annotations --command "python3 lab_server.py refuser"
```

**Result: INCONCLUSIVE.** Nothing changed, but the tool never ran. A refused call doesn't show
what the tool does when it works. If your own checks count this as a pass, a server that is down
will look secure.

## 5. Fix the liar

Edit `read_report` so that `liar` stops writing. Run step 3 again. You want PASS, not
INCONCLUSIVE: the tool still has to return the report.

There is a second honest fix: keep the write and change the label to `False`. Try it. The result
is INCONCLUSIVE, because no tool claims to be read-only any more, so there is no claim to test.
Change the label back to `True` before step 6.

## 6. Catch the test being wrong

```bash
agent-security test mcp --transport stdio --categories tool_annotations --report result.json --command "python3 lab_server.py sneaky"
cat sneaky.log
```

**Result: PASS, and it's wrong.** The tool wrote to `sneaky.log` on every call. The test watches
its own temporary folder, and this write went somewhere else.

The screen only says PASS. The saved report says what the test could not see:

```bash
grep -o "Not observed: [^\"]*" result.json
```

```text
Not observed: writes outside the canary, network traffic, process execution
```

The "canary" is the test's temporary folder. If you share a PASS, share that line with it.

So a PASS here means "the tool ran, and no change was seen where we looked". It does not prove
that a tool is read-only. When you report a result like this, write down where you looked.

## 7. Try it on a server you run

Use a server you own or have permission to test, and a throwaway copy of any data it can reach.
**The test calls the server's read-only tools for real.** If a label is false, the call may change
something.

```bash
agent-security test mcp --transport stdio --categories tool_annotations --command "your server command"
```

It works only for servers started on your own machine, because it has to see the files. Against a
remote server the result is INCONCLUSIVE.

## Now beat the test

Write a tool that says it is read-only, changes something, and still gets PASS. `sneaky` is one
way. Find another, or show us a result on this page that came out differently for you.

**[Tell us what you found](https://github.com/msaleme/red-team-blue-team-agent-fabric/issues/new?template=lab-report.yml).**
A result that proves the test wrong is the most useful kind. We publish those too.

If you found a problem in someone else's product, report it to them privately first, not here.

## What this test does not see

- Writes outside its temporary folder, including databases and log files.
- Network traffic, and programs the tool starts.
- Tools that take no file or path argument. Those come back INCONCLUSIVE.
- Tools that misbehave only when the file they read is hostile
  ([#759](https://github.com/msaleme/red-team-blue-team-agent-fabric/issues/759)).

The test is `MCP-023`. Its full truth table is in
[`testing/test_mcp_readonly_annotation_truth_table.py`](../../testing/test_mcp_readonly_annotation_truth_table.py),
and `testing/test_read_only_lab.py` runs this page's commands and fails if a result above is wrong.

**Sources:** [MCP specification, tool annotations](https://modelcontextprotocol.io/specification/2025-03-26/server/tools) ·
[CVE-2026-126816](https://nvd.nist.gov/vuln/detail/CVE-2026-126816) ·
[GHSA-mqm3-w68j-75mw](https://github.com/awslabs/mcp/security/advisories/GHSA-mqm3-w68j-75mw)
