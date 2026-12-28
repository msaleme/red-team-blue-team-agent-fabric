# Governance

This describes how the project runs today, and how that can change.

## Today

There is one maintainer, [@msaleme](https://github.com/msaleme), who has the final say on what is
merged and released. Every change to `main` is a pull request that needs a maintainer's approval.

Much of the code is written with AI coding agents. Agents open pull requests under their own
GitHub App identity and are not code owners, so an agent cannot approve its own work. See the
AI-Generated Code Policy in [SECURITY_POLICY.md](SECURITY_POLICY.md).

## Roles

| Role | How you get there | What you can do |
|---|---|---|
| **User** | Run the harness | Report results, disagree with a verdict, ask questions |
| **Contributor** | Have a pull request merged | Be credited in `CONTRIBUTING.md` |
| **Reviewer** | Several good contributions or reviews in one area, then an invitation | Be asked to review changes in that area |
| **Maintainer** | Sustained work as a reviewer, then an invitation | Approve and merge changes, and share release decisions |

The project is looking for reviewers and a second maintainer. If that interests you, say so in an
issue or a pull request.

## How decisions are made

- **Small changes** are decided in the pull request.
- **New test families and changes to what PASS, FAIL or INCONCLUSIVE mean** start as an issue, so
  people can object before the work is done.
- **A verdict is decided by the specification and the evidence**, not by who is asking. Anyone who
  operates a system the harness tests must say so when proposing a change that affects it.
- **If you disagree with a decision**, reply on the issue with the evidence. The answer, and the
  reason for it, belong on that issue where others can read them.

When there is a second maintainer, this file will be updated to say how ties are settled.

## Independence

Using the harness, contributing to it and reproducing its results are three different things, and
the project does not describe one as another. Nobody is listed as endorsing the project unless
they have said so. See [docs/EVIDENCE-CLASS-TAXONOMY.md](docs/EVIDENCE-CLASS-TAXONOMY.md).

## Changing this document

Open a pull request.
