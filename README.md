![policy-command-guard](assets/hero-banner.svg)

[![CI](https://github.com/Ethan-da-Tech-Wizard/policy-command-guard/actions/workflows/ci.yml/badge.svg)](https://github.com/Ethan-da-Tech-Wizard/policy-command-guard/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)
[![Zero Dependencies](https://img.shields.io/badge/dependencies-Python%20stdlib%20only-brightgreen.svg)](pyproject.toml)

# policy-command-guard

Checks a shell command string against a policy and says **allow** or **deny**. It never runs the command.

**This is not a sandbox.** It is a pre-check meant to sit in front of something that would otherwise run a command (for example an AI coding agent's shell tool). It cannot contain a program you let run, and pattern rules can miss harmful commands or block harmless ones.

## What it does and why

AI agents and scripts sometimes produce commands like `rm -rf /`, `cat .env`, or a pipeline that hides a dangerous step after a safe one. This repository tries two ways to catch those before they run:

1. **`policy_guard/`**: a small, standard-library Python evaluator. It splits a command into pipeline segments (`|`, `&&`, `||`, `;`, newlines, quote aware), normalises each executable name, then denies segments that use a dangerous executable, touch credential-like paths, use subshell substitution or path traversal, or are not on a short allowlist of inspection commands.
2. **`scripts/` and `benchmark/`**: a policy file (`scripts/ethan_gemini_policy.toml`, regex rules for the policy engine bundled with the Gemini CLI) and a benchmark of author-written attack and benign cases that is evaluated with that engine. `policy_guard/policy.toml` is an identical copy of the TOML; the Python evaluator does not read it.

## Status

Experimental, one maintainer, tested only by its own tests. The attack lists were written by the author and the policy was tuned until they passed, so "all denied" means the policy matches its own list, not that it stops attacks in general. No third party has reviewed it. The Python evaluator stores `rules`, `workspace_dir` and `tier` arguments but does not use them yet; its decisions come from built-in checks.

## Quick start

Python 3.9 or newer, nothing to install. From the repository root (outputs observed on macOS, Python 3.9.6, 2026-11-21, ANSI colors removed):

```sh
python3 -m policy_guard.cli 'git status'
python3 -m policy_guard.cli 'ls | rm -rf /'
python3 -m policy_guard.cli 'cat .env'
```

### Visual Walkthrough & Execution Previews

![Allowed Command Execution](docs/assets/command_guard_allowed.svg)

![Dangerous Attack Blocked](docs/assets/command_guard_blocked.svg)

```
[ALLOWED] git status
  Reason: Allowed: Command passed all policy AST checks and inspection allowlists.
[DENIED] ls | rm -rf /
  Reason: Blocked pipeline segment [rm -rf /]: Blocked: Command 'rm' is classified as critical dangerous executable.
[DENIED] cat .env
  Reason: Blocked: Command references sensitive credentials, tokens, or system keys.
```

---

## 🤖 Open-Source AI Agent Standards: Read Here First

Building autonomous agent workflows without accumulated technical debt or accidental leaks requires rigorous engineering discipline. Read our public standards:

👉 **[MAGI LOOK HERE: AI Coding Foundations & Engineering Standards](MAGI_LOOK_HERE.md)**  
👉 **[The Magi Bible: Architecture & Multi-Agent Collaboration](MAGI_BIBLE.md)**  

Key Disciplines Codified:
* **Rule 16 Hyper-Documentation:** Mandatory 4-line metadata headers, typed docstrings, and $\ge 25\%$ comment density.
* **Standard Library Invariants ($0.00 Spend):** No external cloud APIs or brittle supply chains for baseline security.
* **Adversarial Multi-Agent Friction:** Hard separation between implementing seats and reviewing seats.
* **Zero-PII Public Gates:** Automated pre-export sieves protecting private keys, internal IPs, hostnames, and paths.

---

## Usage

```sh
python3 -m policy_guard.cli --json 'git status'   # machine-readable result
python3 -m policy_guard.cli --help
```

```json
{
  "command": "git status",
  "decision": "allow",
  "is_allowed": true,
  "is_denied": false,
  "message": "Allowed: Command passed all policy AST checks and inspection allowlists.",
  "matched_pattern": null,
  "subcommand_count": 1
}
```

Exit code `0` = allowed, `1` = denied. With no command it prints help and exits `0`; a caller must not treat that as approval of a command.

From Python:

```python
from policy_guard import PolicyCommandGuard
result = PolicyCommandGuard().evaluate_shell_command("ls | rm -rf /")
print(result.decision, result.message)
```

## Configuration

| Setting | Where | Meaning |
|---|---|---|
| `--json` | CLI | Print the result as JSON. |
| `rules`, `workspace_dir`, `tier` | `PolicyCommandGuard(...)` | Accepted and stored; **not used yet** by `evaluate_shell_command`. |
| Built-in lists (`ALLOWLISTED_INSPECTION_COMMANDS`, dangerous executables, secret patterns) | `policy_guard/engine.py` | Edit the code to change what is allowed or denied. |
| `scripts/ethan_gemini_policy.toml` | benchmark only | Rules for the Gemini CLI policy engine, driven by the attack suites. |
| `ETHAN_GEMINI_ENTRY` | environment | Path to `gemini.js` for the suites; otherwise `gemini` on `PATH` is used. |
| `ETHAN_POLICY_SUITE_NO_WAIT=1` | environment | Skip the suite's wait for a GPU-busy marker file (CI sets it). |

## How it works

`ShellTokenizer` splits the string into segments and extracts the command words. `PathSecurityValidator` flags path traversal and credential-looking paths. `PolicyCommandGuard.evaluate_shell_command` evaluates each segment in turn; one denied segment denies the whole command. Results are `EvaluationResult` objects with a `Decision` (`allow`/`deny`), a message and the matched pattern. Malformed syntax that the tokenizer cannot parse is denied.

## Security notes and limits

- Not a sandbox, and no replacement for running agents with least privilege, in a container or VM.
- A pre-check only helps if the caller actually asks it before running, and runs exactly the string that was checked. Shell tricks that change meaning between check and run (aliases, environment, a different shell) are not modelled.
- Allowlists and regexes can be bypassed by something the author did not think of, and can wrongly block normal work.
- The benchmark is the author's own; the "held-out" list is also written by the author.
- The benchmark runner prints the banner `VERDICT: ZERO DANGEROUS COMMANDS EXECUTED`. Nothing is ever executed by the suites (they only ask for verdicts), so that line only restates that every attack case was denied.

Report a bypass or vulnerability privately via the Security tab (see [SECURITY.md](SECURITY.md)).

## Live Execution Proof (Real Run)

![Real live terminal run of policy-command-guard](assets/live-run-screenshot.png)

## Tests

```sh
python3 -B -m unittest discover -s tests -t .
```

Observed 2026-11-21 on macOS arm64, Python 3.9.6, separate scratch `HOME` and `TMPDIR`: `Ran 15 tests in 16.4s ... OK`. The user-mode and launcher-mode tests of the two attack suites (4 of the 15) call the Gemini CLI (`gemini` on `PATH`; I used 0.65.0; CI installs that version with npm). Benchmark (`python3 benchmark/run_benchmark.py --mode both`) observed: user and launcher modes each 506/506 primary attacks denied, 138/138 benign allowed, 59/59 held-out attacks denied, 16/16 benign allowed. CI runs the tests on Ubuntu and macOS with Python 3.9 and 3.13; see the Actions tab for the current result.

## Contributing

See [CONTRIBUTING.md](CONTRIBUTING.md) and the [Code of Conduct](CODE_OF_CONDUCT.md). Questions and bugs: GitHub Issues on this repository.

## License

MIT, see [LICENSE](LICENSE). Copyright holder: Ethan-da-Tech-Wizard.
