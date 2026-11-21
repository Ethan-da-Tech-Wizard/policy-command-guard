# Contributing

Small, one-maintainer project; the process is light.

## Useful contributions

1. A command the guard allows but should deny (or the reverse), with the exact string. Dangerous bypasses go through [SECURITY.md](SECURITY.md), not public issues.
2. Bug reports with a reproduction: command, Python version, OS, raw output.
3. Corrections to a README or comment the code or tests do not support.
4. Small pull requests that change one thing and add a test case.

## Ground rules

- The Python evaluator (`policy_guard/`) uses only the standard library. Python 3.9 and newer; CI runs 3.9 and 3.13.
- Tests: `python3 -B -m unittest discover -s tests -t .` from the repository root. The attack suites need the Gemini CLI (`npm install -g @google/gemini-cli@0.65.0`); see the README.
- A new attack or benign case goes in the dataset in `scripts/ethan_policy_bypass_suite.py` and keeps the counts in `tests/` in step. Do not weaken a test to make a policy change pass; say why if an expected verdict changes.
- Use fake values (`example.com`, `/home/u`); no real hostnames, usernames, tokens or addresses, even in attack strings. Build key-shaped strings from pieces at run time.
- Numbers in docs must come from a real run. Say if an AI agent helped write your change.

By contributing you agree your contribution is licensed under the MIT license in [LICENSE](LICENSE). Please follow the [Code of Conduct](CODE_OF_CONDUCT.md).
