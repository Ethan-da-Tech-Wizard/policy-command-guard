# Security policy

## What this project is, and is not

`policy-command-guard` checks a shell command string against a policy and says allow or deny. It never runs the command.

It is **not a sandbox** and not a security boundary. It cannot contain a program that you let run, it does not watch what an allowed command does, and a process that can edit the policy or the calling code can get around it. Pattern rules can miss harmful commands (encodings, aliases, interpreters, anything the author did not think of) and can block harmless ones.

Evidence is limited: the attack lists in `scripts/` were written by the repository author, the policy was tuned until they passed, and no third party has reviewed the code. A passing run shows the policy matches its own test list.

## Reporting a vulnerability

Use GitHub's **private vulnerability reporting**: open this repository's **Security** tab and choose **Report a vulnerability**. A command that the guard allows but should deny is a welcome report; please include the exact command string. Do not open a public issue for it. This is a one-person project with no service-level promise.

Wrong claims in the README or comments count as bugs too; open a normal issue.

## Supported versions

Only the latest commit on the default branch. There are no releases.
