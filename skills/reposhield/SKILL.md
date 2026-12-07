---
name: reposhield
description: 'Scan a project for security problems with RepoShield (OWASP Top 10, API Security Top 10 and Mobile Top 10: exposed secrets, injection, XSS, insecure configuration, vulnerable dependencies) and fix them one at a time, re-checking after each fix. Use when the user asks to check, audit or scan a project folder, a GitHub repository or a website for security problems or vulnerabilities, to fix RepoShield findings or the prompt from its "Fix it with your AI" button, or to make a project pass RepoShield. Also in Spanish ("revisa la seguridad de mi proyecto", "analiza con RepoShield", "arregla las vulnerabilidades").'
---

# RepoShield

RepoShield checks code against the OWASP Top 10 and explains each problem in plain language with how to fix it. Its checker runs the same scan as the website and the desktop app, without a browser, and everything stays on this computer: only the names and versions of the libraries are looked up in OSV.dev.

## Run the checker

Run the launcher in this skill's folder. It needs Node 18 or later.

```bash
node <this skill's folder>/scripts/check.mjs <target> --lang <es|en>
```

- `<target>`: the project folder (`.` for the current one), a GitHub repository (`user/repo` or its URL) or a website URL.
- `--lang`: the language the user writes in (`es` or `en`), so the report reaches them in it.
- Exit code: **0** no critical or high problem left, **1** some remain, **2** the scan failed (the message says why), **3** RepoShield is not installed.

If it exits with 3, ask the user before downloading anything, then install it with `git clone --depth 1 https://github.com/m00nl1ght212/RepoShield ~/.reposhield` and run it again. To update it later: `git -C ~/.reposhield pull --ff-only`.

Other options:

- `--types web,api,mobile`: the rules of those project types. Without it, they are guessed from the files.
- `--json`: the full report in JSON, when you need more detail about a finding.
- `--sarif`: SARIF for GitHub's Security tab. Write it to a file only if the user asks.
- `--no-osv`: do not look the libraries up in OSV.dev, for example with private packages.
- Private GitHub repositories need a `GITHUB_TOKEN` in the environment. Never ask the user to paste a token in the chat.

## Workflow

1. **Scan** the target and give the user the score, the grade and the problems by severity. If they only asked for a check, stop here and offer to fix them.
2. **Fix** the problems in the order the checker lists them, most severe first, one at a time:
   - Make the smallest change that solves each problem without changing what the application does.
   - If a key or password was already committed, removing it from the code is not enough: tell the user which ones to revoke and regenerate. Never write secrets in the chat.
   - If you think a finding is a false positive, explain why. If the user agrees, add `reposhield-ignore-next-line <rule> -- <reason>` as a comment on the line before it, or an entry with its reason in `.reposhield.json`.
   - Some findings are uncertain (`"conf": "low"` in `--json`): check them before changing anything.
   - If something can only be fixed or checked outside the code (server configuration, hosting headers, permissions), say so instead of inventing a fix.
   - Vulnerable libraries: update to the version the checker gives, then run the project's tests, since a new version can bring incompatible changes.
3. **Check** after each fix by running the checker again. Repeat until it exits with 0. Medium, low and informational problems do not block: fix them if the user wants.
4. **Summarize** what you changed, what the user must do by hand (revoke keys, hosting settings) and the score before and after. Do not commit unless the user asks.

For a website URL only the published site is scanned (HTTPS, headers, CSP, exposed files and libraries). Those fixes belong in the hosting, so tell the user what to change there.
