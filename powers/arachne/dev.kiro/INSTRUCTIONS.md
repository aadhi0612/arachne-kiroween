# Arachne

Arachne checks dependencies against live advisory data, builds a fix in a sandbox, runs five gates
(clean reinstall, build, independent rescan, test delta, policy) and opens a pull request with the evidence.

## Setup
1. Sign in at https://kiroween.withaadhi.com/app, connect a repository and create an access token.
2. Put it in the `ARACHNE_TOKEN` environment variable. Never paste it into chat or a committed file.
3. When Kiro asks to approve the `ARACHNE_TOKEN` variable, approve it and reconnect the server.

## Skills
- `triage-vulnerabilities`: what is exposed and what to fix first. Changes nothing.
- `fix-and-open-pr`: a proof-gated fix, then a pull request.
