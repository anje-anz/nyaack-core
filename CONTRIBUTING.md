# Contributing

Issues and pull requests are welcome. For anything larger than a fix, open an issue first, so nobody writes code that will not fit.

## What belongs here

- Checks that read public information about one domain or one page.
- Fewer false alarms, clearer reasons, better handling of failed reads.

## What does not

- Port scans, exploits, password guessing, crawling, or anything that needs access to the target.
- A verdict that a site is safe.
- Accounts, billing, monitoring and storage. Those belong to nyaack.app.

## Rules for a check

- A failed read is reported as not read. It is never a pass and never a finding.
- Critical needs two strong signals of different kinds.
- Every outcome has a stable `reason` code. Texts are in English.
- All network reads go through the helpers in `src/security.ts`, `src/dns.ts` and `src/scan-scope.ts`, so private addresses stay blocked and a scan can be stopped.
- A new outside service stays off by default, and the pull request links its terms.
- Each change comes with a test. Do not put real credentials or personal data in one.

## Sign your commits

We use the [Developer Certificate of Origin](https://developercertificate.org/). Add a sign-off to each commit with `git commit -s`. It says that you wrote the change, or have the right to submit it under Apache-2.0.

The core is developed together with nyaack.app, and releases are copied here. An accepted change may therefore arrive in a later commit, with you credited as its author.
