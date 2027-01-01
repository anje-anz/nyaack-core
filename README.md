# nyaack core

The engine behind [nyaack.app](https://nyaack.app). Give it a domain and it reads what anyone can read from outside: DNS, mail records, TLS, certificates, redirects, headers, and the page itself. It writes down what it found, and what it could not read.

**This is a preview.** You can read the code, run it from source, and open issues. It is not on npm yet, and names and types may still change.

## Try it

You need Node.js 20.9 or later.

```sh
git clone https://github.com/anje-anz/nyaack-core.git
cd nyaack-core
npm install
npm run nyaack -- example.com
```

```text
https://nyaack.app/
hybrid, compiled on this computer with nyaack

Warning (6)
  SPF and DMARC: MX present without MTA-STS or TLS-RPT
  CAA records: No CAA record: any authority may issue certificates
  DNSSEC: DNSSEC: no DS record on the apex
  Different answers to bots: User agents get different answers (check for SEO cloaking)
  HTTP security headers: Missing headers: 1
  CSP: no script-src

Not read (1)
  Web manifest / PWA: Web manifest not read
```

That is our own site on 1 January 2027, shortened at the end. Some of it is still on our list.

| Option | What it does |
| --- | --- |
| `--passive` | DNS, TLS, redirects, headers and the page. No certificate archives, sitemap or scripts. |
| `--json` | Prints the whole result. Use `npm run --silent nyaack -- example.com --json` to get only JSON. |
| `--fail-on warning` or `critical` | Exits with `1` when something is at that level or above. |

Exit codes: `0` read, `1` above the `--fail-on` level, `2` nothing could be read.

## What it does not do

- It does not log in, scan ports, guess passwords, send exploits, or crawl a site.
- It does not say that a site is safe. A check that could not be read is listed as not read. It never counts as passed.
- It refuses private and local addresses.

## What the other side sees

The requests leave from your computer, so the site sees your IP address. They carry the user agent `nyaack-local/<version>` with a link to this page.

Besides the page, a scan asks for a few things an owner may notice in the logs. All of this also happens with `--passive`, except the last point:

- 13 files that should never be public, such as `/.env`, `/.git/HEAD` and `/backup.sql`. It reads the first 512 characters to tell a real file from an error page, and the report does not contain them. The full list is `SENSITIVE_PATHS` in `src/checks/exposure.ts`.
- The page with the `OPTIONS` and `TRACE` methods, to see what the server allows.
- The home page of other hosts of the same domain, found in public certificates, to spot names that point to an abandoned service.

One more check is different. To find pages that show one thing to people and another to search engines, it asks for the page again as Chrome and as Googlebot, and compares the answers.

Scan sites that are yours, or that you have permission to check.

## Outside services

A scan uses your DNS resolver, public RDAP servers, Cloudflare DNS over HTTPS, Google's public list of certificate logs, and, without `--passive`, Cert Spotter. Without a key, Cert Spotter allows only a few lookups an hour.

These stay off until you set them, and a check whose service is off says so:

| Variable | Service |
| --- | --- |
| `CERTSPOTTER_API_KEY` | More Cert Spotter lookups |
| `GOOGLE_WEB_RISK_API_KEY` | Google Web Risk |
| `OPENPHISH_FEED_URL` | OpenPhish feed. Its free feed is not for commercial use. |
| `NYAACK_IPWHOIS=1` | Country and network of the server, from ipwho.is |
| `NYAACK_CRTSH=1` | crt.sh as a second certificate archive, for personal, non-commercial use |

Each service has its own terms. Read them before you turn one on.

## Not here yet

- A package on npm.
- An MCP server that runs on your computer.
- deep, the mode that opens the page in a browser, as a command. Its code is in `src/runtime`.
- A desktop app.

Accounts, monitoring and hosted deep scans are part of nyaack.app and are not in this repository.

## Work on it

```sh
npm run typecheck
npm test
npm run test:browser   # needs: npx playwright install chromium
```

See [CONTRIBUTING.md](CONTRIBUTING.md). Report a security problem as described in [SECURITY.md](SECURITY.md).

## License

[Apache-2.0](LICENSE). The license covers the code, not the nyaack name and logo: see [TRADEMARK.md](TRADEMARK.md).
