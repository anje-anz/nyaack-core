<a href="https://nyaack.app">
<picture>
  <source media="(prefers-color-scheme: dark)" srcset="assets/banner-dark.png">
  <img alt="nyaack. Compiler for the public surface of a domain." src="assets/banner-light.png">
</picture>
</a>

# nyaack core

The core of [nyaack.app](https://nyaack.app): the compiler that reads the public surface of a domain. Give it a URL or a host. It reads DNS, mail records, the TLS certificate, redirects, headers, and the page, runs 71 checks across five areas, and returns one report.

Every finding is classed as a fact, a hypothesis, or hygiene and carries a stable code, so a later reading can be compared with this one.

[Website](https://nyaack.app) · [Try an address](https://nyaack.app/try) · [Methodology](https://nyaack.app/method) · [Manifesto](https://nyaack.app/manifesto) · [Changelog](https://nyaack.app/changelog)

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="assets/report-dark.png">
  <img alt="A report in nyaack.app for example.com: a score for each area, then the subject and its facts." src="assets/report-light.png">
</picture>

<sub>The core's reading of example.com, as nyaack.app shows it.</sub>

## Run it

With Node.js 20.9 or later:

```sh
git clone https://github.com/anje-anz/nyaack-core.git
cd nyaack-core
npm install
npm run nyaack -- example.com
```

```text
https://example.com/
hybrid, compiled on this computer with nyaack 0.4.12-preview.1

Warning (3)
  SPF and DMARC: MX present without MTA-STS or TLS-RPT
  CAA records: No CAA record: any authority may issue certificates
  HTTP security headers: Missing headers: 5

Not configured (4)
  Server location: Server location is not configured
  Google Web Risk reputation: Google Web Risk unavailable
  OpenPhish feed reputation: OpenPhish is not configured
  Threat-intel consensus: No threat list is configured

71 checks. No finding is not proof that a site is safe.
```

| Option | What it does |
| --- | --- |
| `--json` | Prints the whole result. For JSON only: `npm run --silent nyaack -- example.com --json` |
| `--fail-on warning` or `critical` | Exits with `1` when something is at that level or above, for use in CI. |
| `--passive` | A shorter reading: DNS, TLS, redirects, headers, and the page. |

Exit codes: `0` read, `1` above the `--fail-on` level, `2` nothing could be read.

## Five areas of analysis

| Area | What it reads |
| --- | --- |
| **Host** | A record, nameservers, DNS history, DNSSEC validation, the TLS certificate (validity, expiry, name match, chain, key), IP, and subdomain takeover. |
| **Document** | Redirect chain, hidden redirects, headers, cookies, forms, status code, cloaking, phishing, SEO spam, and content signals. |
| **Exposure** | Sensitive files served over HTTP, and secrets in public JavaScript. |
| **Reputation** | Google Web Risk, OpenPhish, the name TLD, and the consensus across the feeds. |
| **Runtime** | With deep: behavior after load, late redirects, injected scripts, and supply chain. |

## Full list of checks

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="assets/checks-dark.png">
  <img alt="The full list of 71 checks, as on nyaack.app. The same names are in the table below." src="assets/checks-light.png">
</picture>

<sub>The list on nyaack.app. There, "account" marks the checks that need an account. In the core they run without one.</sub>

| Group | Checks | |
| --- | --- | --- |
| **DNS** | 17 | IP&nbsp;addresses · Nameservers · DNS&nbsp;changes · DNS&nbsp;provider · SPF&nbsp;and&nbsp;DMARC · MX&nbsp;record · MTA-STS · CAA&nbsp;record · DNSSEC · DNSSEC&nbsp;chain · Certificate&nbsp;Transparency · Certificate&nbsp;on&nbsp;this&nbsp;name · Registrar · Domain&nbsp;expiry · Creation&nbsp;date · Transfer&nbsp;lock · Second&nbsp;network&nbsp;point |
| **Certificate** | 9 | Certificate&nbsp;presented · Certificate&nbsp;expiry · Certificate&nbsp;issuer · Certificate&nbsp;and&nbsp;domain · TLS&nbsp;chain · Certificate&nbsp;key · Protocol&nbsp;and&nbsp;cipher · OCSP&nbsp;staple · Certificate&nbsp;log&nbsp;proof |
| **Redirects** | 3 | Redirect&nbsp;chain · Redirects&nbsp;to&nbsp;other&nbsp;sites · Hidden&nbsp;redirects |
| **Security** | 28 | Browser&nbsp;vs&nbsp;bot · Security&nbsp;headers · HSTS · CSP · CORS · Script&nbsp;integrity · External&nbsp;scripts&nbsp;and&nbsp;content · Payment&nbsp;surface · External&nbsp;content&nbsp;risk · Trackers&nbsp;and&nbsp;ads · Forms&nbsp;and&nbsp;sensitive&nbsp;data · Downloadable&nbsp;files · Cookie&nbsp;flags · Mixed&nbsp;content · Permissions-Policy · Cross-Origin-Opener-Policy · Cross-Origin-Resource-Policy · Exposed&nbsp;secret&nbsp;files · security.txt · Subdomain&nbsp;takeover · Secrets&nbsp;in&nbsp;JavaScript · Name&nbsp;shape · Name&nbsp;TLD · Google&nbsp;Web&nbsp;Risk&nbsp;\* · OpenPhish&nbsp;\* · Threat&nbsp;summary&nbsp;\* · SEO&nbsp;spam · Suspicious&nbsp;content |
| **Hosting** | 4 | Server&nbsp;IP · Hosting · Platform · Location&nbsp;of&nbsp;the&nbsp;seen&nbsp;IP&nbsp;\* |
| **Content** | 3 | Page&nbsp;fingerprint · Sitemap&nbsp;inventory · Web&nbsp;manifest&nbsp;/&nbsp;PWA |
| **Response** | 2 | HTTP&nbsp;response · Response&nbsp;time,&nbsp;one&nbsp;sample |
| **In the browser** | 5 | Behavior&nbsp;in&nbsp;the&nbsp;browser · Browser&nbsp;analysis · Redirects&nbsp;after&nbsp;load · Runtime&nbsp;scripts · Third-party&nbsp;scripts |

\* Uses an [optional service](#optional-services).

The 5 checks in the last group belong to **deep**. It opens the page in Chromium under three profiles: a desktop browser, Googlebot, and mobile AdsBot. Then it compares the final URL, status, title, and content hash. deep runs in nyaack.app, and its code is in [`src/runtime`](src/runtime).

## Optional services

The core works without any key. These add more sources:

| Variable | What it adds |
| --- | --- |
| `CERTSPOTTER_API_KEY` | More certificate lookups |
| `GOOGLE_WEB_RISK_API_KEY` | Google Web Risk |
| `OPENPHISH_FEED_URL` | OpenPhish. Its free feed is for non-commercial use. |
| `NYAACK_IPWHOIS=1` | Country and network of the server, from ipwho.is |
| `NYAACK_CRTSH=1` | crt.sh as a second certificate archive, for personal, non-commercial use |

## In this repository

| Path | What is there |
| --- | --- |
| [`src/checks`](src/checks) | The checks |
| [`src/runner.ts`](src/runner.ts) | Runs them and builds the result |
| [`src/area-scores.ts`](src/area-scores.ts) | The score of each area |
| [`src/runtime`](src/runtime) | deep, in the browser |
| [`src/cli.ts`](src/cli.ts) | The command |
| [`docs/requests.md`](docs/requests.md) | Every request a reading makes, and to whom |

This is a preview: names and types may still change. Read a site that is yours, or that you have permission to check.

[Contributing](CONTRIBUTING.md) · [Security](SECURITY.md) · [Apache-2.0](LICENSE) · [Name and logo](TRADEMARK.md)
