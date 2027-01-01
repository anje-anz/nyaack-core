# What a reading requests

The requests leave from your computer, so the site sees your IP address. They carry the user agent `nyaack-local/<version>` with a link to this repository. Private and local addresses are refused.

## To the site

- The page, its redirects, its own scripts, the web manifest, and the sitemap.
- 13 files that should never be public, such as `/.env`, `/.git/HEAD` and `/backup.sql`. The core reads the first 512 characters to tell a real file from an error page, and leaves them out of the report. The full list is `SENSITIVE_PATHS` in [`src/checks/exposure.ts`](../src/checks/exposure.ts).
- The page with the `OPTIONS` and `TRACE` methods, to see what the server allows.
- The page again as a browser and as search engine bots, to compare the answers. These requests use the user agents of those programs.
- The mail policy at `mta-sts.<domain>`, when the domain has one.
- The home page of other hosts of the same domain, found in public certificates, to spot names that point to an abandoned service.

With `--passive`, the sitemap, the search for secrets in scripts, and the other hosts are left out.

## To other services

- Your DNS resolver, and Cloudflare DNS over HTTPS.
- Public RDAP servers, for the registration of the domain.
- Google's public list of certificate logs.
- Cert Spotter, for certificates, without `--passive`. Without a key it allows a few lookups an hour.
- The optional services in the [README](../README.md#optional-services), only when you set them. Each has its own terms.
