# SecuLens — Website Security Analyzer

SecuLens is a Vercel-ready Next.js application that passively checks HTTP response security headers on public websites. It reports a baseline score and gives practical remediation suggestions.

## What it checks

- HTTPS use and Strict-Transport-Security
- Content-Security-Policy
- X-Content-Type-Options
- Clickjacking protection (X-Frame-Options / CSP `frame-ancestors`)
- Referrer-Policy
- Permissions-Policy
- Cross-Origin-Opener-Policy
- Cross-Origin-Resource-Policy

The scanner uses a GET request but destroys the response stream as soon as headers arrive. It does not download page content, crawl pages, submit forms, or attempt exploits.

## Requirements

- Node.js 20.9 or newer
- npm

## Run locally

```bash
npm install
npm run dev
```

Open [http://localhost:3000](http://localhost:3000).

## Production build

```bash
npm run build
npm run start
```

## Deploy to Vercel

1. Push this project to a GitHub repository.
2. In Vercel, choose **Add New → Project** and import the repository.
3. Keep the detected Next.js framework preset and default build settings.
4. Deploy. No environment variables or external database are required for this MVP.

You can also deploy from the project directory with the Vercel CLI:

```bash
npx vercel
```

## Security notes

- Only `http:` and `https:` URLs on standard ports are accepted.
- URLs with credentials, IP-literal targets, local/reserved hostnames, and DNS results containing non-public addresses are rejected.
- Redirects are followed manually, with the same validation applied at every hop and a strict redirect limit.
- The validated DNS address is pinned for each outbound request to reduce DNS-rebinding risk. TLS certificate verification remains enabled and uses the original hostname.
- Per-request and total scan timeouts are enforced.
- Only a small allowlist of response headers is returned to the browser.

This is a learning/demo-grade passive analyzer, not a penetration-testing product or a complete security audit. The in-memory application itself does not provide distributed rate limiting; before public production use, add a persistent rate limiter (for example, Upstash Redis), request quotas, monitoring, and abuse controls. Scan only systems you own or are authorized to assess.

## Scoring

Pass = 100 points, warning = 60 points, fail = 0 points. The score is the rounded average of evaluated checks; not-applicable checks are excluded. This is a heuristic indicator, not a formal risk rating or compliance certification.
