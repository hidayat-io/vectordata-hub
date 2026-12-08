# VectorData Hub — $0 Fixed-Burn Web Funnel & Email Deliverability Grader

Static B2B micro-tool hub and growth funnel for **VectorData Studio** (`https://apify.com/vectordata-studio`).

- **Zero backend / $0 monthly hosting:** 100% static HTML, CSS, and vanilla ES Modules.
- **Pure Client-Side DNS-over-HTTPS:** Runs live MX, SPF (RFC 7208 lookup counter), DMARC, DKIM, BIMI, and MTA-STS audits directly in the browser via `https://cloudflare-dns.com/dns-query` (`Accept: application/dns-json`).
- **XSS-Safe DOM Rendering:** All DNS strings and user inputs are rendered exclusively via `document.createElement` and `.textContent` (`innerHTML` is never used).
- **Full 10-Actor Catalog:** Showcases all 10 VectorData Studio Apify Store & MCP Actors with exact Pay-Per-Event pricing and direct links.

---

## 1-Minute Deployment ($0/mo)

No build step (`npm run build` is not needed) and no environment variables are required.

### Option A: Cloudflare Pages (Recommended — Unlimited Bandwidth, $0/mo)

1. Push/connect your repository to Cloudflare Pages **or** deploy directly via Wrangler CLI:
   ```bash
   npx wrangler pages deploy web-tools/vectordata-hub --project-name=vectordata-hub
   ```
2. In the Cloudflare Pages dashboard (if using Git integration):
   - **Build command:** *(leave empty)*
   - **Build output directory:** `web-tools/vectordata-hub`
3. Your hub is live at `https://vectordata-hub.pages.dev` (custom domain optional, SSL automatic).

### Option B: GitHub Pages ($0/mo)

1. Open **Repository Settings -> Pages**.
2. Set **Source** to **Deploy from a branch** (or publish `web-tools/vectordata-hub` via GitHub Actions `actions/upload-pages-artifact` with `path: web-tools/vectordata-hub`).
3. Visit `https://<username>.github.io/<repo>/`.

### Option C: Vercel ($0/mo Hobby)

```bash
npx vercel web-tools/vectordata-hub --prod
```
Select **Other** framework preset and leave the build command empty.

---

## Local Preview & Verification

Serve locally with any static HTTP server (required for ES Module imports):

```bash
npx serve web-tools/vectordata-hub
# or: python3 -m http.server 8080 --directory web-tools/vectordata-hub
```

Run the automated test & security verification suite:

```bash
node web-tools/vectordata-hub/test-verify.mjs
```
