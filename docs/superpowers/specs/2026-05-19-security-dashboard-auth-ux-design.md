# Security Dashboard — Container-Based Architecture & Feature Polish Design

**Date:** 2026-05-19
**Status:** Approved for implementation
**Branch:** `feature/security-dashboard` (continues existing work)

---

## Context

The existing `feature/security-dashboard` branch implements a SvelteKit SPA on GitHub Pages that reads `security-data` (private repo) via GitHub Contents API with a fine-grained PAT stored in `sessionStorage`.

This spec replaces the deployment model with a container-based architecture integrated into the yantra stack, eliminates all credential management for the user, and adds three UI improvements.

### Auth strategy decision record

**Chosen: GitHub App (server-side) + Google OAuth (oauth2-proxy) + yantra/Tailscale**

- GitHub App `devsecops-automator` (App ID: 3767249) already exists and is installed on `security-data`
- Private key stored in yantra sops secrets — never exposed to the browser
- SvelteKit runs with `adapter-node`; server-side load functions fetch data using GitHub App installation tokens
- Access gated by oauth2-proxy (Google SSO) already running in the yantra stack
- Accessible locally at `http://localhost:${DEVSECOPS_PORT}` and via Tailscale at `https://yantra.tail6cac33.ts.net/devsecops/`

**Rejected: Fine-grained PAT + GitHub Pages**
GitHub Pages is public — baking security posture data into a public static site exposes CVE details. PATs require manual renewal.

**Rejected: Device Flow OAuth**
Classic OAuth tokens require `repo` scope (read+write all repos). Blast radius worse than PAT approach.

**Rejected: Cloudflare Workers / Access**
Unnecessary complexity — yantra stack + oauth2-proxy already provides the same auth guarantee with zero additional infra.

### Architecture

```
Browser
  → https://yantra.tail6cac33.ts.net/devsecops/   (Tailscale Funnel)
  → oauth2-proxy:4180   (Google SSO gate, already running)
  → devsecops:5050      (SvelteKit adapter-node container)
      → GitHub App JWT → installation token → security-data Contents API
      ← posture + history JSON
  ← rendered dashboard

Break-glass (no Tailscale):
  → http://localhost:5050   (direct, host-only)
```

---

## Scope

Three UI features added, deployment model replaced:

1. **Container deployment** — SvelteKit adapter-node, yantra `devsecops` component, oauth2-proxy upstream, Tailscale route
2. **Per-repo trend lines** — inline sparkline per repo row in PostureOverview
3. **Finding detail accordion** — expand-in-place description for each finding in ToolDrilldown
4. **Alert/notification banner** — localStorage baseline, banner for new critical/high findings since last dismissal

Removed from previous spec: `TokenGate.svelte`, `validateToken()`, PAT creation link — replaced entirely by server-side GitHub App auth.

---

## File Map

### devsecops repo (`dashboard/`)

| File | Change |
|------|--------|
| `dashboard/svelte.config.js` | Switch to `adapter-node`; set `paths.base = '/devsecops'` |
| `dashboard/src/lib/server/github-app.ts` | New: GitHub App installation token generation (server-only) |
| `dashboard/src/routes/+page.server.ts` | New: server load — fetches posture + history using GitHub App token |
| `dashboard/src/routes/+page.svelte` | Update: remove TokenGate, wire AlertBanner, remove auth state |
| `dashboard/src/lib/components/PostureOverview.svelte` | Add per-repo inline sparklines from `history[].by_repo` |
| `dashboard/src/lib/components/ToolDrilldown.svelte` | Add accordion state; expand `description` on click |
| `dashboard/src/lib/components/AlertBanner.svelte` | New: localStorage baseline, new-findings banner with dismiss |
| `dashboard/Dockerfile` | New: Node.js container for the built SvelteKit app |

### MyLocalLLM repo

| File | Change |
|------|--------|
| `components/devsecops.yaml` | New: yantra component definition (on-demand, dashboard role) |
| `docker-compose.yml` | Add `devsecops` service |
| `serve-config-yantra.json` | No change needed — `/devsecops/` falls through to `/` → oauth2-proxy |
| `docker-compose.yml` (oauth2-proxy) | Add `--upstream=http://127.0.0.1:5050/devsecops/` |
| `.env` | Add `DEVSECOPS_PORT=5050` |
| `scripts/write-secrets.sh` | Add `DEVSECOPS_APP_ID` + `DEVSECOPS_APP_PRIVATE_KEY` writes |
| `secrets.enc.yaml` | Add `DEVSECOPS_APP_ID`, `DEVSECOPS_APP_PRIVATE_KEY`, `DEVSECOPS_INSTALLATION_ID` (via `make secrets-edit`) |
| `.yantra/operations.yaml` | Add `security` operation → `[devsecops]` |

---

## Feature 1: Server-Side GitHub App Auth

### `dashboard/src/lib/server/github-app.ts` (new, server-only)

```typescript
const APP_ID = process.env.DEVSECOPS_APP_ID!;
const PRIVATE_KEY = process.env.DEVSECOPS_APP_PRIVATE_KEY!.replace(/\\n/g, '\n');
const INSTALLATION_ID = Number(process.env.DEVSECOPS_INSTALLATION_ID!);

// Token cache — reuse until 5 minutes before expiry
let cachedToken: { value: string; expiresAt: number } | null = null;

export async function getInstallationToken(): Promise<string> {
  const now = Date.now();
  if (cachedToken && cachedToken.expiresAt - now > 5 * 60 * 1000) {
    return cachedToken.value;
  }

  const jwt = await generateAppJWT(APP_ID, PRIVATE_KEY);
  const res = await fetch(
    `https://api.github.com/app/installations/${INSTALLATION_ID}/access_tokens`,
    {
      method: 'POST',
      headers: {
        Authorization: `Bearer ${jwt}`,
        Accept: 'application/vnd.github+json',
      },
    }
  );
  if (!res.ok) throw new Error(`GitHub App token mint failed: ${res.status}`);
  const { token, expires_at } = await res.json();
  cachedToken = { value: token, expiresAt: new Date(expires_at).getTime() };
  return token;
}

async function generateAppJWT(appId: string, privateKey: string): Promise<string> {
  const now = Math.floor(Date.now() / 1000);
  const header = { alg: 'RS256', typ: 'JWT' };
  const payload = { iat: now - 60, exp: now + 540, iss: appId };

  const encode = (obj: object) =>
    btoa(JSON.stringify(obj)).replaceAll('+', '-').replaceAll('/', '_').replace(/=+$/, '');

  const unsigned = `${encode(header)}.${encode(payload)}`;

  const key = await crypto.subtle.importKey(
    'pkcs8',
    pemToDer(privateKey),
    { name: 'RSASSA-PKCS1-v1_5', hash: 'SHA-256' },
    false,
    ['sign']
  );
  const sig = await crypto.subtle.sign('RSASSA-PKCS1-v1_5', key, new TextEncoder().encode(unsigned));
  const sigB64 = btoa(String.fromCharCode(...new Uint8Array(sig)))
    .replaceAll('+', '-').replaceAll('/', '_').replace(/=+$/, '');

  return `${unsigned}.${sigB64}`;
}

function pemToDer(pem: string): ArrayBuffer {
  const b64 = pem.replace(/-----[^-]+-----/g, '').replace(/\s/g, '');
  const bin = atob(b64);
  const buf = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) buf[i] = bin.charCodeAt(i);
  return buf.buffer;
}
```

### `dashboard/src/routes/+page.server.ts` (new)

```typescript
import type { PageServerLoad } from './$types';
import { getInstallationToken } from '$lib/server/github-app';
import { error } from '@sveltejs/kit';

const OWNER = 'Scorp10N';
const REPO = 'security-data';
const BASE = `https://api.github.com/repos/${OWNER}/${REPO}/contents`;

async function ghFetch(path: string, token: string) {
  const res = await fetch(`${BASE}${path}`, {
    headers: { Authorization: `Bearer ${token}`, Accept: 'application/vnd.github.raw+json' },
  });
  if (!res.ok) throw new Error(`GitHub API ${path}: ${res.status}`);
  return res.json();
}

export const load: PageServerLoad = async () => {
  let token: string;
  try {
    token = await getInstallationToken();
  } catch (e) {
    throw error(502, 'Could not authenticate with GitHub App');
  }

  const [posture, history] = await Promise.allSettled([
    ghFetch('/posture/snapshot-latest.json', token),
    ghFetch('/posture/history.json', token),
  ]);

  return {
    posture: posture.status === 'fulfilled' ? posture.value : null,
    history: history.status === 'fulfilled' ? history.value : [],
    postureError: posture.status === 'rejected' ? posture.reason?.message : null,
    historyError: history.status === 'rejected' ? history.reason?.message : null,
  };
};
```

### `dashboard/svelte.config.js` changes

```javascript
import adapter from '@sveltejs/adapter-node';

const config = {
  kit: {
    adapter: adapter(),
    paths: {
      base: '/devsecops',
    },
  },
};

export default config;
```

---

## Feature 2: Per-Repo Trend Lines

### Data

`history: PostureSnapshot[]` passed from server load. Each snapshot has `by_repo: Record<string, Summary>`. Sparkline score:

```
score = critical × 10 + high × 3 + medium
```

### Layout

In `PostureOverview.svelte`, each repo row becomes a three-column flex:

```
[repo name]    [severity pills]    [sparkline 80×24px]
```

Sparkline is an inline `<svg>` path derived from `history.map(s => s.by_repo[repo])`. If a snapshot has no data for a repo (repo added mid-history), treat as score 0. Minimum 2 points to draw a line; otherwise omit the SVG.

Color: red (`#dc2626`) if latest score > 0, green (`#16a34a`) if score = 0.

---

## Feature 3: Finding Detail Accordion

### Data

`Finding.description: string` exists in the type and is populated by `normalize_findings.py` but never displayed.

### Behaviour

In `ToolDrilldown.svelte`, each finding `<li>` becomes clickable. Click toggles `expanded` state (per-finding `Set<string>` keyed by `f.id`). When expanded:

```
[severity dot]  [title]  [package@version → fix_version]     ▼
  Description text here, wrapping to multiple lines.
  [→ Advisory link if f.url exists]
```

When collapsed:
```
[severity dot]  [title]  [package@version → fix_version]     ▶
```

Accordion uses CSS `max-height` transition for smooth open/close.

---

## Feature 4: Alert/Notification Banner

### Baseline

On each page load, compare `posture.total` against a `localStorage` baseline keyed `security-dashboard:baseline`:

```typescript
interface Baseline {
  critical: number;
  high: number;
  snapshot_date: string; // posture.generated_at
}
```

### Banner logic

Show `AlertBanner` if:
- `posture.total.critical > baseline.critical` OR `posture.total.high > baseline.high`
- AND baseline exists (no banner on first ever load — set baseline silently instead)

Banner content:
```
⚠ New findings since [baseline.snapshot_date]:
  +N critical  +M high
[Dismiss]
```

Dismiss: updates `localStorage` baseline to current counts + current `generated_at`. Banner disappears.

First load (no baseline): silently write current counts as baseline. No banner shown.

### `AlertBanner.svelte` props

```typescript
let {
  current,   // Summary
  baseline,  // Baseline | null
  onDismiss, // () => void
}: { current: Summary; baseline: Baseline | null; onDismiss: () => void } = $props();
```

---

## Dockerfile (`dashboard/Dockerfile`)

```dockerfile
FROM node:22-alpine AS builder
WORKDIR /app
COPY package*.json ./
RUN npm ci
COPY . .
RUN npm run build

FROM node:22-alpine
WORKDIR /app
COPY --from=builder /app/build ./build
COPY --from=builder /app/package*.json ./
RUN npm ci --omit=dev
ENV PORT=3000 \
    HOST=0.0.0.0 \
    NODE_ENV=production
EXPOSE 3000
CMD ["node", "build"]
```

---

## Yantra Integration

### `components/devsecops.yaml` (new in MyLocalLLM)

```yaml
name: devsecops
description: DevSecOps security posture dashboard — CVE tracking and trend visualization
role: dashboard
lifecycle: on-demand
profile: devsecops
services:
  - devsecops
owned_services:
  - devsecops
depends_on: []
port: 5050
open:
  url: http://localhost:5050/devsecops
test:
  suite: null
credentials:
  bifrost_virtual_key: false
  providers: []
secrets:
  - devsecops_app_id
  - devsecops_app_private_key
  - devsecops_installation_id
default_enabled: false
```

### `docker-compose.yml` addition (MyLocalLLM)

```yaml
  devsecops:
    image: devsecops:latest
    container_name: devsecops
    build:
      context: ~/Projects/devsecops/dashboard
      dockerfile: Dockerfile
    restart: unless-stopped
    ports:
      - "${DEVSECOPS_PORT:-5050}:3000"
    environment:
      - DEVSECOPS_APP_ID_FILE=/run/secrets/devsecops_app_id
      - DEVSECOPS_APP_PRIVATE_KEY_FILE=/run/secrets/devsecops_app_private_key
      - DEVSECOPS_INSTALLATION_ID_FILE=/run/secrets/devsecops_installation_id
    secrets:
      - devsecops_app_id
      - devsecops_app_private_key
      - devsecops_installation_id
    profiles:
      - devsecops
```

Add to top-level `secrets:` block:
```yaml
  devsecops_app_id:
    file: /dev/shm/mylocallm-secrets/devsecops_app_id
  devsecops_app_private_key:
    file: /dev/shm/mylocallm-secrets/devsecops_app_private_key
  devsecops_installation_id:
    file: /dev/shm/mylocallm-secrets/devsecops_installation_id
```

### `github-app.ts` secret reading

The server reads secrets from files (Docker secrets pattern). Update `github-app.ts` to read from file paths:

```typescript
import { readFileSync } from 'node:fs';

function readSecret(envVar: string): string {
  const filePath = process.env[`${envVar}_FILE`];
  if (filePath) return readFileSync(filePath, 'utf8').trim();
  const val = process.env[envVar];
  if (!val) throw new Error(`Missing secret: ${envVar}`);
  return val;
}

const APP_ID = readSecret('DEVSECOPS_APP_ID');
const PRIVATE_KEY = readSecret('DEVSECOPS_APP_PRIVATE_KEY').replace(/\\n/g, '\n');
const INSTALLATION_ID = Number(readSecret('DEVSECOPS_INSTALLATION_ID'));
```

### oauth2-proxy update (MyLocalLLM `docker-compose.yml`)

Add second upstream to oauth2-proxy command:
```yaml
      --upstream=http://127.0.0.1:${DEVSECOPS_PORT:-5050}/devsecops/
```

oauth2-proxy routes `/devsecops/*` to the devsecops container after Google auth. No serve-config change needed — `/devsecops/` falls through to the `/` catch-all which already proxies to oauth2-proxy.

### `.yantra/operations.yaml` addition

```yaml
  security:
    components: [devsecops]
    description: DevSecOps security posture dashboard
```

### `scripts/write-secrets.sh` additions

```bash
printf '%s' "$DEVSECOPS_APP_ID" > "$SECRETS_DIR/devsecops_app_id"
printf '%s' "$DEVSECOPS_APP_PRIVATE_KEY" > "$SECRETS_DIR/devsecops_app_private_key"
printf '%s' "$DEVSECOPS_INSTALLATION_ID" > "$SECRETS_DIR/devsecops_installation_id"
```

---

## Finding the Installation ID

Run once to get the installation ID for `security-data`:

```bash
# Generate app JWT manually, or use gh CLI:
gh api /repos/Scorp10N/security-data/installation --jq '.id'
```

Add the returned ID to `secrets.enc.yaml` as `DEVSECOPS_INSTALLATION_ID`.

---

## Error Handling

| Scenario | Behaviour |
|----------|-----------|
| GitHub App JWT generation fails | Server returns 502; browser shows "Could not authenticate with GitHub" |
| Installation token mint fails (wrong key/ID) | Server returns 502 with details |
| Data load — 404 on snapshot | Page renders with "No posture data yet — run the aggregation workflow" |
| Data load — network error | Page renders with error banner; history fetch failure degrades gracefully (no sparklines) |
| Token cache expired mid-session | Next page load auto-refreshes token transparently |

---

## Accessing the Installation ID (once)

The installation ID is stable — it only changes if the app is uninstalled and reinstalled. Retrieve it once:

```bash
# From the host (requires GITHUB_TOKEN with read access or be repo owner):
gh api /repos/Scorp10N/security-data/installation --jq '.id'
```

Store in `secrets.enc.yaml`:
```bash
make secrets-edit
# Add: DEVSECOPS_INSTALLATION_ID: "12345678"
```

---

## Testing

Manual test checklist (no automated E2E — server reads private repo, requires live GitHub App credentials):

- [ ] `./yantra up --for security` → devsecops container starts, health at `http://localhost:5050/devsecops`
- [ ] Open `http://localhost:5050/devsecops` → dashboard loads with posture data (no login prompt)
- [ ] Open `https://yantra.tail6cac33.ts.net/devsecops/` → Google auth gate → dashboard loads
- [ ] PostureOverview shows per-repo sparklines (one per repo, color matches posture)
- [ ] Repo with no history → sparkline absent, counts still shown
- [ ] Click finding row → accordion expands with description
- [ ] Click again → collapses
- [ ] New critical/high since baseline → banner appears on load
- [ ] Dismiss banner → banner gone → re-load → banner still gone
- [ ] First ever load (no localStorage) → no banner, baseline written silently
- [ ] Kill container, restart → token cache rebuilds transparently
- [ ] Revoke GitHub App installation → server returns 502, no credentials leaked to browser

---

## Image Storage

The `devsecops` Docker image is **built locally** (same pattern as `transcriber`, `hermes`, `camofox`). The image lives in the local Docker cache on the host machine. Source is always available at `~/Projects/devsecops/dashboard/` so rebuilding is always possible.

```bash
./yantra build devsecops   # rebuild after code changes
```

No registry push is required for single-machine use.

---

**GHCR migration:** tracked in `devsecops/CLAUDE.md` (backlog section) — when ready, a CI workflow will build and push `ghcr.io/scorp10n/devsecops-dashboard:latest` on merge to main, and the `build:` block in `MyLocalLLM/docker-compose.yml` will be replaced with `image:`. Not part of this implementation.

---

## Future Migrations

The `+page.server.ts` load function is the seam. To change the data source (different repo, different auth):
- Replace `github-app.ts` with a different token provider
- No client-side code changes needed

To add a second user: oauth2-proxy `allowed-emails` file already supports multiple entries.
