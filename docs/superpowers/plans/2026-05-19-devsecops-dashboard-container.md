# DevSecOps Dashboard — Container Architecture Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Replace the GitHub Pages + PAT static dashboard with a SvelteKit adapter-node container in the yantra stack, authenticated server-side via GitHub App, gated by oauth2-proxy (Google SSO).

**Architecture:** SvelteKit switches from `adapter-static` to `adapter-node`; a new `src/lib/server/github-app.ts` module mints GitHub App installation tokens server-side; `+page.server.ts` fetches all data (posture, history, findings) using those tokens and passes it to the client as props — no credentials ever reach the browser. The built app runs in a Docker container (`devsecops`) registered as an on-demand yantra component, accessible at `http://localhost:5050/devsecops` locally and `https://yantra.tail6cac33.ts.net/devsecops/` via Tailscale + oauth2-proxy.

**Tech Stack:** SvelteKit 2 + Svelte 5 (adapter-node), TypeScript, Tailwind CSS 4, Docker (multi-stage Node 22 Alpine), yantra stack (docker-compose, sops secrets), oauth2-proxy

**Spec:** `docs/superpowers/specs/2026-05-19-security-dashboard-auth-ux-design.md`

---

## File Map

### devsecops repo (`dashboard/`)

| File | Action | Purpose |
|------|--------|---------|
| `dashboard/svelte.config.js` | Modify | Switch to adapter-node, set `paths.base = '/devsecops'` |
| `dashboard/src/routes/+layout.ts` | Delete | Contained `prerender = true` — incompatible with adapter-node SSR |
| `dashboard/src/lib/auth.ts` | Delete | PAT sessionStorage logic — replaced by server-side GitHub App auth |
| `dashboard/src/lib/github.ts` | Delete | Client-side GitHub fetching — replaced by `+page.server.ts` |
| `dashboard/src/lib/components/TokenGate.svelte` | Delete | PAT entry gate — no longer needed |
| `dashboard/src/lib/server/github-app.ts` | Create | Server-only: JWT generation + installation token cache |
| `dashboard/src/routes/+page.server.ts` | Create | Server load: fetches posture, history, findings using GitHub App token |
| `dashboard/src/routes/+page.svelte` | Modify | Remove PAT flow; accept server-loaded data; wire AlertBanner |
| `dashboard/src/lib/components/AlertBanner.svelte` | Create | localStorage baseline; banner when new critical/high findings |
| `dashboard/src/lib/components/PostureOverview.svelte` | Modify | Add per-repo sparkline column |
| `dashboard/src/lib/components/ToolDrilldown.svelte` | Modify | Add accordion expand/collapse on finding click |
| `dashboard/Dockerfile` | Create | Multi-stage Node 22 Alpine build |

### MyLocalLLM repo

| File | Action | Purpose |
|------|--------|---------|
| `secrets.enc.yaml` | Modify | Add `DEVSECOPS_APP_ID`, `DEVSECOPS_APP_PRIVATE_KEY`, `DEVSECOPS_INSTALLATION_ID` |
| `scripts/write-secrets.sh` | Modify | Write the three new secrets to `/dev/shm/mylocallm-secrets/` |
| `.env` | Modify | Add `DEVSECOPS_PORT=5050` |
| `components/devsecops.yaml` | Create | Yantra component definition |
| `docker-compose.yml` | Modify | Add `devsecops` service + secrets block entries |
| `docker-compose.yml` (oauth2-proxy) | Modify | Add second `--upstream` for `/devsecops/` path |
| `.yantra/operations.yaml` | Modify | Add `security` operation |

---

## Task 0: One-Time Setup — Get Installation ID and Store Secrets

This task runs once on the host before any code changes. It retrieves the GitHub App installation ID for `security-data` and stores all three values in yantra sops secrets.

**Repo:** `~/Projects/MyLocalLLM`

- [ ] **Step 1: Get the installation ID**

```bash
gh api /repos/Scorp10N/security-data/installation --jq '.id'
```

Note the number returned (e.g. `12345678`). This is stable — it only changes if the app is uninstalled and reinstalled.

- [ ] **Step 2: Get the App private key content**

```bash
cat ~/Downloads/devsecops-automator.2026-05-19.private-key.pem
```

Copy the full PEM block including `-----BEGIN RSA PRIVATE KEY-----` and `-----END RSA PRIVATE KEY-----` lines.

- [ ] **Step 3: Open sops editor and add the three values**

```bash
cd ~/Projects/MyLocalLLM
make secrets-edit
```

Add to the YAML (replace values with actual ones):

```yaml
DEVSECOPS_APP_ID: "3767249"
DEVSECOPS_APP_PRIVATE_KEY: |
  -----BEGIN RSA PRIVATE KEY-----
  <full key content here>
  -----END RSA PRIVATE KEY-----
DEVSECOPS_INSTALLATION_ID: "<number from step 1>"
```

Save and close the editor. sops re-encrypts on exit.

- [ ] **Step 4: Verify the secrets encrypted correctly**

```bash
sops exec-env secrets.enc.yaml 'echo "APP_ID=$DEVSECOPS_APP_ID INST_ID=$DEVSECOPS_INSTALLATION_ID"'
```

Expected: prints both values without errors.

---

## Task 1: Switch Dashboard to adapter-node

**Repo:** `~/Projects/devsecops`
**Branch:** `feature/security-dashboard`

- [ ] **Step 1: Check out the feature branch**

```bash
cd ~/Projects/devsecops
git checkout feature/security-dashboard
```

- [ ] **Step 2: Install adapter-node**

```bash
cd dashboard
npm install --save-dev @sveltejs/adapter-node
```

- [ ] **Step 3: Replace svelte.config.js**

Full file content:

```javascript
import adapter from '@sveltejs/adapter-node';

export default {
  kit: {
    adapter: adapter(),
    paths: {
      base: '/devsecops',
    },
  },
};
```

- [ ] **Step 4: Delete +layout.ts** (contained `prerender = true`, incompatible with SSR)

```bash
rm dashboard/src/routes/+layout.ts
```

- [ ] **Step 5: Delete client-side files no longer needed**

```bash
rm dashboard/src/lib/auth.ts
rm dashboard/src/lib/github.ts
rm dashboard/src/lib/components/TokenGate.svelte
```

- [ ] **Step 6: Clear re-exports from `dashboard/src/lib/index.ts`**

Open `dashboard/src/lib/index.ts`. If it re-exports anything from `auth`, `github`, or `TokenGate`, remove those lines. If the file is empty or only has unrelated exports, leave it.

The safe content for this file is simply:

```typescript
// lib barrel — add exports here as needed
```

- [ ] **Step 7: Verify type check passes**

```bash
cd dashboard
npm run check
```

Expected: errors about missing imports in `+page.svelte` (TokenGate, auth, github) — these will be fixed in Task 4. Any other errors are regressions to fix now.

- [ ] **Step 8: Commit**

```bash
cd ..
git add dashboard/svelte.config.js dashboard/package.json dashboard/package-lock.json dashboard/src/lib/index.ts
git add -A dashboard/src/routes/+layout.ts dashboard/src/lib/auth.ts dashboard/src/lib/github.ts dashboard/src/lib/components/TokenGate.svelte
git commit -m "feat: switch dashboard to adapter-node, remove PAT client files"
```

---

## Task 2: GitHub App Server Module

**Repo:** `~/Projects/devsecops`
**Branch:** `feature/security-dashboard`

Creates the server-only module that generates GitHub App JWTs and exchanges them for cached installation tokens. Uses only Node.js built-ins + Web Crypto — no extra dependencies.

- [ ] **Step 1: Create the server directory**

```bash
mkdir -p dashboard/src/lib/server
```

- [ ] **Step 2: Create `dashboard/src/lib/server/github-app.ts`**

```typescript
import { readFileSync } from 'node:fs';

function readSecret(name: string): string {
  const filePath = process.env[`${name}_FILE`];
  if (filePath) return readFileSync(filePath, 'utf8').trim();
  const val = process.env[name];
  if (!val) throw new Error(`Missing secret: ${name}`);
  return val;
}

const APP_ID = readSecret('DEVSECOPS_APP_ID');
const PRIVATE_KEY = readSecret('DEVSECOPS_APP_PRIVATE_KEY').replace(/\\n/g, '\n');
const INSTALLATION_ID = Number(readSecret('DEVSECOPS_INSTALLATION_ID'));

let cachedToken: { value: string; expiresAt: number } | null = null;

export async function getInstallationToken(): Promise<string> {
  const now = Date.now();
  if (cachedToken && cachedToken.expiresAt - now > 5 * 60 * 1000) {
    return cachedToken.value;
  }
  const jwt = await generateAppJWT();
  const res = await fetch(
    `https://api.github.com/app/installations/${INSTALLATION_ID}/access_tokens`,
    {
      method: 'POST',
      headers: {
        Authorization: `Bearer ${jwt}`,
        Accept: 'application/vnd.github+json',
        'X-GitHub-Api-Version': '2022-11-28',
      },
    }
  );
  if (!res.ok) {
    const body = await res.text();
    throw new Error(`GitHub App token mint failed (${res.status}): ${body}`);
  }
  const { token, expires_at } = await res.json();
  cachedToken = { value: token, expiresAt: new Date(expires_at).getTime() };
  return token;
}

async function generateAppJWT(): Promise<string> {
  const now = Math.floor(Date.now() / 1000);
  const header = { alg: 'RS256', typ: 'JWT' };
  const payload = { iat: now - 60, exp: now + 540, iss: APP_ID };

  const b64url = (obj: object) =>
    btoa(JSON.stringify(obj))
      .replaceAll('+', '-')
      .replaceAll('/', '_')
      .replace(/=+$/, '');

  const unsigned = `${b64url(header)}.${b64url(payload)}`;
  const key = await crypto.subtle.importKey(
    'pkcs8',
    pemToDer(PRIVATE_KEY),
    { name: 'RSASSA-PKCS1-v1_5', hash: 'SHA-256' },
    false,
    ['sign']
  );
  const sig = await crypto.subtle.sign(
    'RSASSA-PKCS1-v1_5',
    key,
    new TextEncoder().encode(unsigned)
  );
  const sigB64 = btoa(String.fromCharCode(...new Uint8Array(sig)))
    .replaceAll('+', '-')
    .replaceAll('/', '_')
    .replace(/=+$/, '');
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

- [ ] **Step 3: Verify type check**

```bash
cd dashboard && npm run check
```

Expected: no errors in `src/lib/server/github-app.ts` (other errors from +page.svelte still expected until Task 4).

- [ ] **Step 4: Commit**

```bash
cd ..
git add dashboard/src/lib/server/github-app.ts
git commit -m "feat: add server-side GitHub App JWT + installation token module"
```

---

## Task 3: Server Load Function

**Repo:** `~/Projects/devsecops`
**Branch:** `feature/security-dashboard`

Creates `+page.server.ts` which fetches all dashboard data server-side using the GitHub App token. Repo slugs are derived from the posture snapshot's `by_repo` keys — no hardcoded list.

- [ ] **Step 1: Create `dashboard/src/routes/+page.server.ts`**

```typescript
import type { PageServerLoad } from './$types';
import { getInstallationToken } from '$lib/server/github-app';
import { error } from '@sveltejs/kit';
import type { NormalizedFindings, PostureSnapshot } from '$lib/types';

const OWNER = 'Scorp10N';
const REPO = 'security-data';
const BASE = `https://api.github.com/repos/${OWNER}/${REPO}/contents`;

async function ghFetch<T>(path: string, token: string, raw = true): Promise<T> {
  const res = await fetch(`${BASE}/${path}`, {
    headers: {
      Authorization: `Bearer ${token}`,
      Accept: raw
        ? 'application/vnd.github.raw+json'
        : 'application/vnd.github+json',
      'X-GitHub-Api-Version': '2022-11-28',
    },
  });
  if (!res.ok) throw new Error(`GitHub API ${path}: ${res.status}`);
  return res.json() as Promise<T>;
}

export const load: PageServerLoad = async () => {
  let token: string;
  try {
    token = await getInstallationToken();
  } catch (e) {
    throw error(502, `Could not authenticate with GitHub App: ${e instanceof Error ? e.message : e}`);
  }

  // Fetch posture and history in parallel; findings depend on posture keys
  const [postureResult, historyResult] = await Promise.allSettled([
    ghFetch<PostureSnapshot>('posture/snapshot-latest.json', token),
    (async () => {
      const entries = await ghFetch<Array<{ name: string }>>('posture', token, false);
      const names = entries
        .map((e) => e.name)
        .filter((n) => n.startsWith('snapshot-') && n.endsWith('.json') && n !== 'snapshot-latest.json')
        .sort()
        .slice(-30);
      return Promise.all(names.map((n) => ghFetch<PostureSnapshot>(`posture/${n}`, token)));
    })(),
  ]);

  const posture = postureResult.status === 'fulfilled' ? postureResult.value : null;
  const history = historyResult.status === 'fulfilled' ? historyResult.value : [];
  const postureError = postureResult.status === 'rejected' ? String(postureResult.reason) : null;

  // Fetch per-repo findings derived from posture keys
  const repoSlugs = posture ? Object.keys(posture.by_repo) : [];
  const findingsEntries = await Promise.allSettled(
    repoSlugs.map(async (slug) => {
      const data = await ghFetch<NormalizedFindings>(`findings/${slug}/latest/normalized.json`, token);
      return [slug, data] as const;
    })
  );
  const findings: Record<string, NormalizedFindings> = {};
  for (const r of findingsEntries) {
    if (r.status === 'fulfilled') {
      const [slug, data] = r.value;
      findings[slug] = data;
    }
  }

  return { posture, history, findings, postureError };
};
```

- [ ] **Step 2: Verify type check**

```bash
cd dashboard && npm run check
```

Expected: no errors in `+page.server.ts`. Errors in `+page.svelte` still expected.

- [ ] **Step 3: Commit**

```bash
cd ..
git add dashboard/src/routes/+page.server.ts
git commit -m "feat: add server load — fetches posture/history/findings via GitHub App"
```

---

## Task 4: Refactor +page.svelte — Remove PAT Flow

**Repo:** `~/Projects/devsecops`
**Branch:** `feature/security-dashboard`

Replaces the PAT/TokenGate/onMount flow with server-loaded props. AlertBanner is wired here but the component is created in Task 5.

- [ ] **Step 1: Replace `dashboard/src/routes/+page.svelte`**

Full file content:

```svelte
<script lang="ts">
  import '../app.css';
  import type { PageData } from './$types';
  import PostureOverview from '$lib/components/PostureOverview.svelte';
  import ToolDrilldown from '$lib/components/ToolDrilldown.svelte';
  import AlertBanner from '$lib/components/AlertBanner.svelte';
  import type { Summary } from '$lib/types';

  interface Baseline { critical: number; high: number; snapshot_date: string }
  const BASELINE_KEY = 'security-dashboard:baseline';

  let { data }: { data: PageData } = $props();

  let baseline = $state<Baseline | null>(null);
  let showBanner = $state(false);

  $effect(() => {
    if (!data.posture) return;
    const raw = localStorage.getItem(BASELINE_KEY);
    if (!raw) {
      localStorage.setItem(BASELINE_KEY, JSON.stringify({
        critical: data.posture.total.critical,
        high: data.posture.total.high,
        snapshot_date: data.posture.generated_at,
      }));
      return;
    }
    const b: Baseline = JSON.parse(raw);
    baseline = b;
    showBanner =
      data.posture.total.critical > b.critical ||
      data.posture.total.high > b.high;
  });

  function dismiss() {
    if (!data.posture) return;
    const next: Baseline = {
      critical: data.posture.total.critical,
      high: data.posture.total.high,
      snapshot_date: data.posture.generated_at,
    };
    localStorage.setItem(BASELINE_KEY, JSON.stringify(next));
    baseline = next;
    showBanner = false;
  }
</script>

<svelte:head>
  <title>Security Dashboard — Scorp10N</title>
</svelte:head>

<div class="max-w-4xl mx-auto px-6 py-10">
  <div class="flex justify-between items-center mb-8">
    <div>
      <h1 class="text-2xl font-bold">Security Posture</h1>
      <p class="text-sm text-gray-400">Scorp10N</p>
    </div>
  </div>

  {#if showBanner && baseline && data.posture}
    <AlertBanner
      current={data.posture.total}
      {baseline}
      onDismiss={dismiss}
    />
  {/if}

  {#if data.postureError}
    <div class="bg-red-50 border border-red-200 rounded p-4 mb-6 text-sm text-red-700">
      {data.postureError}
    </div>
  {/if}

  {#if data.posture}
    <section class="mb-10">
      <PostureOverview posture={data.posture} history={data.history} />
    </section>

    <section>
      <h2 class="text-lg font-semibold mb-4">Findings by tool</h2>
      <ToolDrilldown findings={data.findings} repos={Object.keys(data.posture.by_repo)} />
    </section>
  {/if}
</div>
```

- [ ] **Step 2: Verify type check passes cleanly**

```bash
cd dashboard && npm run check
```

Expected: errors only about missing `AlertBanner` (created in Task 5). No other errors.

- [ ] **Step 3: Commit**

```bash
cd ..
git add dashboard/src/routes/+page.svelte
git commit -m "feat: refactor page to use server-loaded data, wire AlertBanner slot"
```

---

## Task 5: AlertBanner Component

**Repo:** `~/Projects/devsecops`
**Branch:** `feature/security-dashboard`

- [ ] **Step 1: Create `dashboard/src/lib/components/AlertBanner.svelte`**

```svelte
<script lang="ts">
  import type { Summary } from '$lib/types';

  interface Baseline { critical: number; high: number; snapshot_date: string }

  let {
    current,
    baseline,
    onDismiss,
  }: { current: Summary; baseline: Baseline; onDismiss: () => void } = $props();

  const deltaCritical = $derived(current.critical - baseline.critical);
  const deltaHigh = $derived(current.high - baseline.high);

  function fmt(iso: string): string {
    return new Date(iso).toLocaleDateString(undefined, { month: 'short', day: 'numeric' });
  }
</script>

<div class="flex items-start gap-4 bg-amber-50 border border-amber-300 rounded-lg p-4 mb-6">
  <span class="text-amber-500 text-lg leading-none">⚠</span>
  <div class="flex-1 text-sm">
    <p class="font-medium text-amber-800">New findings since {fmt(baseline.snapshot_date)}</p>
    <p class="text-amber-700 mt-1">
      {#if deltaCritical > 0}<span class="font-semibold">+{deltaCritical} critical</span>{/if}
      {#if deltaCritical > 0 && deltaHigh > 0}&nbsp; {/if}
      {#if deltaHigh > 0}<span class="font-semibold">+{deltaHigh} high</span>{/if}
    </p>
  </div>
  <button
    onclick={onDismiss}
    class="text-xs text-amber-600 hover:text-amber-800 underline flex-shrink-0"
  >
    Dismiss
  </button>
</div>
```

- [ ] **Step 2: Verify type check passes cleanly**

```bash
cd dashboard && npm run check
```

Expected: zero errors.

- [ ] **Step 3: Verify build passes**

```bash
npm run build
```

Expected: build succeeds, output in `build/`.

- [ ] **Step 4: Commit**

```bash
cd ..
git add dashboard/src/lib/components/AlertBanner.svelte
git commit -m "feat: add AlertBanner with localStorage baseline for new findings"
```

---

## Task 6: Per-Repo Sparklines in PostureOverview

**Repo:** `~/Projects/devsecops`
**Branch:** `feature/security-dashboard`

Adds an 80×24 inline SVG sparkline per repo row. Score formula: `critical × 10 + high × 3 + medium`.

- [ ] **Step 1: Replace `dashboard/src/lib/components/PostureOverview.svelte`**

Full file content:

```svelte
<script lang="ts">
  import type { PostureSnapshot } from '$lib/types';

  let {
    posture,
    history,
  }: {
    posture: PostureSnapshot;
    history: PostureSnapshot[];
  } = $props();

  const SEVERITIES = ['critical', 'high', 'medium', 'low', 'info'] as const;
  const COLORS: Record<string, string> = {
    critical: 'bg-red-100 text-red-800 border-red-200',
    high: 'bg-orange-100 text-orange-800 border-orange-200',
    medium: 'bg-yellow-100 text-yellow-800 border-yellow-200',
    low: 'bg-blue-100 text-blue-800 border-blue-200',
    info: 'bg-gray-100 text-gray-600 border-gray-200',
  };

  const globalSparkline = $derived.by(() => {
    if (history.length < 2) return '';
    const points = history.map((s) => s.total.critical * 10 + s.total.high * 3 + s.total.medium);
    return toPath(points, 200, 40);
  });

  function repoScore(s: PostureSnapshot, repo: string): number {
    const r = s.by_repo[repo];
    if (!r) return 0;
    return r.critical * 10 + r.high * 3 + r.medium;
  }

  function repoSparkline(repo: string): { path: string; color: string } | null {
    if (history.length < 2) return null;
    const points = history.map((s) => repoScore(s, repo));
    const latestScore = repoScore(posture, repo);
    return {
      path: toPath(points, 80, 24),
      color: latestScore > 0 ? '#dc2626' : '#16a34a',
    };
  }

  function toPath(points: number[], w: number, h: number): string {
    const max = Math.max(...points, 1);
    const coords = points.map((v, i) => {
      const x = (i / (points.length - 1)) * w;
      const y = h - (v / max) * h;
      return `${x.toFixed(1)},${y.toFixed(1)}`;
    });
    return `M ${coords.join(' L ')}`;
  }

  function ago(iso: string): string {
    const diff = Date.now() - new Date(iso).getTime();
    const mins = Math.floor(diff / 60000);
    if (mins < 60) return `${mins}m ago`;
    const hrs = Math.floor(mins / 60);
    if (hrs < 24) return `${hrs}h ago`;
    return `${Math.floor(hrs / 24)}d ago`;
  }

  const repos = $derived(Object.keys(posture.by_repo));
</script>

<div class="space-y-6">
  <!-- Global severity totals -->
  <div class="grid grid-cols-5 gap-3">
    {#each SEVERITIES as sev}
      <div class="border rounded-lg p-4 text-center {COLORS[sev]}">
        <div class="text-2xl font-bold">{posture.total[sev] ?? 0}</div>
        <div class="text-xs mt-1 capitalize">{sev}</div>
      </div>
    {/each}
  </div>

  <!-- Global trend sparkline -->
  {#if history.length >= 2}
    <div class="border rounded-lg p-4">
      <p class="text-xs text-gray-500 mb-2">Weighted findings — last {history.length} scans</p>
      <svg viewBox="0 0 200 40" class="w-full h-10">
        <path d={globalSparkline} fill="none" stroke="#3b82f6" stroke-width="1.5" />
      </svg>
    </div>
  {/if}

  <!-- Per-repo rows with inline sparklines -->
  <div class="space-y-1">
    {#each repos as repo}
      {@const summary = posture.by_repo[repo]}
      {@const spark = repoSparkline(repo)}
      <div class="flex items-center gap-4 py-2 border-b border-gray-100 last:border-0">
        <!-- Repo name -->
        <span class="font-medium text-sm w-40 flex-shrink-0">{repo}</span>

        <!-- Severity pills -->
        <div class="flex gap-1 flex-1">
          {#if summary.critical > 0}
            <span class="text-xs px-1.5 py-0.5 rounded bg-red-100 text-red-700 border border-red-200">
              {summary.critical}c
            </span>
          {/if}
          {#if summary.high > 0}
            <span class="text-xs px-1.5 py-0.5 rounded bg-orange-100 text-orange-700 border border-orange-200">
              {summary.high}h
            </span>
          {/if}
          {#if summary.critical === 0 && summary.high === 0}
            <span class="text-xs text-green-600">✓ clean</span>
          {/if}
        </div>

        <!-- Per-repo sparkline (80×24) -->
        {#if spark}
          <svg width="80" height="24" class="flex-shrink-0 opacity-80">
            <path d={spark.path} fill="none" stroke={spark.color} stroke-width="1.5" />
          </svg>
        {:else}
          <div class="w-20 flex-shrink-0"></div>
        {/if}
      </div>
    {/each}
  </div>

  <!-- Last scanned timestamps -->
  <div class="text-sm text-gray-500 space-y-1">
    {#each Object.entries(posture.last_scanned) as [repo, ts]}
      <div>
        <span class="font-medium text-gray-700">{repo.split('/')[1]}</span>
        — last scanned {ago(ts)}
      </div>
    {/each}
  </div>
</div>
```

- [ ] **Step 2: Verify type check and build**

```bash
cd dashboard && npm run check && npm run build
```

Expected: zero errors, build succeeds.

- [ ] **Step 3: Commit**

```bash
cd ..
git add dashboard/src/lib/components/PostureOverview.svelte
git commit -m "feat: add per-repo inline sparklines to PostureOverview"
```

---

## Task 7: Finding Detail Accordion in ToolDrilldown

**Repo:** `~/Projects/devsecops`
**Branch:** `feature/security-dashboard`

Each finding row becomes clickable. Click toggles a detail block with description + advisory link. Uses CSS `max-height` transition.

- [ ] **Step 1: Replace `dashboard/src/lib/components/ToolDrilldown.svelte`**

Full file content:

```svelte
<script lang="ts">
  import type { NormalizedFindings } from '$lib/types';

  let {
    findings,
    repos,
  }: {
    findings: Record<string, NormalizedFindings>;
    repos: string[];
  } = $props();

  const TOOLS = ['trivy', 'pip-audit', 'govulncheck', 'trufflehog', 'semgrep'];
  const SEVERITY_DOT: Record<string, string> = {
    critical: 'bg-red-500',
    high: 'bg-orange-500',
    medium: 'bg-yellow-400',
    low: 'bg-blue-400',
    info: 'bg-gray-300',
  };

  let expanded = $state(new Set<string>());

  function toggle(id: string) {
    const next = new Set(expanded);
    if (next.has(id)) next.delete(id);
    else next.add(id);
    expanded = next;
  }

  function findingsByTool(repoFindings: NormalizedFindings, tool: string) {
    return repoFindings.findings.filter((f) => f.tool === tool);
  }
</script>

<style>
  .detail {
    max-height: 0;
    overflow: hidden;
    transition: max-height 0.2s ease;
  }
  .detail.open {
    max-height: 200px;
  }
</style>

<div class="space-y-8">
  {#each repos as repo}
    {@const repoFindings = findings[repo]}
    <div>
      <h2 class="text-lg font-semibold mb-3">{repo}</h2>

      {#if !repoFindings}
        <p class="text-sm text-gray-400">No scan data yet.</p>
      {:else}
        <div class="grid grid-cols-1 gap-3">
          {#each TOOLS as tool}
            {@const toolFindings = findingsByTool(repoFindings, tool)}
            <div class="border rounded-lg p-4">
              <div class="flex justify-between items-center mb-2">
                <span class="text-sm font-medium capitalize">{tool}</span>
                <span class="text-sm text-gray-500">
                  {toolFindings.length} finding{toolFindings.length !== 1 ? 's' : ''}
                </span>
              </div>

              {#if toolFindings.length === 0}
                <p class="text-xs text-green-600">✓ Clean</p>
              {:else}
                <ul class="space-y-1">
                  {#each toolFindings as f}
                    {@const isOpen = expanded.has(f.id)}
                    <li class="text-xs">
                      <!-- Clickable title row -->
                      <button
                        class="w-full flex items-start gap-2 text-left py-1 hover:bg-gray-50 rounded"
                        onclick={() => toggle(f.id)}
                        aria-expanded={isOpen}
                      >
                        <span
                          class="mt-1 w-2 h-2 rounded-full flex-shrink-0 {SEVERITY_DOT[f.severity] ?? 'bg-gray-300'}"
                        ></span>
                        <span class="flex-1">
                          {f.title}
                          {#if f.package}
                            <span class="text-gray-400"> — {f.package}{f.version ? ` ${f.version}` : ''}</span>
                          {/if}
                          {#if f.fix_version}
                            <span class="text-green-600"> → {f.fix_version}</span>
                          {/if}
                        </span>
                        <span class="text-gray-400 ml-2">{isOpen ? '▼' : '▶'}</span>
                      </button>

                      <!-- Expandable detail block -->
                      <div class="detail {isOpen ? 'open' : ''}" aria-hidden={!isOpen}>
                        <div class="ml-4 mt-1 p-2 bg-gray-50 rounded text-gray-700 leading-relaxed">
                          {f.description}
                          {#if f.url}
                            <a
                              href={f.url}
                              target="_blank"
                              rel="noreferrer"
                              class="block mt-1 text-blue-600 hover:underline"
                            >→ Advisory</a>
                          {/if}
                        </div>
                      </div>
                    </li>
                  {/each}
                </ul>
              {/if}
            </div>
          {/each}
        </div>
      {/if}
    </div>
  {/each}
</div>
```

- [ ] **Step 2: Verify type check and build**

```bash
cd dashboard && npm run check && npm run build
```

Expected: zero errors, build succeeds.

- [ ] **Step 3: Commit**

```bash
cd ..
git add dashboard/src/lib/components/ToolDrilldown.svelte
git commit -m "feat: add expand/collapse accordion to finding rows in ToolDrilldown"
```

---

## Task 8: Dockerfile

**Repo:** `~/Projects/devsecops`
**Branch:** `feature/security-dashboard`

Multi-stage build: `builder` compiles the SvelteKit app; final image runs the Node.js server.

- [ ] **Step 1: Create `dashboard/Dockerfile`**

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

- [ ] **Step 2: Create `dashboard/.dockerignore`**

```
node_modules
build
.svelte-kit
.env
*.local
```

- [ ] **Step 3: Test the Docker build locally**

```bash
cd ~/Projects/devsecops/dashboard
docker build -t devsecops:latest .
```

Expected: build completes with no errors. Two stages, final image based on `node:22-alpine`.

- [ ] **Step 4: Commit**

```bash
cd ..
git add dashboard/Dockerfile dashboard/.dockerignore
git commit -m "feat: add multi-stage Dockerfile for SvelteKit adapter-node build"
```

---

## Task 9: Yantra Stack Wiring

**Repo:** `~/Projects/MyLocalLLM`
**Branch:** `main`

Registers `devsecops` as a yantra component, wires secrets, adds the `security` operation, and updates oauth2-proxy to gate `/devsecops/` via Google SSO.

- [ ] **Step 1: Add `DEVSECOPS_PORT` to `.env`**

Append to `~/Projects/MyLocalLLM/.env`:

```bash
DEVSECOPS_PORT=5050
```

- [ ] **Step 2: Add secret writes to `scripts/write-secrets.sh`**

Find the block where other secrets are written (e.g. near `anthropic_api_key`) and add:

```bash
printf '%s' "$DEVSECOPS_APP_ID"            > "$SECRETS_DIR/devsecops_app_id"
printf '%s' "$DEVSECOPS_APP_PRIVATE_KEY"   > "$SECRETS_DIR/devsecops_app_private_key"
printf '%s' "$DEVSECOPS_INSTALLATION_ID"   > "$SECRETS_DIR/devsecops_installation_id"
```

- [ ] **Step 3: Create `components/devsecops.yaml`**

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

- [ ] **Step 4: Validate the component YAML**

```bash
cd ~/Projects/MyLocalLLM
./yantra registry validate
```

Expected: no errors.

- [ ] **Step 5: Add `devsecops` service to `docker-compose.yml`**

Add the service block (before the closing of `services:`):

```yaml
  devsecops:
    image: devsecops:latest
    container_name: devsecops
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
    extra_hosts:
      - "host.docker.internal:host-gateway"
    profiles:
      - devsecops
```

Add to the top-level `secrets:` block:

```yaml
  devsecops_app_id:
    file: /dev/shm/mylocallm-secrets/devsecops_app_id
  devsecops_app_private_key:
    file: /dev/shm/mylocallm-secrets/devsecops_app_private_key
  devsecops_installation_id:
    file: /dev/shm/mylocallm-secrets/devsecops_installation_id
```

- [ ] **Step 6: Add oauth2-proxy second upstream**

In `docker-compose.yml`, find the oauth2-proxy `command:` block and add the devsecops upstream after the existing `--upstream`:

```yaml
      --upstream=http://127.0.0.1:${DEVSECOPS_PORT:-5050}/devsecops/
```

The full upstream section should look like:

```yaml
      --upstream=http://127.0.0.1:8765
      --upstream=http://127.0.0.1:${DEVSECOPS_PORT:-5050}/devsecops/
```

- [ ] **Step 7: Add `security` operation to `.yantra/operations.yaml`**

Add under `operations:`:

```yaml
  security:
    components: [devsecops]
    description: DevSecOps security posture dashboard
```

- [ ] **Step 8: Verify docker-compose config parses**

```bash
cd ~/Projects/MyLocalLLM
docker compose config --quiet
```

Expected: exits 0 with no errors.

- [ ] **Step 9: Commit**

```bash
git add .env scripts/write-secrets.sh components/devsecops.yaml docker-compose.yml .yantra/operations.yaml
git commit -m "feat: add devsecops component to yantra stack with oauth2-proxy routing"
```

---

## Task 10: End-to-End Test

**Repos:** both

- [ ] **Step 1: Build the Docker image**

```bash
cd ~/Projects/MyLocalLLM
docker build -t devsecops:latest ~/Projects/devsecops/dashboard/
```

Expected: build completes successfully.

- [ ] **Step 2: Write secrets to RAM and start the devsecops component**

```bash
SECRETS_DIR=/dev/shm/mylocallm-secrets
mkdir -p "$SECRETS_DIR"
sops exec-env secrets.enc.yaml scripts/write-secrets.sh
./yantra up --for security
```

Expected: `devsecops` container starts, status shows running on port 5050.

- [ ] **Step 3: Test local access**

```bash
curl -s http://localhost:5050/devsecops | grep -o '<title>[^<]*</title>'
```

Expected: `<title>Security Dashboard — Scorp10N</title>`

- [ ] **Step 4: Open in browser and verify dashboard**

Open `http://localhost:5050/devsecops`.

Check:
- [ ] Posture totals grid visible (5 severity columns)
- [ ] Per-repo rows visible with inline sparklines (if ≥2 history snapshots exist)
- [ ] Click a finding row → accordion expands with description text
- [ ] Click again → accordion collapses
- [ ] First load (clear localStorage first): no banner, open DevTools → Application → localStorage → `security-dashboard:baseline` key exists

- [ ] **Step 5: Test AlertBanner**

To trigger the banner, manually lower the baseline critical count in localStorage:

Open DevTools → Application → localStorage → `security-dashboard:baseline` → edit `critical` to `0` → reload.

Check:
- [ ] Banner appears if posture has any critical findings
- [ ] "Dismiss" updates baseline and hides banner
- [ ] Reload → banner stays gone

- [ ] **Step 6: Test Tailscale access (if yantra-ts running)**

```bash
./yantra up yantra-ts
```

Open `https://yantra.tail6cac33.ts.net/devsecops/` in a private browser window.

Check:
- [ ] Google auth prompt appears (if not already authenticated)
- [ ] After auth → dashboard loads correctly
- [ ] All features work identically to localhost

- [ ] **Step 7: Stop the component**

```bash
./yantra down
```

- [ ] **Step 8: Merge feature branch to main (devsecops repo)**

```bash
cd ~/Projects/devsecops
git checkout main
git merge feature/security-dashboard
git push
```

---

## Notes for Implementer

**Secrets access during development (without Docker):**
Set env vars directly in the shell before running `npm run dev`:
```bash
export DEVSECOPS_APP_ID=3767249
export DEVSECOPS_APP_PRIVATE_KEY="$(cat ~/Downloads/devsecops-automator.2026-05-19.private-key.pem)"
export DEVSECOPS_INSTALLATION_ID=<id from Task 0>
cd ~/Projects/devsecops/dashboard
npm run dev
```
Then open `http://localhost:5173/devsecops`.

**History sparklines require ≥2 posture snapshots.**
If `security-data/posture/` only has `snapshot-latest.json`, the history array will be empty and sparklines won't render — this is correct behaviour, not a bug.

**oauth2-proxy multi-upstream routing:**
oauth2-proxy routes `/devsecops/*` requests to `http://127.0.0.1:5050/devsecops/*`. The SvelteKit `paths.base = '/devsecops'` ensures all asset URLs and links include this prefix. Both must match for the app to load correctly.
