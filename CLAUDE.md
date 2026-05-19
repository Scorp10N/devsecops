# devsecops — Claude Notes

## CI Credentials

Cross-repo automation uses the `devsecops-automator` GitHub App (App ID: 3767249).

| Secret | Purpose |
|--------|---------|
| `DEVSECOPS_APP_ID` | App numeric ID — not sensitive |
| `DEVSECOPS_APP_PRIVATE_KEY` | App private key — mints short-lived tokens per run |

Installed on: `security-data`, `resumeforge`, `resumeforge-cloud`.

Token lifetime: ≤1 hour per run. No stored long-lived credential.

**To rotate the key:**
1. GitHub → Settings → Developer settings → GitHub Apps → devsecops-automator → Private keys → Generate a private key
2. `gh secret set DEVSECOPS_APP_PRIVATE_KEY --body "$(cat new-key.pem)" -R Scorp10N/devsecops`
3. Delete the old key from the GitHub App settings page
4. `rm new-key.pem`

---

## Backlog: Migrate Locally-Built Yantra Images to GHCR

This repo owns the reusable CI pattern. When ready, implement as a cross-repo effort.

**Affected images and source repos:**

| Image | Source repo | Target |
|-------|-------------|--------|
| `devsecops-dashboard` | `Scorp10N/devsecops` (`dashboard/`) | `ghcr.io/scorp10n/devsecops-dashboard` |
| `transcriber` | `Scorp10N/call-transcriber` | `ghcr.io/scorp10n/transcriber` |
| `camofox` | *(find source)* | `ghcr.io/scorp10n/camofox` |
| `hermes` | *(hermes submodule in MyLocalLLM)* | `ghcr.io/scorp10n/hermes` |

**Pattern per repo (reusable workflow shape):**
1. Add `.github/workflows/docker-publish.yml` in source repo — build on push to main, push to GHCR with `ghcr.io/scorp10n/<name>:latest` and `:<sha>` tags
2. Grant `packages: write` permission in workflow
3. Update `MyLocalLLM/docker-compose.yml`: replace `build:` block with `image: ghcr.io/scorp10n/<name>:latest`; keep `build:` as a commented local dev override

**When to do it:** before adding a second machine to the yantra network, or when any image becomes painful to rebuild.
