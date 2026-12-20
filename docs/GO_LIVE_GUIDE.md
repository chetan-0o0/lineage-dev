# Lineage — Complete Go-Live Guide (Zero to Production, \$0)

A step-by-step checklist to take **Lineage** from your local folder `d:\lineage` to a **live, working open-source product**:

- Python CLI & library published on **PyPI** (`pip install lineage-provenance`)
- **GitHub Action** enforcing policy on pull requests with automatic PR summary comments, HTML Code Passports, and JSON bundles
- Live **Next.js website** deployed on **Vercel** with offline verifier (`/verify`), passport viewer (`/p/?src=...`), docs (`/docs`), and free-tier interactive demo (`/demo`)

Total cost: **\$0** (free GitHub, free PyPI, free Vercel Hobby, free Groq, free OpenRouter `:free` models, free public Rekor).

---

## Part 1 — Create Your GitHub Repositories

Create **two public repositories** on https://github.com/new:

1. **`lineage`** (main product repo)
   - Visibility: **Public**
   - Do **not** initialize with README (your files already exist in `d:\lineage`).
   - *(Tip: creating a free GitHub Org like `lineage-dev` looks cleaner for a startup, or use your personal username `<YOUR_USERNAME>`.)*
2. **`lineage-demo`** (public sandbox repo where `/demo` publishes real commits & bundles)
   - Visibility: **Public**
   - **Check "Add a README file"** so a `main` branch exists immediately (required for `https://raw.githubusercontent.com/<OWNER>/lineage-demo/main/bundles/<sha>.json`).

---

## Part 2 — Bootstrap & Verify Locally

Open PowerShell in `d:\lineage`:

```powershell
cd d:\lineage
python -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install -e ".[dev]"

# Generate signing & approver keys (private keys stay OUTSIDE the repo!)
lineage keygen --name agent --out-dir $HOME\.lineage\keys --export-trust
lineage keygen --kind p256 --name approver --out-dir $HOME\.lineage\keys --export-trust

# Run all Python tests (62 tests)
pytest -q -m "not network"

# Run site tests and TypeScript check
npm --prefix site test
.\site\node_modules\.bin\tsc.cmd -p site\tsconfig.json --noEmit
```

*(Optionally run `python examples/demo.py` to see the full local flow and inspect the generated `passport.html`.)*

### Safety Check Before First Commit

```powershell
git status
```

Confirm:
- **Public** keys exist in `.lineage/trusted/agent.pem` and `.lineage/approvers/approver.pem`.
- **No** `*_private.pem`, `.env`, or `.env.local` files are listed!

---

## Part 3 — Push `lineage` to GitHub

Replace `<OWNER>` with your GitHub username or org name:

```powershell
git add -A
git commit -m "feat: Lineage v0.1.0 (CLI, Action, MCP, website, release workflow)"
git branch -M main
git remote add origin https://github.com/<OWNER>/lineage.git
git push -u origin main
```

---

## Part 4 — Publish `lineage-provenance` to PyPI (OIDC Trusted Publishing)

Your repo already includes `.github/workflows/release.yml`.

1. Create a free account at https://pypi.org and verify your email.
2. Go to **Your Account → Publishing → Add a new pending publisher**:
   - **PyPI Project Name:** `lineage-provenance`
   - **Owner:** `<OWNER>`
   - **Repository name:** `lineage`
   - **Workflow name:** `release.yml`
   - **Environment name:** `pypi`
3. In your GitHub repo (`<OWNER>/lineage`), go to **Settings → Environments → New environment** and name it **`pypi`**.
4. Tag and push your first release:
   ```powershell
   git tag v0.1.0
   git push origin v0.1.0
   ```
5. Watch **Actions → Release to PyPI** turn green (~1 minute).
6. Anyone can now install Lineage globally:
   ```powershell
   pip install lineage-provenance
   ```
7. *(Optional, recommended)* Create a moving `v1` tag for the GitHub Action so users can reference `uses: <OWNER>/lineage@v1`:
   ```powershell
   git tag -f v1
   git push -f origin v1
   ```

---

## Part 5 — Collect Free API Keys & Secrets (\$0)

Keep these in a private notepad (never commit them):

### 1. `OPENROUTER_API_KEY` (Free `:free` models)
1. Sign up at https://openrouter.ai (no credit card).
2. **Keys → Create Key** → name it `lineage-demo`.
3. Do **not** add a payment method — `/api/generate` strictly rejects any model not ending in `:free`.
4. Copy `sk-or-v1-...`.

### 2. `GROQ_API_KEY` (Fast free-tier models)
1. Sign up at https://console.groq.com (no credit card).
2. **API Keys → Create API Key** → name it `lineage-demo`.
3. Copy `gsk_...`.

### 3. `GITHUB_DEMO_TOKEN` (Fine-grained token for `lineage-demo`)
1. Go to https://github.com/settings/tokens?type=beta.
2. **Generate new token**:
   - **Token name:** `lineage-demo-writer`
   - **Expiration:** 90 days (or custom)
   - **Repository access:** **Only select repositories** → `<OWNER>/lineage-demo`
   - **Permissions → Repository permissions → Contents:** **Read and write**
3. Copy `github_pat_...`.

### 4. `GITHUB_DEMO_REPO`
```text
<OWNER>/lineage-demo
```

### 5. `LINEAGE_DEMO_ED25519_PRIVATE_KEY_PEM` (Dedicated demo signing key)
Generate a separate Ed25519 key for the web demo:

```powershell
lineage keygen --name demo --out-dir $HOME\.lineage\demo-keys
(Get-Content -Raw "$HOME\.lineage\demo-keys\demo_private.pem").Trim() -replace "`r?`n", "\n"
```

Copy that single-line string (`-----BEGIN PRIVATE KEY-----\n...\n-----END PRIVATE KEY-----`).

*(Optional)* Upload `$HOME\.lineage\demo-keys\demo.pem` (the **public** key) into `.lineage/trusted/demo.pem` on `lineage-demo`'s `main` branch so the demo repo documents its signer.

---

## Part 6 — Test the Full Website Locally First

```powershell
Copy-Item d:\lineage\site\.env.example d:\lineage\site\.env.local
```

Fill in `d:\lineage\site\.env.local`:

```env
OPENROUTER_API_KEY=sk-or-v1-...
GROQ_API_KEY=gsk_...
GITHUB_DEMO_TOKEN=github_pat_...
GITHUB_DEMO_REPO=<OWNER>/lineage-demo
LINEAGE_DEMO_ED25519_PRIVATE_KEY_PEM="-----BEGIN PRIVATE KEY-----\n...\n-----END PRIVATE KEY-----"
LINEAGE_DEMO_ENABLE_REKOR=false
```

Start the dev server:

```powershell
cd d:\lineage\site
npm run dev
```

Open **http://localhost:3000/demo** and verify:
1. Pick **AI assisted** → select a Groq or OpenRouter `:free` model → **Generate Code**.
2. Edit 1–2 lines (confirm `human share %` updates).
3. Click **Approve in Browser & Commit**.
4. Confirm you are redirected to `/p/?src=https://raw.githubusercontent.com/<OWNER>/lineage-demo/main/bundles/<sha>.json` showing **verified** + **crypto re-verified**.
5. Open `<OWNER>/lineage-demo` on GitHub and confirm both `submissions/...` and `bundles/<sha>.json` exist.

---

## Part 7 — Deploy the Website on Vercel

1. Sign in at https://vercel.com with GitHub.
2. **Add New → Project** → import `<OWNER>/lineage`.
3. Configure **before deploying**:
   - **Framework Preset:** `Next.js`
   - **Root Directory:** **`site`** *(required!)*
   - **Node.js Version:** **`22.x`** *(recommended — avoids the Windows Node 24 static-gen issue)*
4. Add all **6 Environment Variables** from `site/.env.local`:
   - `OPENROUTER_API_KEY`
   - `GROQ_API_KEY`
   - `GITHUB_DEMO_TOKEN`
   - `GITHUB_DEMO_REPO`
   - `LINEAGE_DEMO_ED25519_PRIVATE_KEY_PEM`
   - `LINEAGE_DEMO_ENABLE_REKOR` = `false`
5. Click **Deploy**.
6. Wait ~1–2 minutes for your live URL: `https://<your-project>.vercel.app`.
7. *(Optional)* Add a custom domain in **Vercel → Settings → Domains**.

---

## Part 8 — Use Lineage on Any New Repository (1 Command)

Now that `lineage-provenance` is live on PyPI and your Action is tagged `@v1`, onboard any repo in 10 seconds:

```powershell
pip install lineage-provenance
cd path\to\new-repo
lineage init --install-hooks --action-ref <OWNER>/lineage@v1
```

Commit `AGENTS.md`, `skills/`, `agents/`, `.github/workflows/lineage.yml`, and `.lineage/` (**public** keys only) to `main`, then push.

---

## Part 9 — Verify Live PR Gating & PR Comment

To prove CI blocks unattested AI code and posts the provenance table:

```powershell
cd d:\lineage
git checkout -b test-pr-gate
Add-Content -Path README.md -Value "`nTest provenance check"
git add README.md
git commit -m "docs: test gate`n`nAI-Assisted: true"
git push -u origin test-pr-gate
```

1. Open a Pull Request on GitHub (`test-pr-gate` → `main`).
2. **Watch it block:** the **Lineage Provenance** check fails, and the bot posts a PR comment showing `FAIL | unattested | attestation present`.
3. Attest locally and push the attestation ref:
   ```powershell
   lineage attest HEAD `
     --model claude-sonnet-4 --provider anthropic `
     --mode provenance-officer --authorship ai-assisted `
     --skill skills/sign-on-commit.md `
     --key $HOME\.lineage\keys\agent_private.pem
   lineage sync push
   ```
4. Re-run the failed GitHub Actions check → it turns **green**, updates the PR comment to **`PASS`**, and attaches downloadable `lineage-passports` (HTML) and `lineage-bundles` (JSON) artifacts.
5. Delete the test PR and branch when done.

---

## Part 10 — Pre-Presentation Checklist

- [ ] Open tabs: live Vercel `/`, `/demo`, `/verify`, your `lineage` repo, and `lineage-demo` repo.
- [ ] Pre-run 1 commit on `/demo` as a backup in case Wi-Fi or a free LLM API is slow.
- [ ] Keep **1 real `bundle.json`** copied in a tab for the **tamper test** on `/verify`: paste it → passes → flip 1 character in `payload` → immediately fails (`bad signature`).
- [ ] *(Optional live Rekor link)* Set `LINEAGE_DEMO_ENABLE_REKOR=true` in Vercel + **Redeploy** right before presenting; check **"Anchor in public Rekor log"** on `/demo`; switch back to `false` + **Redeploy** afterward.
- [ ] **Never** display `.env.local`, `*_private.pem`, or the Vercel Environment Variables screen while sharing your screen.
