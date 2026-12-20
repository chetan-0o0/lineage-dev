# CI Bootstrap Guide

Lineage CI reads policy and trusted public keys from the **base ref**
(`--policy-from <base>`), not from the pull request branch. This prevents a pull
request from weakening `AGENTS.md` or trusting its own signing/approver keys.

Because of that rule, the base branch (usually `main`) must be bootstrapped
**before** protecting pull requests with `.github/workflows/lineage.yml`.

## 1. Commit Policy and Public Keys to `main`

```bash
# Generate an Ed25519 signing key (keep *_private.pem OUTSIDE the repo / gitignored)
lineage keygen --name agent --out-dir ~/.lineage/keys --export-trust

# Optional: generate an ECDSA P-256 human approver key
lineage keygen --kind p256 --name maintainer --out-dir ~/.lineage/keys --export-trust

# Commit policy + skills + PUBLIC keys only to main
git add AGENTS.md skills/ .lineage/trusted/agent.pem .lineage/approvers/maintainer.pem
git commit -m "chore: bootstrap lineage policy and trusted public keys"
git push origin main
```

Never commit `*_private.pem` files.

## 2. Enable the GitHub Action

[`.github/workflows/lineage.yml`](../.github/workflows/lineage.yml) runs on every
pull request targeting `main` with `fetch-depth: 0` and invokes the composite
action in [`action.yml`](../action.yml):

1. Installs `lineage`
2. Fetches `refs/attestations/*` and `refs/transparency/*` from `origin`
3. Runs:
   ```bash
   lineage check "$BASE..$HEAD" \
     --policy-from "$BASE" \
     --passports-dir passports \
     --bundles-dir bundles \
     --repo-name "$GITHUB_REPOSITORY"
   ```
4. Uploads two artifacts on every run (`if: always()`):
   - `lineage-passports` — standalone HTML Code Passports (`passports/<short-sha>.html`)
   - `lineage-bundles` — browser-verifiable JSON bundles (`bundles/<full-sha>.json`)

## 3. Push Attestation Refs for Every PR

After attesting commits locally:

```bash
lineage sync push        # pushes refs/attestations/* and refs/transparency/*
git push origin HEAD     # pushes the PR branch
```

## 4. Publishing Bundles for the Website (Optional)

To serve exported `bundles/<sha>.json` files at a public URL so QR codes open
`/p/?src=<bundle url>`, publish the `bundles/` artifact to GitHub Pages, a
release asset, or static object storage with CORS enabled for your site domain.
