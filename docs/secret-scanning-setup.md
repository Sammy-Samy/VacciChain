# Secret Scanning Setup

## What is Gitleaks and why does VacciChain use it?

[Gitleaks](https://github.com/gitleaks/gitleaks) is an open-source tool that scans Git repositories for hardcoded secrets — API keys, passwords, private keys, and similar credentials — before they can be committed or pushed.

VacciChain handles Stellar secret keys (`ADMIN_SECRET_KEY`, `SEP10_SERVER_KEY`, `ISSUER_SECRET_KEY`), JWT signing secrets, and Soroban contract credentials. A single leaked key can allow an attacker to mint or revoke vaccination records on behalf of any issuer, drain a funded wallet, or forge authentication tokens. Gitleaks is configured as a pre-commit hook so secrets are caught locally before they ever reach the remote repository. A matching GitHub Actions workflow provides a second layer of protection on every push and pull request.

---

## Installation

### Linux

```bash
chmod +x scripts/setup-git-hooks.sh
./scripts/setup-git-hooks.sh
```

The script downloads Gitleaks v8.18.4, installs it to `/usr/local/bin`, installs the `pre-commit` Python package, and wires up the hook.

**Prerequisites:** `wget`, `tar`, `sudo`, Python with `pip`.

### macOS

```bash
chmod +x scripts/setup-git-hooks.sh
./scripts/setup-git-hooks.sh
```

The script installs Gitleaks via Homebrew and then installs the `pre-commit` hook.

**Prerequisites:** [Homebrew](https://brew.sh/), Python with `pip`.

### Windows

```powershell
.\scripts\setup-git-hooks.ps1
```

The script installs Gitleaks via `winget` and then installs the `pre-commit` hook.

**Prerequisites:** [winget](https://learn.microsoft.com/en-us/windows/package-manager/winget/) (included in Windows 10 1709+ / Windows 11), Python with `pip`.

### Manual setup (any platform)

If the scripts fail, follow these steps:

1. Install Gitleaks from the [releases page](https://github.com/gitleaks/gitleaks/releases) and ensure it is on your `PATH`.
2. Install `pre-commit`:
   ```bash
   pip install pre-commit
   ```
3. Install the hook:
   ```bash
   pre-commit install
   ```

---

## Verifying the setup

After running the script, make a test commit. The hook will run automatically. You can also trigger it manually:

```bash
# Scan staged files only (runs before each commit)
gitleaks protect --staged

# Scan the entire working tree
gitleaks detect --source . --verbose --redact
```

---

## Configuration

The `.gitleaks.toml` file at the repository root defines:

- **Custom rules** for Stellar secret keys, JWT secrets, Soroban keys, and generic API keys, layered on top of Gitleaks' built-in ruleset.
- **Allowlist** for known safe paths (`.env.example`, test files, Markdown docs) and placeholder patterns (`EXAMPLE_*`, `<your-key-here>`, etc.).

Edit `.gitleaks.toml` to add project-specific rules or to allowlist additional false positives.

---

## If a secret is accidentally committed

Act immediately — assume the secret is compromised from the moment it appears in a commit, even if the push was to a private repository.

### 1. Revoke and rotate the secret

| Secret | How to rotate |
|---|---|
| `ADMIN_SECRET_KEY` / `ISSUER_SECRET_KEY` / `SEP10_SERVER_KEY` | Generate a new Stellar keypair (`stellar keys generate`), update the contract's issuer allowlist if needed, and update `.env` / your secrets manager. |
| `JWT_SECRET` | Replace with a new random value. All existing sessions are immediately invalidated. |
| Any third-party API key | Revoke in the provider's dashboard and issue a new key. |

### 2. Remove the secret from Git history

Use [git-filter-repo](https://github.com/newren/git-filter-repo) (preferred over `git filter-branch`):

```bash
pip install git-filter-repo
git filter-repo --path <file-containing-secret> --invert-paths
```

Or to replace the literal value everywhere in history:

```bash
git filter-repo --replace-text <(echo 'ACTUAL_SECRET_VALUE==>REMOVED')
```

After rewriting history, force-push all affected branches:

```bash
git push origin --force --all
git push origin --force --tags
```

> **Note:** Force-pushing rewrites shared history. Coordinate with all contributors so they re-clone or rebase onto the new history.

### 3. Invalidate GitHub's cached view

GitHub caches repository content. After force-pushing, [contact GitHub Support](https://support.github.com/contact) to request removal of the secret from cached views and the reflog.

### 4. Audit for misuse

Check Stellar Horizon for any transactions signed with the leaked key after the commit timestamp. Review application logs for unexpected JWT usage.

---

## Bypassing the hook (emergency only)

```bash
git commit --no-verify -m "message"
```

Only use this if the hook is blocking a genuine false positive that cannot wait for a `.gitleaks.toml` update. Document the reason in the commit message and open a follow-up issue to fix the allowlist.

---

## CI/CD

The GitHub Actions workflow at `.github/workflows/gitleaks.yml` runs Gitleaks on every push and pull request targeting **all branches** (no branch filter), so feature branches, release branches, and tags are covered in addition to `main` and `develop`. A failed scan blocks the PR from merging and uploads a redacted report as a workflow artifact.

### What is scanned

| Surface | How | Notes |
|---|---|---|
| Source history (all branches) | `gitleaks detect --source . --log-opts="--all"` | Full commit history, not just the diff. |
| Build outputs (`dist/`, `build/`, `out/`, `.next/`) | `gitleaks dir` on the built tree | Runs after the build step, before upload. |
| Container layers | `gitleaks dir` on the exported image filesystem (`docker save` + unpack, or `docker create` + `docker export`) | Scans every layer's files, including deleted-but-present files in earlier layers. |
| Release artifacts (tarballs, zips, SBOMs, generated reports) | `gitleaks dir` on the unpacked artifact directory | Runs before the artifact is attached to a GitHub Release. |

### Redaction is mandatory

Every scan in CI and in the local scripts **must** pass `--redact` (or `--redact=100`). Reports uploaded as workflow artifacts, printed to logs, or attached to releases must never contain the matched secret value — only the rule ID, file path, line number, and commit SHA. Do not run `gitleaks` without redaction in any job that writes to logs or artifacts, and do not paste unredacted findings into issues, PR comments, or chat.

If a scan fails, the workflow prints only the redacted summary. Retrieve the full (still redacted) report from the workflow artifact named `gitleaks-report`.

---

## False-positive handling

A finding is a false positive when the matched string is not a usable credential (placeholder, test fixture, documentation example, hash, or public key). Handle it in this order:

### 1. Verify locally (never in CI logs)

Reproduce the finding on your machine with redaction on, then inspect the file directly:

```bash
gitleaks detect --source . --log-opts="--all" --redact --verbose
```

Open the reported file and line yourself. Confirm whether the value is a real credential. **Do not** copy the value into an issue, PR, commit message, or chat — refer to it by file path and line number only.

### 2. Prefer fixing the code over allowlisting

If the value only *looks* like a secret, prefer making it obviously fake (e.g. `test-api-key`, `EXAMPLE_...`, `<your-key-here>`) so the rule no longer matches. This keeps the allowlist small and auditable.

### 3. Allowlist narrowly in `.gitleaks.toml`

Add the smallest possible exception — a specific path, a specific regex, or a specific commit — rather than a broad directory:

```toml
[[rules]]
id = "generic-api-key"
# ... existing rule ...

[rules.allowlist]
description = "Test fixtures use obviously fake keys"
paths = [
  '''^tests/fixtures/.*''',
]
regexes = [
  '''EXAMPLE_[A-Z0-9_]+''',
]
```

Rules for allowlist entries:

- Scope to a path or a regex, never to the whole repository.
- Add a `description` explaining *why* the exception exists.
- Never allowlist a real secret value, even temporarily.
- Never allowlist `.env`, `*.pem`, `*.key`, or any production config path.

### 4. Record the exception

Every allowlist change must be made in a dedicated PR that:

- Links the failing scan run or issue.
- States the file path/line and why the match is not a credential.
- Names a reviewer from the security group.

The PR diff in `.gitleaks.toml` is the audit record. Do not bypass the hook with `--no-verify` as a substitute for an allowlist entry.

### 5. Emergency bypass

`git commit --no-verify` is permitted only to unblock a genuine false positive that cannot wait for an allowlist PR. Document the reason in the commit message and open a follow-up issue to add the allowlist entry. A bypassed commit is still scanned in CI, so the allowlist PR must land before the branch can merge.

---

## Secret revocation and rotation (all surfaces)

If a scan finds a real secret — in source history, a build output, a container layer, or a release artifact — treat it as compromised immediately, even if the push went to a private repository or the artifact was never downloaded.

### 1. Revoke first, then clean up

Rotation is the only remediation that actually removes risk. History rewriting and artifact deletion are secondary.

| Secret | How to rotate |
|---|---|
| `ADMIN_SECRET_KEY` / `ISSUER_SECRET_KEY` / `SEP10_SERVER_KEY` | Generate a new Stellar keypair (`stellar keys generate`), update the contract's issuer allowlist if needed, and update `.env` / your secrets manager. |
| `JWT_SECRET` | Replace with a new random value. All existing sessions are immediately invalidated. |
| Any third-party API key | Revoke in the provider's dashboard and issue a new key. |
| Container/release artifact secret | Rotate the underlying credential, then rebuild and re-publish the artifact. |

### 2. Purge the secret from every surface

- **Source history (all branches and tags):** rewrite with [git-filter-repo](https://github.com/newren/git-filter-repo) and force-push `--all` and `--tags`.
- **Build outputs:** delete the affected CI artifacts and rebuild from the cleaned commit.
- **Container layers:** a secret baked into an earlier layer survives `docker rm` of the file in a later layer. Rebuild the image from a clean base and re-push; do not rely on deleting the file in a new layer.
- **Release artifacts:** delete the affected GitHub Release asset, rebuild from the cleaned commit, and re-attach. Note that deleted release assets may remain reachable by direct URL — rotate the credential regardless.

### 3. Invalidate caches and audit

Contact GitHub Support to purge cached views/reflogs, then check Stellar Horizon and application logs for misuse after the commit timestamp.

---

## Troubleshooting

**Hook not running after setup**
```bash
pre-commit install
```

**`gitleaks: command not found`**
Ensure the binary is on your `PATH`:
```bash
which gitleaks   # Linux/macOS
where gitleaks   # Windows
```

**False positive blocking a commit**
Follow [False-positive handling](#false-positive-handling): verify locally with `--redact`, prefer making the value obviously fake, then add a narrow allowlist entry in `.gitleaks.toml` via a reviewed PR.

---

## Troubleshooting

**Hook not running after setup**
```bash
pre-commit install
```

**`gitleaks: command not found`**
Ensure the binary is on your `PATH`:
```bash
which gitleaks   # Linux/macOS
where gitleaks   # Windows
```

**False positive blocking a commit**
Add the file path or pattern to the `[allowlist]` section in `.gitleaks.toml`, commit that change, then retry your original commit.
