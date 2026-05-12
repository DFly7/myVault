# MyVault — Product Plan (V0)

> **Tagline:** *Obsidian for secrets. Local-first secret management for solo developers juggling a graveyard of AI API keys.*

---

## 1. The Problem

Solo developers (and small teams) accumulate API keys at an alarming rate — OpenAI, Anthropic, ElevenLabs, Stripe, Supabase, Vercel, Replicate, and a dozen others — across a sprawl of side projects and client work. The current options are all bad:

- **Plaintext `.env` files** — get committed to Git accidentally, leaked in screenshots, lost when laptops die, scattered across 30 project folders.
- **Global `~/.zshrc` exports** — every process on your machine has access, no scoping, no rotation, no audit.
- **Enterprise vaults (HashiCorp, Doppler, Infisical)** — built for teams and servers. Network round-trips, complex auth, monthly fees, cloud lock-in. Massive overkill.
- **1Password CLI (`op run`)** — closest to right, but cloud-required, $8/month, no rich dev metadata, no AI-cost-aware features.

There is no tool built for *one human developer* who wants local-first speed, rich metadata, and a beautiful UI without paying a SaaS company to hold their secrets.

## 2. The Solution

MyVault is a local-first secret manager with three layers:

1. **A Rust CLI** (`myvault`) that resolves `vault://` references in `.env` files and injects real secrets into child process memory at runtime.
2. **A Tauri desktop GUI** for managing metadata — provider URLs, signup emails, rotation dates, project tags, notes — like a personal CRM for your API keys.
3. **An OS keychain backend** so secrets live in macOS Keychain, Windows Credential Manager, or libsecret — never in a plaintext file, never in the cloud.

Secrets stay on your machine. The `.env` files become safe to commit. Rotation, search, and audit all live in one place.

## 3. Target User

**Primary:** Solo developers and indie hackers building AI-powered side projects, juggling 10+ API keys across 3+ projects, who care about not leaking keys but find enterprise tooling absurd.

**Secondary:** Small consulting shops who want per-client key separation without standing up a Doppler subscription.

**Explicitly not the target:** Teams of 5+, enterprise compliance, server-side production secret rotation. Those problems are solved. Don't compete there.

## 4. Core Principles

These are the constraints. Everything else is negotiable.

- **Local-first, always.** No cloud, no account, no telemetry by default. The whole tool works offline forever.
- **Zero plaintext on disk.** Real secrets only ever exist in OS keychain or process memory.
- **Workflow-preserving.** Adopting MyVault should not require rewriting `.env` files by hand or learning a new mental model.
- **Compatible by default.** Recognize `op://` references alongside `vault://` so existing 1Password users can drop in without migration cost.
- **Solo-dev-pilled.** Resist all pressure to add team features. Stay sharp.

## 5. Architecture Overview

```
┌────────────────────────────────────────────────────────────────┐
│                     Tauri Desktop App                          │
│  ┌──────────────────────┐         ┌─────────────────────────┐  │
│  │   React/Vue UI       │ ←─IPC─→ │   Rust Core             │  │
│  │   - Secret list      │         │   - Resolver            │  │
│  │   - Metadata editor  │         │   - Process spawner     │  │
│  │   - Audit log viewer │         │   - Audit logger        │  │
│  │   - One-click login  │         │   - Shell hook gen      │  │
│  └──────────────────────┘         └─────────────────────────┘  │
└─────────────────────────────────────┬──────────────────────────┘
                                      │
              ┌───────────────────────┼───────────────────────┐
              │                       │                       │
        ┌─────▼─────┐         ┌───────▼────────┐      ┌──────▼──────┐
        │ OS        │         │ Local SQLite   │      │ Audit Log   │
        │ Keychain  │         │ (metadata only,│      │ (SQLite or  │
        │ (secrets) │         │  unencrypted)  │      │  JSONL)     │
        └───────────┘         └────────────────┘      └─────────────┘
```

**Key architectural decisions:**

- **OS keychain holds secrets, SQLite holds metadata.** Inverts the typical "encrypted DB" approach. The keychain is already hardened, biometric-unlocked, and audited — let it do its job. SQLite stays unencrypted because it contains zero secrets, just pointers and notes. Simpler threat model, better UX (Touch ID for free).
- **CLI and GUI share the same Rust core.** Both link the same library. No IPC between them, no version skew.
- **The runner spawns child processes with injected env vars.** Standard Unix `execve` model. Secrets never touch disk; child process sees them as normal environment variables.

### 5.1 Session Model — No daemon, no app-level lock

MyVault does **not** maintain its own session state, decryption cache, or background daemon. Every keychain access goes directly to the OS, and the OS decides whether to prompt the user.

Concretely, on each platform:

- **macOS:** The login keychain is unlocked when the user is logged in. First access from MyVault per app-signing-identity prompts for Touch ID or password (depending on the keychain item's ACL); subsequent accesses follow the OS's caching rules.
- **Windows:** Credential Manager entries owned by the current user are accessible without re-prompting after Windows Hello sign-in. Per-secret re-prompt requires explicit DPAPI prompt-on-access flags.
- **Linux:** libsecret/GNOME Keyring follows the user's session unlock state. Some desktops re-prompt on cold start; others don't.

This means there is **no `myvault unlock` operation** in the conventional sense. The OS is the gatekeeper, not MyVault.

**Per-secret high-sensitivity flag.** For users who want re-prompt-on-every-access for production keys, each secret has a `high_sensitivity: bool` flag in metadata. When set, the underlying keychain entry is configured with platform-specific ACLs that force a prompt every time:

- macOS: `kSecAccessControlBiometryCurrentSet` + `kSecAccessControlPrivateKeyUsage` so Touch ID is required on every fetch
- Windows: `CRED_PERSIST_SESSION` plus a per-fetch confirmation prompt via Windows Hello
- Linux: best-effort via libsecret prompt flags; document that this is weaker on Linux and recommend `keepassxc-secret-service` or similar for users who care

This gives users control without requiring MyVault to invent a session layer.

**Why no daemon:** maintaining a long-lived process holding decrypted material in memory means MyVault becomes its own crypto layer (key derivation, memory zeroing, IPC authentication, lifecycle). That contradicts the "let the OS do its job" principle and roughly doubles attack surface. The only thing a daemon buys is custom session-timeout policy, which can be approximated by the per-secret high-sensitivity flag.

## 6. The `vault://` URI Format

```
vault://<scope>/<item>/<field>
```

Example:

```bash
OPENAI_API_KEY=vault://personal/openai/prod_key
STRIPE_SECRET=vault://work/acme-corp/stripe_test
```

**Compatibility:** also accept `op://<scope>/<item>/<field>` as an alias for drop-in 1Password compatibility.

**Default fields:** if `/<field>` is omitted, default to `value` or `password`.

### 6.1 Scope semantics — namespace in V0, structural-capable in V1+

The `<scope>` segment is doing forward-compatibility work and the V0 commitment matters because the URI is a public API. Once published, every existing `.env` file reference depends on its meaning.

**V0 commitment:**

- `<scope>` is a **logical namespace tag only**. It groups secrets for filtering, search, and display. It has no behavioral effect on auth, unlock, or storage.
- A single keychain partition holds all secrets regardless of scope.
- All scopes share one access surface — there is no "unlock the work scope but not the personal scope."

**Reserved for V1+:**

- A scope may be optionally promoted to a **true vault** with separate underlying keychain partition and per-vault high-sensitivity defaults. References stay valid; behavior changes underneath.
- This is forward-compatible because the syntactic shape doesn't change. Existing `vault://personal/openai/prod_key` references continue working whether `personal` is a tag or a structural vault.

**The hard commitment:** the first path segment will always be a logical grouping, never something else (not a provider, not a project, not a key type). This is the constraint that lets V1 add structural meaning without breaking V0 references.

## 7. Developer Experience — The Three Modes

MyVault ships three usage modes. Users pick what matches their paranoia level.

### Mode 1: Explicit (default, safest)

```bash
myvault run -- docker compose up
myvault run -- npm start
myvault run -- python agent.py
```

Per-process injection. Secrets only exist in the child process's memory. Nothing pollutes the shell. This is the default in docs.

### Mode 2: Wrapper functions (zsh/bash)

Document this pattern in the README for users who want less typing:

```bash
# In ~/.zshrc
_with_vault() {
  local cmd="$1"; shift
  if [[ -f .env ]] && grep -q "vault://\|op://" .env 2>/dev/null; then
    command myvault run -- "$cmd" "$@"
  else
    command "$cmd" "$@"
  fi
}

docker() { _with_vault docker "$@"; }
npm()    { _with_vault npm "$@"; }
python() { _with_vault python "$@"; }
pnpm()   { _with_vault pnpm "$@"; }
cargo()  { _with_vault cargo "$@"; }
```

Smart wrapping — only invokes MyVault when the current directory has a `.env` with vault refs. Zero overhead otherwise.

### Mode 3: Shell hook (most magical, weakest isolation)

```bash
# One line in ~/.zshrc
eval "$(myvault hook zsh)"
```

This installs a `chpwd` hook (zsh) / `PROMPT_COMMAND` hook (bash) / equivalent in fish. When you `cd` into an allowed directory with a `.env` containing vault references, secrets auto-resolve into the shell environment. `cd` away and they're unset from future child processes (see mechanics below).

**Honest tradeoff vs Mode 1.** Mode 1 guarantees secrets only live in the spawned child process's memory — nothing pollutes the shell. Mode 3 puts secrets directly into the shell's environment so any subsequent command inherits them without a wrapper. **This is strictly weaker isolation.** Any binary you run while in that directory — including ones you didn't realize were running, like an editor language server or a background tool — receives the full set of secrets via env. Document this clearly. If isolation matters more than convenience, use Mode 1.

**Unloading mechanics — exactly how it works.**

The hook tracks injected variables in a private shell variable `__MYVAULT_INJECTED_KEYS` (space-separated key list). On each `chpwd`:

1. For every key in `__MYVAULT_INJECTED_KEYS`, run `unset <key>`.
2. Clear `__MYVAULT_INJECTED_KEYS`.
3. If the new directory has a `.env` with vault refs **and** is in the allow-list, resolve and `export` each, then write the key list back to `__MYVAULT_INJECTED_KEYS`.

**What unloading does NOT do (footguns to document):**

- **Already-running child processes keep their inherited env.** If you started `npm run dev` in directory A and then `cd` to directory B, the still-running `npm run dev` process retains A's secrets in its memory. This is fundamental Unix env inheritance — MyVault cannot reach into a running process's env. State this in the docs.
- **Subshells and tmux panes inherit at spawn time.** A tmux pane spawned while you were in directory A keeps A's secrets even after the parent shell `cd`s away.
- **Backgrounded jobs (`&`, `disown`) similarly persist.**
- **Variable name collisions.** If your `.env` injects `PATH` (please don't), the unset on `cd` away will clear `PATH` entirely. The hook should refuse to inject keys matching a deny-list (`PATH`, `HOME`, `USER`, `SHELL`, `PWD`, `OLDPWD`, etc.) and warn the user.

**Trust model (critical):** the hook only activates in directories explicitly added to the allow-list via `myvault allow`. This is the `direnv` model and prevents a malicious cloned repo from auto-loading anything. First time you `cd` into a new vault-using dir, MyVault prints:

```
myvault: this directory has a .env with vault references but is not allowed.
         Run `myvault allow` to enable auto-loading here.
```

The allow-list is keyed on the absolute path **and** a hash of the `.env` file's contents. If the `.env` changes, MyVault re-prompts for `allow` — you can't sneakily add new vault refs to an already-trusted dir.

## 8. The Killer Feature — Rich Audit Log

Every secret access gets logged with full context. This is the feature that makes developers cry tears of joy and the moat against `op run`.

Each log entry captures:

- **Timestamp** (ISO 8601, with timezone)
- **Secret accessed** (vault path, not value)
- **Process info** — PID, command line, parent process, full process tree (`npm` → `node` → `next-dev`)
- **Working directory** at time of access
- **Git context** — repo root, branch, commit SHA, dirty/clean state
- **Caller context** — TTY name, terminal app where possible
- **Frequency anomaly flag** — if access count for this key in the last hour exceeds N× the rolling 24h average

**Stretch:** optional cost correlation. If a secret is tagged with provider info (e.g., `provider: openai`), the audit viewer can correlate access timestamps with that provider's billing API and show "this run consumed roughly $0.43." Genuinely novel, ties to the AI-keys niche, nobody else has it.

The viewer in the GUI is filterable, searchable, and exportable. Anomalies bubble to the top.

## 9. Metadata Schema (V0)

```sql
-- The metadata DB. Unencrypted SQLite. No secrets in this file.

CREATE TABLE secrets (
    id              INTEGER PRIMARY KEY,
    vault_path      TEXT UNIQUE NOT NULL,    -- e.g. "personal/openai/prod_key"
    keychain_ref    TEXT NOT NULL,           -- opaque ref into OS keychain
    display_name    TEXT NOT NULL,           -- "OpenAI Prod (Personal)"
    provider        TEXT,                    -- "openai", "anthropic", "stripe", etc.
    provider_url    TEXT,                    -- https://platform.openai.com/api-keys
    account_email   TEXT,                    -- which email signed up for this
    environment     TEXT,                    -- "dev" | "staging" | "prod"
    scopes          TEXT,                    -- free text: "read-only", "full access"
    notes           TEXT,                    -- markdown freeform

    cost_center     TEXT,                    -- "side projects" / "client X" / "learning"

    high_sensitivity BOOLEAN DEFAULT 0,      -- if true, OS keychain ACL forces prompt every access
    redacted_audit   BOOLEAN DEFAULT 0,      -- if true, audit_log entries omit cwd/git/process_cmd

    created_at      DATETIME NOT NULL,
    last_used_at    DATETIME,                -- updated by runner on resolve
    last_rotated_at DATETIME,
    expires_at      DATETIME,                -- if provider issued a TTL key

    deprecated      BOOLEAN DEFAULT 0,       -- soft-deleted, kept for grace period
    deprecated_at   DATETIME
);

CREATE TABLE tags (
    secret_id  INTEGER NOT NULL REFERENCES secrets(id) ON DELETE CASCADE,
    tag        TEXT NOT NULL,
    PRIMARY KEY (secret_id, tag)
);

CREATE TABLE secret_links (
    -- For pairing related secrets, e.g. Stripe API key ↔ Stripe webhook secret
    a_id  INTEGER NOT NULL REFERENCES secrets(id) ON DELETE CASCADE,
    b_id  INTEGER NOT NULL REFERENCES secrets(id) ON DELETE CASCADE,
    relation TEXT,                           -- "pairs_with", "supersedes", etc.
    PRIMARY KEY (a_id, b_id)
);

CREATE TABLE audit_log (
    id              INTEGER PRIMARY KEY,
    secret_id       INTEGER NOT NULL REFERENCES secrets(id),
    accessed_at     DATETIME NOT NULL,
    access_kind     TEXT NOT NULL,           -- "run" | "get" | "gui_reveal" | "rotate"
    redacted        BOOLEAN DEFAULT 0,       -- if true, the context fields below are NULL
    process_pid     INTEGER,
    process_cmd     TEXT,
    parent_cmd      TEXT,
    process_tree    TEXT,                    -- JSON array of ancestor commands
    cwd             TEXT,
    git_repo        TEXT,
    git_branch      TEXT,
    git_commit      TEXT,
    git_dirty       BOOLEAN,
    tty             TEXT,
    flagged_anomaly BOOLEAN DEFAULT 0
);

CREATE INDEX idx_audit_secret_time ON audit_log(secret_id, accessed_at DESC);
CREATE INDEX idx_audit_kind ON audit_log(access_kind, accessed_at DESC);
CREATE INDEX idx_secrets_provider ON secrets(provider);
CREATE INDEX idx_tags_tag ON tags(tag);
```

Notes on the schema:

- `keychain_ref` is an opaque string (e.g., a UUID) used as the keychain entry name. Keeps the actual secret value out of SQLite entirely.
- `last_used_at` enables the dead-key finder ("show me secrets not used in 90 days — can I delete them?").
- `deprecated` enables safe rotation: rotate, mark old as deprecated, keep for 7 days as fallback, then purge.
- Audit log will get big. Plan for either auto-truncation (keep last 90 days) or rolling JSONL export.

## 10. CLI Surface (V0)

```
myvault status                              # Show vault state, # secrets, OS keychain status
myvault forget-session                      # Best-effort: invalidate any OS-level access caches
                                            # (mostly a no-op on macOS; useful on some Linux setups)

myvault run -- <cmd> [args...]              # Resolve .env and spawn cmd with injected env
myvault exec -- <cmd> [args...]             # Alias for run, op-compat

myvault import <env-file>                   # Interactive: import secrets from a .env
myvault add <vault-path>                    # Interactive: add a new secret
myvault rm <vault-path>                     # Remove (with confirmation)
myvault get <vault-path> [--copy]           # Reveal a secret. ALWAYS prompts. See 10.1.
myvault set <vault-path>                    # Update value (reads from stdin or prompts)
myvault list [--tag X] [--provider Y]       # Filter and list
myvault mark <vault-path> --high-sensitivity   # Toggle per-secret always-prompt flag

myvault rotate <vault-path>                 # Open provider URL, walk rotation flow
myvault doctor                              # Find dead keys, expiring keys, anomalies

myvault hook zsh|bash|fish                  # Print shell hook for eval
myvault allow                               # Trust current dir for shell hook auto-load
myvault deny                                # Untrust current dir
myvault allow list                          # Show all trusted directories

myvault audit [--secret X] [--since Y]      # Query audit log
myvault gui                                 # Launch the desktop app
```

### 10.1 `myvault get` — the most attack-relevant command

`get` is the path of least resistance for an attacker who has code execution as the user: shell out, capture stdout, exfiltrate. The CLI design treats this as the explicit threat model and adds friction accordingly.

**Always interactive, always prompts.** Every `myvault get` invocation triggers a platform-native confirmation:

- macOS: Touch ID prompt via the LocalAuthentication framework (or password fallback)
- Windows: Windows Hello / UAC-style consent prompt
- Linux: `polkit` consent dialog where available; fall back to a TTY-bound passphrase prompt

The prompt UI shows three things so the user can spot suspicious calls:

```
MyVault: reveal secret?
  Secret:    personal/openai/prod_key
  Requested by: node /tmp/sketchy-script.js (PID 49281)
  Parent:       /bin/zsh (PID 12001)

  [Approve once]   [Deny]
```

**No `--no-prompt` flag. Ever.** Adding one would defeat the whole design. If a user wants unprompted access, they want `myvault run --` instead, which scopes the secret to a single child process.

**`--copy` puts the value on the clipboard, not stdout.** Auto-clears after 30s. This is the default-recommended path for "I need to paste this into a web form once." It avoids the tempting `myvault get ... > some-file` pattern.

**Audit log entries for `get` are flagged distinctly.** A `get` is rare and means a human eyeballed the value, so the doctor view surfaces unusual `get` patterns ("3 gets in the last hour, normal is 0–1 per week"). `run` accesses are common; `get` accesses are not.

## 11. GUI Feature List (V0)

The Tauri app's V0 feature set:

- **Secret list view** — searchable, filterable by tag/provider/environment/cost_center
- **Detail panel** — edit metadata, copy-to-clipboard with auto-clear after 30s
- **One-click provider login** — opens `provider_url` in default browser
- **Rotation wizard** — guided flow: open provider page → paste new key → test → mark old deprecated
- **Audit log viewer** — timeline, filters, anomaly highlights, export to CSV/JSON
- **Doctor view** — surfaces dead keys, keys expiring soon, anomalous access patterns
- **Bulk import** — drag a `.env` file onto the window, walk through interactive import
- **Settings** — keychain integration, audit retention, shell hook installer, theme

Explicitly **out of scope for V0**: team sync, mobile app, browser extension, cloud backup. All temptations. All wrong for V0.

## 12. Build Order

This is the actual execution sequence. Don't reorder.

| Phase | What | Why this order | Time estimate |
|---|---|---|---|
| 0 | Schema design + tech spike (keychain crate, env injection, biometric prompt API per OS) | De-risks the unknowns | 1 weekend |
| 1 | Rust CLI: `add`, `get` (with biometric prompt), `list`, `status` against OS keychain | Proves the storage + auth-prompt layer works on all 3 OSes | 1 weekend |
| 2 | Rust CLI: `run` command — parse `.env`, resolve, spawn child | The core runtime feature, end-to-end | 1 weekend |
| 3 | Rust CLI: `import` command — interactive `.env` migration | **The activation moment.** Without this, adoption requires manual rewriting | 1 weekend |
| 4 | Audit logging — log every resolve with full context | Enable the killer feature before there's UI for it | 1 weekend |
| 5 | Tauri scaffold — wrap the Rust core, basic secret list UI | First visual milestone | 1–2 weekends |
| 6 | GUI: metadata editor, one-click login, audit viewer | The "Obsidian feel" | 2 weekends |
| 7 | Shell hooks: `myvault hook zsh|bash|fish` + `allow`/`deny` | Power-user mode | 1 weekend |
| 8 | Rotation wizard + doctor view | The "lock-in" features | 2 weekends |
| 9 | Polish, packaging, signing, distribution (brew, scoop, AUR) | Ship it | 2 weekends |

**Critical path:** phases 0–4 give you a usable CLI tool you can dogfood. Phase 5+ is enhancement. Don't start the GUI before you're personally using the CLI daily for at least two weeks.

## 13. Tech Stack

- **Language (core):** Rust — for CLI speed, memory safety, and Tauri compatibility
- **GUI framework:** Tauri 2.x — Rust backend + webview frontend, ~5MB binaries
- **Frontend:** React + TypeScript + Tailwind. Vite for dev. (Vue is fine if you prefer.)
- **Storage (secrets):** OS keychain via the `keyring` crate (cross-platform: macOS Keychain, Windows Credential Manager, Linux libsecret/kwallet)
- **Storage (metadata):** SQLite via `rusqlite` or `sqlx`
- **Process spawning:** `std::process::Command` with `env_clear` + explicit env injection
- **`.env` parsing:** `dotenvy` crate (active fork of `dotenv`)
- **Logging:** `tracing` + `tracing-subscriber`
- **Shell completion:** `clap_complete`
- **Distribution:** Homebrew (Mac/Linux), Scoop or winget (Windows), AUR (Arch), direct binary download

## 14. Threat Model

What MyVault protects against:

- ✅ Accidental Git commits of plaintext keys (`.env` only contains pointers)
- ✅ Keys leaked via screenshots, screen-shares (display layer scrubs by default)
- ✅ Stolen unlocked laptop with screen lock active (keychain locks on screen lock)
- ✅ Malicious npm/pip packages reading `~/.zshrc` (no global exports needed)
- ✅ Audit-trail-after-the-fact ("which script accessed my OpenAI key at 3am?")
- ✅ Drive-by `myvault get` calls from compromised processes (always prompts; user sees calling process)
- ✅ Auto-loading from cloned malicious repos (allow-list keyed on path + `.env` content hash)

What MyVault does **not** protect against (state honestly in the README):

- ❌ Malware running as your user **after** you approve a Touch ID prompt — once the OS releases the secret, the requesting process has it. MyVault cannot un-reveal it.
- ❌ Malware that can scrape memory of running child processes spawned by `myvault run`. The injected env is in that process's memory and any local code running as your user can read it.
- ❌ Compromised MyVault binary. Code signing helps detect tampering; trust in distribution remains required.
- ❌ Shoulder surfing while keys are visible in the GUI.
- ❌ Hostile child process exfiltrating the env vars it received. This is just how env vars work; once `npm start` has `OPENAI_API_KEY`, it can do whatever it wants with it.
- ❌ **Audit log metadata exposure (important).** The audit log stores process commands, working directories, git repos, branches, and timestamps in **unencrypted** SQLite. A stolen unlocked laptop with disk access reveals a detailed map of the user's work history (which projects, which tools, when worked, what timing patterns) — even though no actual secret values are present. This is a deliberate V0 tradeoff for simplicity. Users who want stronger protection can:
  - Enable redacted-mode logging (V0): captures only `secret_id` + timestamp, no cwd/git/process context. Less forensic value, less exposure.
  - Wait for V0.5 audit-log-at-rest encryption (SQLCipher on the audit DB only, keyed off a high-sensitivity keychain entry).
- ❌ Mode 3 (shell hook) inherently weakens isolation. Any process spawned in an auto-loaded directory inherits all secrets, including editor language servers, background tools, and tmux panes. Mode 1 is the answer for users who need stronger isolation.

Stating these explicitly builds trust. Pretending otherwise loses developers' respect immediately.

## 15. Distribution & Marketing Strategy

The build is the easy part. Distribution is the hard part. A loose plan:

- **Open source from day one.** MIT or Apache-2. Repo on GitHub from the first commit.
- **Launch artifact: a 90-second screencast.** "Here are 12 API keys in a .env file. Watch me migrate them in 30 seconds and never see plaintext again."
- **First post: HN Show + r/selfhosted + r/rust.** Title angle: "Local-first secret manager for solo devs — no cloud, no account, OS keychain only."
- **Niche down hard in copy.** "For developers building AI side projects." Don't say "for everyone." Specificity wins.
- **Compete on the comparison page.** Build a clear `vs op run`, `vs Doppler`, `vs Infisical` table that's honest about where they win and where MyVault wins. Honesty disarms.
- **Lean into the audit log.** It's the demo moment. Show the GUI flagging a 3am anomalous access. That's the screenshot that goes viral.

## 16. Open Questions / Decisions to Make

These need answers before or during V0 build. Items struck through have been resolved in this revision.

1. ~~**Multi-vault support?**~~ **Resolved:** scopes are namespace tags only in V0; structural promotion deferred to V1+ without breaking URI compatibility (see §6.1).
2. **Audit log retention default?** 90 days seems right — long enough for forensic value, short enough that the table stays small. Configurable via settings. Auto-purge runs on app launch and via a scheduled task.
3. **Sync between machines?** Stay strict on no-cloud for V0. Could later support encrypted file export to user's own iCloud/Dropbox/Syncthing folder. Not first.
4. **Mobile?** No. Don't build it. If users ask, point them at 1Password.
5. **Browser extension for auto-fill on signup pages?** Tempting, deep rabbit hole. Defer.
6. **Plugin system for provider-specific rotation flows?** Yes eventually, but V0 ships hardcoded rotation flows for the top 5 providers (OpenAI, Anthropic, Stripe, ElevenLabs, Replicate).
7. **Pricing?** Free + open source for V0. Optional paid Pro tier later for cost-correlation, multi-machine encrypted sync, etc. Don't think about pricing until users exist.
8. **High-sensitivity flag UX on Linux.** libsecret's prompt-on-access support is uneven across desktops (GNOME Keyring vs KDE Wallet vs KeePassXC's secret-service). Decide whether to: (a) document the limitation and accept weaker enforcement on Linux, (b) ship a MyVault-managed prompt as a fallback, or (c) recommend specific keyring backends. Likely (a) for V0.
9. **Redacted audit mode — global or per-secret?** Global is simpler ("don't log cwd/git for anyone"). Per-secret is more flexible ("log full context for dev keys, redacted for prod keys"). V0 ships global; per-secret is a V0.5 nice-to-have.
10. **What does `forget-session` actually do?** On macOS it's largely a no-op (the OS owns session state). On Linux some keyring backends accept a "lock" call. Document honestly: this is a best-effort hint to the OS, not a guarantee. Worth shipping anyway because users will reach for it.

## 17. Success Metrics for V0

What "V0 done" actually means:

- You personally use it daily for 30 days without going back to plaintext `.env` files.
- A non-you developer can install, import, and use it without reading docs beyond the README.
- A `.env` import of 20+ keys takes under 5 minutes.
- `myvault run -- <cmd>` adds less than 100ms of overhead vs running the command directly.
- Zero plaintext secrets exist on disk after migration.
- The audit log surfaces at least one "huh, didn't realize that was happening" insight in your first month of use.

If all six are true, ship it publicly.

---

## Appendix A — Naming

"MyVault" is a placeholder. Some directions to think about before launch:

- Keychain-adjacent: **Keep**, **Stash**, **Cache**
- Local-first vibes: **Hearth**, **Cabin**, **Burrow**
- Dev-tool feel: **envd**, **secretsd**, **vault-local**
- Obsidian-parallel: **Obscura**, **Cipher**, **Codex**

The name should be: short, typeable as a CLI command, available on GitHub + npm + crates.io, and not already taken by an enterprise vault product. Worth 30 minutes of research before committing.

## Appendix B — What we're explicitly NOT building

Maintain this list. Defending it is the job.

- ❌ Team sync / sharing
- ❌ Cloud backup (user can do this themselves with their own sync tool)
- ❌ Mobile app
- ❌ Browser extension (for V0)
- ❌ Production server secret rotation (that's HashiCorp's job)
- ❌ Compliance certifications (SOC2, etc.)
- ❌ SSO / SAML / SCIM
- ❌ Free tier vs paid tier distinctions in V0 (just open source it)
