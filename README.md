# myVault

**Local-first secret manager** for developers. Secrets live in the **OS keychain**; **SQLite** holds metadata and an **audit log**. The CLI resolves `vault://` and `op://` references in `.env` files and can **run child processes** with secrets injected into the environment—without printing them to your shell history.

There is **no separate GUI**; `add`, `get`, and `import` use interactive terminal prompts.

---

## Features

| Capability | Description |
|------------|-------------|
| **Keychain storage** | Secret material is stored via the [`keyring`](https://crates.io/crates/keyring) crate (platform keychain / Secret Service). |
| **Metadata + audit** | Paths, labels, and access events in a local `metadata.db` (WAL, foreign keys). |
| **URI references** | `vault://scope/item/field` and `op://vault/item/field` in `.env` values (default field: `value` when omitted). |
| **`myvault run`** | Load `.env`, resolve references, merge with the current environment, then **exec** the given command. |
| **`myvault get`** | Reveal a secret only after **interactive confirmation** (TTY required); optional clipboard on macOS/Windows. |
| **`myvault import`** | Walk a `.env` interactively and migrate plaintext values into the vault (optional rewrite to `vault://`). |
| **`myvault audit`** | Query audit rows with optional `--secret` / `--kind` filters. |

---

## Requirements

- **Rust** toolchain (2021 edition), e.g. [rustup](https://rustup.rs/) stable  
- **OS keychain** access when using `add`, `get`, `import`, or `run` with vault refs  
- A **real terminal** for interactive commands (`dialoguer`); `get` refuses non-interactive stdin  

---

## Build & install (from source)

```bash
git clone https://github.com/DFly7/myVault.git
cd myVault
cargo build --release
```

Binary:

```bash
./target/release/myvault --help
```

Debug builds:

```bash
cargo build
cargo run -- status
```

---

## Quick start

```bash
# Where things live and how many secrets are registered
myvault status

# Add a secret (prompts for value, display name, provider, environment)
myvault add personal/openai/api_key

# List secrets (optional filters)
myvault list
myvault list --provider openai

# Reveal (prompts first); --copy uses the clipboard where supported
myvault get personal/openai/api_key
myvault get personal/openai/api_key --copy
```

### `.env` and `myvault run`

Use a `.env` with literals and vault references:

```env
PORT=3000
OPENAI_API_KEY=vault://personal/openai/api_key
```

Run a command with the file resolved (default file is `.env` if you omit `--env-file`):

```bash
myvault run --env-file .env -- your-command --with-args
# Shorthand if the file is ./.env:
myvault run -- your-command
```

`exec` is an alias for `run` (familiar if you use 1Password-style `op run`).

### Import from an existing `.env`

```bash
myvault import ./.env
```

You’ll choose per-key whether to import; you can optionally rewrite the file to use `vault://` paths.

### Audit log

```bash
myvault audit
myvault audit --kind get
myvault audit --secret personal/openai/api_key
```

---

## Where data lives

| What | Where |
|------|--------|
| **Metadata DB** | OS data directory + `/myvault/metadata.db` (e.g. macOS: `~/Library/Application Support/myvault/metadata.db`). Run `myvault status` to print the path. |
| **Secret values** | OS keychain, entries namespaced under service **`myvault`**, keyed by an internal UUID per secret. |

---

## URI format

- **Full:** `vault://scope/item/field` → vault path `scope/item/field`  
- **Two segments:** `vault://scope/item` → field defaults to **`value`**  
- **1Password-style:** `op://vault/item/field` (parsed the same way for path resolution)

---

## Workspace layout

```
myVault/
├── Cargo.toml                 # workspace
├── crates/
│   ├── myvault-core/          # library: keychain, DB, resolver, .env, spawner, audit
│   └── myvault-cli/           # binary: `myvault`
└── docs/                      # design / implementation plans
```

---

## Development

```bash
# All core unit tests (keychain integration test is #[ignore] by default)
cargo test -p myvault-core

# Run ignored keychain test locally (may prompt the OS)
cargo test -p myvault-core keychain -- --ignored

# Logging (optional)
RUST_LOG=info cargo run -- status
```

---

## Security notes

- **`get`** is gated on an interactive TTY to reduce scripted exfiltration; for automation, prefer **`run`** so secrets stay in the child process environment.  
- **Clipboard** clearing after `--copy` is best-effort on supported platforms; on **Linux**, `--copy` may fall back to printing—see command output.  
- Review **`myvault audit`** for who accessed what and from which directory / git context.  

---

## License

Specify your license here (e.g. MIT OR Apache-2.0) once you choose one.
