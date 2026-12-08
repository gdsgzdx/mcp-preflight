# mcp-preflight

Catch leaked API keys, broken `${ENV_VAR}` references, unpinned `npx`/`uvx` packages, missing executables, and risky flags in your MCP config files (`.mcp.json`, `.cursor/mcp.json`, `.vscode/mcp.json`, `claude_desktop_config.json`) before you commit or launch an AI coding agent.

Zero dependencies. Single Python file. Runs in milliseconds.

![mcp-preflight terminal demo](assets/demo.svg)

## What Problem Does This Solve?

Every AI coding client (Claude Code, Cursor, VS Code, Windsurf, Codex) wires tools through a JSON MCP config file. Small mistakes in those files either leak credentials into Git or cause an MCP server to fail silently at agent startup:

| What slips into `.mcp.json` | What goes wrong | What `mcp-preflight` catches |
| :--- | :--- | :--- |
| `"GITHUB_TOKEN": "ghp_9xK2..."` | Plaintext secret gets committed to Git or shared with teammates | `ERROR [SECRET_LITERAL]` — redacts value & suggests `"${GITHUB_TOKEN}"` |
| `"DATABASE_URL": "${PROD_DB_URL}"` | Variable isn't set in your shell; MCP server silently fails to boot | `ERROR [UNSET_ENV_VAR]` — flags missing `PROD_DB_URL` before launch |
| `"command": "postgres-mcp-local"` | Binary isn't installed or not on `PATH` | `ERROR [MISSING_COMMAND]` — flags missing executable immediately |
| `"args": ["-y", "@modelcontextprotocol/server-github"]` | Unpinned `npx -y` / `uvx` pulls arbitrary new versions every run | `WARN  [UNPINNED_PACKAGE]` — suggests pinning `@version` / `==version` |
| `"args": [..., "--autoConnect"]` | Attaches Chrome DevTools MCP to all your personal logged-in tabs | `WARN  [RISKY_FLAG]` — warns and suggests `--isolated` |

## Quick Start

Requires Python 3.9+. No `pip install` needed.

```bash
git clone https://github.com/gdsgzdx/mcp-preflight.git
cd mcp-preflight
python mcp_preflight.py examples/risky.mcp.json
```

> **Note:** `examples/risky.mcp.json` is an **intentional failure fixture** containing 3 errors and 2 warnings so you can see the detector in action. It is expected to exit with code `1` (not a program crash).

Run it on the clean example to verify the passing state (expected exit code `0`):

```bash
python mcp_preflight.py examples/clean.mcp.json
```

Scan a whole repository (auto-discovers `.mcp.json`, `mcp.json`, `.cursor/mcp.json`, `.vscode/mcp.json`, `claude_desktop_config.json`) or emit JSON for CI / agent hooks:

```bash
python mcp_preflight.py . --json
```

## Use with Coding Agents / Git Hooks

Add one line to `AGENTS.md`, `CLAUDE.md`, or `.cursorrules` so your agent self-checks MCP configs before committing:

```markdown
Before committing changes to any MCP config (`*mcp.json`), run `python path/to/mcp_preflight.py .` and fix all errors.
```

## Rules Checked

| Rule ID | Severity | What it checks |
| :--- | :---: | :--- |
| `SECRET_LITERAL` | `ERROR` | Hardcoded tokens (`ghp_`, `sk-`, `xoxb-`, `AIza`, `AKIA`, `hf_`, `Bearer ...`, `scheme://user:pass@`) or literal strings under secret-like keys (`*_TOKEN`, `*_KEY`, `*_SECRET`, `*_PASSWORD`) in `env`, `headers`, `args`, or `url` |
| `UNSET_ENV_VAR` | `ERROR` | `${VAR}` or `${env:VAR}` placeholders not found in the current environment (or `--env-file`) |
| `MISSING_COMMAND` | `ERROR` | Local `command` executable not found on `PATH` or at the specified file path |
| `UNPINNED_PACKAGE` | `WARN` | `npx`/`pnpx`/`bunx`/`uvx` package invocations without an explicit version pin (`@x.y.z` / `==x.y.z`) |
| `RISKY_FLAG` | `WARN` | High-risk flags (`--autoConnect`, `--allow-all`, `--no-sandbox`, `--dangerously-skip-permissions`) or non-localhost plaintext `http://` MCP endpoints |

## Options

| Flag | Default | Description |
| :--- | :--- | :--- |
| `--json` | off | Print machine-readable JSON findings for CI and coding agents |
| `--strict` | off | Treat warnings (`WARN`) as failures (exit code `1`) |
| `--env-file <path>` | none | Also load variable names from a `.env` file when checking `${VAR}` references |
| `--no-cmd-check` | off | Skip `PATH` / file lookup for `command` (useful in minimal CI containers) |
| `--color <mode>` | `auto` | ANSI colored output: `auto` (TTY unless `NO_COLOR`), `always`, or `never` |

To intentionally suppress a rule on one server entry, add `"_preflightIgnore": ["RISKY_FLAG"]` inside that server's JSON object.

## Exit Codes

- `0` — Passed (0 errors; and 0 warnings when `--strict` is set).
- `1` — One or more errors found (or warnings under `--strict`).
- `2` — Target path not found, no MCP config files discovered, or invalid JSON.

## Known Limitations

- **Static config check only**: Does not start MCP servers, perform JSON-RPC handshakes, or inspect remote tool definitions for prompt-injection payloads.
- **Heuristic secret detection**: Catches common token prefixes, URL credentials, and secret-like key names; custom low-entropy secrets under generic keys like `"VALUE": "mysecret"` may be missed.
- **Standard JSON / JSONC formats**: Supports `mcpServers` (Claude/Cursor/Windsurf) and `servers` (VS Code) plus `//` comments and trailing commas; does not parse TOML or YAML agent configs yet.
- **Environment visibility**: Checks the shell running `mcp_preflight.py` (plus optional `--env-file`); variables injected only by a GUI launcher or OS keychain may show as unset unless passed via `--env-file`.
