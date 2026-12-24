# DevCrypto Privacy & AI Bar (Raycast Extension)

**Zero-telemetry macOS privacy & AI developer command bar for Raycast.**

Redact secrets from your clipboard in one keystroke before pasting into ChatGPT/Claude/Cursor, run a strictly read-only offline security audit across local MCP configs & `SKILL.md` files (`MCP001–MCP011`), launch your native macOS Privacy Trio (`SnapPDF` / `SnapBlur` / `SnapCut`), and encode/decode Base **ERC-8021** Builder Codes (`Schema 0x00` & `0x01`) — **100% offline with zero external telemetry.**

---

## Privacy Guarantee

- **Zero Telemetry & Zero Cloud Uploads:** Clipboard redaction, MCP config auditing, and ERC-8021 encoding/decoding run 100% locally inside Node.js on your Mac.
- **Strictly Read-Only Local Auditing:** `Audit Local MCP & AI Agent Configs` only reads discovered files (`<= 512 KB`); it never modifies your configs or transmits file contents.
- **No Plaintext Secret Persistence:** Only masked previews (e.g. `sk-p...dL0y`) and placeholder counts are stored in Raycast `LocalStorage` for optional preview inspection.

---

## Included Commands

| Command | Mode | Description |
|---|---|---|
| **`Redact Clipboard for AI Chat`** (`redact-clipboard`) | `no-view` (Instant HUD) | Reads clipboard text, scans with all **12 SecretShield AI rules** (OpenAI/Anthropic/MiniMax, Composite Hex API Keys, GitHub, AWS/GCP, Stripe/Slack/Webhook, JWT, PEM Private Key, Database URI, Context-Aware EVM Private Key, Email, CN `+86`/Intl Phone, Private IPv4), replaces secrets with deterministic `[REDACTED_*_N]` placeholders, and displays a HUD summary (`Redacted 3 secrets — safe to paste into AI!`). |
| **`Audit Local MCP & AI Agent Configs`** (`audit-mcp-configs`) | `view` (`List` + Detail) | Auto-discovers `~/.cursor/mcp.json`, `~/Library/Application Support/Claude/claude_desktop_config.json`, `~/.claude/mcp.json`, Windsurf, VS Code User MCP, global `~/.agents/skills/**/SKILL.md`, and custom workspace `.vscode/mcp.json` / `SKILL.md` / `.cursorrules` files. Computes a **0–100 Trust Score** (`A–F`) across **11 rules (`MCP001–MCP011`)**. |
| **`Quick Launch Privacy Suite`** (`quick-privacy-tools`) | `view` (`List` + Detail) | Detects local macOS installation of **SnapPDF**, **SnapBlur**, **SnapCut**, and **Obsidian** (launching locally if installed or opening the web hub fallback), includes an interactive **Clipboard Redaction Preview**, and links directly to **SecretShield AI**, **MCP Guard AI**, **Obsidian VaultBridge AI**, and **Ourano Audit API**. |
| **`Encode / Decode ERC-8021 Builder Code`** (`erc8021-builder-code`) | `view` (`List` + `Form`) | Type any builder code (e.g. `baseapp`, `bc_base8021,x402agent`) for instant Schema `0x00` encoding, paste any `0x...` calldata for instant backwards decoding with byte-segment inspection, or press `Cmd+N` for Schema `0x01` Custom Registry & ABI calldata appending. |

---

## Ecosystem Funnel

This free Raycast extension unifies the **DevCrypto Studio** offline privacy & AI security ecosystem:

- **Native macOS Privacy Trio**: [SnapPDF](https://shah-limon.github.io/devcrypto-hub/snappdf/) · [SnapBlur](https://shah-limon.github.io/devcrypto-hub/snapblur/) · [SnapCut](https://shah-limon.github.io/devcrypto-hub/snapcut/)
- **VS Code / Cursor / Windsurf Extensions**: [SecretShield AI](https://github.com/Shah-Limon/vscode-secret-shield) · [MCP Guard AI](https://github.com/Shah-Limon/vscode-mcp-guard)
- **Obsidian Local AI + MCP Bridge**: [Obsidian VaultBridge AI](https://github.com/Shah-Limon/obsidian-vaultbridge-ai)
- **Base ERC-8021 & MCP Audit Infrastructure**: [BaseReceipt8021](https://github.com/Shah-Limon/base-erc8021-agent-receipts) · [Ourano Audit API](https://ourano.us/mcp?app=auditapi)
- **Pro Bundles (Afdian)**: [AI Coding Security Suite Pro](https://afdian.com/a/secretshield) · [VaultBridge Pro](https://afdian.com/a/vaultbridge)

---

## Development & Verification

```bash
# Install dependencies
npm install

# Run TypeScript typecheck
npm run typecheck

# Run full zero-dependency core + Raycast manifest test suite
npm test

# Build extension via official Raycast CLI
npm run build

# Run official Raycast Store linter
npm run lint

# Regenerate 512x512 extension icon (requires Python Pillow)
npm run icon
```

### Run Locally in Raycast

```bash
npm run dev
```

---

## Project Structure

```text
raycast-devcrypto-privacy-bar/
├── assets/
│   └── command-icon.png              # 512x512 RGBA studio icon (generated via scripts/generate_icon.py)
├── scripts/
│   └── generate_icon.py              # 4x supersampled (2048 -> 512) Pillow icon generator
├── src/
│   ├── core/
│   │   ├── redactor.ts               # 12-rule SecretShield AI offline detection & redaction engine
│   │   ├── mcp-auditor.ts            # 11-rule MCP Guard AI (MCP001-MCP011) JSONC & SKILL.md auditor
│   │   ├── privacy-suite.ts          # macOS Privacy Trio & AI Security Suite catalog + app matcher
│   │   └── erc8021.ts                # Official Base ERC-8021 Schema 0x00 / 0x01 codec
│   ├── redact-clipboard.tsx          # Command 1: Instant HUD clipboard secret redactor (no-view)
│   ├── audit-mcp-configs.tsx         # Command 2: Read-only local MCP & SKILL.md Trust Score list
│   ├── quick-privacy-tools.tsx       # Command 3: Privacy Suite launcher & live redaction preview
│   └── erc8021-builder-code.tsx      # Command 4: Live ERC-8021 encoder, decoder & Schema 0x01 form
├── test/
│   └── core.test.mjs                 # Automated node --test suite (all 4 engines + manifest + PNG)
├── package.json                      # Valid Raycast Store manifest (schema v1, MIT)
├── tsconfig.json
├── eslint.config.js
├── RAYCAST_STORE_SUBMIT.md           # Official raycast/extensions PR checklist & funnel map
└── LICENSE                           # MIT
```

---

## License

MIT © 2026 Shah-Limon (DevCrypto Studio)
