# Raycast Store Submission Guide — DevCrypto Privacy & AI Bar

Actionable checklist to publish **`devcrypto-privacy-ai-bar`** to the official [`raycast/extensions`](https://github.com/raycast/extensions) Store as a high-trust macOS developer distribution funnel into our paid Pro suite and native macOS Privacy Trio.

---

## 1. Pre-Submission Checklist (`raycast/extensions` PR Standards)

Verify every item locally before running `npm run publish`:

- [x] **Valid Raycast Manifest (`package.json`)**:
  - `"$schema": "https://www.raycast.com/schemas/extension.json"`
  - `"name": "devcrypto-privacy-ai-bar"` (lowercase kebab-case)
  - `"title": "DevCrypto Privacy & AI Bar"` (Apple Title Case)
  - `"license": "MIT"`
  - `"platforms": ["macOS"]`
  - `"categories": ["Developer Tools", "Security", "Productivity"]` (exact valid Title Case Store categories)
  - `"icon": "command-icon.png"` resolving to `assets/command-icon.png`
- [ ] **Author Handle Alignment (REQUIRED — Verified CI Blocker)**:
  - `ray lint` and `raycast/extensions` CI (`Extensions / Check`) call `https://www.raycast.com/api/v1/users/<author>` and **reject any PR whose `"author"` handle is not a registered Raycast Store account**.
  - Currently `"shah_limon"` returns `404 Not Found` on Raycast's user API.
  - Before publishing:
    1. Create/sign in to your free Raycast account at [https://www.raycast.com](https://www.raycast.com) and claim your handle (e.g. `shah_limon` or your chosen username).
    2. Set `"author": "<your-raycast-handle>"` in `package.json`.
    3. Re-run `npm run lint` to confirm **0 errors** across manifest, icons, skills, ESLint, and Prettier.
- [x] **Extension Icon (`assets/command-icon.png`)**:
  - `512 × 512` PNG RGBA, visually verified, crisp silhouette at both `20×20` Root Search and `512×512` Store hero sizes, no small text, clean contrast on Light & Dark macOS themes.
- [x] **Lockfile Present**:
  - `package-lock.json` generated cleanly by `npm install` (0 audit vulnerabilities) — commit `package-lock.json` in the `raycast/extensions` PR (`raycast/extensions` CI requires a lockfile).
- [x] **Automated Verification Passes**:
  - `npm run typecheck` (`tsc --noEmit`) — 0 errors
  - `npm test` (`node --test test/core.test.mjs`) — 100% PASS
  - `npm run build` (`ray build -e dist`) — 0 errors
  - `npm run lint` (`ray lint`) — 0 errors / 0 warnings
- [x] **Zero Telemetry / Strict Privacy**:
  - No analytics beacons, no hidden network calls, strictly read-only filesystem audit (`<= 512 KB` files), no plaintext secret logging.
- [x] **CHANGELOG.md** (optional / recommended for first PR):
  - `npx @raycast/api@latest publish` creates or checks `CHANGELOG.md` with an `## [Initial Version] - {PR_MERGE_DATE}` section (use `{PR_MERGE_DATE}` placeholder — Raycast's merge bot replaces it automatically!).

---

## 2. Store Listing Screenshots (`metadata/` Folder)

Raycast Store requires clean, high-DPI screenshots in `metadata/` (recommended **2000 × 1250 px** PNG, 16:10 aspect ratio, up to 6 images, captured directly via Raycast's built-in **Window Capture** / `Cmd+Shift+4` on macOS Retina display with a clean gradient wallpaper):

| File | Command Shown | Exact Visual Story to Capture |
|---|---|---|
| `metadata/devcrypto-privacy-bar-1.png` | `Audit Local MCP & AI Agent Configs` | Live `List` + `Detail` pane showing `MCP Trust Score` (`A–F`), `MCP001–MCP011` colored severity tags (`Critical`, `High`), and masked secret remediation on a demo config. |
| `metadata/devcrypto-privacy-bar-2.png` | `Quick Launch Privacy Suite` | Live `List` + `Detail` pane showing `SnapPDF`, `SnapBlur`, `SnapCut` with green `Installed` / `macOS` badges, plus `SecretShield AI`, `MCP Guard AI`, `Obsidian VaultBridge AI`, and `Ourano Audit API`. |
| `metadata/devcrypto-privacy-bar-3.png` | `Quick Launch Privacy Suite` → `Clipboard Redaction Preview` | Safe masked redaction table (`[REDACTED_OPENAI_KEY_1]`, `[REDACTED_EMAIL_1]`, `[REDACTED_PRIVATE_IP_1]`) showing zero plaintext leakage before pasting into AI chat. |
| `metadata/devcrypto-privacy-bar-4.png` | `Encode / Decode ERC-8021 Builder Code` | Live Schema `0x00` `"baseapp"` & Schema `0x01` Base Mainnet (`8453`) byte-segment table showing backwards-parsed segments and `0x8021...8021` marker. |

> **Important Screenshot Safety Rule:** Always use **synthetic dummy credentials** (never real API keys, real emails, or real local filenames) when capturing screenshots for `metadata/`.

---

## 3. Publishing Workflow (`raycast/extensions` PR)

```bash
# 1. Verify clean build, lint, and tests
npm run verify && npm run lint

# 2. Load locally in Raycast to capture metadata/*.png screenshots
npm run dev

# 3. Publish directly via official Raycast CLI (authenticates GitHub & opens PR to raycast/extensions)
npm run publish
```

When prompted by the `raycast/extensions` PR template:
- Emphasize **100% offline, zero-telemetry execution** and **strictly read-only MCP config inspection**.
- Note that `redact-clipboard` uses deterministic `[REDACTED_*_N]` placeholders so AI coding assistants retain context without ever seeing live keys.
- Confirm all 4 commands were tested on macOS with `ray develop`.

---

## 4. Cross-Promo Distribution Funnel Map (Raycast Store → Revenue & Installs)

Per `04-figma-obsidian-raycast-templates.md`, the free Raycast Store extension serves as a **zero-CAC, high-trust macOS developer top-of-funnel**:

```mermaid
flowchart TD
    RS["Raycast Store Listing<br/>DevCrypto Privacy & AI Bar (Free, MIT)<br/>High-intent macOS + AI Developer Search Traffic"]

    RS --> C1["Cmd 1: Redact Clipboard for AI Chat<br/>12-rule SecretShield AI engine"]
    RS --> C2["Cmd 2: Audit Local MCP & Agent Configs<br/>11-rule MCP Guard AI (MCP001-MCP011)"]
    RS --> C3["Cmd 3: Quick Launch Privacy Suite<br/>Local macOS App Detection + Fallback"]
    RS --> C4["Cmd 4: ERC-8021 Builder Code Codec<br/>Base Schema 0x00 / 0x01"]

    C1 --> SS["SecretShield AI (VS Code / Cursor)<br/>GitHub Releases + Marketplace"]
    C2 --> MG["MCP Guard AI (VS Code / Cursor / CLI)<br/>GitHub Releases + SARIF CI Gate"]
    C2 --> OA["Ourano Audit API<br/>ourano.us/mcp?app=auditapi"]
    C3 --> TRIO["Native macOS Privacy Trio<br/>SnapPDF · SnapBlur · SnapCut<br/>devcrypto-hub + GitHub Releases / MAS"]
    C3 --> VB["Obsidian VaultBridge AI<br/>Local LLM + 127.0.0.1 MCP Bridge"]
    C4 --> BASE["BaseReceipt8021 SDK & Grants<br/>github.com/Shah-Limon/base-erc8021-agent-receipts"]

    SS --> AFD1["Afdian / Global MoR Checkout<br/>afdian.com/a/secretshield<br/>AI Coding Security Suite Pro (One-Time)"]
    MG --> AFD1
    VB --> AFD2["Afdian / Global MoR Checkout<br/>afdian.com/a/vaultbridge<br/>VaultBridge Pro (¥99 / $29 One-Time)"]
```

### Conversion Touchpoints Built Directly Into the Extension

1. **`Audit Local MCP & AI Agent Configs` Action Panel**:
   - One-click **Get MCP Guard AI for VS Code / Cursor** (`https://github.com/Shah-Limon/vscode-mcp-guard`)
   - One-click **Open Ourano Audit API** (`https://ourano.us/mcp?app=auditapi`)
   - One-click **Upgrade to AI Coding Security Suite Pro** (`https://afdian.com/a/secretshield`)
2. **`Quick Launch Privacy Suite` Native App Discovery**:
   - Installed `SnapPDF` / `SnapBlur` / `SnapCut` apps launch instantaneously with `Return`.
   - Uninstalled apps display clear download/overview links (`https://shah-limon.github.io/devcrypto-hub/snappdf/`, `/snapblur/`, `/snapcut/`) + GitHub Releases (`Cmd+G`) + Afdian Pro links (`Cmd+P`).
3. **`Clipboard Redaction Preview` & `ERC-8021 Codec` Action Panels**:
   - Direct deep links into `SecretShield AI` (`vscode-secret-shield`) and `BaseReceipt8021` (`base-erc8021-agent-receipts`).

---

## 5. Launch Day Promotion Checklist

- [ ] Merge `raycast/extensions` PR and confirm live Store URL (`https://www.raycast.com/shah_limon/devcrypto-privacy-ai-bar`).
- [ ] Post launch thread on X tagging `@raycastapp` with a 20-second demo GIF (1-keystroke clipboard redaction → MCP Trust Score audit → ERC-8021 decode).
- [ ] Cross-post in `r/raycast`, `r/cursor`, `r/ClaudeAI`, and 小红书 (`「Raycast 装这一个插件就够了：剪贴板自动脱敏 + 一键审计 Cursor/Claude MCP 漏洞」`).
- [ ] Add Raycast Store install badge to `vscode-secret-shield`, `vscode-mcp-guard`, `obsidian-vaultbridge-ai`, and `devcrypto-hub` READMEs.
