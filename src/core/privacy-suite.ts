/**
 * DevCrypto Privacy & AI Bar — Privacy Suite Catalog & Local macOS App Detection
 *
 * Drives seamless zero-telemetry access to the native macOS Privacy Trio
 * (SnapPDF, SnapBlur, SnapCut), AI Coding & Knowledge Security Suite
 * (SecretShield AI, MCP Guard AI, Obsidian VaultBridge AI), and Ourano Audit API.
 */

export type SuiteCategory = "macos-privacy-trio" | "ai-security-suite" | "web3-mcp-infra";

export interface SuiteToolEntry {
  id: string;
  name: string;
  tagline: string;
  category: SuiteCategory;
  categoryLabel: string;
  badge: string;
  /** macOS .app bundle name(s) to check for local launch (without .app suffix) */
  macAppNames?: string[];
  /** Primary landing page / web fallback URL when app is not installed */
  webUrl: string;
  /** GitHub repository / Releases URL */
  repoUrl?: string;
  /** Optional Pro / Afdian storefront URL */
  proUrl?: string;
  highlights: string[];
  keywords: string[];
}

export interface InstalledAppLike {
  name: string;
  path: string;
  bundleId?: string;
}

export const PRIVACY_SUITE_CATALOG: SuiteToolEntry[] = [
  // 1. Native macOS Privacy Trio
  {
    id: "snappdf",
    name: "SnapPDF",
    tagline: "Exact Target-Size Offline PDF Compressor (500 KB / 1 MB / 2 MB / Custom)",
    category: "macos-privacy-trio",
    categoryLabel: "Native macOS Privacy Trio",
    badge: "macOS · 100% Offline",
    macAppNames: ["SnapPDF"],
    webUrl: "https://shah-limon.github.io/devcrypto-hub/snappdf/",
    repoUrl: "https://github.com/Shah-Limon/macos-snap-pdf",
    highlights: [
      "Adaptive DPI + JPEG binary search fits strictly under exact byte ceilings",
      "Native SwiftUI + PDFKit + CoreGraphics with zero network entitlements",
      "Preserves vector PDF text losslessly whenever already within budget",
    ],
    keywords: ["pdf", "compress", "snappdf", "offline", "macos", "size"],
  },
  {
    id: "snapblur",
    name: "SnapBlur",
    tagline: "1-Click Offline Apple Vision Screenshot Privacy Redactor (<100ms)",
    category: "macos-privacy-trio",
    categoryLabel: "Native macOS Privacy Trio",
    badge: "macOS · Apple Vision",
    macAppNames: ["SnapBlur"],
    webUrl: "https://shah-limon.github.io/devcrypto-hub/snapblur/",
    repoUrl: "https://github.com/Shah-Limon/macos-snap-blur",
    highlights: [
      "On-device Apple Vision OCR + Face Detection redacts API keys, PII & faces",
      "1.8 MB sandboxed app bundle — zero cloud uploads, auto-strips EXIF & GPS",
      "Pixelate, Gaussian Blur, or Solid Bar with Cmd+V paste & Cmd+C copy",
    ],
    keywords: ["blur", "screenshot", "redactor", "snapblur", "ocr", "vision", "pii"],
  },
  {
    id: "snapcut",
    name: "SnapCut",
    tagline: "Exact Target-MB Hardware Video Compressor (Discord 8MB / GitHub 9.5MB)",
    category: "macos-privacy-trio",
    categoryLabel: "Native macOS Privacy Trio",
    badge: "macOS · VideoToolbox",
    macAppNames: ["SnapCut"],
    webUrl: "https://shah-limon.github.io/devcrypto-hub/snapcut/",
    repoUrl: "https://github.com/Shah-Limon/macos-snap-cut",
    highlights: [
      "Apple Silicon VideoToolbox H.264/HEVC hardware encoder with precision retry",
      "1-click presets for Discord (8 MB), GitHub PR (9.5 MB), Email (20 MB), Slack (50 MB)",
      "2.4 MB native macOS app — zero FFmpeg/GPL dependencies, zero network access",
    ],
    keywords: ["video", "compress", "snapcut", "mp4", "mov", "github", "discord"],
  },

  // 2. AI Coding & Knowledge Security Suite
  {
    id: "secretshield-ai",
    name: "SecretShield AI",
    tagline: "Real-Time Offline Secret & PII Leak Guard for VS Code, Cursor & Windsurf",
    category: "ai-security-suite",
    categoryLabel: "AI Coding & Knowledge Security Suite",
    badge: "VS Code / Cursor",
    webUrl: "https://github.com/Shah-Limon/vscode-secret-shield",
    repoUrl: "https://github.com/Shah-Limon/vscode-secret-shield",
    proUrl: "https://afdian.com/a/secretshield",
    highlights: [
      "Powers this Raycast extension's 12-rule zero-dep secret & PII redactor",
      "1-click Cmd+Shift+Alt+C Copy Redacted Selection + Quick Fix to process.env",
      "Pro unlocks Workspace Audit JSON export, custom team regex & Git pre-commit hook",
    ],
    keywords: ["secret", "shield", "vscode", "cursor", "redact", "api key", "pii"],
  },
  {
    id: "mcp-guard-ai",
    name: "MCP Guard AI",
    tagline: "Offline MCP Server Config & SKILL.md Security Auditor (MCP001-MCP011)",
    category: "ai-security-suite",
    categoryLabel: "AI Coding & Knowledge Security Suite",
    badge: "VS Code / Cursor / CLI",
    webUrl: "https://github.com/Shah-Limon/vscode-mcp-guard",
    repoUrl: "https://github.com/Shah-Limon/vscode-mcp-guard",
    proUrl: "https://afdian.com/a/secretshield",
    highlights: [
      "Powers this Raycast extension's 11-rule MCP001-MCP011 Trust Score engine",
      "Catches unpinned npx/uvx RCE, shell pipes, Trojan Source Unicode & prompt injection",
      "Pro unlocks SARIF 2.1.0 export, CI CLI exit-code gate & team allowlists",
    ],
    keywords: ["mcp", "guard", "security", "audit", "skill.md", "cursor", "claude"],
  },
  {
    id: "obsidian-vaultbridge-ai",
    name: "Obsidian VaultBridge AI",
    tagline: "Local-LLM Chat (Ollama/LM Studio/DeepSeek) + Redacted Localhost MCP Bridge for Obsidian",
    category: "ai-security-suite",
    categoryLabel: "AI Coding & Knowledge Security Suite",
    badge: "Obsidian Plugin",
    macAppNames: ["Obsidian"],
    webUrl: "https://github.com/Shah-Limon/obsidian-vaultbridge-ai",
    repoUrl: "https://github.com/Shah-Limon/obsidian-vaultbridge-ai",
    proUrl: "https://afdian.com/a/vaultbridge",
    highlights: [
      "Exposes your Obsidian vault to Claude Desktop & Cursor over 127.0.0.1 MCP",
      "Built-in offline secret redaction before any note reaches an LLM",
      "Supports Ollama, LM Studio, DeepSeek & OpenAI-compatible endpoints",
    ],
    keywords: ["obsidian", "vaultbridge", "mcp", "ollama", "lm-studio", "deepseek", "notes"],
  },

  // 3. Web3 / MCP Audit Infrastructure
  {
    id: "ourano-audit-api",
    name: "Ourano Audit API",
    tagline: "Live MCP Security & Smart Contract Audit Endpoint (ourano.us/mcp)",
    category: "web3-mcp-infra",
    categoryLabel: "Web3 & MCP Infrastructure",
    badge: "Live MCP Endpoint",
    webUrl: "https://ourano.us/mcp?app=auditapi",
    highlights: [
      "Instant MCP-compatible security & contract audit API endpoint",
      "Pairs with MCP Guard AI & Base ERC-8021 Builder Code workflows",
      "Inspect endpoint docs or plug directly into Claude / Cursor MCP config",
    ],
    keywords: ["ourano", "audit", "api", "mcp", "security", "web3", "smart contract"],
  },
  {
    id: "devcrypto-hub",
    name: "DevCrypto Privacy Hub",
    tagline: "690+ Offline Developer, Crypto & Privacy Utilities + Native macOS Downloads",
    category: "web3-mcp-infra",
    categoryLabel: "Web3 & MCP Infrastructure",
    badge: "Web Hub · Offline-First",
    webUrl: "https://shah-limon.github.io/devcrypto-hub/",
    repoUrl: "https://github.com/Shah-Limon/base-erc8021-agent-receipts",
    highlights: [
      "Unified hub for SnapPDF, SnapBlur, SnapCut, SecretShield AI & MCP Guard AI",
      "Client-side cryptographic utilities, Base ERC-8021 docs, and zero-telemetry tools",
      "Direct download links for GitHub Releases and Pro bundle upgrades",
    ],
    keywords: ["devcrypto", "hub", "erc8021", "base", "tools", "privacy"],
  },
];

/**
 * Match a suite tool entry against installed macOS applications.
 */
export function findInstalledMacApp(tool: SuiteToolEntry, installedApps: InstalledAppLike[]): InstalledAppLike | null {
  if (!tool.macAppNames || tool.macAppNames.length === 0) return null;
  const targets = new Set(tool.macAppNames.map((n) => n.toLowerCase()));
  for (const app of installedApps) {
    const cleanName = app.name.replace(/\.app$/i, "").toLowerCase();
    if (targets.has(cleanName)) {
      return app;
    }
  }
  return null;
}

/**
 * Render rich Detail Markdown for a Privacy Suite entry.
 */
export function formatSuiteToolMarkdown(tool: SuiteToolEntry, installedApp: InstalledAppLike | null): string {
  const statusLine = installedApp
    ? `**Installed Locally** (\`${installedApp.path}\`) — Press \`Return\` to launch instantly.`
    : tool.macAppNames && tool.macAppNames.length > 0
      ? `**Not Installed Locally** — Press \`Return\` to open download & overview page (\`${tool.webUrl}\`).`
      : `**Web / IDE Tool** — Press \`Return\` to open \`${tool.webUrl}\`.`;

  return [
    `## ${tool.name}`,
    "",
    `> ${tool.tagline}`,
    "",
    `- **Category**: ${tool.categoryLabel}`,
    `- **Status**: ${statusLine}`,
    `- **Homepage**: ${tool.webUrl}`,
    tool.repoUrl ? `- **GitHub**: ${tool.repoUrl}` : "",
    tool.proUrl ? `- **Pro / Support (Afdian)**: ${tool.proUrl}` : "",
    "",
    "### Key Highlights",
    ...tool.highlights.map((h) => `- ${h}`),
  ]
    .filter(Boolean)
    .join("\n");
}
