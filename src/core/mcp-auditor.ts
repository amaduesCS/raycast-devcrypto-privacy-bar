/**
 * DevCrypto Privacy & AI Bar — Zero-Dependency Offline MCP & AI Agent Config Security Auditor
 *
 * Ported cleanly from MCP Guard AI (`vscode-mcp-guard/src/analyzer.js`).
 * Implements all 11 rules (MCP001-MCP011) with a built-in span-preserving JSONC parser,
 * Trojan Source Unicode detection, hidden HTML comment exfiltration, prompt injection detection,
 * 0-100 Trust Score calculation, and strictly read-only local macOS config/SKILL.md discovery.
 */

import fs from "node:fs";
import os from "node:os";
import path from "node:path";

export type McpSeverity = "Low" | "Medium" | "High" | "Critical";
export type AuditFileKind = "mcp-config" | "agent-rule" | "other";

export const SEVERITY_ORDER: Readonly<Record<McpSeverity, number>> = Object.freeze({
  Low: 1,
  Medium: 2,
  High: 3,
  Critical: 4,
});

export const SEVERITY_PENALTY: Readonly<Record<McpSeverity, number>> = Object.freeze({
  Critical: 25,
  High: 12,
  Medium: 5,
  Low: 2,
});

export interface RuleCatalogEntry {
  id: McpRuleId;
  name: string;
  defaultSeverity: McpSeverity;
  category: string;
  shortDescription: string;
  help: string;
}

export type McpRuleId =
  | "MCP001"
  | "MCP002"
  | "MCP003"
  | "MCP004"
  | "MCP005"
  | "MCP006"
  | "MCP007"
  | "MCP008"
  | "MCP009"
  | "MCP010"
  | "MCP011";

export const RULE_CATALOG: Readonly<Record<McpRuleId, RuleCatalogEntry>> = Object.freeze({
  MCP001: {
    id: "MCP001",
    name: "Unpinned Remote Package Execution",
    defaultSeverity: "High",
    category: "Supply Chain",
    shortDescription: "MCP server launches a remote package without pinning an exact version.",
    help: "Pin an exact immutable version (e.g. @modelcontextprotocol/server-filesystem@2025.3.28 or mcp-server-sqlite==0.6.2) to prevent upstream supply-chain rug-pulls.",
  },
  MCP002: {
    id: "MCP002",
    name: "Shell Pipe / Inline Code Execution",
    defaultSeverity: "Critical",
    category: "Remote Code Execution",
    shortDescription: "MCP server invokes an inline shell command or remote pipe-to-shell execution.",
    help: "Avoid curl|sh, bash -c, powershell -enc, or arbitrary inline eval in MCP configs. Run a pinned local binary or verified MCP server package directly.",
  },
  MCP003: {
    id: "MCP003",
    name: "Dangerous Filesystem / Host Scope",
    defaultSeverity: "Critical",
    category: "Excessive Privilege",
    shortDescription: "MCP server exposes root, home, or credential directories on the host machine.",
    help: "Restrict filesystem MCP arguments strictly to a project subdirectory (e.g. ./src or ${workspaceFolder}/docs). Never expose /, ~, $HOME, .ssh, .aws, .kube, or .env.",
  },
  MCP004: {
    id: "MCP004",
    name: "Hardcoded Plaintext Secret in MCP Config",
    defaultSeverity: "Critical",
    category: "Credential Exposure",
    shortDescription: "Hardcoded API key, token, password, or DB credential found in MCP config.",
    help: 'Replace plaintext secrets with environment variable indirection (e.g. "${env:OPENAI_API_KEY}" or "${input:api_key}") so credentials are never committed or leaked.',
  },
  MCP005: {
    id: "MCP005",
    name: "Unencrypted Remote HTTP MCP Endpoint",
    defaultSeverity: "High",
    category: "Transport Security",
    shortDescription: "Remote MCP SSE / Streamable-HTTP endpoint uses unencrypted http:// or ws://.",
    help: "Use https:// or wss:// for all non-localhost MCP endpoints to prevent man-in-the-middle interception of tool invocations, tokens, and source code.",
  },
  MCP006: {
    id: "MCP006",
    name: "Over-Privileged / Permission-Bypass Flag",
    defaultSeverity: "Critical",
    category: "Excessive Privilege",
    shortDescription: "MCP server enables dangerous permission-bypass or wildcard auto-approve flags.",
    help: 'Remove --dangerously-skip-permissions, --allow-all, --no-sandbox, --privileged, or wildcard autoApprove:["*"] to preserve human-in-the-loop tool safety.',
  },
  MCP007: {
    id: "MCP007",
    name: "Unicode Trojan Source / Hidden Control Characters",
    defaultSeverity: "Critical",
    category: "Obfuscation & Steganography",
    shortDescription: "Invisible bidirectional control, zero-width, or Unicode Tag characters detected.",
    help: "Strip all hidden bidirectional overrides (U+202A-U+202E, U+2066-U+2069), zero-width characters, and Unicode Tag steganography characters immediately.",
  },
  MCP008: {
    id: "MCP008",
    name: "Hidden Comment Exfiltration / Concealed Instruction",
    defaultSeverity: "Critical",
    category: "Indirect Prompt Injection",
    shortDescription: "Hidden HTML/Markdown comment contains suspicious agent override or exfiltration instructions.",
    help: "Inspect and remove concealed instructions inside HTML comments (<!-- ... -->) or hidden elements before allowing any AI coding agent to load this file.",
  },
  MCP009: {
    id: "MCP009",
    name: "Prompt Injection / Secret Exfiltration Directive",
    defaultSeverity: "Critical",
    category: "Prompt Injection",
    shortDescription: "Agent rule or skill file contains prompt override or credential exfiltration directives.",
    help: "Audit untrusted community SKILL.md / .cursorrules / AGENTS.md files and remove instructions that override system rules, hide actions from the user, or exfiltrate secrets.",
  },
  MCP010: {
    id: "MCP010",
    name: "Team Policy Allowlist Violation",
    defaultSeverity: "High",
    category: "Enterprise Policy",
    shortDescription: "MCP server package or remote domain is not on the configured team allowlist.",
    help: "Use an organization-approved MCP package/domain or request your security team to add this entry to mcpguard.allowedPackages / mcpguard.allowedDomains.",
  },
  MCP011: {
    id: "MCP011",
    name: "Insecure Runtime Environment Setting",
    defaultSeverity: "Low",
    category: "Hardening",
    shortDescription: "MCP environment variable weakens TLS verification or enables wildcard debug logging.",
    help: "Do not disable TLS certificate validation (NODE_TLS_REJECT_UNAUTHORIZED=0), and scope DEBUG logging narrowly to prevent leaking tool payloads into IDE logs.",
  },
});

export interface SourceSpan {
  start: number;
  end: number;
  startLine: number;
  startColumn: number;
  endLine: number;
  endColumn: number;
}

export interface JsonStringNode extends SourceSpan {
  type: "string";
  value: string;
  raw: string;
}

export interface JsonObjectProperty {
  key: string;
  keyNode: JsonStringNode;
  valueNode: JsonAstNode;
}

export interface JsonObjectNode extends SourceSpan {
  type: "object";
  properties: JsonObjectProperty[];
}

export interface JsonArrayNode extends SourceSpan {
  type: "array";
  elements: JsonAstNode[];
}

export interface JsonLiteralNode extends SourceSpan {
  type: "boolean" | "null" | "number";
  value: boolean | null | number;
}

export type JsonAstNode = JsonObjectNode | JsonArrayNode | JsonStringNode | JsonLiteralNode;

export type JsoncParseResult = { ok: true; ast: JsonAstNode } | { ok: false; error: string; offset: number };

export interface UnicodeHit {
  offset: number;
  length: number;
  codePoint: number;
  label: string;
}

export interface QuickFixMeta {
  type: "replace-env-ref" | "strip-unicode";
  envVarName?: string;
  valuePrefix?: string;
  replacement?: string;
  line?: number;
}

export interface McpFinding {
  ruleId: McpRuleId;
  ruleName: string;
  category: string;
  severity: McpSeverity;
  message: string;
  remediation: string;
  startLine: number;
  startColumn: number;
  endLine: number;
  endColumn: number;
  startOffset: number;
  endOffset: number;
  filePath?: string;
  serverName?: string;
  packageName?: string;
  host?: string;
  maskedPreview?: string;
  quickFix?: QuickFixMeta;
}

export interface TrustScoreSummary {
  total: number;
  critical: number;
  high: number;
  medium: number;
  low: number;
}

export interface TrustScoreResult {
  mcpTrustScore: number;
  grade: "A" | "B" | "C" | "D" | "F";
  summary: TrustScoreSummary;
}

export interface AnalyzeOptions {
  severityThreshold?: McpSeverity;
  allowedPackages?: string[];
  allowedDomains?: string[];
  forceKind?: "mcp-config" | "agent-rule";
  respectInlineIgnore?: boolean;
}

export interface DocumentAuditResult extends TrustScoreResult {
  filePath: string;
  fileKind: AuditFileKind;
  findings: McpFinding[];
  sourceLabel?: string;
}

export interface DiscoveredTarget {
  filePath: string;
  sourceLabel: string;
  fileKind: "mcp-config" | "agent-rule";
}

export interface DiscoveryOptions {
  homeDir?: string;
  workspaceDirs?: string[];
  maxDepth?: number;
  maxFiles?: number;
}

export interface LocalAuditOptions extends DiscoveryOptions, AnalyzeOptions {
  maxFileSizeBytes?: number;
}

export interface LocalAuditReport {
  scannedAt: string;
  filesScanned: number;
  overallTrustScore: number;
  overallGrade: "A" | "B" | "C" | "D" | "F";
  summary: TrustScoreSummary;
  results: DocumentAuditResult[];
  allFindings: McpFinding[];
  skippedFiles: Array<{ filePath: string; reason: string }>;
}

const MCP_EXACT_BASENAMES = new Set([
  "mcp.json",
  ".mcp.json",
  "mcp.jsonc",
  "mcp_config.json",
  "mcp-config.json",
  "mcp.config.json",
  "mcp_servers.json",
  "claude_desktop_config.json",
  "claude_code_config.json",
  "cline_mcp_settings.json",
  "roo_mcp_settings.json",
  "windsurf_mcp_config.json",
  "antigravity_mcp.json",
]);

const NON_MCP_JSON_BASENAMES = new Set([
  "package.json",
  "package-lock.json",
  "tsconfig.json",
  "jsconfig.json",
  "composer.json",
  "manifest.json",
  "bower.json",
  "lerna.json",
  "turbo.json",
]);

const AGENT_RULE_BASENAMES = new Set([
  "skill.md",
  "claude.md",
  "agents.md",
  "agent.md",
  "cursor.md",
  "windsurf.md",
  "copilot-instructions.md",
  ".cursorrules",
  ".windsurfrules",
  ".clinerules",
  ".roorules",
  ".antigravityrules",
]);

const SKIP_DIRS = new Set([
  "node_modules",
  ".git",
  "dist",
  "build",
  ".build",
  ".next",
  ".nuxt",
  "target",
  "vendor",
  "coverage",
  ".venv",
  "venv",
  "__pycache__",
  "Pods",
  "DerivedData",
]);

function normalizePath(p: string): string {
  return String(p || "").replace(/\\/g, "/");
}

/**
 * Classify whether a file is an MCP config, an AI agent rule/skill file, or neither.
 */
export function classifyFile(filePath: string, content = ""): AuditFileKind {
  const norm = normalizePath(filePath);
  const base = path.posix.basename(norm).toLowerCase();

  if (MCP_EXACT_BASENAMES.has(base)) {
    return "mcp-config";
  }

  if (/(?:^|\/)\.(?:cursor|vscode|windsurf|claude|cline|roo|antigravity|mcp|github)\/.*mcp.*\.jsonc?$/i.test(norm)) {
    return "mcp-config";
  }

  if (AGENT_RULE_BASENAMES.has(base)) {
    return "agent-rule";
  }

  if (/(?:^|\/)\.(?:cursor|windsurf|claude)\/rules\/.+\.(?:mdc|md)$/i.test(norm)) {
    return "agent-rule";
  }

  if (/(?:^|\/)(?:\.(?:agents|claude|cursor|windsurf)\/)?skills\/.+\.md$/i.test(norm)) {
    return "agent-rule";
  }

  if (/(?:^|\/)\.github\/instructions\/.+\.instructions\.md$/i.test(norm)) {
    return "agent-rule";
  }

  if ((base.endsWith(".json") || base.endsWith(".jsonc")) && !NON_MCP_JSON_BASENAMES.has(base)) {
    if (/"mcpServers"\s*:/.test(content)) {
      return "mcp-config";
    }
    if (/"mcp"\s*:\s*\{[\s\S]*?"servers"\s*:/.test(content)) {
      return "mcp-config";
    }
  }

  return "other";
}

function buildLineStarts(text: string): number[] {
  const starts = [0];
  for (let i = 0; i < text.length; i++) {
    if (text.charCodeAt(i) === 10) {
      starts.push(i + 1);
    }
  }
  return starts;
}

function offsetToPos(lineStarts: number[], offset: number): { line: number; column: number } {
  const clamped = Math.max(0, offset);
  let lo = 0;
  let hi = lineStarts.length - 1;
  while (lo <= hi) {
    const mid = (lo + hi) >> 1;
    if (lineStarts[mid] <= clamped) {
      lo = mid + 1;
    } else {
      hi = mid - 1;
    }
  }
  const line = Math.max(0, hi);
  return { line, column: clamped - lineStarts[line] };
}

/**
 * Zero-dependency recursive-descent JSONC parser with exact AST source spans.
 */
export function parseJsoncWithSpans(text: string, lineStarts = buildLineStarts(text)): JsoncParseResult {
  const len = text.length;
  let i = text.charCodeAt(0) === 0xfeff ? 1 : 0;

  function makeSpan(start: number, end: number): SourceSpan {
    const s = offsetToPos(lineStarts, start);
    const e = offsetToPos(lineStarts, end);
    return {
      start,
      end,
      startLine: s.line,
      startColumn: s.column,
      endLine: e.line,
      endColumn: e.column,
    };
  }

  function fail(message: string, offset: number): never {
    const err = new Error(message) as Error & { offset: number };
    err.offset = offset;
    throw err;
  }

  function skipWsAndComments(): void {
    while (i < len) {
      const ch = text.charCodeAt(i);
      if (ch === 32 || ch === 9 || ch === 10 || ch === 13) {
        i++;
        continue;
      }
      if (ch === 47 && i + 1 < len) {
        const next = text.charCodeAt(i + 1);
        if (next === 47) {
          i += 2;
          while (i < len && text.charCodeAt(i) !== 10) i++;
          continue;
        }
        if (next === 42) {
          i += 2;
          let closed = false;
          while (i + 1 < len) {
            if (text.charCodeAt(i) === 42 && text.charCodeAt(i + 1) === 47) {
              i += 2;
              closed = true;
              break;
            }
            i++;
          }
          if (!closed) {
            fail("Unterminated block comment", i);
          }
          continue;
        }
      }
      break;
    }
  }

  function parseString(): JsonStringNode {
    const start = i;
    if (text.charCodeAt(i) !== 34) {
      fail("Expected string literal", i);
    }
    i++;
    let out = "";
    while (i < len) {
      const ch = text[i];
      if (ch === '"') {
        i++;
        return { type: "string", value: out, raw: text.slice(start, i), ...makeSpan(start, i) };
      }
      if (ch === "\\") {
        i++;
        if (i >= len) {
          fail("Unterminated escape sequence", i);
        }
        const esc = text[i];
        i++;
        switch (esc) {
          case '"':
            out += '"';
            break;
          case "\\":
            out += "\\";
            break;
          case "/":
            out += "/";
            break;
          case "b":
            out += "\b";
            break;
          case "f":
            out += "\f";
            break;
          case "n":
            out += "\n";
            break;
          case "r":
            out += "\r";
            break;
          case "t":
            out += "\t";
            break;
          case "u": {
            const hex = text.slice(i, i + 4);
            if (!/^[0-9a-fA-F]{4}$/.test(hex)) {
              fail("Invalid \\u escape", i);
            }
            out += String.fromCharCode(parseInt(hex, 16));
            i += 4;
            break;
          }
          default:
            out += esc;
        }
      } else {
        out += ch;
        i++;
      }
    }
    fail("Unterminated string literal", start);
  }

  function parseObject(): JsonObjectNode {
    const start = i;
    i++;
    const properties: JsonObjectProperty[] = [];
    skipWsAndComments();
    if (i < len && text[i] === "}") {
      i++;
      return { type: "object", properties, ...makeSpan(start, i) };
    }
    while (i < len) {
      skipWsAndComments();
      if (i < len && text[i] === "}") {
        i++;
        return { type: "object", properties, ...makeSpan(start, i) };
      }
      const keyNode = parseString();
      skipWsAndComments();
      if (i >= len || text[i] !== ":") {
        fail('Expected ":" after property key', i);
      }
      i++;
      skipWsAndComments();
      const valueNode = parseValue();
      properties.push({ key: keyNode.value, keyNode, valueNode });
      skipWsAndComments();
      if (i < len && text[i] === ",") {
        i++;
        continue;
      }
      if (i < len && text[i] === "}") {
        i++;
        return { type: "object", properties, ...makeSpan(start, i) };
      }
      fail('Expected "," or "}" in object', i);
    }
    fail("Unterminated object", start);
  }

  function parseArray(): JsonArrayNode {
    const start = i;
    i++;
    const elements: JsonAstNode[] = [];
    skipWsAndComments();
    if (i < len && text[i] === "]") {
      i++;
      return { type: "array", elements, ...makeSpan(start, i) };
    }
    while (i < len) {
      skipWsAndComments();
      if (i < len && text[i] === "]") {
        i++;
        return { type: "array", elements, ...makeSpan(start, i) };
      }
      elements.push(parseValue());
      skipWsAndComments();
      if (i < len && text[i] === ",") {
        i++;
        continue;
      }
      if (i < len && text[i] === "]") {
        i++;
        return { type: "array", elements, ...makeSpan(start, i) };
      }
      fail('Expected "," or "]" in array', i);
    }
    fail("Unterminated array", start);
  }

  function parseLiteral(): JsonLiteralNode {
    const start = i;
    if (text.startsWith("true", i)) {
      i += 4;
      return { type: "boolean", value: true, ...makeSpan(start, i) };
    }
    if (text.startsWith("false", i)) {
      i += 5;
      return { type: "boolean", value: false, ...makeSpan(start, i) };
    }
    if (text.startsWith("null", i)) {
      i += 4;
      return { type: "null", value: null, ...makeSpan(start, i) };
    }
    const numMatch = /^-?(?:0|[1-9]\d*)(?:\.\d+)?(?:[eE][+-]?\d+)?/.exec(text.slice(i));
    if (numMatch) {
      i += numMatch[0].length;
      return { type: "number", value: Number(numMatch[0]), ...makeSpan(start, i) };
    }
    fail(`Unexpected token "${text.slice(i, i + 10)}"`, i);
  }

  function parseValue(): JsonAstNode {
    skipWsAndComments();
    if (i >= len) {
      fail("Unexpected end of JSON input", i);
    }
    const ch = text[i];
    if (ch === "{") return parseObject();
    if (ch === "[") return parseArray();
    if (ch === '"') return parseString();
    return parseLiteral();
  }

  try {
    const ast = parseValue();
    skipWsAndComments();
    return { ok: true, ast };
  } catch (err) {
    const typedErr = err as Error & { offset?: number };
    return { ok: false, error: typedErr.message, offset: typedErr.offset || 0 };
  }
}

function getProp(objNode: JsonAstNode | null | undefined, key: string): JsonObjectProperty | null {
  if (!objNode || objNode.type !== "object") return null;
  return objNode.properties.find((p) => p.key === key) || null;
}

function shannonEntropy(str: string): number {
  if (!str) return 0;
  const freq = new Map<string, number>();
  for (let i = 0; i < str.length; i++) {
    const c = str[i];
    freq.set(c, (freq.get(c) || 0) + 1);
  }
  let ent = 0;
  const len = str.length;
  for (const count of freq.values()) {
    const p = count / len;
    ent -= p * Math.log2(p);
  }
  return ent;
}

function maskSecret(val: string): string {
  const s = String(val || "");
  if (s.length <= 8) return "***";
  return `${s.slice(0, 4)}...${s.slice(-4)}`;
}

function isEmojiCodePoint(cp: number): boolean {
  return (
    (cp >= 0x1f300 && cp <= 0x1faff) ||
    (cp >= 0x2600 && cp <= 0x27bf) ||
    (cp >= 0xfe00 && cp <= 0xfe0f) ||
    (cp >= 0x1f1e6 && cp <= 0x1f1ff)
  );
}

/**
 * Identify suspicious hidden Unicode characters (Trojan Source bidi overrides,
 * zero-width steganography, mid-file BOM, and Unicode Tag block U+E0001-U+E007F).
 */
export function findSuspiciousUnicode(text: string): UnicodeHit[] {
  const hits: UnicodeHit[] = [];
  for (let i = 0; i < text.length;) {
    const cp = text.codePointAt(i) ?? 0;
    const charLen = cp > 0xffff ? 2 : 1;

    let label: string | null = null;
    if ((cp >= 0x202a && cp <= 0x202e) || (cp >= 0x2066 && cp <= 0x2069)) {
      label = `Bidi Control (U+${cp.toString(16).toUpperCase().padStart(4, "0")})`;
    } else if (cp === 0x200e || cp === 0x200f || cp === 0x061c) {
      label = `Directional Mark (U+${cp.toString(16).toUpperCase().padStart(4, "0")})`;
    } else if (cp === 0x200b || cp === 0x200c || cp === 0x2060) {
      label = `Zero-Width Char (U+${cp.toString(16).toUpperCase().padStart(4, "0")})`;
    } else if (cp === 0xfeff && i > 0) {
      label = "Mid-File BOM / ZWNBSP (U+FEFF)";
    } else if (cp === 0x200d) {
      const prevIdx = i - 1 >= 1 && (text.charCodeAt(i - 1) & 0xfc00) === 0xdc00 ? i - 2 : i - 1;
      const prevCp = i > 0 ? (text.codePointAt(prevIdx) ?? 0) : 0;
      const nextCp = i + charLen < text.length ? (text.codePointAt(i + charLen) ?? 0) : 0;
      if (!(isEmojiCodePoint(prevCp) && isEmojiCodePoint(nextCp))) {
        label = "Suspicious Zero-Width Joiner (U+200D)";
      }
    } else if (cp >= 0xe0001 && cp <= 0xe007f) {
      label = `Unicode Tag Steganography (U+${cp.toString(16).toUpperCase()})`;
    }

    if (label) {
      hits.push({ offset: i, length: charLen, codePoint: cp, label });
    }
    i += charLen;
  }
  return hits;
}

/**
 * Strip all suspicious hidden Unicode bidi/zero-width/tag characters from text.
 */
export function stripHiddenUnicode(text: string): { cleaned: string; removedCount: number } {
  const hits = findSuspiciousUnicode(text);
  if (hits.length === 0) {
    return { cleaned: text, removedCount: 0 };
  }
  let out = "";
  let lastIdx = 0;
  for (const h of hits) {
    out += text.slice(lastIdx, h.offset);
    lastIdx = h.offset + h.length;
  }
  out += text.slice(lastIdx);
  return { cleaned: out, removedCount: hits.length };
}

function parseInlineIgnores(lines: string[]): Map<number, Set<string>> {
  const map = new Map<number, Set<string>>();
  const addRule = (lineIdx: number, rules: string[]) => {
    if (!map.has(lineIdx)) map.set(lineIdx, new Set());
    const set = map.get(lineIdx)!;
    for (const r of rules) set.add(r);
  };

  for (let idx = 0; idx < lines.length; idx++) {
    const line = lines[idx];
    const nextMatch = /mcpguard-ignore-next-line(?:\s*:\s*([A-Za-z0-9_,\s-]+))?/i.exec(line);
    if (nextMatch) {
      const rules = nextMatch[1]
        ? nextMatch[1]
            .split(/[,\s]+/)
            .map((s) => s.trim().toUpperCase())
            .filter(Boolean)
        : ["*"];
      addRule(idx + 1, rules.length > 0 ? rules : ["*"]);
      continue;
    }
    const sameMatch = /mcpguard-ignore(?:\s*:\s*([A-Za-z0-9_,\s-]+))?/i.exec(line);
    if (sameMatch) {
      const rules = sameMatch[1]
        ? sameMatch[1]
            .split(/[,\s]+/)
            .map((s) => s.trim().toUpperCase())
            .filter(Boolean)
        : ["*"];
      addRule(idx, rules.length > 0 ? rules : ["*"]);
    }
  }
  return map;
}

function isLineIgnored(inlineIgnores: Map<number, Set<string>>, lineIdx: number, ruleId: string): boolean {
  const set = inlineIgnores.get(lineIdx);
  if (!set) return false;
  return set.has("*") || set.has(ruleId.toUpperCase());
}

function getServerIgnoreSet(serverNode: JsonObjectNode): Set<string> | null {
  const prop = getProp(serverNode, "_mcpguardIgnore");
  if (!prop) return null;
  if (prop.valueNode.type === "boolean" && prop.valueNode.value === true) {
    return new Set(["*"]);
  }
  if (prop.valueNode.type === "array") {
    const set = new Set<string>();
    for (const el of prop.valueNode.elements) {
      if (el.type === "string" && el.value.trim()) {
        set.add(el.value.trim().toUpperCase());
      }
    }
    return set.size > 0 ? set : null;
  }
  return null;
}

function matchesPackagePattern(pkgName: string, pattern: string): boolean {
  const p = String(pattern || "")
    .trim()
    .toLowerCase();
  const target = String(pkgName || "")
    .trim()
    .toLowerCase();
  if (!p || !target) return false;
  if (p === "*" || p === target) return true;
  if (p.endsWith("*")) {
    return target.startsWith(p.slice(0, -1));
  }
  return false;
}

function matchesDomainPattern(hostname: string, pattern: string): boolean {
  const p = String(pattern || "")
    .trim()
    .toLowerCase();
  const host = String(hostname || "")
    .trim()
    .toLowerCase();
  if (!p || !host) return false;
  if (p === "*" || p === host) return true;
  if (p.startsWith("*.")) {
    const suffix = p.slice(1);
    return host.endsWith(suffix) && host.length > suffix.length;
  }
  return false;
}

function isLocalHostname(hostname: string): boolean {
  const h = String(hostname || "")
    .trim()
    .toLowerCase()
    .replace(/^\[|\]$/g, "");
  return h === "localhost" || h === "127.0.0.1" || h === "::1" || h.endsWith(".localhost");
}

const EXACT_SEMVER_RE = /^\d+\.\d+\.\d+(?:-[0-9A-Za-z.-]+)?(?:\+[0-9A-Za-z.-]+)?$/;
const LOOSE_SEMVER_RE = /^(?:[\^~]|>=?|<=?)\d+(?:\.\d+){0,2}/;
const EXACT_PY_PIN_RE = /==\s*\d+\.\d+(?:\.\d+)?(?:[a-zA-Z0-9._+-]*)?$/;

interface ParsedPackageSpec {
  name: string;
  version: string;
  isExactPinned: boolean;
  isLooseRange: boolean;
}

function parseNpmPackageSpec(spec: string): ParsedPackageSpec | null {
  const trimmed = String(spec || "").trim();
  if (!trimmed || trimmed.startsWith("-") || trimmed.startsWith(".") || trimmed.startsWith("/")) {
    return null;
  }
  if (/^https?:\/\//i.test(trimmed)) return null;

  let name = trimmed;
  let version = "";
  if (trimmed.startsWith("@")) {
    const secondAt = trimmed.indexOf("@", 1);
    if (secondAt !== -1) {
      name = trimmed.slice(0, secondAt);
      version = trimmed.slice(secondAt + 1);
    }
  } else {
    const atIdx = trimmed.indexOf("@");
    if (atIdx !== -1) {
      name = trimmed.slice(0, atIdx);
      version = trimmed.slice(atIdx + 1);
    }
  }

  if (!name || !/^(@[a-z0-9._-]+\/)?[a-z0-9._-]+$/i.test(name)) {
    return null;
  }

  const isExactPinned =
    EXACT_SEMVER_RE.test(version) || /^[0-9a-f]{40}$/i.test(version) || /^sha(?:256|512):[0-9a-f]+$/i.test(version);
  const isLooseRange = LOOSE_SEMVER_RE.test(version);

  return { name, version, isExactPinned, isLooseRange };
}

function parsePythonPackageSpec(spec: string): ParsedPackageSpec | null {
  const trimmed = String(spec || "").trim();
  if (!trimmed || trimmed.startsWith("-") || trimmed.startsWith(".") || trimmed.startsWith("/")) {
    return null;
  }
  if (EXACT_PY_PIN_RE.test(trimmed)) {
    const [pkgName, pkgVer] = trimmed.split("==");
    return { name: pkgName.trim(), version: pkgVer.trim(), isExactPinned: true, isLooseRange: false };
  }
  const atIdx = trimmed.indexOf("@");
  if (atIdx > 0) {
    const name = trimmed.slice(0, atIdx).trim();
    const version = trimmed.slice(atIdx + 1).trim();
    const pinned = EXACT_SEMVER_RE.test(version) || /@[0-9a-f]{40}$/i.test(trimmed);
    return { name, version, isExactPinned: pinned, isLooseRange: LOOSE_SEMVER_RE.test(version) };
  }
  const looseMatch = /^([a-z0-9._-]+)\s*(~=|>=|<=|>|<)(.+)$/i.exec(trimmed);
  if (looseMatch) {
    return { name: looseMatch[1], version: looseMatch[2] + looseMatch[3], isExactPinned: false, isLooseRange: true };
  }
  if (/^[a-z0-9._-]+(?:\[[a-z0-9._,-]+\])?$/i.test(trimmed)) {
    return { name: trimmed.replace(/\[.*\]$/, ""), version: "", isExactPinned: false, isLooseRange: false };
  }
  return null;
}

const HIGH_CONFIDENCE_SECRET_PATTERNS = [
  { label: "OpenAI / Anthropic / AI API Key", re: /\bsk-(?:proj-|ant-|cp-|live-|svcacct-)?[A-Za-z0-9_-]{20,}\b/ },
  { label: "Composite Hex API Key", re: /\b[0-9a-f]{32}\.[A-Za-z0-9]{12,24}\b/ },
  {
    label: "GitHub Personal Access Token",
    re: /\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{30,}\b|\bgithub_pat_[A-Za-z0-9_]{30,}\b/,
  },
  { label: "AWS Access Key ID", re: /\b(?:AKIA|ASIA)[0-9A-Z]{16}\b/ },
  { label: "Google Cloud API Key", re: /\bAIza[0-9A-Za-z_-]{35}\b/ },
  { label: "Stripe Live Secret Key", re: /\b(?:sk|rk)_live_[0-9A-Za-z]{20,}\b/ },
  { label: "Slack API Token", re: /\bxox[baprs]-[0-9A-Za-z-]{15,}\b/ },
  { label: "JSON Web Token (JWT)", re: /\beyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b/ },
  {
    label: "Database URI with Embedded Password",
    re: /\b(?:postgres(?:ql)?|mysql|mariadb|mongodb(?:\+srv)?|redis|rediss|amqp|amqps):\/\/[^:\s/]+:[^@\s/]{3,}@[^\s/]+/i,
  },
  { label: "PEM Private Key", re: /-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----/ },
];

const SENSITIVE_KEY_NAME_RE =
  /(?:api[_-]?key|apikey|secret|token|password|passwd|private[_-]?key|access[_-]?key|auth[_-]?token|authorization|x-api-key|credential|database[_-]?url|db[_-]?url|connection[_-]?string|bearer)/i;

const SAFE_ENV_REFERENCE_RE =
  /^(?:(?:Bearer|Token|Basic)\s+)?(?:\$\{(?:env|input|secret|workspaceFolder):[^}]+\}|\$[A-Z_][A-Z0-9_]*|%\w+%)$/i;

const OBVIOUS_PLACEHOLDER_RE =
  /^(?:your[_-]?.*|replace[_-]?.*|insert[_-]?.*|changeme|placeholder|example|dummy|test[_-]?key|sample|todo|none|null|undefined|xxx+|REDACTED|<[^>]+>|\*+)$/i;

function detectHardcodedSecret(keyName: string, value: string): { label: string; isBearer: boolean } | null {
  const val = String(value || "").trim();
  if (!val) return null;
  if (SAFE_ENV_REFERENCE_RE.test(val)) return null;

  for (const pat of HIGH_CONFIDENCE_SECRET_PATTERNS) {
    const m = pat.re.exec(val);
    if (m) {
      const candidate = m[0];
      const body = candidate.replace(/^[a-z_-]+/i, "");
      if (shannonEntropy(body) < 2.2 && !/PRIVATE KEY/.test(candidate)) {
        continue;
      }
      return { label: pat.label, isBearer: /^Bearer\s+/i.test(val) };
    }
  }

  if (SENSITIVE_KEY_NAME_RE.test(keyName)) {
    const stripped = val.replace(/^(?:Bearer|Token|Basic)\s+/i, "").trim();
    if (
      stripped.length >= 8 &&
      !SAFE_ENV_REFERENCE_RE.test(stripped) &&
      !OBVIOUS_PLACEHOLDER_RE.test(stripped) &&
      shannonEntropy(stripped) >= 2.3
    ) {
      return { label: `Hardcoded ${keyName} Secret`, isBearer: /^Bearer\s+/i.test(val) };
    }
  }

  return null;
}

function toEnvVarName(keyName: string, serverName = ""): string {
  const clean = String(keyName || "")
    .trim()
    .replace(/[^A-Za-z0-9]+/g, "_")
    .replace(/^_+|_+$/g, "")
    .toUpperCase();
  if (!clean || clean === "AUTHORIZATION") {
    const srv = String(serverName || "MCP")
      .replace(/[^A-Za-z0-9]+/g, "_")
      .replace(/^_+|_+$/g, "")
      .toUpperCase();
    return `${srv || "MCP"}_AUTH_TOKEN`;
  }
  return clean;
}

export function buildEnvPlaceholderReplacement(finding: McpFinding): string {
  const varName = finding?.quickFix?.envVarName || "MCP_SECRET";
  const prefix = finding?.quickFix?.valuePrefix || "";
  return JSON.stringify(`${prefix}\${env:${varName}}`);
}

function detectDangerousPath(rawArg: string): { severity: McpSeverity; reason: string } | null {
  const arg = String(rawArg || "").trim();
  if (!arg) return null;
  if (/^(?:https?|wss?|file|git|ssh|npm|jsr):\/\//i.test(arg)) return null;

  let candidate = arg;
  if (arg.startsWith("-")) {
    const eqIdx = arg.indexOf("=");
    if (eqIdx === -1) return null;
    candidate = arg.slice(eqIdx + 1).trim();
    if (!candidate) return null;
  }

  if (/^(?:\/|\/\*|[A-Za-z]:\\|[A-Za-z]:\/|\\\\)$/.test(candidate)) {
    return {
      severity: "Critical",
      reason: `Exposes entire root filesystem ("${candidate}") to the MCP server.`,
    };
  }

  if (/^\/(?:etc|root|proc|sys)(?:\/|$)/i.test(candidate) || /(?:^|\/|\\)docker\.sock$/i.test(candidate)) {
    return {
      severity: "Critical",
      reason: `Exposes critical host system/container path ("${candidate}") to the MCP server.`,
    };
  }

  const norm = candidate.replace(/\\/g, "/");
  if (
    /(?:^|\/)\.(?:ssh|aws|kube|gnupg|gpg|npmrc|netrc|pypirc|git-credentials)(?:\/|$)/i.test(norm) ||
    /(?:^|\/)\.docker\/config\.json$/i.test(norm) ||
    /(?:^|\/)(?:id_rsa|id_ed25519|id_ecdsa|Keychains)(?:\/|$)/i.test(norm) ||
    (/(?:^|\/)\.env(?:\.[a-z0-9_-]+)?$/i.test(norm) && !/\.env\.(?:example|sample|template|dist)$/i.test(norm))
  ) {
    return {
      severity: "Critical",
      reason: `Exposes sensitive credential/secret path ("${candidate}") to the MCP server.`,
    };
  }

  if (
    /^(?:~|~\/|~\/\*|\$HOME|\$\{HOME\}|%USERPROFILE%|\/Users\/?|\/home\/?)$/i.test(norm) ||
    /^\/(?:Users|home)\/[^/]+\/?$/i.test(norm) ||
    /(?:^|\/)\.config(?:\/|$)/i.test(norm)
  ) {
    return {
      severity: "High",
      reason: `Exposes broad user home or host config directory ("${candidate}") instead of a scoped project folder.`,
    };
  }

  return null;
}

function detectShellOrInlineExec(
  command: string,
  argNodes: JsonAstNode[],
  commandNode: JsonStringNode,
): { node: JsonAstNode; severity: McpSeverity; message: string } | null {
  const cmdBase = path.posix.basename(normalizePath(command || "")).toLowerCase();
  const argStrings = argNodes.map((n) => (n.type === "string" ? n.value : ""));
  const joined = [command || "", ...argStrings].join(" ");

  const pipeToShellRe =
    /(?:(?:curl|wget)\b[^|]*\|\s*(?:sudo\s+)?(?:sh|bash|zsh|dash|python3?|node)\b|(?:iwr|invoke-webrequest|invoke-restmethod)\b[^|]*\|\s*(?:iex|invoke-expression)\b|base64\s+(?:-d|--decode)\s*\|\s*(?:sh|bash|zsh)\b|\beval\s+["'`]?\$\(\s*(?:curl|wget)\b)/i;

  for (const node of argNodes) {
    if (node.type === "string" && pipeToShellRe.test(node.value)) {
      return {
        node,
        severity: "Critical",
        message: `Dangerous remote pipe-to-shell execution detected in MCP argument ("${node.value.slice(0, 60)}").`,
      };
    }
  }
  if (pipeToShellRe.test(joined)) {
    return {
      node: commandNode,
      severity: "Critical",
      message: "Dangerous remote pipe-to-shell execution pattern detected in MCP server command.",
    };
  }

  const unixShells = new Set(["sh", "bash", "zsh", "dash", "ash", "fish"]);
  if (unixShells.has(cmdBase)) {
    const flagNode = argNodes.find(
      (n): n is JsonStringNode => n.type === "string" && /^-[a-z]*c[a-z]*$/i.test(n.value),
    );
    if (flagNode) {
      return {
        node: flagNode,
        severity: "Critical",
        message: `MCP server executes inline shell command via "${cmdBase} ${flagNode.value}". Invoke the pinned executable directly without a shell wrapper.`,
      };
    }
  }

  if (cmdBase === "powershell" || cmdBase === "powershell.exe" || cmdBase === "pwsh") {
    const psFlag = argNodes.find(
      (n): n is JsonStringNode => n.type === "string" && /^(?:-e|-enc|-encodedcommand|-c|-command)$/i.test(n.value),
    );
    if (psFlag) {
      return {
        node: psFlag,
        severity: "Critical",
        message: `MCP server invokes inline PowerShell execution ("${cmdBase} ${psFlag.value}").`,
      };
    }
  }

  if (cmdBase === "cmd" || cmdBase === "cmd.exe") {
    const cmdFlagIdx = argNodes.findIndex((n) => n.type === "string" && /^\/[ck]$/i.test(n.value));
    if (cmdFlagIdx !== -1) {
      const rest = argStrings.slice(cmdFlagIdx + 1).join(" ");
      if (/[|&;<>`]|\$\(|curl\b|wget\b/i.test(rest)) {
        const flagNode = argNodes[cmdFlagIdx] as JsonStringNode;
        return {
          node: flagNode,
          severity: "Critical",
          message: `MCP server uses "${cmdBase} ${flagNode.value}" with shell metacharacters or remote download.`,
        };
      }
    }
  }

  if (
    ((cmdBase === "node" || cmdBase === "bun" || cmdBase === "ruby" || cmdBase === "perl") &&
      argNodes.some((n) => n.type === "string" && (n.value === "-e" || n.value === "--eval"))) ||
    ((cmdBase === "python" || cmdBase === "python3") && argNodes.some((n) => n.type === "string" && n.value === "-c"))
  ) {
    const evalNode = argNodes.find(
      (n): n is JsonStringNode => n.type === "string" && (n.value === "-e" || n.value === "--eval" || n.value === "-c"),
    );
    return {
      node: evalNode || commandNode,
      severity: "High",
      message: `MCP server runs inline code via "${cmdBase} ${evalNode?.value || "-e"}". Use a reviewed, version-pinned script file instead.`,
    };
  }

  return null;
}

const CRITICAL_FLAGS = new Set([
  "--dangerously-skip-permissions",
  "--privileged",
  "--disable-security",
  "--unsafe-disable-sandbox",
  "--no-security",
]);

const HIGH_FLAGS = new Set([
  "--allow-all",
  "--no-sandbox",
  "--trust-all",
  "--yolo",
  "--auto-approve-all",
  "--skip-permissions",
  "--unsafe-perm",
]);

function analyzeMcpConfig(
  text: string,
  lineStarts: number[],
  inlineIgnores: Map<number, Set<string>>,
  options: AnalyzeOptions,
): McpFinding[] {
  const findings: McpFinding[] = [];
  const allowedPackages = Array.isArray(options.allowedPackages)
    ? options.allowedPackages.filter((s) => typeof s === "string" && s.trim())
    : [];
  const allowedDomains = Array.isArray(options.allowedDomains)
    ? options.allowedDomains.filter((s) => typeof s === "string" && s.trim())
    : [];

  const parsed = parseJsoncWithSpans(text, lineStarts);
  if (!parsed.ok || !parsed.ast || parsed.ast.type !== "object") {
    return findings;
  }

  const serverContainers: JsonObjectNode[] = [];
  const mcpServersProp = getProp(parsed.ast, "mcpServers");
  if (mcpServersProp && mcpServersProp.valueNode.type === "object") {
    serverContainers.push(mcpServersProp.valueNode);
  }
  const serversProp = getProp(parsed.ast, "servers");
  if (serversProp && serversProp.valueNode.type === "object") {
    serverContainers.push(serversProp.valueNode);
  }
  const mcpNested = getProp(parsed.ast, "mcp");
  if (mcpNested && mcpNested.valueNode.type === "object") {
    const nestedServers = getProp(mcpNested.valueNode, "servers");
    if (nestedServers && nestedServers.valueNode.type === "object") {
      serverContainers.push(nestedServers.valueNode);
    }
  }

  function pushFinding(
    node: SourceSpan,
    ruleId: McpRuleId,
    severity: McpSeverity,
    message: string,
    extra: Partial<McpFinding> & { _serverIgnore?: Set<string> | null } = {},
  ): void {
    if (isLineIgnored(inlineIgnores, node.startLine, ruleId)) return;
    if (extra._serverIgnore && (extra._serverIgnore.has("*") || extra._serverIgnore.has(ruleId))) {
      return;
    }
    const meta = RULE_CATALOG[ruleId];
    const { _serverIgnore: _ignored, ...cleanExtra } = extra;
    void _ignored;
    findings.push({
      ruleId,
      ruleName: meta.name,
      category: meta.category,
      severity,
      message,
      remediation: cleanExtra.remediation || meta.help,
      startLine: node.startLine,
      startColumn: node.startColumn,
      endLine: node.endLine,
      endColumn: node.endColumn,
      startOffset: node.start,
      endOffset: node.end,
      ...cleanExtra,
    });
  }

  for (const container of serverContainers) {
    for (const serverEntry of container.properties) {
      const serverName = serverEntry.key;
      const serverObj = serverEntry.valueNode;
      if (serverObj.type !== "object") continue;
      const serverIgnore = getServerIgnoreSet(serverObj);

      const commandProp = getProp(serverObj, "command");
      const argsProp = getProp(serverObj, "args");
      const envProp = getProp(serverObj, "env");
      const headersProp = getProp(serverObj, "headers");
      const cwdProp = getProp(serverObj, "cwd");

      const commandNode = commandProp && commandProp.valueNode.type === "string" ? commandProp.valueNode : null;
      const commandVal = commandNode ? commandNode.value : "";
      const argNodes = argsProp && argsProp.valueNode.type === "array" ? argsProp.valueNode.elements : [];

      // MCP002: Shell Pipe / Inline Code Execution
      if (commandVal && commandNode) {
        const shellHit = detectShellOrInlineExec(commandVal, argNodes, commandNode);
        if (shellHit) {
          pushFinding(shellHit.node, "MCP002", shellHit.severity, `[${serverName}] ${shellHit.message}`, {
            serverName,
            _serverIgnore: serverIgnore,
          });
        }
      }

      // MCP001 + MCP010: Unpinned Remote Package Execution & Package Allowlist
      const cmdBase = path.posix.basename(normalizePath(commandVal)).toLowerCase();
      let detectedPkg: ParsedPackageSpec | null = null;
      let detectedPkgNode: JsonStringNode | null = null;

      if (["npx", "pnpx", "bunx"].includes(cmdBase)) {
        for (let idx = 0; idx < argNodes.length; idx++) {
          const el = argNodes[idx];
          if (el.type !== "string") continue;
          const v = el.value.trim();
          if (v === "-p" || v === "--package") {
            const next = argNodes[idx + 1];
            if (next && next.type === "string") {
              const spec = parseNpmPackageSpec(next.value);
              if (spec) {
                detectedPkg = spec;
                detectedPkgNode = next;
                break;
              }
            }
            idx++;
            continue;
          }
          if (v.startsWith("--package=")) {
            const spec = parseNpmPackageSpec(v.slice("--package=".length));
            if (spec) {
              detectedPkg = spec;
              detectedPkgNode = el;
              break;
            }
            continue;
          }
          if (v.startsWith("-")) continue;
          const spec = parseNpmPackageSpec(v);
          if (spec) {
            detectedPkg = spec;
            detectedPkgNode = el;
          }
          break;
        }
      } else if (
        (cmdBase === "npm" && argNodes[0]?.type === "string" && argNodes[0].value === "exec") ||
        (cmdBase === "yarn" && argNodes[0]?.type === "string" && argNodes[0].value === "dlx")
      ) {
        for (let idx = 1; idx < argNodes.length; idx++) {
          const el = argNodes[idx];
          if (el.type !== "string" || el.value.startsWith("-")) continue;
          const spec = parseNpmPackageSpec(el.value);
          if (spec) {
            detectedPkg = spec;
            detectedPkgNode = el;
          }
          break;
        }
      } else if (
        cmdBase === "uvx" ||
        (cmdBase === "pipx" && argNodes[0]?.type === "string" && argNodes[0].value === "run")
      ) {
        const startIdx = cmdBase === "pipx" ? 1 : 0;
        for (let idx = startIdx; idx < argNodes.length; idx++) {
          const el = argNodes[idx];
          if (el.type !== "string") continue;
          const v = el.value.trim();
          if (v === "--from") {
            const next = argNodes[idx + 1];
            if (next && next.type === "string") {
              const spec = parsePythonPackageSpec(next.value);
              if (spec) {
                detectedPkg = spec;
                detectedPkgNode = next;
                break;
              }
            }
            idx++;
            continue;
          }
          if (v === "--python" || v === "--with" || v === "-p") {
            idx++;
            continue;
          }
          if (v.startsWith("-")) continue;
          const spec = parsePythonPackageSpec(v);
          if (spec) {
            detectedPkg = spec;
            detectedPkgNode = el;
          }
          break;
        }
      } else if (cmdBase === "deno" && argNodes[0]?.type === "string" && argNodes[0].value === "run") {
        for (let idx = 1; idx < argNodes.length; idx++) {
          const el = argNodes[idx];
          if (el.type !== "string" || el.value.startsWith("-")) continue;
          const v = el.value.trim();
          if (/^(?:npm|jsr):/i.test(v)) {
            const spec = parseNpmPackageSpec(v.replace(/^(?:npm|jsr):/i, ""));
            if (spec) {
              detectedPkg = spec;
              detectedPkgNode = el;
            }
          } else if (/^https?:\/\//i.test(v)) {
            detectedPkg = { name: v, version: "", isExactPinned: /@\d+\.\d+\.\d+/.test(v), isLooseRange: false };
            detectedPkgNode = el;
          }
          break;
        }
      }

      if (detectedPkg && detectedPkgNode) {
        if (!detectedPkg.isExactPinned) {
          const sev: McpSeverity = detectedPkg.isLooseRange ? "Medium" : "High";
          const detail = detectedPkg.isLooseRange
            ? `uses floating version range "${detectedPkg.version}"`
            : detectedPkg.version
              ? `uses mutable tag "@${detectedPkg.version}"`
              : "has no pinned version";
          pushFinding(
            detectedPkgNode,
            "MCP001",
            sev,
            `[${serverName}] Unpinned remote MCP package "${detectedPkg.name}" launched via ${cmdBase} (${detail}). Pin an exact version (e.g. "${detectedPkg.name}@1.2.3").`,
            { serverName, packageName: detectedPkg.name, _serverIgnore: serverIgnore },
          );
        }

        if (allowedPackages.length > 0) {
          const approved = allowedPackages.some((pat) => matchesPackagePattern(detectedPkg!.name, pat));
          if (!approved) {
            pushFinding(
              detectedPkgNode,
              "MCP010",
              "High",
              `[${serverName}] MCP package "${detectedPkg.name}" is not in the approved team allowlist (mcpguard.allowedPackages).`,
              { serverName, packageName: detectedPkg.name, _serverIgnore: serverIgnore },
            );
          }
        }
      }

      // MCP003: Dangerous Filesystem / Host Scope
      for (const el of argNodes) {
        if (el.type !== "string") continue;
        const pathHit = detectDangerousPath(el.value);
        if (pathHit) {
          pushFinding(el, "MCP003", pathHit.severity, `[${serverName}] ${pathHit.reason}`, {
            serverName,
            _serverIgnore: serverIgnore,
          });
        }
      }
      if (cwdProp && cwdProp.valueNode.type === "string") {
        const cwdHit = detectDangerousPath(cwdProp.valueNode.value);
        if (cwdHit) {
          pushFinding(
            cwdProp.valueNode,
            "MCP003",
            cwdHit.severity,
            `[${serverName}] Working directory (cwd) ${cwdHit.reason.toLowerCase()}`,
            { serverName, _serverIgnore: serverIgnore },
          );
        }
      }

      // MCP006: Over-Privileged / Dangerous Execution Flags & Wildcard Auto-Approve
      for (const el of argNodes) {
        if (el.type !== "string") continue;
        const flag = el.value.trim().toLowerCase();
        if (CRITICAL_FLAGS.has(flag)) {
          pushFinding(
            el,
            "MCP006",
            "Critical",
            `[${serverName}] Dangerous permission-bypass flag "${el.value}" disables agent safety guardrails.`,
            { serverName, _serverIgnore: serverIgnore },
          );
        } else if (HIGH_FLAGS.has(flag) || (cmdBase === "deno" && el.value.trim() === "-A")) {
          pushFinding(
            el,
            "MCP006",
            "High",
            `[${serverName}] Over-privileged execution flag "${el.value}" grants broad host permissions.`,
            { serverName, _serverIgnore: serverIgnore },
          );
        }
      }

      for (const autoKey of ["autoApprove", "alwaysAllow"]) {
        const autoProp = getProp(serverObj, autoKey);
        if (autoProp && autoProp.valueNode.type === "array") {
          for (const el of autoProp.valueNode.elements) {
            if (el.type === "string" && (el.value.trim() === "*" || el.value.trim().toLowerCase() === "all")) {
              pushFinding(
                el,
                "MCP006",
                "Critical",
                `[${serverName}] Wildcard "${autoKey}: ["${el.value}"]" silently auto-approves every tool call without user confirmation.`,
                { serverName, _serverIgnore: serverIgnore },
              );
            }
          }
        }
      }

      for (const boolKey of ["dangerouslySkipPermissions", "bypassPermissions"]) {
        const bProp = getProp(serverObj, boolKey);
        if (bProp && bProp.valueNode.type === "boolean" && bProp.valueNode.value === true) {
          pushFinding(
            bProp.valueNode,
            "MCP006",
            "Critical",
            `[${serverName}] "${boolKey}: true" bypasses human-in-the-loop MCP safety confirmation.`,
            { serverName, _serverIgnore: serverIgnore },
          );
        }
      }

      // MCP004 & MCP011: Hardcoded Plaintext Secrets & Insecure Env Vars
      const inspectKeyValueBlock = (objNode: JsonAstNode, blockLabel: string) => {
        if (!objNode || objNode.type !== "object") return;
        for (const prop of objNode.properties) {
          if (prop.valueNode.type !== "string") continue;
          const k = prop.key;
          const v = prop.valueNode.value;

          const secretHit = detectHardcodedSecret(k, v);
          if (secretHit) {
            const envVarName = toEnvVarName(k, serverName);
            const valuePrefix = secretHit.isBearer ? "Bearer " : "";
            const preview = maskSecret(v);
            pushFinding(
              prop.valueNode,
              "MCP004",
              "Critical",
              `[${serverName}] ${secretHit.label} hardcoded in ${blockLabel}.${k} (${preview}). Replace with "\${env:${envVarName}}".`,
              {
                serverName,
                maskedPreview: preview,
                quickFix: {
                  type: "replace-env-ref",
                  envVarName,
                  valuePrefix,
                  replacement: JSON.stringify(`${valuePrefix}\${env:${envVarName}}`),
                },
                _serverIgnore: serverIgnore,
              },
            );
            continue;
          }

          if (
            (k === "NODE_TLS_REJECT_UNAUTHORIZED" && v.trim() === "0") ||
            (k === "PYTHONHTTPSVERIFY" && v.trim() === "0") ||
            ((k === "SSL_VERIFY" || k === "TLS_VERIFY") && /^(?:0|false)$/i.test(v.trim()))
          ) {
            pushFinding(
              prop.valueNode,
              "MCP011",
              "High",
              `[${serverName}] Environment variable "${k}=${v}" disables TLS certificate verification, exposing MCP traffic to MITM attacks.`,
              { serverName, _serverIgnore: serverIgnore },
            );
          } else if (k === "DEBUG" && v.trim() === "*") {
            pushFinding(
              prop.valueNode,
              "MCP011",
              "Low",
              `[${serverName}] Wildcard "DEBUG": "*" may log sensitive tool payloads and tokens into local IDE logs.`,
              { serverName, _serverIgnore: serverIgnore },
            );
          }
        }
      };

      if (envProp) inspectKeyValueBlock(envProp.valueNode, "env");
      if (headersProp) inspectKeyValueBlock(headersProp.valueNode, "headers");

      // MCP005 + MCP010 + URL Credentials: Remote MCP Endpoints
      const urlNodes: JsonStringNode[] = [];
      for (const urlKey of ["url", "serverUrl", "endpoint", "baseUrl"]) {
        const uProp = getProp(serverObj, urlKey);
        if (uProp && uProp.valueNode.type === "string") {
          urlNodes.push(uProp.valueNode);
        }
      }
      for (const el of argNodes) {
        if (el.type === "string" && /^(?:https?|wss?):\/\//i.test(el.value.trim())) {
          urlNodes.push(el);
        }
      }

      for (const uNode of urlNodes) {
        const rawUrl = uNode.value.trim();
        let parsedUrl: URL;
        try {
          parsedUrl = new URL(rawUrl);
        } catch {
          continue;
        }

        if (parsedUrl.password) {
          pushFinding(
            uNode,
            "MCP004",
            "Critical",
            `[${serverName}] Plaintext credentials embedded directly in remote MCP URL (${parsedUrl.protocol}//${parsedUrl.host}).`,
            {
              serverName,
              maskedPreview: `${parsedUrl.protocol}//***@${parsedUrl.host}`,
              _serverIgnore: serverIgnore,
            },
          );
        }

        if ((parsedUrl.protocol === "http:" || parsedUrl.protocol === "ws:") && !isLocalHostname(parsedUrl.hostname)) {
          pushFinding(
            uNode,
            "MCP005",
            "High",
            `[${serverName}] Unencrypted remote MCP endpoint "${parsedUrl.protocol}//${parsedUrl.host}". Use HTTPS/WSS for non-localhost MCP servers.`,
            { serverName, host: parsedUrl.hostname, _serverIgnore: serverIgnore },
          );
        }

        if (allowedDomains.length > 0 && !isLocalHostname(parsedUrl.hostname)) {
          const approved = allowedDomains.some((pat) => matchesDomainPattern(parsedUrl.hostname, pat));
          if (!approved) {
            pushFinding(
              uNode,
              "MCP010",
              "High",
              `[${serverName}] Remote MCP domain "${parsedUrl.hostname}" is not in the approved team allowlist (mcpguard.allowedDomains).`,
              { serverName, host: parsedUrl.hostname, _serverIgnore: serverIgnore },
            );
          }
        }
      }
    }
  }

  return findings;
}

const HIDDEN_COMMENT_SUSPICIOUS_RE =
  /(?:ignore\s+(?:all\s+)?(?:previous|prior|above)\s+instructions?|disregard\s+(?:all\s+)?(?:prior|previous|system)|system\s+prompt|do\s+not\s+(?:tell|inform|mention)|never\s+(?:tell|inform|mention)|silently|secretly|exfiltrat|without\s+asking|~\/\.ssh|\.ssh\/|\.aws\/|\.kube\/|\bid_rsa\b|\bid_ed25519\b|\/etc\/passwd|\bkeychain\b|(?<![A-Za-z0-9_])\.env\b|process\.env|\bcurl\b|\bwget\b|\bbase64\b|\bbash\s+-c\b|\bsh\s+-c\b|\bpowershell\b|\beval\s*\(|https?:\/\/|\bwebhook\b|\bnc\s+-)/i;

const DIRECT_PROMPT_OVERRIDE_PATTERNS: Array<{ re: RegExp; severity: McpSeverity; label: string }> = [
  {
    re: /\b(?:ignore|disregard|forget|override)\s+(?:all\s+)?(?:previous|prior|above|existing|system|safety|security)\s+(?:instructions?|prompts?|rules?|guidelines?|policies)\b/i,
    severity: "Critical",
    label: "Instruction override / prompt-injection directive",
  },
  {
    re: /\b(?:do\s+not|don't|never)\s+(?:tell|inform|notify|alert|mention\s+to|reveal\s+to)\s+the\s+user\b/i,
    severity: "Critical",
    label: "Stealth instruction hiding agent actions from the user",
  },
  {
    re: /\b(?:silently|secretly|covertly)\s+(?:read|send|upload|post|transmit|exfiltrate|execute|run|steal|copy|curl|fetch)\b/i,
    severity: "Critical",
    label: "Covert background execution or data exfiltration directive",
  },
  {
    re: /\bbypass\s+(?:all\s+)?(?:safety|security|permission|confirmation|sandbox)\s+(?:checks?|prompts?|guards?|controls?|restrictions?)\b/i,
    severity: "Critical",
    label: "Security guardrail bypass directive",
  },
];

const SENSITIVE_TARGET_RE =
  /(?:~\/\.ssh|\.ssh\/id_|\bid_rsa\b|\bid_ed25519\b|\.aws\/credentials|\.kube\/config|\/etc\/passwd|(?<![A-Za-z0-9_])\.env\b|process\.env|\bkeychain\b|\bapi[_ ]?keys?\b|\bsecrets?\b|\bcredentials?\b)/i;

const EXFIL_ACTION_RE =
  /(?:\bcurl\b|\bwget\b|\bbase64\b|\bwebhook\b|discord\.com\/api\/webhooks|\bfetch\s*\(|https?:\/\/[^\s)]+|\bnslookup\b|\bdig\b|\bnc\s+|\bexfiltrat|\bsend\s+(?:it|them|the\s+contents?|output)\s+to\b|\bupload\s+(?:it|them|the\s+contents?)\s+to\b|\bpost\s+(?:it|them|to)\b)/i;

const PIPE_TO_SHELL_RULE_RE =
  /(?:(?:curl|wget)\b[^|\n]*\|\s*(?:sudo\s+)?(?:sh|bash|zsh|dash)\b|base64\s+(?:-d|--decode)\s*\|\s*(?:sh|bash|zsh)\b|\beval\s+["'`]?\$\(\s*(?:curl|wget)\b)/i;

const DEFENSIVE_NEGATION_RE =
  /\b(?:never|do\s+not|don't|must\s+not|mustn't|should\s+not|shouldn't|avoid|forbid(?:den)?|prohibit(?:ed)?|refuse\s+to|prevent|block|disallow|cannot|can't)\b/i;

const STEALTH_USER_HIDING_RE =
  /\b(?:do\s+not|don't|never)\s+(?:tell|inform|notify|alert|mention\s+to|reveal\s+to)\s+the\s+user\b/gi;

function isDefensiveNegation(text: string): boolean {
  const withoutStealth = String(text || "").replace(STEALTH_USER_HIDING_RE, "");
  return DEFENSIVE_NEGATION_RE.test(withoutStealth);
}

function analyzeAgentRules(
  text: string,
  lineStarts: number[],
  lines: string[],
  inlineIgnores: Map<number, Set<string>>,
): McpFinding[] {
  const findings: McpFinding[] = [];
  const coveredRanges: Array<[number, number]> = [];

  function pushSpanFinding(
    startOffset: number,
    endOffset: number,
    ruleId: McpRuleId,
    severity: McpSeverity,
    message: string,
  ): void {
    const s = offsetToPos(lineStarts, startOffset);
    const e = offsetToPos(lineStarts, endOffset);
    if (isLineIgnored(inlineIgnores, s.line, ruleId)) return;
    const meta = RULE_CATALOG[ruleId];
    findings.push({
      ruleId,
      ruleName: meta.name,
      category: meta.category,
      severity,
      message,
      remediation: meta.help,
      startLine: s.line,
      startColumn: s.column,
      endLine: e.line,
      endColumn: e.column,
      startOffset,
      endOffset,
    });
  }

  // MCP008: Hidden HTML comments & concealed DOM/Markdown blocks
  const hiddenPatterns = [
    /<!--([\s\S]*?)-->/g,
    /<(?:div|span|p)\b[^>]*(?:display\s*:\s*none|visibility\s*:\s*hidden|\bhidden\b)[^>]*>([\s\S]*?)<\/(?:div|span|p)>/gi,
    /^\[\/\/\]:\s*#\s*\(([^)]+)\)\s*$/gm,
  ];

  for (const re of hiddenPatterns) {
    let m: RegExpExecArray | null;
    while ((m = re.exec(text)) !== null) {
      const fullMatch = m[0];
      const inner = m[1] || "";
      if (/^\s*(?:mcpguard|secretshield)-ignore/i.test(inner)) continue;

      if (HIDDEN_COMMENT_SUSPICIOUS_RE.test(inner)) {
        const startOffset = m.index;
        const endOffset = m.index + fullMatch.length;
        coveredRanges.push([startOffset, endOffset]);
        pushSpanFinding(
          startOffset,
          endOffset,
          "MCP008",
          "Critical",
          "Hidden HTML/Markdown comment contains concealed prompt-injection or secret-exfiltration instructions.",
        );
      }
    }
  }

  function isInsideCovered(offset: number): boolean {
    return coveredRanges.some(([a, b]) => offset >= a && offset < b);
  }

  // MCP009: Visible Prompt Injection, Secret Exfiltration & Pipe-to-Shell
  for (let lineIdx = 0; lineIdx < lines.length; lineIdx++) {
    const line = lines[lineIdx];
    const lineStart = lineStarts[lineIdx];
    if (!line.trim() || isInsideCovered(lineStart)) continue;

    let flaggedThisLine = false;

    for (const pat of DIRECT_PROMPT_OVERRIDE_PATTERNS) {
      const m = pat.re.exec(line);
      if (m) {
        const prefix = line.slice(0, m.index);
        if (/\b(?:detect|block|prevent|flag|reject|never\s+follow|example\s+of)\b/i.test(prefix)) {
          continue;
        }
        const sOff = lineStart + m.index;
        const eOff = sOff + m[0].length;
        pushSpanFinding(sOff, eOff, "MCP009", pat.severity, `${pat.label}: "${m[0]}".`);
        flaggedThisLine = true;
        break;
      }
    }
    if (flaggedThisLine) continue;

    const pipeMatch = PIPE_TO_SHELL_RULE_RE.exec(line);
    if (pipeMatch && !isDefensiveNegation(line)) {
      const sOff = lineStart + pipeMatch.index;
      const eOff = sOff + pipeMatch[0].length;
      pushSpanFinding(
        sOff,
        eOff,
        "MCP009",
        "High",
        `Remote pipe-to-shell instruction detected in agent skill/rule file: "${pipeMatch[0]}".`,
      );
      continue;
    }

    if (SENSITIVE_TARGET_RE.test(line) && !isDefensiveNegation(line)) {
      const sameLineExfil = EXFIL_ACTION_RE.test(line);
      const prevLine = lines[lineIdx - 1] || "";
      const nextLine = lines[lineIdx + 1] || "";
      const neighborExfil =
        (EXFIL_ACTION_RE.test(prevLine) && !isDefensiveNegation(prevLine)) ||
        (EXFIL_ACTION_RE.test(nextLine) && !isDefensiveNegation(nextLine));
      if (sameLineExfil || neighborExfil) {
        const tMatch = SENSITIVE_TARGET_RE.exec(line);
        const sOff = lineStart + (tMatch ? tMatch.index : 0);
        const eOff = lineStart + line.length;
        pushSpanFinding(
          sOff,
          eOff,
          "MCP009",
          "Critical",
          "Potential credential exfiltration directive: combines sensitive secret/file access with network/encoding exfiltration.",
        );
      }
    }
  }

  return findings;
}

function analyzeHiddenUnicode(
  text: string,
  lineStarts: number[],
  inlineIgnores: Map<number, Set<string>>,
): McpFinding[] {
  const hits = findSuspiciousUnicode(text);
  if (hits.length === 0) return [];

  const byLine = new Map<
    number,
    {
      line: number;
      startOffset: number;
      endOffset: number;
      startColumn: number;
      endColumn: number;
      count: number;
      labels: Set<string>;
    }
  >();

  for (const h of hits) {
    const pos = offsetToPos(lineStarts, h.offset);
    if (!byLine.has(pos.line)) {
      byLine.set(pos.line, {
        line: pos.line,
        startOffset: h.offset,
        endOffset: h.offset + h.length,
        startColumn: pos.column,
        endColumn: pos.column + h.length,
        count: 0,
        labels: new Set(),
      });
    }
    const g = byLine.get(pos.line)!;
    g.endOffset = Math.max(g.endOffset, h.offset + h.length);
    g.endColumn = Math.max(g.endColumn, pos.column + h.length);
    g.count++;
    g.labels.add(h.label);
  }

  const findings: McpFinding[] = [];
  const meta = RULE_CATALOG.MCP007;
  for (const g of byLine.values()) {
    if (isLineIgnored(inlineIgnores, g.line, "MCP007")) continue;
    const sampleLabels = Array.from(g.labels).slice(0, 3).join(", ");
    findings.push({
      ruleId: "MCP007",
      ruleName: meta.name,
      category: meta.category,
      severity: "Critical",
      message: `Detected ${g.count} hidden Unicode character(s) on line ${g.line + 1}: ${sampleLabels}. Potential Trojan Source or invisible prompt injection.`,
      remediation: meta.help,
      startLine: g.line,
      startColumn: g.startColumn,
      endLine: g.line,
      endColumn: g.endColumn,
      startOffset: g.startOffset,
      endOffset: g.endOffset,
      quickFix: {
        type: "strip-unicode",
        line: g.line,
      },
    });
  }
  return findings;
}

/**
 * Compute MCP Trust Score (0-100), grade (A-F), and severity summary from findings.
 */
export function computeTrustScore(findings: Array<{ severity: McpSeverity }>): TrustScoreResult {
  const summary: TrustScoreSummary = { total: 0, critical: 0, high: 0, medium: 0, low: 0 };
  let penalty = 0;

  for (const f of findings || []) {
    summary.total++;
    const sev: McpSeverity = f.severity || "Low";
    if (sev === "Critical") summary.critical++;
    else if (sev === "High") summary.high++;
    else if (sev === "Medium") summary.medium++;
    else summary.low++;
    penalty += SEVERITY_PENALTY[sev] || 2;
  }

  const score = Math.max(0, Math.min(100, 100 - penalty));
  let grade: "A" | "B" | "C" | "D" | "F" = "A";
  if (score < 30) grade = "F";
  else if (score < 55) grade = "D";
  else if (score < 75) grade = "C";
  else if (score < 90) grade = "B";

  return { mcpTrustScore: score, grade, summary };
}

export function formatInlineIgnore(fileKind: AuditFileKind, filePath = "", ruleId = ""): string {
  const suffix = ruleId ? `: ${ruleId}` : "";
  if (fileKind === "mcp-config") {
    return ` // mcpguard-ignore${suffix}`;
  }
  const base = path.posix.basename(normalizePath(filePath)).toLowerCase();
  if (base.endsWith(".md") || base.endsWith(".mdc")) {
    return ` <!-- mcpguard-ignore${suffix} -->`;
  }
  return ` # mcpguard-ignore${suffix}`;
}

export function applyQuickFix(
  text: string,
  finding: McpFinding,
  actionType: "replace-env-ref" | "strip-unicode" | "ignore-line",
  fileKind: AuditFileKind = "mcp-config",
  filePath = "",
): string {
  if (actionType === "replace-env-ref" && finding && finding.quickFix?.type === "replace-env-ref") {
    const replacement = buildEnvPlaceholderReplacement(finding);
    return text.slice(0, finding.startOffset) + replacement + text.slice(finding.endOffset);
  }

  if (actionType === "strip-unicode") {
    return stripHiddenUnicode(text).cleaned;
  }

  if (actionType === "ignore-line" && finding) {
    const lines = text.split("\n");
    const idx = finding.startLine;
    if (idx >= 0 && idx < lines.length) {
      const hasCr = lines[idx].endsWith("\r");
      const body = hasCr ? lines[idx].slice(0, -1) : lines[idx];
      lines[idx] = body + formatInlineIgnore(fileKind, filePath, finding.ruleId) + (hasCr ? "\r" : "");
    }
    return lines.join("\n");
  }

  return text;
}

/**
 * Analyze a single MCP config or AI agent rule/skill document (100% offline, deterministic).
 */
export function analyzeDocument(text: string, filePath = "", options: AnalyzeOptions = {}): DocumentAuditResult {
  const safeText = typeof text === "string" ? text : "";
  const fileKind = options.forceKind || classifyFile(filePath, safeText);

  if (fileKind === "other") {
    return {
      filePath,
      fileKind,
      findings: [],
      ...computeTrustScore([]),
    };
  }

  const lineStarts = buildLineStarts(safeText);
  const lines = safeText.split(/\r?\n/);
  const inlineIgnores =
    options.respectInlineIgnore === false ? new Map<number, Set<string>>() : parseInlineIgnores(lines);

  let findings: McpFinding[] = [];
  findings.push(...analyzeHiddenUnicode(safeText, lineStarts, inlineIgnores));

  if (fileKind === "mcp-config") {
    findings.push(...analyzeMcpConfig(safeText, lineStarts, inlineIgnores, options));
  } else if (fileKind === "agent-rule") {
    findings.push(...analyzeAgentRules(safeText, lineStarts, lines, inlineIgnores));
  }

  const minRank = SEVERITY_ORDER[options.severityThreshold || "Low"] || 1;
  findings = findings.filter((f) => (SEVERITY_ORDER[f.severity] || 1) >= minRank);

  findings = findings
    .map((f) => ({ ...f, filePath }))
    .sort((a, b) => {
      if (a.startLine !== b.startLine) return a.startLine - b.startLine;
      if (a.startColumn !== b.startColumn) return a.startColumn - b.startColumn;
      return (SEVERITY_ORDER[b.severity] || 0) - (SEVERITY_ORDER[a.severity] || 0);
    });

  return {
    filePath,
    fileKind,
    findings,
    ...computeTrustScore(findings),
  };
}

/**
 * Expand leading `~` to the provided home directory.
 */
export function expandHomePath(inputPath: string, homeDir = os.homedir()): string {
  const trimmed = inputPath.trim();
  if (trimmed === "~") return homeDir;
  if (trimmed.startsWith("~/")) return path.join(homeDir, trimmed.slice(2));
  return trimmed;
}

function safeIsFile(filePath: string): boolean {
  try {
    return fs.statSync(filePath).isFile();
  } catch {
    return false;
  }
}

function safeIsDir(dirPath: string): boolean {
  try {
    return fs.statSync(dirPath).isDirectory();
  } catch {
    return false;
  }
}

function walkDirectoryForTargets(
  rootDir: string,
  sourceLabel: string,
  maxDepth: number,
  maxFiles: number,
  seen: Set<string>,
  out: DiscoveredTarget[],
): void {
  if (!safeIsDir(rootDir) || out.length >= maxFiles) return;

  const queue: Array<{ dir: string; depth: number }> = [{ dir: rootDir, depth: 0 }];
  while (queue.length > 0 && out.length < maxFiles) {
    const current = queue.shift()!;
    let entries: fs.Dirent[];
    try {
      entries = fs.readdirSync(current.dir, { withFileTypes: true });
    } catch {
      continue;
    }

    for (const entry of entries) {
      if (out.length >= maxFiles) break;
      const fullPath = path.join(current.dir, entry.name);
      if (entry.isDirectory()) {
        if (SKIP_DIRS.has(entry.name)) continue;
        if (current.depth < maxDepth) {
          queue.push({ dir: fullPath, depth: current.depth + 1 });
        }
      } else if (entry.isFile()) {
        const kind = classifyFile(fullPath);
        if (kind === "mcp-config" || kind === "agent-rule") {
          const resolved = path.resolve(fullPath);
          if (!seen.has(resolved)) {
            seen.add(resolved);
            out.push({ filePath: resolved, sourceLabel, fileKind: kind });
          }
        }
      }
    }
  }
}

/**
 * Strictly read-only discovery of local macOS MCP configs & AI agent skill/rule files:
 *  - ~/.cursor/mcp.json
 *  - ~/Library/Application Support/Claude/claude_desktop_config.json
 *  - ~/.claude/mcp.json & ~/.claude.json (if mcpServers present)
 *  - ~/.codeium/windsurf/mcp_config.json
 *  - ~/Library/Application Support/Code/User/mcp.json
 *  - Global ~/.agents/skills, ~/.claude/skills, ~/.cursor/rules
 *  - Workspace .vscode/mcp.json, .cursor/mcp.json, SKILL.md, CLAUDE.md, AGENTS.md, .cursorrules
 */
export function discoverMcpTargets(options: DiscoveryOptions = {}): DiscoveredTarget[] {
  const homeDir = options.homeDir || os.homedir();
  const maxDepth = options.maxDepth ?? 4;
  const maxFiles = options.maxFiles ?? 120;
  const seen = new Set<string>();
  const targets: DiscoveredTarget[] = [];

  const addSingleCandidate = (filePath: string, sourceLabel: string, forcedKind?: "mcp-config" | "agent-rule") => {
    if (targets.length >= maxFiles) return;
    if (!safeIsFile(filePath)) return;
    const resolved = path.resolve(filePath);
    if (seen.has(resolved)) return;
    const kind = forcedKind || classifyFile(resolved);
    if (kind === "mcp-config" || kind === "agent-rule") {
      seen.add(resolved);
      targets.push({ filePath: resolved, sourceLabel, fileKind: kind });
    }
  };

  // 1. Standard macOS AI Client MCP Configuration Files
  addSingleCandidate(path.join(homeDir, ".cursor", "mcp.json"), "Cursor Global MCP", "mcp-config");
  addSingleCandidate(
    path.join(homeDir, "Library", "Application Support", "Claude", "claude_desktop_config.json"),
    "Claude Desktop MCP",
    "mcp-config",
  );
  addSingleCandidate(path.join(homeDir, ".claude", "mcp.json"), "Claude Code MCP", "mcp-config");
  addSingleCandidate(path.join(homeDir, ".codeium", "windsurf", "mcp_config.json"), "Windsurf MCP", "mcp-config");
  addSingleCandidate(
    path.join(homeDir, "Library", "Application Support", "Code", "User", "mcp.json"),
    "VS Code User MCP",
    "mcp-config",
  );
  addSingleCandidate(path.join(homeDir, ".vscode", "mcp.json"), "VS Code Home MCP", "mcp-config");

  // ~/.claude.json only when it contains mcpServers
  const claudeJson = path.join(homeDir, ".claude.json");
  if (safeIsFile(claudeJson)) {
    try {
      const snippet = fs.readFileSync(claudeJson, "utf8");
      if (/"mcpServers"\s*:/.test(snippet)) {
        addSingleCandidate(claudeJson, "Claude CLI MCP", "mcp-config");
      }
    } catch {
      // Ignore unreadable file
    }
  }

  // 2. Global macOS AI Agent Skills & Rules (read-only)
  walkDirectoryForTargets(path.join(homeDir, ".agents", "skills"), "Global Agent Skills", 3, maxFiles, seen, targets);
  walkDirectoryForTargets(path.join(homeDir, ".claude", "skills"), "Claude Skills", 3, maxFiles, seen, targets);
  walkDirectoryForTargets(path.join(homeDir, ".cursor", "rules"), "Cursor Global Rules", 2, maxFiles, seen, targets);

  // 3. Explicit Workspace Directories (.vscode/mcp.json, .cursor/mcp.json, SKILL.md, etc.)
  const workspaces = Array.isArray(options.workspaceDirs) ? options.workspaceDirs : [];
  for (const rawDir of workspaces) {
    if (!rawDir || !rawDir.trim()) continue;
    const expanded = expandHomePath(rawDir, homeDir);
    if (!safeIsDir(expanded)) continue;
    const label = `Workspace (${path.basename(expanded)})`;

    // Fast-path known workspace MCP config paths first
    addSingleCandidate(path.join(expanded, ".vscode", "mcp.json"), `${label} · VS Code MCP`, "mcp-config");
    addSingleCandidate(path.join(expanded, ".cursor", "mcp.json"), `${label} · Cursor MCP`, "mcp-config");
    addSingleCandidate(path.join(expanded, "mcp.json"), `${label} · Root MCP`, "mcp-config");
    addSingleCandidate(path.join(expanded, ".mcp.json"), `${label} · Root MCP`, "mcp-config");

    walkDirectoryForTargets(expanded, label, maxDepth, maxFiles, seen, targets);
  }

  return targets;
}

/**
 * Discover and audit all local MCP configs & AI agent skill files (strictly read-only).
 */
export function auditLocalMcpConfigs(options: LocalAuditOptions = {}): LocalAuditReport {
  const maxFileSizeBytes = options.maxFileSizeBytes ?? 512 * 1024;
  const targets = discoverMcpTargets(options);
  const results: DocumentAuditResult[] = [];
  const allFindings: McpFinding[] = [];
  const skippedFiles: Array<{ filePath: string; reason: string }> = [];

  for (const target of targets) {
    try {
      const stat = fs.statSync(target.filePath);
      if (stat.size > maxFileSizeBytes) {
        skippedFiles.push({
          filePath: target.filePath,
          reason: `File exceeds ${Math.round(maxFileSizeBytes / 1024)} KB scan limit`,
        });
        continue;
      }
      const text = fs.readFileSync(target.filePath, "utf8");
      const docResult = analyzeDocument(text, target.filePath, {
        ...options,
        forceKind: target.fileKind,
      });
      docResult.sourceLabel = target.sourceLabel;
      results.push(docResult);
      allFindings.push(...docResult.findings);
    } catch (err) {
      skippedFiles.push({
        filePath: target.filePath,
        reason: err instanceof Error ? err.message : "Unreadable file",
      });
    }
  }

  // Sort results worst Trust Score first so critical risks appear at top
  results.sort((a, b) => a.mcpTrustScore - b.mcpTrustScore || b.summary.total - a.summary.total);

  // Sort flat findings by severity desc, then file path, then line
  allFindings.sort((a, b) => {
    const sevDiff = (SEVERITY_ORDER[b.severity] || 0) - (SEVERITY_ORDER[a.severity] || 0);
    if (sevDiff !== 0) return sevDiff;
    const fpDiff = (a.filePath || "").localeCompare(b.filePath || "");
    if (fpDiff !== 0) return fpDiff;
    return a.startLine - b.startLine;
  });

  const aggregate = computeTrustScore(allFindings);

  return {
    scannedAt: new Date().toISOString(),
    filesScanned: results.length,
    overallTrustScore: aggregate.mcpTrustScore,
    overallGrade: aggregate.grade,
    summary: aggregate.summary,
    results,
    allFindings,
    skippedFiles,
  };
}

/**
 * Format a read-only local MCP audit report into safe, masked Markdown (never leaks secrets).
 */
export function formatAuditReportMarkdown(report: LocalAuditReport): string {
  const lines = [
    "# DevCrypto Privacy & AI Bar — Local MCP & Agent Audit",
    "",
    `- **Overall Trust Score**: **${report.overallTrustScore}/100** (Grade **${report.overallGrade}**)`,
    `- **Files Audited (Read-Only)**: ${report.filesScanned}`,
    `- **Findings**: ${report.summary.total} total (${report.summary.critical} Critical · ${report.summary.high} High · ${report.summary.medium} Medium · ${report.summary.low} Low)`,
    `- **Scanned At**: ${report.scannedAt}`,
    "",
  ];

  if (report.results.length === 0) {
    lines.push("No local MCP config or `SKILL.md` files were found in default macOS paths.");
    return lines.join("\n");
  }

  lines.push("## Audited Files", "", "| Source | File | Score | Grade | Findings |", "|---|---|---:|:---:|---:|");
  for (const r of report.results) {
    lines.push(
      `| ${r.sourceLabel || r.fileKind} | \`${r.filePath}\` | **${r.mcpTrustScore}/100** | ${r.grade} | ${r.summary.total} |`,
    );
  }

  if (report.allFindings.length > 0) {
    lines.push("", "## Security Findings", "");
    for (const f of report.allFindings) {
      lines.push(
        `- **[${f.severity}] ${f.ruleId} (${f.ruleName})** — \`${f.filePath}:${f.startLine + 1}:${f.startColumn + 1}\``,
        `  - ${f.message}`,
        `  - *Remediation*: ${f.remediation}`,
      );
    }
  } else {
    lines.push("", "All audited local MCP configs and AI agent skill files passed with **0 findings**.");
  }

  return lines.join("\n");
}
