/**
 * DevCrypto Privacy & AI Bar — Zero-Dependency Offline Secret & PII Detection + Redaction Engine
 *
 * Ported cleanly from SecretShield AI (`vscode-secret-shield/src/detector.js`).
 * Detects 12 built-in secret/PII categories with exact line/column spans,
 * Shannon-entropy & placeholder false-positive filtering, inline suppression,
 * and deterministic placeholder-preserving redaction (`[REDACTED_*_N]`) for safe AI chat pasting.
 */

export type RedactionSeverity = "Medium" | "High" | "Critical";

export const SEVERITY_RANK: Readonly<Record<RedactionSeverity, number>> = Object.freeze({
  Critical: 3,
  High: 2,
  Medium: 1,
});

export interface TextPosition {
  line: number;
  column: number;
}

export interface ValidationContext {
  text: string;
  startOffset: number;
  endOffset: number;
  startPos: TextPosition;
  endPos: TextPosition;
}

export interface RuleClassification {
  placeholder: string;
  suggestedEnvVar: string;
}

export interface DetectionRule {
  id: string;
  name: string;
  severity: RedactionSeverity;
  description: string;
  regex: RegExp;
  isCustom?: boolean;
  transformMatch?: (match: string) => string;
  classify: (match: string) => RuleClassification;
  validate?: (match: string, context: ValidationContext) => boolean;
}

export interface CustomRuleInput {
  id?: string;
  name?: string;
  pattern: string;
  flags?: string;
  severity?: RedactionSeverity;
  description?: string;
  placeholder?: string;
  suggestedEnvVar?: string;
}

export interface RedactionFinding {
  ruleId: string;
  ruleName: string;
  severity: RedactionSeverity;
  severityRank: number;
  description: string;
  isCustom: boolean;
  match: string;
  maskedPreview: string;
  placeholderKey: string;
  suggestedEnvVar: string;
  placeholder?: string;
  startOffset: number;
  endOffset: number;
  startLine: number;
  startColumn: number;
  endLine: number;
  endColumn: number;
  line: number;
  column: number;
}

export interface RedactionReplacement {
  placeholder: string;
  ruleId: string;
  ruleName: string;
  severity: RedactionSeverity;
  maskedPreview: string;
  occurrences: number;
}

export interface ScanOptions {
  severityThreshold?: RedactionSeverity;
  customRules?: CustomRuleInput[];
  disabledRules?: Set<string> | string[];
  respectInlineIgnore?: boolean;
}

export interface RedactionResult {
  redactedText: string;
  findings: RedactionFinding[];
  replacements: RedactionReplacement[];
  count: number;
}

export interface IgnoreRule {
  negated: boolean;
  raw: string;
  regex: RegExp;
}

const ASSET_EXTENSION_TLDS = new Set([
  "png",
  "jpg",
  "jpeg",
  "gif",
  "svg",
  "webp",
  "ico",
  "bmp",
  "tiff",
  "avif",
  "css",
  "scss",
  "less",
  "js",
  "mjs",
  "cjs",
  "ts",
  "tsx",
  "jsx",
  "json",
  "md",
  "mdx",
  "lock",
  "yml",
  "yaml",
  "xml",
  "html",
  "htm",
  "pdf",
  "zip",
  "gz",
  "tar",
  "tgz",
  "map",
  "wasm",
  "min",
  "txt",
  "csv",
  "log",
  "env",
  "py",
  "go",
  "rs",
  "java",
  "rb",
  "php",
  "swift",
  "kt",
  "sh",
  "bat",
]);

const DUMMY_SUBSTRINGS = [
  "your_api_key",
  "your-api-key",
  "your_key_here",
  "your-key-here",
  "placeholder",
  "replace_me",
  "replace-me",
  "insert_here",
  "insert-here",
  "dummy_secret",
  "dummy-secret",
  "changeme",
  "change_me",
  "test_key_only",
  "xxxxxxxx",
  "00000000",
  "11111111",
  "aaaaaaaa",
];

const EVM_NEGATIVE_CONTEXT =
  /\b(sha[-_]?256|sha[-_]?512|sha[-_]?1|md5|hash|tx[-_]?hash|transaction[-_]?hash|block[-_]?hash|parent[-_]?hash|state[-_]?root|merkle|keccak|commit|checksum|digest|integrity|fingerprint|content[-_]?id|cid|topic\d?|public[-_]?key|pubkey|pub[-_]?key|bytecode|init[-_]?code|signature|sig)\b/i;

const EVM_POSITIVE_CONTEXT =
  /\b(private[-_]?key|priv[-_]?key|privkey|private|secret[-_]?key|secret|wallet[-_]?key|signer[-_]?key|signer|deployer[-_]?key|owner[-_]?key|evm[-_]?key|eth[-_]?key|mnemonic|pk)\b|(?:\bkey\s*[:=])/i;

/**
 * Compute Shannon entropy (bits per character) of a string.
 */
export function shannonEntropy(value: string): number {
  if (!value || value.length === 0) {
    return 0;
  }
  const counts: Record<string, number> = Object.create(null);
  for (let i = 0; i < value.length; i++) {
    const ch = value[i];
    counts[ch] = (counts[ch] || 0) + 1;
  }
  let entropy = 0;
  const len = value.length;
  for (const ch in counts) {
    const p = counts[ch] / len;
    entropy -= p * Math.log2(p);
  }
  return entropy;
}

/**
 * Check whether a candidate secret looks like an obvious repeated/placeholder dummy.
 */
export function isObviousPlaceholder(value: string): boolean {
  if (!value) return true;
  const lower = value.toLowerCase();
  for (const marker of DUMMY_SUBSTRINGS) {
    if (lower.includes(marker)) {
      return true;
    }
  }
  const counts: Record<string, number> = Object.create(null);
  let maxCount = 0;
  for (let i = 0; i < lower.length; i++) {
    const ch = lower[i];
    const next = (counts[ch] || 0) + 1;
    counts[ch] = next;
    if (next > maxCount) maxCount = next;
  }
  if (lower.length >= 8 && maxCount / lower.length >= 0.7) {
    return true;
  }
  if (lower.length >= 12) {
    for (let unitLen = 1; unitLen <= 4; unitLen++) {
      const unit = lower.slice(0, unitLen);
      const repeated = unit.repeat(Math.ceil(lower.length / unitLen)).slice(0, lower.length);
      if (repeated === lower) {
        return true;
      }
    }
  }
  return false;
}

function decodeBase64Url(segment: string): string | null {
  try {
    const normalized = segment.replace(/-/g, "+").replace(/_/g, "/");
    const pad = normalized.length % 4 === 0 ? "" : "=".repeat(4 - (normalized.length % 4));
    return Buffer.from(normalized + pad, "base64").toString("utf8");
  } catch {
    return null;
  }
}

function trimTrailingDelimiters(raw: string): string {
  let end = raw.length;
  while (end > 0) {
    const ch = raw[end - 1];
    if (ch === "," || ch === ";" || ch === ")" || ch === "]" || ch === "}" || ch === ".") {
      end--;
    } else {
      break;
    }
  }
  return raw.slice(0, end);
}

function lastMatchIndex(regex: RegExp, str: string): number {
  if (!str) return -1;
  const flags = regex.flags.includes("g") ? regex.flags : regex.flags + "g";
  const gRegex = new RegExp(regex.source, flags);
  let lastIdx = -1;
  let m: RegExpExecArray | null;
  while ((m = gRegex.exec(str)) !== null) {
    lastIdx = m.index;
    if (m[0].length === 0) gRegex.lastIndex++;
  }
  return lastIdx;
}

/**
 * The 12 built-in SecretShield AI detection rules.
 */
export const BUILTIN_RULES: DetectionRule[] = [
  {
    id: "ai_provider_key",
    name: "AI Provider API Key (OpenAI / Anthropic / MiniMax)",
    severity: "Critical",
    description: "Live LLM / AI provider secret key that can incur unauthorized API billing or data access.",
    regex:
      /(?<![A-Za-z0-9_-])(sk-(?:proj|ant-api\d{2}|ant|cp|svcacct|or-v1|None)-[A-Za-z0-9_-]{16,}|sk-[A-Za-z0-9]{20,})(?![A-Za-z0-9_-])/g,
    classify(match) {
      if (match.startsWith("sk-ant-")) {
        return { placeholder: "ANTHROPIC_KEY", suggestedEnvVar: "ANTHROPIC_API_KEY" };
      }
      if (match.startsWith("sk-cp-")) {
        return { placeholder: "MINIMAX_KEY", suggestedEnvVar: "MINIMAX_API_KEY" };
      }
      return { placeholder: "OPENAI_KEY", suggestedEnvVar: "OPENAI_API_KEY" };
    },
    validate(match) {
      const suffix = match.replace(/^sk-(?:proj|ant-api\d{2}|ant|cp|svcacct|or-v1|None)-|^sk-/, "");
      if (suffix.length < 16) return false;
      if (isObviousPlaceholder(suffix)) return false;
      return shannonEntropy(suffix) >= 2.8;
    },
  },
  {
    id: "composite_hex_api_key",
    name: "Composite Hex API Key",
    severity: "Critical",
    description: "Composite provider API key (<32-hex-id>.<secret>).",
    regex: /(?<![0-9a-fA-F])([0-9a-f]{32}\.[A-Za-z0-9]{12,24})(?![A-Za-z0-9_])/g,
    classify() {
      return { placeholder: "COMPOSITE_API_KEY", suggestedEnvVar: "PROVIDER_API_KEY" };
    },
    validate(match) {
      const [idPart, secretPart] = match.split(".");
      if (!idPart || !secretPart) return false;
      if (isObviousPlaceholder(idPart) || isObviousPlaceholder(secretPart)) return false;
      return shannonEntropy(idPart) >= 2.5 && shannonEntropy(secretPart) >= 2.5;
    },
  },
  {
    id: "github_token",
    name: "GitHub Access Token",
    severity: "Critical",
    description: "GitHub personal, OAuth, or fine-grained access token granting repository or account access.",
    regex: /(?<![A-Za-z0-9_])(gh[pousr]_[A-Za-z0-9]{20,255}|github_pat_[A-Za-z0-9_]{22,255})(?![A-Za-z0-9_])/g,
    classify() {
      return { placeholder: "GITHUB_TOKEN", suggestedEnvVar: "GITHUB_TOKEN" };
    },
    validate(match) {
      const suffix = match.replace(/^(?:gh[pousr]_|github_pat_)/, "");
      if (isObviousPlaceholder(suffix)) return false;
      return shannonEntropy(suffix) >= 2.8;
    },
  },
  {
    id: "cloud_api_key",
    name: "AWS / Google Cloud API Key",
    severity: "Critical",
    description: "AWS IAM access key ID (AKIA/ASIA) or Google Cloud/Firebase API key (AIza).",
    regex: /(?<![A-Za-z0-9_-])((?:AKIA|ASIA)[0-9A-Z]{16}|AIza[0-9A-Za-z_-]{35})(?![A-Za-z0-9_-])/g,
    classify(match) {
      if (match.startsWith("AIza")) {
        return { placeholder: "GOOGLE_API_KEY", suggestedEnvVar: "GOOGLE_API_KEY" };
      }
      return { placeholder: "AWS_ACCESS_KEY", suggestedEnvVar: "AWS_ACCESS_KEY_ID" };
    },
    validate(match) {
      const suffix = match.slice(4);
      if (isObviousPlaceholder(suffix)) return false;
      const minEntropy = match.startsWith("AIza") ? 3.0 : 2.5;
      return shannonEntropy(suffix) >= minEntropy;
    },
  },
  {
    id: "payment_chat_secret",
    name: "Stripe / Slack / Webhook Secret",
    severity: "Critical",
    description: "Live Stripe API key, Slack bot/user token, or webhook signing secret.",
    regex:
      /(?<![A-Za-z0-9_-])((?:sk|rk)_live_[0-9A-Za-z]{16,}|xox[baprs]-[0-9A-Za-z-]{10,}|whsec_[0-9A-Za-z]{16,})(?![A-Za-z0-9_-])/g,
    classify(match) {
      if (match.startsWith("xox")) {
        return { placeholder: "SLACK_TOKEN", suggestedEnvVar: "SLACK_BOT_TOKEN" };
      }
      if (match.startsWith("whsec_")) {
        return { placeholder: "WEBHOOK_SECRET", suggestedEnvVar: "WEBHOOK_SIGNING_SECRET" };
      }
      return { placeholder: "STRIPE_KEY", suggestedEnvVar: "STRIPE_SECRET_KEY" };
    },
    validate(match) {
      const suffix = match.replace(/^(?:(?:sk|rk)_live_|xox[baprs]-|whsec_)/, "");
      if (isObviousPlaceholder(suffix)) return false;
      return shannonEntropy(suffix) >= 2.5;
    },
  },
  {
    id: "jwt_token",
    name: "JSON Web Token (JWT)",
    severity: "High",
    description: "Signed bearer JWT that may expose session claims or grant authenticated access.",
    regex: /(?<![A-Za-z0-9_-])(eyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,})(?![A-Za-z0-9_-])/g,
    classify() {
      return { placeholder: "JWT_TOKEN", suggestedEnvVar: "AUTH_JWT_TOKEN" };
    },
    validate(match) {
      const parts = match.split(".");
      if (parts.length !== 3) return false;
      const headerStr = decodeBase64Url(parts[0]);
      const payloadStr = decodeBase64Url(parts[1]);
      if (!headerStr || !payloadStr) return false;
      try {
        const header: unknown = JSON.parse(headerStr);
        const payload: unknown = JSON.parse(payloadStr);
        return Boolean(header && typeof header === "object" && payload && typeof payload === "object");
      } catch {
        return false;
      }
    },
  },
  {
    id: "pem_private_key",
    name: "PEM Private Key",
    severity: "Critical",
    description: "Cryptographic private key material (RSA, EC, OpenSSH, PKCS8, or PGP).",
    regex:
      /-----BEGIN (?:[A-Z0-9 ]+ )?PRIVATE KEY(?: BLOCK)?-----(?:(?:[\r\n]+|\\n)[\s\S]{0,8192}?-----END (?:[A-Z0-9 ]+ )?PRIVATE KEY(?: BLOCK)?-----)?/g,
    classify() {
      return { placeholder: "PRIVATE_KEY", suggestedEnvVar: "PRIVATE_KEY_PEM" };
    },
    validate() {
      return true;
    },
  },
  {
    id: "database_uri",
    name: "Database Connection URI with Credentials",
    severity: "Critical",
    description: "Database or broker URI containing an embedded password.",
    regex:
      /\b((?:postgres(?:ql)?|mysql|mariadb|mongodb(?:\+srv)?|rediss?|amqps?|mssql):\/\/[^\s'"`<>]*:[^\s'"`<>@]+@[^\s'"`<>]+)/gi,
    transformMatch(match) {
      return trimTrailingDelimiters(match);
    },
    classify() {
      return { placeholder: "DATABASE_URI", suggestedEnvVar: "DATABASE_URL" };
    },
    validate(match) {
      const schemeEnd = match.indexOf("://");
      if (schemeEnd === -1) return false;
      const rest = match.slice(schemeEnd + 3);
      const atIdx = rest.lastIndexOf("@");
      if (atIdx === -1) return false;
      const creds = rest.slice(0, atIdx);
      const colonIdx = creds.indexOf(":");
      if (colonIdx === -1) return false;
      const password = creds.slice(colonIdx + 1);
      if (!password) return false;
      if (
        password.includes("${") ||
        password.includes("{{") ||
        (password.startsWith("<") && password.endsWith(">")) ||
        password.startsWith("$") ||
        password.includes("process.env") ||
        password.includes("os.environ")
      ) {
        return false;
      }
      const hostPart = rest.slice(atIdx + 1);
      return hostPart.length > 0;
    },
  },
  {
    id: "evm_private_key",
    name: "EVM / Hex Private Key (Context-Aware)",
    severity: "Critical",
    description: "64-hex-character private key detected alongside private/secret/key context.",
    regex: /(?<![0-9a-fA-F])((?:0x)?[0-9a-fA-F]{64})(?![0-9a-fA-F])/g,
    classify() {
      return { placeholder: "EVM_PRIVATE_KEY", suggestedEnvVar: "EVM_PRIVATE_KEY" };
    },
    validate(match, context) {
      const hexBody = match.startsWith("0x") || match.startsWith("0X") ? match.slice(2) : match;
      if (isObviousPlaceholder(hexBody)) return false;
      if (shannonEntropy(hexBody.toLowerCase()) < 3.0) return false;

      const lineStart = context.text.lastIndexOf("\n", Math.max(0, context.startOffset - 1)) + 1;
      const sameLineBefore = context.text.slice(lineStart, context.startOffset);
      const widerBefore = context.text.slice(Math.max(0, context.startOffset - 100), context.startOffset);

      const sameLineNeg = lastMatchIndex(EVM_NEGATIVE_CONTEXT, sameLineBefore);
      const sameLinePos = lastMatchIndex(EVM_POSITIVE_CONTEXT, sameLineBefore);

      if (sameLineNeg !== -1 && sameLineNeg >= sameLinePos) {
        return false;
      }
      if (sameLinePos !== -1) {
        return true;
      }

      const widerNeg = lastMatchIndex(EVM_NEGATIVE_CONTEXT, widerBefore);
      const widerPos = lastMatchIndex(EVM_POSITIVE_CONTEXT, widerBefore);
      if (widerNeg !== -1 && widerNeg >= widerPos) {
        return false;
      }
      return widerPos !== -1;
    },
  },
  {
    id: "email_address",
    name: "Email Address (PII)",
    severity: "Medium",
    description: "Personal or corporate email address exposed in code, logs, or configs.",
    regex:
      /(?<![A-Za-z0-9._%+-])([a-zA-Z0-9._%+-]{1,64}@[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?(?:\.[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?)*\.[a-zA-Z]{2,12})(?![A-Za-z0-9._%+-])/g,
    classify() {
      return { placeholder: "EMAIL", suggestedEnvVar: "CONTACT_EMAIL" };
    },
    validate(match) {
      const [local, domain] = match.split("@");
      if (!local || !domain) return false;
      if (local.startsWith(".") || local.endsWith(".") || local.includes("..")) return false;
      const tld = domain.slice(domain.lastIndexOf(".") + 1).toLowerCase();
      if (ASSET_EXTENSION_TLDS.has(tld)) return false;
      return true;
    },
  },
  {
    id: "phone_number",
    name: "Phone Number (CN +86 / International PII)",
    severity: "Medium",
    description: "China mobile (+86 / 11-digit) or international telephone number.",
    regex:
      /(?<![0-9A-Za-z_.-])(\+86[\s-]?1[3-9]\d[\s-]?\d{4}[\s-]?\d{4}|1[3-9]\d{9}|\+[1-9]\d{0,2}[\s.-](?:\(?\d{2,4}\)?[\s.-]){1,3}\d{3,4}|\+[1-9]\d{9,14}|\(\d{3}\)\s?\d{3}[-.\s]\d{4}|[2-9]\d{2}-\d{3}-\d{4})(?![0-9A-Za-z_.-])/g,
    classify() {
      return { placeholder: "PHONE", suggestedEnvVar: "CONTACT_PHONE" };
    },
    validate(match, context) {
      const digits = match.replace(/\D/g, "");
      if (digits.length < 10 || digits.length > 15) return false;
      if (/^(\d)\1{9,}$/.test(digits)) return false;
      if (/^1[3-9]\d{9}$/.test(match)) {
        const prev = context.startOffset > 0 ? context.text[context.startOffset - 1] : "";
        if (prev === ".") return false;
      }
      return true;
    },
  },
  {
    id: "private_ipv4",
    name: "Private / Internal IPv4 Address",
    severity: "Medium",
    description: "Internal network IPv4 address (RFC 1918, CGNAT, or Link-Local; excludes 127.0.0.1 and 0.0.0.0).",
    regex:
      /(?<![0-9A-Za-z._-])((?:10\.(?:25[0-5]|2[0-4]\d|1?\d?\d)|172\.(?:1[6-9]|2\d|3[01])|192\.168|100\.(?:6[4-9]|[7-9]\d|1[01]\d|12[0-7])|169\.254)\.(?:25[0-5]|2[0-4]\d|1?\d?\d)\.(?:25[0-5]|2[0-4]\d|1?\d?\d))(?![0-9A-Za-z._-])/g,
    classify() {
      return { placeholder: "PRIVATE_IP", suggestedEnvVar: "INTERNAL_HOST_IP" };
    },
    validate(match) {
      return match !== "127.0.0.1" && match !== "0.0.0.0";
    },
  },
];

function computeLineStarts(text: string): number[] {
  const starts = [0];
  for (let i = 0; i < text.length; i++) {
    if (text.charCodeAt(i) === 10) {
      starts.push(i + 1);
    }
  }
  return starts;
}

function offsetToPosition(lineStarts: number[], offset: number): TextPosition {
  let lo = 0;
  let hi = lineStarts.length - 1;
  while (lo <= hi) {
    const mid = (lo + hi) >> 1;
    if (lineStarts[mid] <= offset) {
      lo = mid + 1;
    } else {
      hi = mid - 1;
    }
  }
  const line = Math.max(0, hi);
  return { line, column: offset - lineStarts[line] };
}

function parseInlineIgnores(lines: string[]): Map<number, Set<string> | "*"> {
  const ignored = new Map<number, Set<string> | "*">();
  const nextLineRe = /secretshield-ignore-next-line(?:\s*:\s*([a-zA-Z0-9_,\s-]+))?/i;
  const sameLineRe = /secretshield-ignore(?!-next-line)(?:\s*:\s*([a-zA-Z0-9_,\s-]+))?/i;

  const addIgnore = (lineIdx: number, rawRuleList?: string) => {
    if (lineIdx < 0 || lineIdx >= lines.length) return;
    if (!rawRuleList || !rawRuleList.trim()) {
      ignored.set(lineIdx, "*");
      return;
    }
    const existing = ignored.get(lineIdx);
    if (existing === "*") return;
    const target = existing || new Set<string>();
    for (const part of rawRuleList.split(/[,\s]+/)) {
      const cleaned = part.trim().toLowerCase();
      if (cleaned) target.add(cleaned);
    }
    ignored.set(lineIdx, target);
  };

  for (let i = 0; i < lines.length; i++) {
    const line = lines[i];
    if (!line.toLowerCase().includes("secretshield-ignore")) continue;
    const nextMatch = nextLineRe.exec(line);
    if (nextMatch) {
      addIgnore(i + 1, nextMatch[1]);
    }
    const sameMatch = sameLineRe.exec(line);
    if (sameMatch) {
      addIgnore(i, sameMatch[1]);
    }
  }

  return ignored;
}

function isLineIgnored(inlineIgnores: Map<number, Set<string> | "*">, line: number, ruleId: string): boolean {
  const entry = inlineIgnores.get(line);
  if (!entry) return false;
  if (entry === "*") return true;
  return entry.has(ruleId.toLowerCase());
}

/**
 * Compile validated custom user/team regex rules.
 */
export function compileCustomRules(customRules?: CustomRuleInput[]): DetectionRule[] {
  if (!Array.isArray(customRules) || customRules.length === 0) return [];
  const compiled: DetectionRule[] = [];
  for (const raw of customRules) {
    if (!raw || typeof raw.pattern !== "string" || !raw.pattern.trim()) continue;
    if (raw.pattern.length > 512) continue;
    try {
      const baseFlags = typeof raw.flags === "string" ? raw.flags.replace(/[^gimsuy]/g, "") : "";
      const flags = baseFlags.includes("g") ? baseFlags : baseFlags + "g";
      const regex = new RegExp(raw.pattern, flags);
      const id = String(raw.id || `custom_${compiled.length + 1}`).trim();
      const name = String(raw.name || id).trim();
      const severity: RedactionSeverity = raw.severity && SEVERITY_RANK[raw.severity] ? raw.severity : "High";
      const placeholder = String(raw.placeholder || "CUSTOM_SECRET")
        .toUpperCase()
        .replace(/[^A-Z0-9_]/g, "_");
      const suggestedEnvVar = String(raw.suggestedEnvVar || placeholder)
        .toUpperCase()
        .replace(/[^A-Z0-9_]/g, "_");
      compiled.push({
        id,
        name,
        severity,
        description: raw.description || `Custom team rule: ${name}`,
        regex,
        isCustom: true,
        classify() {
          return { placeholder, suggestedEnvVar };
        },
        validate() {
          return true;
        },
      });
    } catch {
      // Skip invalid user regex gracefully
    }
  }
  return compiled;
}

/**
 * Mask a secret value for safe display / audit logs (never exposes full plaintext secret).
 */
export function maskSecretPreview(value: string): string {
  if (!value) return "***";
  const singleLine = value.replace(/\r?\n/g, " ");
  if (singleLine.length <= 8) {
    return `${singleLine.slice(0, 2)}***${singleLine.slice(-1)}`;
  }
  return `${singleLine.slice(0, 4)}...${singleLine.slice(-4)}`;
}

/**
 * Scan text for secrets & PII across all 12 built-in rules (+ optional custom rules).
 */
export function scanText(text: string, options: ScanOptions = {}): RedactionFinding[] {
  if (typeof text !== "string" || text.length === 0) {
    return [];
  }

  const minRank = (options.severityThreshold && SEVERITY_RANK[options.severityThreshold]) || SEVERITY_RANK.Medium;
  const disabledSet = options.disabledRules ? new Set(options.disabledRules) : null;
  const respectInlineIgnore = options.respectInlineIgnore !== false;

  const lineStarts = computeLineStarts(text);
  const lines = text.split("\n");
  const inlineIgnores = respectInlineIgnore ? parseInlineIgnores(lines) : new Map<number, Set<string> | "*">();

  const rules: DetectionRule[] = [...BUILTIN_RULES, ...compileCustomRules(options.customRules)];
  const rawFindings: RedactionFinding[] = [];

  for (const rule of rules) {
    if (disabledSet && disabledSet.has(rule.id)) continue;
    if ((SEVERITY_RANK[rule.severity] || 1) < minRank) continue;

    const regex = new RegExp(rule.regex.source, rule.regex.flags);
    let m: RegExpExecArray | null;
    while ((m = regex.exec(text)) !== null) {
      let matchedText = m[1] !== undefined ? m[1] : m[0];
      if (!matchedText) {
        if (m[0].length === 0) regex.lastIndex++;
        continue;
      }

      const relativeIdx = m[0].indexOf(matchedText);
      const startOffset = m.index + (relativeIdx >= 0 ? relativeIdx : 0);

      if (typeof rule.transformMatch === "function") {
        matchedText = rule.transformMatch(matchedText);
      }
      if (!matchedText) continue;

      const endOffset = startOffset + matchedText.length;
      const startPos = offsetToPosition(lineStarts, startOffset);
      const endPos = offsetToPosition(lineStarts, endOffset);

      if (respectInlineIgnore && isLineIgnored(inlineIgnores, startPos.line, rule.id)) {
        continue;
      }

      if (typeof rule.validate === "function") {
        const ok = rule.validate(matchedText, { text, startOffset, endOffset, startPos, endPos });
        if (!ok) continue;
      }

      const classification = rule.classify(matchedText);
      rawFindings.push({
        ruleId: rule.id,
        ruleName: rule.name,
        severity: rule.severity,
        severityRank: SEVERITY_RANK[rule.severity] || 1,
        description: rule.description,
        isCustom: Boolean(rule.isCustom),
        match: matchedText,
        maskedPreview: maskSecretPreview(matchedText),
        placeholderKey: classification.placeholder,
        suggestedEnvVar: classification.suggestedEnvVar,
        startOffset,
        endOffset,
        startLine: startPos.line,
        startColumn: startPos.column,
        endLine: endPos.line,
        endColumn: endPos.column,
        line: startPos.line + 1,
        column: startPos.column + 1,
      });

      if (m[0].length === 0) {
        regex.lastIndex++;
      }
    }
  }

  rawFindings.sort((a, b) => {
    if (b.severityRank !== a.severityRank) return b.severityRank - a.severityRank;
    const lenDiff = b.endOffset - b.startOffset - (a.endOffset - a.startOffset);
    if (lenDiff !== 0) return lenDiff;
    return a.startOffset - b.startOffset;
  });

  const accepted: RedactionFinding[] = [];
  for (const candidate of rawFindings) {
    const overlaps = accepted.some(
      (existing) => candidate.startOffset < existing.endOffset && candidate.endOffset > existing.startOffset,
    );
    if (!overlaps) {
      accepted.push(candidate);
    }
  }

  accepted.sort((a, b) => a.startOffset - b.startOffset);
  return accepted;
}

/**
 * Redact all detected secrets in text using deterministic, placeholder-preserving tokens
 * (e.g. `[REDACTED_OPENAI_KEY_1]`, `[REDACTED_EMAIL_1]`).
 * Identical secret values map to the exact same placeholder so AI debugging context is preserved.
 */
export function redactText(text: string, options: ScanOptions = {}): RedactionResult {
  const findings = scanText(text, options);
  if (findings.length === 0) {
    return {
      redactedText: text,
      findings: [],
      replacements: [],
      count: 0,
    };
  }

  const countersByKey: Record<string, number> = Object.create(null);
  const valueToPlaceholder = new Map<string, string>();
  const placeholderMeta = new Map<string, RedactionReplacement>();

  for (const finding of findings) {
    let placeholder = valueToPlaceholder.get(finding.match);
    if (!placeholder) {
      const key = finding.placeholderKey || "SECRET";
      countersByKey[key] = (countersByKey[key] || 0) + 1;
      placeholder = `[REDACTED_${key}_${countersByKey[key]}]`;
      valueToPlaceholder.set(finding.match, placeholder);
      placeholderMeta.set(placeholder, {
        placeholder,
        ruleId: finding.ruleId,
        ruleName: finding.ruleName,
        severity: finding.severity,
        maskedPreview: finding.maskedPreview,
        occurrences: 0,
      });
    }
    finding.placeholder = placeholder;
    const meta = placeholderMeta.get(placeholder);
    if (meta) {
      meta.occurrences += 1;
    }
  }

  let result = "";
  let cursor = 0;
  for (const finding of findings) {
    result += text.slice(cursor, finding.startOffset);
    result += finding.placeholder || "[REDACTED]";
    cursor = finding.endOffset;
  }
  result += text.slice(cursor);

  return {
    redactedText: result,
    findings,
    replacements: Array.from(placeholderMeta.values()),
    count: findings.length,
  };
}

/**
 * Format a crisp, user-facing Raycast HUD message summarizing a clipboard redaction pass.
 */
export function formatRedactionHudMessage(result: RedactionResult): string {
  if (result.count === 0) {
    return "Clipboard clean — 0 secrets or PII detected";
  }
  const noun = result.count === 1 ? "secret" : "secrets";
  return `Redacted ${result.count} ${noun} — safe to paste into AI!`;
}

/**
 * Build a safe Markdown preview for optional inspection (never includes raw plaintext secrets).
 */
export function buildRedactionPreviewMarkdown(result: RedactionResult, originalLength: number): string {
  if (result.count === 0) {
    return [
      "## Clipboard Safe for AI Chat",
      "",
      `Scanned **${originalLength.toLocaleString()} characters** offline across all **12 SecretShield AI rules** — **0 secrets or PII detected**.`,
      "",
      "```text",
      result.redactedText.slice(0, 2000) || "(empty)",
      "```",
    ].join("\n");
  }

  const rows = result.replacements.map(
    (r) => `| \`${r.placeholder}\` | ${r.ruleName} | **${r.severity}** | \`${r.maskedPreview}\` | ${r.occurrences} |`,
  );

  return [
    `## ${formatRedactionHudMessage(result)}`,
    "",
    `Replaced **${result.count}** total match(es) across **${result.replacements.length}** unique credential/PII value(s). Zero bytes left your Mac.`,
    "",
    "| Placeholder | Category | Severity | Masked Preview | Count |",
    "|---|---|---|---|---|",
    ...rows,
    "",
    "### Safe Redacted Output",
    "```text",
    result.redactedText.slice(0, 3000),
    result.redactedText.length > 3000 ? "\n... (truncated in preview; full redacted text copied)" : "",
    "```",
  ].join("\n");
}

function compileIgnorePattern(pattern: string): IgnoreRule {
  let raw = pattern.trim();
  let negated = false;
  if (raw.startsWith("!")) {
    negated = true;
    raw = raw.slice(1);
  }
  const dirOnly = raw.endsWith("/");
  if (dirOnly) {
    raw = raw.slice(0, -1);
  }
  const anchored = raw.startsWith("/");
  if (anchored) {
    raw = raw.slice(1);
  }

  const tokenized = raw
    .replace(/\*\*\//g, "__SS_GLOB_DIR__")
    .replace(/\*\*/g, "__SS_GLOB_STAR2__")
    .replace(/\*/g, "__SS_GLOB_STAR__")
    .replace(/\?/g, "__SS_GLOB_Q__");
  let escaped = tokenized.replace(/[.+^${}()|[\]\\]/g, "\\$&");
  escaped = escaped
    .replace(/__SS_GLOB_DIR__/g, "(?:.*/)?")
    .replace(/__SS_GLOB_STAR2__/g, ".*")
    .replace(/__SS_GLOB_STAR__/g, "[^/]*")
    .replace(/__SS_GLOB_Q__/g, "[^/]");

  const hasSlash = raw.includes("/");
  const prefix = anchored || hasSlash ? "^" : "(?:^|.*/)";
  const suffix = "(?:/.*)?$";

  return {
    negated,
    raw: pattern.trim(),
    regex: new RegExp(prefix + escaped + suffix),
  };
}

export function parseIgnoreFile(content: string): IgnoreRule[] {
  if (typeof content !== "string" || !content.trim()) return [];
  const rules: IgnoreRule[] = [];
  for (const rawLine of content.split(/\r?\n/)) {
    const trimmed = rawLine.trim();
    if (!trimmed || trimmed.startsWith("#")) continue;
    rules.push(compileIgnorePattern(trimmed));
  }
  return rules;
}

export function isPathIgnored(relativePath: string, ignoreRules: IgnoreRule[]): boolean {
  if (!relativePath || !Array.isArray(ignoreRules) || ignoreRules.length === 0) {
    return false;
  }
  const normalized = relativePath.replace(/\\/g, "/").replace(/^\.\//, "").replace(/^\//, "");
  let ignored = false;
  for (const rule of ignoreRules) {
    if (rule.regex.test(normalized)) {
      ignored = !rule.negated;
    }
  }
  return ignored;
}
