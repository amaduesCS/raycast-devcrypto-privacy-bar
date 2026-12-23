/// <reference types="@raycast/api">

/* 🚧 🚧 🚧
 * This file is auto-generated from the extension's manifest.
 * Do not modify manually. Instead, update the `package.json` file.
 * 🚧 🚧 🚧 */

/* eslint-disable @typescript-eslint/ban-types */

type ExtensionPreferences = {
  /** Redaction Severity Threshold - Minimum severity level redacted by 'Redact Clipboard for AI Chat'. */
  "redactionSeverityThreshold": "Medium" | "High" | "Critical",
  /** Additional Workspace Paths to Audit - Optional comma-separated local directories to scan for .vscode/mcp.json, .cursor/mcp.json, SKILL.md, CLAUDE.md, and .cursorrules (read-only). */
  "workspaceScanPaths": string,
  /** Default ERC-8021 Builder Code - Default Base ERC-8021 builder code pre-filled in the encoder (e.g. baseapp or bc_yourcode). */
  "defaultBuilderCode": string
}

/** Preferences accessible in all the extension's commands */
declare type Preferences = ExtensionPreferences

declare namespace Preferences {
  /** Preferences accessible in the `redact-clipboard` command */
  export type RedactClipboard = ExtensionPreferences & {}
  /** Preferences accessible in the `audit-mcp-configs` command */
  export type AuditMcpConfigs = ExtensionPreferences & {}
  /** Preferences accessible in the `quick-privacy-tools` command */
  export type QuickPrivacyTools = ExtensionPreferences & {}
  /** Preferences accessible in the `erc8021-builder-code` command */
  export type Erc8021BuilderCode = ExtensionPreferences & {}
}

declare namespace Arguments {
  /** Arguments passed to the `redact-clipboard` command */
  export type RedactClipboard = {}
  /** Arguments passed to the `audit-mcp-configs` command */
  export type AuditMcpConfigs = {}
  /** Arguments passed to the `quick-privacy-tools` command */
  export type QuickPrivacyTools = {}
  /** Arguments passed to the `erc8021-builder-code` command */
  export type Erc8021BuilderCode = {}
}

