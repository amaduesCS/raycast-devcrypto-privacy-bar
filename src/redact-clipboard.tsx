import { Clipboard, LocalStorage, Toast, getPreferenceValues, showHUD, showToast } from "@raycast/api";
import {
  formatRedactionHudMessage,
  redactText,
  type RedactionReplacement,
  type RedactionSeverity,
} from "./core/redactor";

interface ExtensionPreferences {
  redactionSeverityThreshold?: RedactionSeverity;
}

export interface StoredRedactionSummary {
  timestamp: string;
  count: number;
  uniqueCount: number;
  originalLength: number;
  severityThreshold: RedactionSeverity;
  replacements: RedactionReplacement[];
}

export const LAST_REDACTION_STORAGE_KEY = "devcrypto.lastRedactionSummary";

export default async function RedactClipboardCommand() {
  try {
    const clipboardText = await Clipboard.readText();
    if (!clipboardText || clipboardText.trim().length === 0) {
      await showHUD("Clipboard is empty — copy text first to redact secrets");
      return;
    }

    const prefs = getPreferenceValues<ExtensionPreferences>();
    const severityThreshold: RedactionSeverity = prefs.redactionSeverityThreshold || "Medium";

    const result = redactText(clipboardText, {
      severityThreshold,
      respectInlineIgnore: true,
    });

    const summary: StoredRedactionSummary = {
      timestamp: new Date().toISOString(),
      count: result.count,
      uniqueCount: result.replacements.length,
      originalLength: clipboardText.length,
      severityThreshold,
      // Strictly masked metadata only — raw plaintext secrets are NEVER persisted
      replacements: result.replacements,
    };
    await LocalStorage.setItem(LAST_REDACTION_STORAGE_KEY, JSON.stringify(summary));

    if (result.count > 0) {
      await Clipboard.copy(result.redactedText);
    }

    await showHUD(formatRedactionHudMessage(result));
  } catch (error) {
    await showToast({
      style: Toast.Style.Failure,
      title: "Failed to redact clipboard",
      message: error instanceof Error ? error.message : String(error),
    });
  }
}
