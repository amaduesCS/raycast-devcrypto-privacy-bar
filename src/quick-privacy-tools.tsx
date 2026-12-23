import {
  Action,
  ActionPanel,
  Clipboard,
  Color,
  Detail,
  Icon,
  Keyboard,
  List,
  LocalStorage,
  Toast,
  getApplications,
  getPreferenceValues,
  open,
  showHUD,
  showToast,
} from "@raycast/api";
import { useCallback, useEffect, useState } from "react";
import {
  PRIVACY_SUITE_CATALOG,
  findInstalledMacApp,
  formatSuiteToolMarkdown,
  type InstalledAppLike,
  type SuiteToolEntry,
} from "./core/privacy-suite";
import {
  buildRedactionPreviewMarkdown,
  formatRedactionHudMessage,
  redactText,
  type RedactionResult,
  type RedactionSeverity,
} from "./core/redactor";
import { LAST_REDACTION_STORAGE_KEY, type StoredRedactionSummary } from "./redact-clipboard";

interface SuitePreferences {
  redactionSeverityThreshold?: RedactionSeverity;
}

function ClipboardRedactionPreview() {
  const prefs = getPreferenceValues<SuitePreferences>();
  const severityThreshold: RedactionSeverity = prefs.redactionSeverityThreshold || "Medium";
  const [isLoading, setIsLoading] = useState(true);
  const [originalLength, setOriginalLength] = useState(0);
  const [result, setResult] = useState<RedactionResult | null>(null);

  const scanClipboard = useCallback(async () => {
    setIsLoading(true);
    try {
      const text = (await Clipboard.readText()) || "";
      setOriginalLength(text.length);
      setResult(redactText(text, { severityThreshold, respectInlineIgnore: true }));
    } catch (error) {
      await showToast({
        style: Toast.Style.Failure,
        title: "Unable to read clipboard",
        message: error instanceof Error ? error.message : String(error),
      });
    } finally {
      setIsLoading(false);
    }
  }, [severityThreshold]);

  useEffect(() => {
    void scanClipboard();
  }, [scanClipboard]);

  const markdown = result
    ? buildRedactionPreviewMarkdown(result, originalLength)
    : "Scanning clipboard offline across 12 SecretShield AI rules...";

  return (
    <Detail
      isLoading={isLoading}
      navigationTitle="Clipboard Redaction Preview"
      markdown={markdown}
      metadata={
        result ? (
          <Detail.Metadata>
            <Detail.Metadata.TagList title="Status">
              <Detail.Metadata.TagList.Item
                text={result.count === 0 ? "Clean" : `${result.count} Secret(s) Detected`}
                color={result.count === 0 ? Color.Green : Color.Orange}
              />
            </Detail.Metadata.TagList>
            <Detail.Metadata.Label title="Unique Secrets" text={String(result.replacements.length)} />
            <Detail.Metadata.Label title="Severity Threshold" text={severityThreshold} />
            <Detail.Metadata.Label title="Network Access" text="Zero Telemetry (100% Offline)" />
          </Detail.Metadata>
        ) : undefined
      }
      actions={
        <ActionPanel>
          {result && (
            <Action
              title="Copy Safe Redacted Text to Clipboard"
              icon={Icon.Clipboard}
              onAction={async () => {
                await Clipboard.copy(result.redactedText);
                await showHUD(formatRedactionHudMessage(result));
              }}
            />
          )}
          <Action
            title="Rescan Current Clipboard"
            icon={Icon.ArrowClockwise}
            shortcut={Keyboard.Shortcut.Common.Refresh}
            onAction={() => void scanClipboard()}
          />
          <Action.OpenInBrowser
            title="Get SecretShield AI for VS Code / Cursor"
            url="https://github.com/Shah-Limon/vscode-secret-shield"
          />
        </ActionPanel>
      }
    />
  );
}

function toolIcon(tool: SuiteToolEntry, isInstalled: boolean): { source: Icon; tintColor: Color } {
  if (tool.category === "macos-privacy-trio") {
    return {
      source: isInstalled ? Icon.AppWindow : Icon.Download,
      tintColor: isInstalled ? Color.Green : Color.Blue,
    };
  }
  if (tool.category === "ai-security-suite") {
    return {
      source: Icon.Shield,
      tintColor: Color.Purple,
    };
  }
  return {
    source: Icon.Globe,
    tintColor: Color.Orange,
  };
}

export default function QuickPrivacyToolsCommand() {
  const [installedApps, setInstalledApps] = useState<InstalledAppLike[]>([]);
  const [lastRedaction, setLastRedaction] = useState<StoredRedactionSummary | null>(null);
  const [isLoading, setIsLoading] = useState(true);

  const loadEnvironment = useCallback(async () => {
    setIsLoading(true);
    try {
      const [apps, storedRaw] = await Promise.all([
        getApplications(),
        LocalStorage.getItem<string>(LAST_REDACTION_STORAGE_KEY),
      ]);
      setInstalledApps(apps);
      if (storedRaw) {
        try {
          setLastRedaction(JSON.parse(storedRaw) as StoredRedactionSummary);
        } catch {
          setLastRedaction(null);
        }
      }
    } catch (error) {
      await showToast({
        style: Toast.Style.Failure,
        title: "Failed to inspect installed macOS apps",
        message: error instanceof Error ? error.message : String(error),
      });
    } finally {
      setIsLoading(false);
    }
  }, []);

  useEffect(() => {
    void loadEnvironment();
  }, [loadEnvironment]);

  const sections: Array<{ title: string; items: SuiteToolEntry[] }> = [
    {
      title: "Native macOS Privacy Trio (Launch Local App or Open Hub)",
      items: PRIVACY_SUITE_CATALOG.filter((t) => t.category === "macos-privacy-trio"),
    },
    {
      title: "AI Coding & Knowledge Security Suite",
      items: PRIVACY_SUITE_CATALOG.filter((t) => t.category === "ai-security-suite"),
    },
    {
      title: "Web3 & MCP Audit Infrastructure",
      items: PRIVACY_SUITE_CATALOG.filter((t) => t.category === "web3-mcp-infra"),
    },
  ];

  return (
    <List
      isLoading={isLoading}
      isShowingDetail
      searchBarPlaceholder="Launch SnapPDF, SnapBlur, SnapCut, SecretShield AI, VaultBridge..."
    >
      <List.Section title="Instant Clipboard Privacy Preview">
        <List.Item
          id="clipboard-preview"
          icon={{ source: Icon.Eye, tintColor: Color.Green }}
          title="Preview & Redact Clipboard for AI Chat"
          subtitle="Interactive 12-rule dry-run preview before pasting"
          accessories={[
            {
              tag: {
                value: lastRedaction ? `Last: ${lastRedaction.count} redacted` : "Offline Ready",
                color: lastRedaction && lastRedaction.count > 0 ? Color.Orange : Color.Green,
              },
            },
          ]}
          detail={
            <List.Item.Detail
              markdown={[
                "## Interactive Clipboard Redaction Preview",
                "",
                "Inspect every secret and PII token detected in your current clipboard with **masked previews** and deterministic `[REDACTED_*_N]` placeholders before copying.",
                "",
                lastRedaction
                  ? [
                      "### Last Instant HUD Redaction",
                      `- **Redacted Matches**: ${lastRedaction.count} (${lastRedaction.uniqueCount} unique)`,
                      `- **Threshold**: ${lastRedaction.severityThreshold}`,
                      `- **Timestamp**: ${lastRedaction.timestamp}`,
                    ].join("\n")
                  : "_Run `Redact Clipboard for AI Chat` anytime for 1-keystroke instant HUD redaction._",
              ].join("\n")}
            />
          }
          actions={
            <ActionPanel>
              <Action.Push
                title="Open Live Clipboard Redaction Preview"
                icon={Icon.Eye}
                target={<ClipboardRedactionPreview />}
              />
              <Action
                title="Refresh Installed Apps"
                icon={Icon.ArrowClockwise}
                shortcut={Keyboard.Shortcut.Common.Refresh}
                onAction={() => void loadEnvironment()}
              />
            </ActionPanel>
          }
        />
      </List.Section>

      {sections.map((section) => (
        <List.Section key={section.title} title={section.title}>
          {section.items.map((tool) => {
            const installedApp = findInstalledMacApp(tool, installedApps);
            const isInstalled = Boolean(installedApp);
            const primaryTag = isInstalled
              ? { value: "Installed", color: Color.Green }
              : { value: tool.badge, color: Color.SecondaryText };

            return (
              <List.Item
                key={tool.id}
                icon={toolIcon(tool, isInstalled)}
                title={tool.name}
                subtitle={tool.tagline}
                keywords={tool.keywords}
                accessories={[{ tag: primaryTag }]}
                detail={<List.Item.Detail markdown={formatSuiteToolMarkdown(tool, installedApp)} />}
                actions={
                  <ActionPanel>
                    {installedApp ? (
                      <Action
                        title={`Launch ${installedApp.name}`}
                        icon={Icon.Rocket}
                        onAction={async () => {
                          await open(installedApp.path);
                          await showHUD(`Launched ${installedApp.name}`);
                        }}
                      />
                    ) : (
                      <Action.OpenInBrowser title={`Open ${tool.name}`} url={tool.webUrl} />
                    )}
                    {installedApp && <Action.OpenInBrowser title={`Open ${tool.name} Web Hub`} url={tool.webUrl} />}
                    {tool.repoUrl && (
                      <Action.OpenInBrowser
                        title="Open GitHub Repository & Releases"
                        url={tool.repoUrl}
                        shortcut={{ modifiers: ["cmd"], key: "g" }}
                      />
                    )}
                    {tool.proUrl && (
                      <Action.OpenInBrowser
                        title="Get Pro License (Afdian)"
                        url={tool.proUrl}
                        shortcut={{ modifiers: ["cmd", "shift"], key: "p" }}
                      />
                    )}
                    <Action.CopyToClipboard title="Copy URL" content={tool.webUrl} />
                    <Action
                      title="Refresh Installed Apps"
                      icon={Icon.ArrowClockwise}
                      shortcut={Keyboard.Shortcut.Common.Refresh}
                      onAction={() => void loadEnvironment()}
                    />
                  </ActionPanel>
                }
              />
            );
          })}
        </List.Section>
      ))}
    </List>
  );
}
