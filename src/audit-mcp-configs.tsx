import {
  Action,
  ActionPanel,
  Color,
  Form,
  Icon,
  Keyboard,
  List,
  Toast,
  getPreferenceValues,
  showToast,
  useNavigation,
} from "@raycast/api";
import os from "node:os";
import path from "node:path";
import { useCallback, useEffect, useMemo, useState } from "react";
import {
  auditLocalMcpConfigs,
  formatAuditReportMarkdown,
  type DocumentAuditResult,
  type LocalAuditReport,
  type McpFinding,
  type McpSeverity,
} from "./core/mcp-auditor";

interface AuditPreferences {
  workspaceScanPaths?: string;
}

type FilterMode = "all" | "high-critical" | "critical" | "files";

function severityColor(severity: McpSeverity): Color {
  switch (severity) {
    case "Critical":
      return Color.Red;
    case "High":
      return Color.Orange;
    case "Medium":
      return Color.Yellow;
    default:
      return Color.Blue;
  }
}

function gradeColor(grade: string): Color {
  switch (grade) {
    case "A":
      return Color.Green;
    case "B":
      return Color.Blue;
    case "C":
      return Color.Yellow;
    case "D":
      return Color.Orange;
    default:
      return Color.Red;
  }
}

function compactHomePath(filePath: string): string {
  const home = os.homedir();
  if (filePath.startsWith(home)) {
    return "~" + filePath.slice(home.length);
  }
  return filePath;
}

function parseWorkspaceDirs(raw?: string): string[] {
  if (!raw) return [];
  return raw
    .split(/[\n,]/)
    .map((s) => s.trim())
    .filter(Boolean);
}

function formatFindingMarkdown(finding: McpFinding): string {
  const fileLoc = finding.filePath
    ? `${compactHomePath(finding.filePath)}:${finding.startLine + 1}:${finding.startColumn + 1}`
    : `Line ${finding.startLine + 1}:${finding.startColumn + 1}`;
  return [
    `## ${finding.ruleId}: ${finding.ruleName}`,
    "",
    `- **Severity**: **${finding.severity}**`,
    `- **Category**: ${finding.category}`,
    `- **Location**: \`${fileLoc}\``,
    finding.serverName ? `- **MCP Server**: \`${finding.serverName}\`` : "",
    finding.packageName ? `- **Package**: \`${finding.packageName}\`` : "",
    finding.host ? `- **Remote Host**: \`${finding.host}\`` : "",
    finding.maskedPreview ? `- **Masked Preview**: \`${finding.maskedPreview}\`` : "",
    "",
    "### Finding Details",
    finding.message,
    "",
    "### Recommended Fix",
    finding.remediation,
    "",
    finding.quickFix?.replacement
      ? ["### Suggested Safe Replacement", "```json", finding.quickFix.replacement, "```"].join("\n")
      : "",
    "---",
    "_100% read-only offline scan powered by MCP Guard AI (MCP001–MCP011)._",
  ]
    .filter(Boolean)
    .join("\n");
}

function formatFileResultMarkdown(doc: DocumentAuditResult): string {
  const header = [
    `## ${path.basename(doc.filePath)}`,
    "",
    `- **Path**: \`${compactHomePath(doc.filePath)}\``,
    `- **Source**: ${doc.sourceLabel || doc.fileKind}`,
    `- **Trust Score**: **${doc.mcpTrustScore}/100** (Grade **${doc.grade}**)`,
    `- **Findings**: ${doc.summary.total} (${doc.summary.critical} Critical · ${doc.summary.high} High · ${doc.summary.medium} Medium · ${doc.summary.low} Low)`,
    "",
  ];

  if (doc.findings.length === 0) {
    header.push("Clean! Zero MCP001–MCP011 security risks detected in this file.");
    return header.join("\n");
  }

  header.push("### Findings in This File", "");
  for (const f of doc.findings) {
    header.push(
      `- **[${f.severity}] ${f.ruleId}** (Line ${f.startLine + 1}): ${f.message}`,
      `  - *Fix*: ${f.remediation}`,
    );
  }
  return header.join("\n");
}

function CustomDirectoryForm(props: { currentDirs: string[]; onSubmitDirs: (dirs: string[]) => void }) {
  const { pop } = useNavigation();
  const [dirInput, setDirInput] = useState(props.currentDirs.join(", "));

  return (
    <Form
      navigationTitle="Add Workspace Directory to Audit"
      actions={
        <ActionPanel>
          <Action.SubmitForm
            title="Run Read-Only Audit"
            icon={Icon.MagnifyingGlass}
            onSubmit={() => {
              props.onSubmitDirs(parseWorkspaceDirs(dirInput));
              pop();
            }}
          />
        </ActionPanel>
      }
    >
      <Form.TextField
        id="workspaceDirs"
        title="Workspace Paths"
        placeholder="~/Projects/my-app, ~/work/repo"
        info="Comma-separated directories to scan (read-only) for .vscode/mcp.json, .cursor/mcp.json, SKILL.md, CLAUDE.md, and .cursorrules."
        value={dirInput}
        onChange={setDirInput}
      />
    </Form>
  );
}

export default function AuditMcpConfigsCommand() {
  const prefs = getPreferenceValues<AuditPreferences>();
  const [extraDirs, setExtraDirs] = useState<string[]>(() => parseWorkspaceDirs(prefs.workspaceScanPaths));
  const [filter, setFilter] = useState<FilterMode>("all");
  const [isLoading, setIsLoading] = useState<boolean>(true);
  const [report, setReport] = useState<LocalAuditReport | null>(null);

  const runAudit = useCallback((dirs: string[]) => {
    setIsLoading(true);
    try {
      const result = auditLocalMcpConfigs({
        homeDir: os.homedir(),
        workspaceDirs: dirs,
        respectInlineIgnore: true,
      });
      setReport(result);
    } catch (error) {
      void showToast({
        style: Toast.Style.Failure,
        title: "MCP audit failed",
        message: error instanceof Error ? error.message : String(error),
      });
    } finally {
      setIsLoading(false);
    }
  }, []);

  useEffect(() => {
    runAudit(extraDirs);
  }, [extraDirs, runAudit]);

  const filteredFindings = useMemo(() => {
    if (!report) return [];
    if (filter === "critical") {
      return report.allFindings.filter((f) => f.severity === "Critical");
    }
    if (filter === "high-critical") {
      return report.allFindings.filter((f) => f.severity === "Critical" || f.severity === "High");
    }
    return report.allFindings;
  }, [report, filter]);

  const fullMarkdown = useMemo(() => (report ? formatAuditReportMarkdown(report) : ""), [report]);

  const suiteActions = (
    <ActionPanel.Section title="DevCrypto Security Suite">
      <Action.Push
        title="Scan Custom Workspace Folder"
        icon={Icon.Folder}
        shortcut={Keyboard.Shortcut.Common.Open}
        target={
          <CustomDirectoryForm
            currentDirs={extraDirs}
            onSubmitDirs={(dirs) => {
              setExtraDirs(dirs);
            }}
          />
        }
      />
      <Action
        title="Rescan Local Configs"
        icon={Icon.ArrowClockwise}
        shortcut={Keyboard.Shortcut.Common.Refresh}
        onAction={() => runAudit(extraDirs)}
      />
      <Action.CopyToClipboard
        title="Copy Full Audit Report (Markdown)"
        content={fullMarkdown}
        shortcut={Keyboard.Shortcut.Common.Copy}
      />
      <Action.OpenInBrowser
        title="Get MCP Guard AI for VS Code / Cursor"
        url="https://github.com/Shah-Limon/vscode-mcp-guard"
      />
      <Action.OpenInBrowser title="Open Ourano Audit API (MCP Endpoint)" url="https://ourano.us/mcp?app=auditapi" />
      <Action.OpenInBrowser title="Upgrade to AI Coding Security Suite Pro" url="https://afdian.com/a/secretshield" />
    </ActionPanel.Section>
  );

  return (
    <List
      isLoading={isLoading}
      isShowingDetail
      searchBarPlaceholder="Filter MCP001–MCP011 findings, server names, or config paths..."
      searchBarAccessory={
        <List.Dropdown tooltip="Filter Audit View" value={filter} onChange={(val) => setFilter(val as FilterMode)}>
          <List.Dropdown.Item title="All Findings & Configs" value="all" />
          <List.Dropdown.Item title="Critical & High Risks" value="high-critical" />
          <List.Dropdown.Item title="Critical Risks Only" value="critical" />
          <List.Dropdown.Item title="Audited Files Overview" value="files" />
        </List.Dropdown>
      }
    >
      {report && (
        <List.Section title="Local MCP Security Posture (100% Read-Only Offline)">
          <List.Item
            id="summary-overview"
            icon={{ source: Icon.Shield, tintColor: gradeColor(report.overallGrade) }}
            title={`MCP Trust Score: ${report.overallTrustScore}/100 (Grade ${report.overallGrade})`}
            subtitle={`${report.filesScanned} file(s) audited`}
            accessories={[
              {
                tag: {
                  value:
                    report.summary.total === 0
                      ? "Clean"
                      : `${report.summary.critical}C · ${report.summary.high}H · ${report.summary.medium}M`,
                  color: report.summary.total === 0 ? Color.Green : gradeColor(report.overallGrade),
                },
              },
            ]}
            detail={<List.Item.Detail markdown={fullMarkdown} />}
            actions={
              <ActionPanel>
                <Action.CopyToClipboard title="Copy Audit Summary (Markdown)" content={fullMarkdown} />
                {suiteActions}
              </ActionPanel>
            }
          />
        </List.Section>
      )}

      {report && filter !== "files" && filteredFindings.length > 0 && (
        <List.Section title={`Security Findings (${filteredFindings.length})`}>
          {filteredFindings.map((finding, idx) => {
            const base = finding.filePath ? path.basename(finding.filePath) : "config";
            return (
              <List.Item
                key={`${finding.filePath}-${finding.ruleId}-${finding.startOffset}-${idx}`}
                icon={{ source: Icon.ExclamationMark, tintColor: severityColor(finding.severity) }}
                title={`${finding.ruleId} · ${finding.ruleName}`}
                subtitle={`${base}:${finding.startLine + 1}`}
                keywords={[finding.ruleId, finding.severity, finding.category, finding.serverName || "", base]}
                accessories={[{ tag: { value: finding.severity, color: severityColor(finding.severity) } }]}
                detail={<List.Item.Detail markdown={formatFindingMarkdown(finding)} />}
                actions={
                  <ActionPanel>
                    {finding.filePath && <Action.Open title="Open Config File" target={finding.filePath} />}
                    {finding.filePath && <Action.ShowInFinder path={finding.filePath} />}
                    <Action.CopyToClipboard
                      title="Copy Finding Remediation"
                      content={`${finding.ruleId} [${finding.severity}] ${finding.filePath || ""}:${finding.startLine + 1}\n${finding.message}\nFix: ${finding.remediation}`}
                    />
                    {finding.quickFix?.replacement && (
                      <Action.CopyToClipboard
                        title="Copy Safe Env Variable Replacement"
                        content={finding.quickFix.replacement}
                      />
                    )}
                    {suiteActions}
                  </ActionPanel>
                }
              />
            );
          })}
        </List.Section>
      )}

      {report && report.results.length > 0 && (
        <List.Section title={`Audited MCP Configs & Agent Skills (${report.results.length})`}>
          {report.results.map((doc) => (
            <List.Item
              key={doc.filePath}
              icon={{
                source: doc.fileKind === "mcp-config" ? Icon.Gear : Icon.Document,
                tintColor: gradeColor(doc.grade),
              }}
              title={path.basename(doc.filePath)}
              subtitle={doc.sourceLabel || compactHomePath(doc.filePath)}
              keywords={[doc.filePath, doc.sourceLabel || "", doc.fileKind, doc.grade]}
              accessories={[
                {
                  tag: {
                    value: `${doc.mcpTrustScore}/100 · ${doc.grade}`,
                    color: gradeColor(doc.grade),
                  },
                },
              ]}
              detail={<List.Item.Detail markdown={formatFileResultMarkdown(doc)} />}
              actions={
                <ActionPanel>
                  <Action.Open title="Open File" target={doc.filePath} />
                  <Action.ShowInFinder path={doc.filePath} />
                  <Action.CopyToClipboard title="Copy File Path" content={doc.filePath} />
                  {suiteActions}
                </ActionPanel>
              }
            />
          ))}
        </List.Section>
      )}

      {report && report.filesScanned === 0 && (
        <List.EmptyView
          icon={Icon.MagnifyingGlass}
          title="No Local MCP Configs or SKILL.md Files Discovered"
          description="Checked ~/.cursor/mcp.json, Claude Desktop, Windsurf, VS Code User MCP, and ~/.agents/skills. Press Cmd+O to audit a project workspace folder."
          actions={<ActionPanel>{suiteActions}</ActionPanel>}
        />
      )}
    </List>
  );
}
