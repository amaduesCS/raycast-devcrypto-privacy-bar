import {
  Action,
  ActionPanel,
  Clipboard,
  Color,
  Detail,
  Form,
  Icon,
  Keyboard,
  List,
  Toast,
  getPreferenceValues,
  showHUD,
  showToast,
  useNavigation,
} from "@raycast/api";
import { useEffect, useMemo, useState } from "react";
import {
  CANONICAL_ERC8021_PRESETS,
  appendBuilderCode,
  decodeERC8021Suffix,
  encodeERC8021Suffix,
  formatDecodedERC8021Markdown,
  type DecodedERC8021,
} from "./core/erc8021";

interface Erc8021Preferences {
  defaultBuilderCode?: string;
}

function isLikelyHexInput(value: string): boolean {
  const trimmed = value.trim();
  if (/^0x[0-9a-fA-F]{2,}$/.test(trimmed)) return true;
  if (/^[0-9a-fA-F]{36,}$/.test(trimmed) && trimmed.length % 2 === 0) return true;
  return false;
}

function parseCodeList(raw: string): string[] {
  return raw
    .split(",")
    .map((c) => c.trim())
    .filter(Boolean);
}

function EncodedOutputDetail(props: { title: string; fullHex: string; decoded: DecodedERC8021 }) {
  const markdown = [
    formatDecodedERC8021Markdown(props.decoded, props.title),
    props.decoded.baseCalldataHex !== "0x"
      ? [
          "",
          "### Full Attributed Calldata (Ready for `eth_sendTransaction` / viem)",
          "```text",
          props.fullHex,
          "```",
        ].join("\n")
      : "",
  ]
    .filter(Boolean)
    .join("\n");

  return (
    <Detail
      navigationTitle={props.title}
      markdown={markdown}
      actions={
        <ActionPanel>
          <Action.CopyToClipboard title="Copy Full Hex Output" content={props.fullHex} />
          {props.decoded.suffixHex && (
            <Action.CopyToClipboard title="Copy ERC-8021 Suffix Only" content={props.decoded.suffixHex} />
          )}
          <Action.CopyToClipboard
            title="Copy Decoded JSON"
            content={JSON.stringify(
              {
                ...props.decoded,
                chainId: props.decoded.chainId !== null ? props.decoded.chainId.toString() : null,
              },
              null,
              2,
            )}
          />
        </ActionPanel>
      }
    />
  );
}

function CustomERC8021EncoderForm(props: { defaultCode: string }) {
  const { push } = useNavigation();
  const [schema, setSchema] = useState<"0x00" | "0x01">("0x00");
  const [codesInput, setCodesInput] = useState(props.defaultCode || "baseapp");
  const [baseCalldata, setBaseCalldata] = useState("0x");
  const [registryAddress, setRegistryAddress] = useState("0xd8dA6BF26964aF9D7eEd9e03E53415D37aA96045");
  const [chainIdInput, setChainIdInput] = useState("8453");
  const [replaceExisting, setReplaceExisting] = useState(true);

  const handleSubmit = async () => {
    try {
      const codes = parseCodeList(codesInput);
      if (codes.length === 0) {
        throw new Error("Enter at least one ASCII builder code (e.g. baseapp).");
      }

      const options =
        schema === "0x01"
          ? {
              codeRegistry: {
                address: registryAddress.trim(),
                chainId: BigInt(chainIdInput.trim()),
              },
              replaceExisting,
            }
          : { replaceExisting };

      const cleanBase = baseCalldata.trim();
      const outputHex =
        cleanBase && cleanBase !== "0x"
          ? appendBuilderCode(cleanBase, codes, options)
          : encodeERC8021Suffix(codes, options);

      const decoded = decodeERC8021Suffix(outputHex);
      await Clipboard.copy(outputHex);
      await showHUD(`Copied ERC-8021 ${schema} hex (${decoded.suffixLength} B suffix)`);
      push(
        <EncodedOutputDetail title={`ERC-8021 ${schema} · ${codes.join(",")}`} fullHex={outputHex} decoded={decoded} />,
      );
    } catch (error) {
      await showToast({
        style: Toast.Style.Failure,
        title: "ERC-8021 encoding error",
        message: error instanceof Error ? error.message : String(error),
      });
    }
  };

  return (
    <Form
      navigationTitle="Encode / Append ERC-8021 Builder Code"
      actions={
        <ActionPanel>
          <Action.SubmitForm title="Encode & Copy Hex" icon={Icon.Code} onSubmit={() => void handleSubmit()} />
        </ActionPanel>
      }
    >
      <Form.Dropdown
        id="schema"
        title="ERC-8021 Schema"
        value={schema}
        onChange={(v) => setSchema(v as "0x00" | "0x01")}
      >
        <Form.Dropdown.Item value="0x00" title="0x00 — Canonical Registry (Base Builder Codes)" />
        <Form.Dropdown.Item value="0x01" title="0x01 — Custom Registry Attribution (Address + Chain ID)" />
      </Form.Dropdown>

      <Form.TextField
        id="codes"
        title="Builder Code(s)"
        placeholder="baseapp or bc_base8021,x402agent"
        info="Comma-separated printable 7-bit ASCII codes (max 255 bytes joined)."
        value={codesInput}
        onChange={setCodesInput}
      />

      <Form.TextArea
        id="baseCalldata"
        title="Base Calldata (Optional)"
        placeholder="0x (leave empty or 0x for standalone suffix, or paste ABI calldata)"
        value={baseCalldata}
        onChange={setBaseCalldata}
      />

      <Form.Checkbox
        id="replaceExisting"
        label="Replace existing valid ERC-8021 suffix on base calldata"
        value={replaceExisting}
        onChange={setReplaceExisting}
      />

      {schema === "0x01" && (
        <>
          <Form.Separator />
          <Form.TextField
            id="registryAddress"
            title="Code Registry Address"
            placeholder="0x..."
            value={registryAddress}
            onChange={setRegistryAddress}
          />
          <Form.TextField
            id="chainId"
            title="Chain ID"
            placeholder="8453 (Base Mainnet) or 84532 (Base Sepolia)"
            value={chainIdInput}
            onChange={setChainIdInput}
          />
        </>
      )}
    </Form>
  );
}

export default function Erc8021BuilderCodeCommand() {
  const prefs = getPreferenceValues<Erc8021Preferences>();
  const defaultCode = (prefs.defaultBuilderCode || "baseapp").trim() || "baseapp";
  const [searchText, setSearchText] = useState("");
  const [clipboardHex, setClipboardHex] = useState<string | null>(null);

  useEffect(() => {
    void (async () => {
      try {
        const text = (await Clipboard.readText())?.trim() || "";
        if (isLikelyHexInput(text)) {
          setClipboardHex(text);
        }
      } catch {
        // Ignore clipboard unavailability
      }
    })();
  }, []);

  const liveComputation = useMemo(() => {
    const trimmed = searchText.trim();
    if (!trimmed) return null;

    if (isLikelyHexInput(trimmed)) {
      try {
        const decoded = decodeERC8021Suffix(trimmed);
        return { mode: "decode" as const, input: trimmed, decoded };
      } catch (err) {
        return {
          mode: "error" as const,
          input: trimmed,
          message: err instanceof Error ? err.message : String(err),
        };
      }
    }

    try {
      const codes = parseCodeList(trimmed);
      if (codes.length === 0) return null;
      const suffixHex = encodeERC8021Suffix(codes);
      const decoded = decodeERC8021Suffix(suffixHex);
      return { mode: "encode" as const, input: trimmed, codes, suffixHex, decoded };
    } catch (err) {
      return {
        mode: "error" as const,
        input: trimmed,
        message: err instanceof Error ? err.message : String(err),
      };
    }
  }, [searchText]);

  const clipboardDecoded = useMemo(() => {
    if (!clipboardHex) return null;
    try {
      return decodeERC8021Suffix(clipboardHex);
    } catch {
      return null;
    }
  }, [clipboardHex]);

  const encodedPresets = useMemo(
    () =>
      CANONICAL_ERC8021_PRESETS.map((preset) => {
        const suffixHex = encodeERC8021Suffix(
          preset.codes,
          preset.codeRegistry ? { codeRegistry: preset.codeRegistry } : undefined,
        );
        const decoded = decodeERC8021Suffix(suffixHex);
        return { preset, suffixHex, decoded };
      }),
    [],
  );

  const formAction = (
    <Action.Push
      title="Open Custom ERC-8021 Encoder Form"
      icon={Icon.PlusSquare}
      shortcut={Keyboard.Shortcut.Common.New}
      target={<CustomERC8021EncoderForm defaultCode={defaultCode} />}
    />
  );

  return (
    <List
      isShowingDetail
      searchText={searchText}
      onSearchTextChange={setSearchText}
      filtering={false}
      searchBarPlaceholder="Type builder code (e.g. baseapp) to encode, or paste 0x... calldata to decode..."
    >
      {liveComputation && liveComputation.mode === "encode" && (
        <List.Section title="Live Schema 0x00 Encode">
          <List.Item
            id="live-encode"
            icon={{ source: Icon.Code, tintColor: Color.Green }}
            title={`Encode "${liveComputation.codes.join(",")}"`}
            subtitle={`${liveComputation.decoded.suffixLength} B · Schema 0x00`}
            accessories={[{ tag: { value: "Valid", color: Color.Green } }]}
            detail={
              <List.Item.Detail
                markdown={formatDecodedERC8021Markdown(
                  liveComputation.decoded,
                  `Encoded Schema 0x00: ${liveComputation.codes.join(",")}`,
                )}
              />
            }
            actions={
              <ActionPanel>
                <Action.CopyToClipboard title="Copy ERC-8021 Suffix Hex" content={liveComputation.suffixHex} />
                {formAction}
                <Action.OpenInBrowser
                  title="Open BaseReceipt8021 SDK on GitHub"
                  url="https://github.com/Shah-Limon/base-erc8021-agent-receipts"
                />
              </ActionPanel>
            }
          />
        </List.Section>
      )}

      {liveComputation && liveComputation.mode === "decode" && (
        <List.Section title="Live Backwards Calldata Decode">
          <List.Item
            id="live-decode"
            icon={{
              source: liveComputation.decoded.valid ? Icon.CheckCircle : Icon.XMarkCircle,
              tintColor: liveComputation.decoded.valid ? Color.Green : Color.Red,
            }}
            title={
              liveComputation.decoded.valid
                ? `Decoded: ${liveComputation.decoded.rawCodes}`
                : `Decode Status: ${liveComputation.decoded.status}`
            }
            subtitle={
              liveComputation.decoded.valid
                ? `Schema 0x${(liveComputation.decoded.schemaId ?? 0).toString(16).padStart(2, "0")} · ${liveComputation.decoded.suffixLength} B`
                : "No valid ERC-8021 suffix found"
            }
            accessories={[
              {
                tag: {
                  value: liveComputation.decoded.status,
                  color: liveComputation.decoded.valid ? Color.Green : Color.Red,
                },
              },
            ]}
            detail={<List.Item.Detail markdown={formatDecodedERC8021Markdown(liveComputation.decoded)} />}
            actions={
              <ActionPanel>
                {liveComputation.decoded.valid && (
                  <Action.CopyToClipboard
                    title="Copy Decoded Builder Codes"
                    content={liveComputation.decoded.rawCodes}
                  />
                )}
                {liveComputation.decoded.suffixHex && (
                  <Action.CopyToClipboard title="Copy Suffix Hex" content={liveComputation.decoded.suffixHex} />
                )}
                {liveComputation.decoded.valid && (
                  <Action.CopyToClipboard
                    title="Copy Stripped Base Calldata"
                    content={liveComputation.decoded.baseCalldataHex}
                  />
                )}
                {formAction}
              </ActionPanel>
            }
          />
        </List.Section>
      )}

      {liveComputation && liveComputation.mode === "error" && (
        <List.Section title="Input Validation">
          <List.Item
            id="live-error"
            icon={{ source: Icon.ExclamationMark, tintColor: Color.Red }}
            title="Invalid Builder Code or Hex Input"
            subtitle={liveComputation.message}
            detail={
              <List.Item.Detail
                markdown={`## Input Error\n\n\`${liveComputation.message}\`\n\nEnter printable 7-bit ASCII builder codes (e.g. \`baseapp\` or \`bc_base8021,x402agent\`) or even-length \`0x...\` calldata hex.`}
              />
            }
            actions={<ActionPanel>{formAction}</ActionPanel>}
          />
        </List.Section>
      )}

      <List.Section title="Custom Encoder & Clipboard Inspector">
        <List.Item
          id="open-encoder-form"
          icon={{ source: Icon.Hammer, tintColor: Color.Blue }}
          title="Custom Schema 0x00 / 0x01 Encoder & Calldata Appender"
          subtitle="Encode custom registry (address + chainId) or append suffix to ABI calldata"
          accessories={[{ tag: { value: "Cmd+N", color: Color.Blue } }]}
          detail={
            <List.Item.Detail
              markdown={[
                "## ERC-8021 Schema 0x00 & 0x01 Encoder Form",
                "",
                "Press `Return` (or `Cmd+N`) to open the full encoder form:",
                "- **Schema `0x00`**: Canonical Base Builder Codes (`baseapp`, `bc_...`, multi-code comma-delimited)",
                "- **Schema `0x01`**: Custom Registry Attribution (`20-byte registry + minimal big-endian chainId + codes`)",
                "- **Calldata Appender**: Safely append or replace ERC-8021 suffixes on any ABI-encoded transaction calldata",
                "",
                "Bit-for-bit verified against official Base ERC-8021 docs, `ox/erc8021`, and `ERC8021Parser.sol`.",
              ].join("\n")}
            />
          }
          actions={<ActionPanel>{formAction}</ActionPanel>}
        />

        {clipboardDecoded && (
          <List.Item
            id="clipboard-hex-decode"
            icon={{
              source: Icon.Clipboard,
              tintColor: clipboardDecoded.valid ? Color.Green : Color.Orange,
            }}
            title={
              clipboardDecoded.valid
                ? `Clipboard Calldata: ${clipboardDecoded.rawCodes}`
                : `Clipboard Hex (${clipboardDecoded.status})`
            }
            subtitle="Auto-detected hex in clipboard"
            accessories={[
              {
                tag: {
                  value: clipboardDecoded.status,
                  color: clipboardDecoded.valid ? Color.Green : Color.Orange,
                },
              },
            ]}
            detail={
              <List.Item.Detail
                markdown={formatDecodedERC8021Markdown(clipboardDecoded, "Clipboard Calldata Decode")}
              />
            }
            actions={
              <ActionPanel>
                {clipboardDecoded.valid && (
                  <Action.CopyToClipboard title="Copy Builder Codes" content={clipboardDecoded.rawCodes} />
                )}
                {clipboardDecoded.suffixHex && (
                  <Action.CopyToClipboard title="Copy Suffix Hex" content={clipboardDecoded.suffixHex} />
                )}
                <Action.CopyToClipboard title="Copy Base Calldata" content={clipboardDecoded.baseCalldataHex} />
                {formAction}
              </ActionPanel>
            }
          />
        )}
      </List.Section>

      <List.Section title="Canonical Base ERC-8021 Test Vectors & Presets">
        {encodedPresets.map(({ preset, suffixHex, decoded }) => (
          <List.Item
            key={preset.id}
            icon={{ source: Icon.Tag, tintColor: preset.schemaId === 0 ? Color.Blue : Color.Purple }}
            title={preset.title}
            subtitle={preset.subtitle}
            accessories={[
              {
                tag: {
                  value: `0x0${preset.schemaId} · ${decoded.suffixLength} B`,
                  color: preset.schemaId === 0 ? Color.Blue : Color.Purple,
                },
              },
            ]}
            detail={<List.Item.Detail markdown={formatDecodedERC8021Markdown(decoded, preset.title)} />}
            actions={
              <ActionPanel>
                <Action.CopyToClipboard title="Copy ERC-8021 Suffix Hex" content={suffixHex} />
                <Action.CopyToClipboard title="Copy Builder Code" content={preset.codes.join(",")} />
                {formAction}
                <Action.OpenInBrowser
                  title="Open BaseReceipt8021 Repo"
                  url="https://github.com/Shah-Limon/base-erc8021-agent-receipts"
                />
              </ActionPanel>
            }
          />
        ))}
      </List.Section>
    </List>
  );
}
