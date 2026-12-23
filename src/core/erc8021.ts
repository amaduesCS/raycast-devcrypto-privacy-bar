/**
 * DevCrypto Privacy & AI Bar — Official Base ERC-8021 Builder Code Codec (Schema 0x00 & 0x01)
 *
 * Ported cleanly from `base-erc8021-agent-receipts/sdk/erc8021.mjs`.
 * Verified bit-for-bit against Base Builder Codes docs, `ox/erc8021`, and `ERC8021Parser.sol`.
 *
 * Wire format (parsed backwards from tail of calldata):
 * - Schema 0 (0x00, Canonical Registry / Base Builder Codes):
 *   [codes (ASCII, comma-separated, N bytes)]
 *   [codesLength (1 byte, uint8 = N)]
 *   [schemaId = 0x00 (1 byte)]
 *   [ercMarker = 0x80218021802180218021802180218021 (16 bytes)]
 *
 * - Schema 1 (0x01, Custom Registry Attribution):
 *   [codeRegistryAddress (20 bytes)]
 *   [chainId (M bytes, big-endian minimal, 1 <= M <= 32)]
 *   [chainIdLength (1 byte, uint8 = M)]
 *   [codes (ASCII, comma-separated, N bytes)]
 *   [codesLength (1 byte, uint8 = N)]
 *   [schemaId = 0x01 (1 byte)]
 *   [ercMarker = 0x80218021802180218021802180218021 (16 bytes)]
 */

export const ERC8021_MARKER = "0x80218021802180218021802180218021";

export const ERC8021_MARKER_BYTES = new Uint8Array([
  0x80, 0x21, 0x80, 0x21, 0x80, 0x21, 0x80, 0x21, 0x80, 0x21, 0x80, 0x21, 0x80, 0x21, 0x80, 0x21,
]);

export const SCHEMA_CANONICAL = 0x00;
export const SCHEMA_CUSTOM_REGISTRY = 0x01;

export const ParseStatus = Object.freeze({
  None: "None",
  Valid: "Valid",
  InvalidLength: "InvalidLength",
  UnsupportedSchema: "UnsupportedSchema",
  EmptyCodes: "EmptyCodes",
  InvalidCodes: "InvalidCodes",
  InvalidRegistry: "InvalidRegistry",
} as const);

export type ParseStatusValue = (typeof ParseStatus)[keyof typeof ParseStatus];

export interface CustomCodeRegistry {
  address: string;
  chainId: number | bigint;
}

export interface EncodeOptions {
  codeRegistry?: CustomCodeRegistry;
}

export interface AppendOptions extends EncodeOptions {
  replaceExisting?: boolean;
}

export interface DecodedSegment {
  label: string;
  hex: string;
  byteLength: number;
  startByte: number;
  endByte: number;
}

export interface DecodedERC8021 {
  status: ParseStatusValue;
  valid: boolean;
  schemaId: number | null;
  rawCodes: string;
  codes: string[];
  codeRegistry: string | null;
  chainId: bigint | null;
  suffixLength: number;
  suffixHex: string | null;
  baseCalldataHex: string;
  segments: DecodedSegment[];
}

export interface ERC8021Preset {
  id: string;
  title: string;
  subtitle: string;
  schemaId: 0 | 1;
  codes: string[];
  codeRegistry?: CustomCodeRegistry;
}

export const CANONICAL_ERC8021_PRESETS: ERC8021Preset[] = [
  {
    id: "baseapp",
    title: "baseapp",
    subtitle: "Official Base Docs Canonical Schema 0x00 Vector (25 B)",
    schemaId: 0,
    codes: ["baseapp"],
  },
  {
    id: "bc_base8021",
    title: "bc_base8021",
    subtitle: "Base Builder Dashboard Single Code Schema 0x00 (29 B)",
    schemaId: 0,
    codes: ["bc_base8021"],
  },
  {
    id: "multi_agent",
    title: "bc_base8021,x402agent",
    subtitle: "Multi-Code App + AI Agent Attribution Schema 0x00 (39 B)",
    schemaId: 0,
    codes: ["bc_base8021", "x402agent"],
  },
  {
    id: "schema1_base_mainnet",
    title: "baseapp (Schema 0x01 · Base 8453)",
    subtitle: "Custom Registry Attribution Schema 0x01 on Base Mainnet (48 B)",
    schemaId: 1,
    codes: ["baseapp"],
    codeRegistry: {
      address: "0xd8dA6BF26964aF9D7eEd9e03E53415D37aA96045",
      chainId: 8453,
    },
  },
];

const HEX_ALPHABET = "0123456789abcdef";

/**
 * Converts a hex string (with or without 0x prefix) into Uint8Array.
 */
export function hexToBytes(hex: string): Uint8Array {
  if (typeof hex !== "string") {
    throw new TypeError("Expected hex string");
  }
  const clean = hex.startsWith("0x") || hex.startsWith("0X") ? hex.slice(2) : hex;
  if (clean.length === 0) return new Uint8Array(0);
  if (clean.length % 2 !== 0) {
    throw new Error(`Invalid hex string length (odd): ${clean.length}`);
  }
  if (!/^[0-9a-fA-F]+$/.test(clean)) {
    throw new Error("Invalid non-hex characters in input");
  }
  const out = new Uint8Array(clean.length / 2);
  for (let i = 0; i < out.length; i++) {
    out[i] = parseInt(clean.slice(i * 2, i * 2 + 2), 16);
  }
  return out;
}

/**
 * Converts a Uint8Array into a lowercase 0x-prefixed hex string.
 */
export function bytesToHex(bytes: Uint8Array): string {
  let out = "0x";
  for (let i = 0; i < bytes.length; i++) {
    const b = bytes[i];
    out += HEX_ALPHABET[b >>> 4] + HEX_ALPHABET[b & 0x0f];
  }
  return out;
}

/**
 * Validates a single ERC-8021 builder code (printable 7-bit ASCII 0x20..0x7E, non-empty, no comma).
 */
export function validateBuilderCode(code: string): boolean {
  if (typeof code !== "string" || code.length === 0 || code.length > 255) {
    return false;
  }
  for (let i = 0; i < code.length; i++) {
    const ch = code.charCodeAt(i);
    if (ch < 0x20 || ch > 0x7e || ch === 0x2c) {
      return false;
    }
  }
  return true;
}

function chainIdToMinimalBigEndian(chainId: number | bigint): Uint8Array {
  const val = typeof chainId === "bigint" ? chainId : BigInt(chainId);
  if (val <= 0n) {
    throw new Error("chainId must be a positive integer");
  }
  let hex = val.toString(16);
  if (hex.length % 2 !== 0) hex = "0" + hex;
  const bytes = hexToBytes(hex);
  if (bytes.length > 32) {
    throw new Error("chainId exceeds 32-byte uint256 limit");
  }
  return bytes;
}

/**
 * Encodes one or more builder codes into an official ERC-8021 data suffix hex string.
 * Bit-for-bit compatible with `ox/erc8021` `Attribution.toDataSuffix()`.
 */
export function encodeERC8021Suffix(codes: string | string[], options: EncodeOptions = {}): string {
  const codeList = Array.isArray(codes) ? codes : [codes];
  if (codeList.length === 0) {
    throw new Error("ERC-8021 requires at least one builder code");
  }
  for (const code of codeList) {
    if (!validateBuilderCode(code)) {
      throw new Error(`Invalid ERC-8021 builder code: ${JSON.stringify(code)}`);
    }
  }

  const joined = codeList.join(",");
  if (joined.length > 255) {
    throw new Error(`Encoded builder codes exceed 255-byte uint8 length limit (${joined.length} bytes)`);
  }

  const codesBytes = new Uint8Array(joined.length);
  for (let i = 0; i < joined.length; i++) {
    codesBytes[i] = joined.charCodeAt(i);
  }

  if (options && options.codeRegistry) {
    const { address, chainId } = options.codeRegistry;
    if (typeof address !== "string" || !/^0x[0-9a-fA-F]{40}$/.test(address)) {
      throw new Error(`Invalid custom codeRegistry address: ${address}`);
    }
    const addrBytes = hexToBytes(address);
    if (addrBytes.every((b) => b === 0)) {
      throw new Error("codeRegistry address cannot be zero address");
    }
    const chainIdBytes = chainIdToMinimalBigEndian(chainId);

    const out = new Uint8Array(20 + chainIdBytes.length + 1 + codesBytes.length + 1 + 1 + ERC8021_MARKER_BYTES.length);
    let offset = 0;
    out.set(addrBytes, offset);
    offset += 20;
    out.set(chainIdBytes, offset);
    offset += chainIdBytes.length;
    out[offset++] = chainIdBytes.length;
    out.set(codesBytes, offset);
    offset += codesBytes.length;
    out[offset++] = codesBytes.length;
    out[offset++] = SCHEMA_CUSTOM_REGISTRY;
    out.set(ERC8021_MARKER_BYTES, offset);
    return bytesToHex(out);
  }

  const out = new Uint8Array(codesBytes.length + 1 + 1 + ERC8021_MARKER_BYTES.length);
  let offset = 0;
  out.set(codesBytes, offset);
  offset += codesBytes.length;
  out[offset++] = codesBytes.length;
  out[offset++] = SCHEMA_CANONICAL;
  out.set(ERC8021_MARKER_BYTES, offset);
  return bytesToHex(out);
}

/**
 * Decodes and validates an ERC-8021 data suffix from full transaction calldata (or standalone suffix).
 * Mirrors `ERC8021Parser.sol` backwards parsing semantics & diagnostic `ParseStatus` values.
 */
export function decodeERC8021Suffix(calldata: string | Uint8Array): DecodedERC8021 {
  const bytes = calldata instanceof Uint8Array ? calldata : hexToBytes(calldata);
  const len = bytes.length;
  const fullHex = bytesToHex(bytes);

  const emptyResult = (status: ParseStatusValue, schemaId: number | null = null): DecodedERC8021 => ({
    status,
    valid: false,
    schemaId,
    rawCodes: "",
    codes: [],
    codeRegistry: null,
    chainId: null,
    suffixLength: 0,
    suffixHex: null,
    baseCalldataHex: fullHex,
    segments: len > 0 ? [{ label: "calldata", hex: fullHex, byteLength: len, startByte: 0, endByte: len }] : [],
  });

  if (len < 16) return emptyResult(ParseStatus.None);

  const markerStart = len - 16;
  for (let i = 0; i < 16; i++) {
    if (bytes[markerStart + i] !== ERC8021_MARKER_BYTES[i]) {
      return emptyResult(ParseStatus.None);
    }
  }

  if (len < 18) return emptyResult(ParseStatus.InvalidLength);

  const schemaIdIndex = markerStart - 1;
  const schemaId = bytes[schemaIdIndex];
  if (schemaId !== SCHEMA_CANONICAL && schemaId !== SCHEMA_CUSTOM_REGISTRY) {
    return emptyResult(ParseStatus.UnsupportedSchema, schemaId);
  }

  const codesLengthIndex = markerStart - 2;
  const codesLength = bytes[codesLengthIndex];
  if (codesLength === 0) {
    return emptyResult(ParseStatus.EmptyCodes, schemaId);
  }
  if (codesLength > codesLengthIndex) {
    return emptyResult(ParseStatus.InvalidLength, schemaId);
  }

  const codesStart = codesLengthIndex - codesLength;
  const codesSlice = bytes.subarray(codesStart, codesLengthIndex);

  let rawCodes = "";
  let segmentLen = 0;
  for (let i = 0; i < codesSlice.length; i++) {
    const ch = codesSlice[i];
    if (ch === 0x2c) {
      if (segmentLen === 0) return emptyResult(ParseStatus.InvalidCodes, schemaId);
      segmentLen = 0;
      rawCodes += ",";
    } else {
      if (ch < 0x20 || ch > 0x7e) return emptyResult(ParseStatus.InvalidCodes, schemaId);
      segmentLen++;
      rawCodes += String.fromCharCode(ch);
    }
  }
  if (segmentLen === 0) return emptyResult(ParseStatus.InvalidCodes, schemaId);

  const codes = rawCodes.split(",");
  let suffixStart = codesStart;
  let codeRegistry: string | null = null;
  let chainId: bigint | null = null;
  const registrySegments: DecodedSegment[] = [];

  if (schemaId === SCHEMA_CUSTOM_REGISTRY) {
    if (codesStart < 22) return emptyResult(ParseStatus.InvalidRegistry, schemaId);
    const chainIdLenIndex = codesStart - 1;
    const chainIdLen = bytes[chainIdLenIndex];
    if (chainIdLen === 0 || chainIdLen > 32 || chainIdLenIndex < 20 + chainIdLen) {
      return emptyResult(ParseStatus.InvalidRegistry, schemaId);
    }
    const chainIdStart = chainIdLenIndex - chainIdLen;
    const registryAddrStart = chainIdStart - 20;

    let parsedChainId = 0n;
    for (let i = 0; i < chainIdLen; i++) {
      parsedChainId = (parsedChainId << 8n) | BigInt(bytes[chainIdStart + i]);
    }
    if (parsedChainId === 0n) return emptyResult(ParseStatus.InvalidRegistry, schemaId);

    const addrSlice = bytes.subarray(registryAddrStart, chainIdStart);
    if (addrSlice.every((b) => b === 0)) return emptyResult(ParseStatus.InvalidRegistry, schemaId);

    codeRegistry = bytesToHex(addrSlice);
    chainId = parsedChainId;
    suffixStart = registryAddrStart;

    registrySegments.push(
      {
        label: "codeRegistryAddress",
        hex: codeRegistry,
        byteLength: 20,
        startByte: registryAddrStart,
        endByte: chainIdStart,
      },
      {
        label: "chainId",
        hex: bytesToHex(bytes.subarray(chainIdStart, chainIdLenIndex)),
        byteLength: chainIdLen,
        startByte: chainIdStart,
        endByte: chainIdLenIndex,
      },
      {
        label: "chainIdLength",
        hex: bytesToHex(bytes.subarray(chainIdLenIndex, codesStart)),
        byteLength: 1,
        startByte: chainIdLenIndex,
        endByte: codesStart,
      },
    );
  }

  const segments: DecodedSegment[] = [];
  if (suffixStart > 0) {
    segments.push({
      label: "baseCalldata",
      hex: bytesToHex(bytes.subarray(0, suffixStart)),
      byteLength: suffixStart,
      startByte: 0,
      endByte: suffixStart,
    });
  }
  segments.push(
    ...registrySegments,
    {
      label: "codes",
      hex: bytesToHex(codesSlice),
      byteLength: codesLength,
      startByte: codesStart,
      endByte: codesLengthIndex,
    },
    {
      label: "codesLength",
      hex: bytesToHex(bytes.subarray(codesLengthIndex, schemaIdIndex)),
      byteLength: 1,
      startByte: codesLengthIndex,
      endByte: schemaIdIndex,
    },
    {
      label: "schemaId",
      hex: bytesToHex(bytes.subarray(schemaIdIndex, markerStart)),
      byteLength: 1,
      startByte: schemaIdIndex,
      endByte: markerStart,
    },
    {
      label: "ercMarker",
      hex: ERC8021_MARKER,
      byteLength: 16,
      startByte: markerStart,
      endByte: len,
    },
  );

  return {
    status: ParseStatus.Valid,
    valid: true,
    schemaId,
    rawCodes,
    codes,
    codeRegistry,
    chainId,
    suffixLength: len - suffixStart,
    suffixHex: bytesToHex(bytes.subarray(suffixStart)),
    baseCalldataHex: bytesToHex(bytes.subarray(0, suffixStart)),
    segments,
  };
}

/**
 * Appends an ERC-8021 Builder Code suffix onto existing transaction calldata.
 */
export function appendBuilderCode(calldata: string, codes: string | string[], options: AppendOptions = {}): string {
  let baseBytes = hexToBytes(calldata || "0x");
  if (options.replaceExisting) {
    const existing = decodeERC8021Suffix(baseBytes);
    if (existing.valid) {
      baseBytes = hexToBytes(existing.baseCalldataHex);
    }
  }
  const suffixBytes = hexToBytes(encodeERC8021Suffix(codes, options));
  const combined = new Uint8Array(baseBytes.length + suffixBytes.length);
  combined.set(baseBytes, 0);
  combined.set(suffixBytes, baseBytes.length);
  return bytesToHex(combined);
}

/**
 * Strips a valid ERC-8021 suffix from transaction calldata, returning the original ABI calldata.
 */
export function stripERC8021Suffix(calldata: string): string {
  const decoded = decodeERC8021Suffix(calldata);
  return decoded.valid ? decoded.baseCalldataHex : bytesToHex(hexToBytes(calldata));
}

/**
 * Format a clean Markdown byte-segment breakdown for Raycast Detail panes.
 */
export function formatDecodedERC8021Markdown(decoded: DecodedERC8021, title?: string): string {
  const heading =
    title || (decoded.valid ? `ERC-8021 Attribution: \`${decoded.rawCodes}\`` : `Decode Status: ${decoded.status}`);
  if (!decoded.valid) {
    return [
      `## ${heading}`,
      "",
      `- **Status**: \`${decoded.status}\``,
      decoded.schemaId !== null ? `- **Schema ID**: \`0x${decoded.schemaId.toString(16).padStart(2, "0")}\`` : "",
      `- **Input Hex**: \`${decoded.baseCalldataHex}\``,
      "",
      "Expected trailing 16-byte ERC-8021 marker: `0x80218021802180218021802180218021`.",
    ]
      .filter(Boolean)
      .join("\n");
  }

  const schemaLabel =
    decoded.schemaId === SCHEMA_CANONICAL
      ? "0x00 (Canonical Registry / Base Builder Codes)"
      : "0x01 (Custom Registry Attribution)";

  const rows = decoded.segments.map(
    (seg) => `| \`${seg.label}\` | ${seg.byteLength} B | ${seg.startByte}..${seg.endByte} | \`${seg.hex}\` |`,
  );

  return [
    `## ${heading}`,
    "",
    `- **Status**: \`Valid\``,
    `- **Schema**: \`${schemaLabel}\``,
    `- **Builder Codes**: ${decoded.codes.map((c) => `\`${c}\``).join(", ")}`,
    decoded.codeRegistry ? `- **Code Registry**: \`${decoded.codeRegistry}\`` : "",
    decoded.chainId !== null ? `- **Chain ID**: \`${decoded.chainId.toString()}\`` : "",
    `- **Suffix Length**: **${decoded.suffixLength} bytes**`,
    "",
    "### Suffix Hex",
    "```text",
    decoded.suffixHex || "",
    "```",
    decoded.baseCalldataHex !== "0x"
      ? ["", "### Base Calldata (Stripped)", "```text", decoded.baseCalldataHex, "```"].join("\n")
      : "",
    "",
    "### Byte-Level Wire Segments (Backwards-Parsed)",
    "| Segment | Size | Byte Range | Hex |",
    "|---|---:|---|---|",
    ...rows,
  ]
    .filter((line) => line !== "")
    .join("\n");
}
