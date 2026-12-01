import { Budget } from "../budget.js";
import {
  decodeLimit,
  malformedInput,
  type ParseFailureError,
} from "../parseFailure.js";
import { err, ok, type Result } from "../result.js";
import {
  parseXmlDocumentWithinNodeLimit,
  xmlChildrenNamed,
  xmlFirstChildNamed,
} from "../xmlDocument.js";

export interface SvdPeripheralSpan {
  readonly name: string;
  readonly baseAddress: bigint;
  readonly endAddressInclusive: bigint;
}

export interface ParsedSvdMemoryProtectionCatalog {
  readonly deviceName: string | null;
  readonly peripherals: readonly SvdPeripheralSpan[];
}

export type SvdCatalogParseError =
  | ParseFailureError<"malformed">
  | ParseFailureError<"unsupported">
  | ParseFailureError<"limit">;

const SVD_FORMAT = "cmsis-svd";

const parseSvdUnsignedBigInt = (raw: string): bigint | undefined => {
  const trimmed = raw.trim();
  if (/^0x[0-9a-fA-F]+$/u.test(trimmed)) return BigInt(trimmed);
  if (/^[0-9]+$/u.test(trimmed)) return BigInt(trimmed);
  return undefined;
};

/**
 * Parse CMSIS-SVD `<peripheral>` base addresses and `<addressBlock>` spans so
 * reconstructed MPU/PMP protection regions can name covered MMIO peripherals.
 */
export const parseSvdMemoryProtectionSpecs = (options: {
  readonly svdXml: string;
  readonly maxXmlNodes: number;
  readonly maxExpandedChars: number;
}): Result<ParsedSvdMemoryProtectionCatalog, SvdCatalogParseError> => {
  const docRes = parseXmlDocumentWithinNodeLimit(options.svdXml, {
    maximumNodes: options.maxXmlNodes,
    lineEndings: "normalize",
  });
  if (!docRes.ok) {
    const failure = docRes.error;
    if ("kind" in failure && failure.kind === "node-limit") {
      return err(
        decodeLimit(
          SVD_FORMAT,
          `svd_xml exceeded the ${String(failure.maximum)}-node XML ceiling`,
          { name: "max_svd_xml_nodes", maximum: failure.maximum },
        ),
      );
    }
    return err(failure);
  }

  const root = docRes.value.documentElement;
  if (root === null || root.localName !== "device") {
    return err(
      malformedInput(SVD_FORMAT, "CMSIS-SVD root element must be <device>."),
    );
  }

  const charBudget = new Budget(options.maxExpandedChars);
  const deviceNameNode = xmlFirstChildNamed(root, "name");
  const deviceName =
    deviceNameNode?.textContent?.trim() !== undefined &&
    deviceNameNode.textContent.trim().length > 0
      ? deviceNameNode.textContent.trim()
      : null;
  if (deviceName !== null && !charBudget.tryCharge(deviceName.length)) {
    return err(
      decodeLimit(
        SVD_FORMAT,
        `CMSIS-SVD expanded characters exceeded max_svd_expanded_chars (${String(options.maxExpandedChars)}).`,
        { name: "max_svd_expanded_chars", maximum: options.maxExpandedChars },
      ),
    );
  }

  const peripheralsNode = xmlFirstChildNamed(root, "peripherals");
  if (peripheralsNode === undefined) {
    return ok({ deviceName, peripherals: [] });
  }

  const byName = new Map<string, SvdPeripheralSpan>();
  const peripheralNodes = xmlChildrenNamed(peripheralsNode, "peripheral");

  for (const pNode of peripheralNodes) {
    const nameText = xmlFirstChildNamed(pNode, "name")?.textContent?.trim();
    const baseText = xmlFirstChildNamed(
      pNode,
      "baseAddress",
    )?.textContent?.trim();
    if (
      nameText === undefined ||
      nameText.length === 0 ||
      baseText === undefined
    ) {
      continue;
    }
    if (!charBudget.tryCharge(nameText.length + baseText.length)) {
      return err(
        decodeLimit(
          SVD_FORMAT,
          `CMSIS-SVD expanded characters exceeded max_svd_expanded_chars (${String(options.maxExpandedChars)}).`,
          { name: "max_svd_expanded_chars", maximum: options.maxExpandedChars },
        ),
      );
    }
    const baseAddress = parseSvdUnsignedBigInt(baseText);
    if (baseAddress === undefined) {
      return err(
        malformedInput(
          SVD_FORMAT,
          `Peripheral ${nameText} has malformed <baseAddress>: ${baseText}`,
        ),
      );
    }

    const derivedFrom = pNode.getAttribute("derivedFrom")?.trim();
    let spanBytes = 0x400n;
    const blockNodes = xmlChildrenNamed(pNode, "addressBlock");
    if (blockNodes.length > 0) {
      let maxEnd = 0n;
      for (const bNode of blockNodes) {
        const offText =
          xmlFirstChildNamed(bNode, "offset")?.textContent?.trim() ?? "0";
        const sizeText =
          xmlFirstChildNamed(bNode, "size")?.textContent?.trim() ?? "0x400";
        const off = parseSvdUnsignedBigInt(offText) ?? 0n;
        const sz = parseSvdUnsignedBigInt(sizeText) ?? 0x400n;
        if (off + sz > maxEnd) maxEnd = off + sz;
      }
      if (maxEnd > 0n) spanBytes = maxEnd;
    } else if (derivedFrom !== undefined) {
      const parent = byName.get(derivedFrom);
      if (parent !== undefined) {
        spanBytes = parent.endAddressInclusive - parent.baseAddress + 1n;
      }
    }

    const endAddressInclusive =
      spanBytes > 0n ? baseAddress + spanBytes - 1n : baseAddress;
    byName.set(nameText, {
      name: nameText,
      baseAddress,
      endAddressInclusive,
    });
  }

  const peripherals = [...byName.values()].sort((a, b) =>
    a.baseAddress < b.baseAddress ? -1 : a.baseAddress > b.baseAddress ? 1 : 0,
  );
  return ok({ deviceName, peripherals });
};

/** Built-in architectural MMIO landmarks when no SVD file is provided. */
const BUILTIN_ARM_LANDMARKS: readonly SvdPeripheralSpan[] = [
  {
    name: "Cortex-M_SCS_NVIC_MPU",
    baseAddress: 0xe000_e000n,
    endAddressInclusive: 0xe000_efffn,
  },
  {
    name: "Cortex-M_Debug_ITM_DWT",
    baseAddress: 0xe000_0000n,
    endAddressInclusive: 0xe000_2fffn,
  },
  {
    name: "APB1_Peripherals",
    baseAddress: 0x4000_0000n,
    endAddressInclusive: 0x4000_ffffn,
  },
  {
    name: "APB2_Peripherals",
    baseAddress: 0x4001_0000n,
    endAddressInclusive: 0x4001_ffffn,
  },
  {
    name: "AHB1_Peripherals",
    baseAddress: 0x4002_0000n,
    endAddressInclusive: 0x4007_ffffn,
  },
];

const BUILTIN_RISCV_LANDMARKS: readonly SvdPeripheralSpan[] = [
  {
    name: "CLINT",
    baseAddress: 0x0200_0000n,
    endAddressInclusive: 0x0200_ffffn,
  },
  {
    name: "PLIC",
    baseAddress: 0x0c00_0000n,
    endAddressInclusive: 0x0fff_ffffn,
  },
  {
    name: "UART0_NS16550_SiFive",
    baseAddress: 0x1000_0000n,
    endAddressInclusive: 0x1001_3fffn,
  },
];

export const matchCoveredPeripherals = (
  baseAddress: bigint,
  endAddressInclusive: bigint,
  isRiscv: boolean,
  svdCatalog: ParsedSvdMemoryProtectionCatalog | null,
): readonly string[] => {
  const candidates =
    svdCatalog !== null
      ? svdCatalog.peripherals
      : isRiscv
        ? BUILTIN_RISCV_LANDMARKS
        : BUILTIN_ARM_LANDMARKS;
  const matched: string[] = [];
  for (const item of candidates) {
    if (
      item.baseAddress <= endAddressInclusive &&
      item.endAddressInclusive >= baseAddress
    ) {
      matched.push(item.name);
      if (matched.length >= 16) break;
    }
  }
  return matched;
};
