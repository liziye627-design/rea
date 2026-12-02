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

export interface SvdWatchdogSpec {
  readonly name: string;
  readonly baseAddress: bigint;
}

export interface ParsedSvdTimerWatchdogCatalog {
  readonly deviceName: string | null;
  readonly irqNamesByNumber: ReadonlyMap<number, string>;
  readonly watchdogs: readonly SvdWatchdogSpec[];
}

export type SvdTimerWatchdogCatalogError =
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

const parseSvdNonNegativeInt = (raw: string): number | undefined => {
  const trimmed = raw.trim();
  const parsed = /^0x[0-9a-fA-F]+$/u.test(trimmed)
    ? Number.parseInt(trimmed.slice(2), 16)
    : /^[0-9]+$/u.test(trimmed)
      ? Number.parseInt(trimmed, 10)
      : Number.NaN;
  return Number.isSafeInteger(parsed) && parsed >= 0 ? parsed : undefined;
};

const isWatchdogPeripheralName = (name: string): boolean =>
  /^(?:IWDG|WWDG|WDG|WDT|WDOG)[0-9_A-Z]*$/iu.test(name);

/**
 * Parse CMSIS-SVD `<interrupt>` numbers/names and watchdog `<peripheral>` bases
 * within strict XML node and expanded character budgets.
 */
export const parseSvdTimerWatchdogSpecs = (options: {
  readonly svdXml: string;
  readonly maxXmlNodes: number;
  readonly maxExpandedChars: number;
}): Result<ParsedSvdTimerWatchdogCatalog, SvdTimerWatchdogCatalogError> => {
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
  const chargeText = (
    text: string,
  ): Result<void, ParseFailureError<"limit">> => {
    if (!charBudget.tryCharge(text.length)) {
      return err(
        decodeLimit(
          SVD_FORMAT,
          `CMSIS-SVD expanded characters exceeded max_svd_expanded_chars (${String(options.maxExpandedChars)}).`,
          { name: "max_svd_expanded_chars", maximum: options.maxExpandedChars },
        ),
      );
    }
    return ok(undefined);
  };

  const deviceNameRaw = xmlFirstChildNamed(root, "name")?.textContent?.trim();
  const deviceName =
    deviceNameRaw !== undefined && deviceNameRaw.length > 0
      ? deviceNameRaw
      : null;
  if (deviceName !== null) {
    const charged = chargeText(deviceName);
    if (!charged.ok) return charged;
  }

  const irqNamesByNumber = new Map<number, string>();
  const watchdogsByName = new Map<string, SvdWatchdogSpec>();

  const peripheralsNode = xmlFirstChildNamed(root, "peripherals");
  if (peripheralsNode === undefined) {
    return ok({ deviceName, irqNamesByNumber, watchdogs: [] });
  }

  for (const pNode of xmlChildrenNamed(peripheralsNode, "peripheral")) {
    const pName = xmlFirstChildNamed(pNode, "name")?.textContent?.trim() ?? "";
    const baseText =
      xmlFirstChildNamed(pNode, "baseAddress")?.textContent?.trim() ?? "";
    const chargedName = chargeText(pName);
    if (!chargedName.ok) return chargedName;
    const chargedBase = chargeText(baseText);
    if (!chargedBase.ok) return chargedBase;

    if (pName.length > 0 && baseText.length > 0) {
      const baseAddress = parseSvdUnsignedBigInt(baseText);
      if (baseAddress === undefined) {
        return err(
          malformedInput(
            SVD_FORMAT,
            `Invalid <baseAddress> in peripheral ${pName}: ${baseText}`,
          ),
        );
      }
      if (isWatchdogPeripheralName(pName)) {
        watchdogsByName.set(pName, { name: pName, baseAddress });
      }
    }

    for (const irqNode of xmlChildrenNamed(pNode, "interrupt")) {
      const irqName =
        xmlFirstChildNamed(irqNode, "name")?.textContent?.trim() ?? "";
      const irqValText =
        xmlFirstChildNamed(irqNode, "value")?.textContent?.trim() ?? "";
      const c1 = chargeText(irqName);
      if (!c1.ok) return c1;
      const c2 = chargeText(irqValText);
      if (!c2.ok) return c2;
      if (irqName.length === 0 || irqValText.length === 0) continue;
      const irqNum = parseSvdNonNegativeInt(irqValText);
      if (irqNum === undefined) {
        return err(
          malformedInput(
            SVD_FORMAT,
            `Invalid <interrupt><value> for ${irqName}: ${irqValText}`,
          ),
        );
      }
      if (!irqNamesByNumber.has(irqNum)) {
        irqNamesByNumber.set(irqNum, irqName);
      }
    }
  }

  return ok({
    deviceName,
    irqNamesByNumber,
    watchdogs: [...watchdogsByName.values()].sort((a, b) =>
      a.baseAddress < b.baseAddress
        ? -1
        : a.baseAddress > b.baseAddress
          ? 1
          : 0,
    ),
  });
};
