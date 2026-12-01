import type { Element } from "@xmldom/xmldom";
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
import {
  parseSvdInterruptMap,
  type SvdIrqLookupEntry,
} from "./firmwareSvdInterrupts.js";
import {
  DEFAULT_SVD_EXPANDED_CHARS,
  DEFAULT_SVD_XML_NODES,
} from "./firmwareVectorTable.js";

export interface SvdMmioPeripheralRange {
  readonly name: string;
  readonly baseAddress: number;
  readonly sizeBytes: number;
  readonly registers: ReadonlyMap<number, string>;
}

export interface ParsedStartupSvdProfile {
  readonly byIrq: ReadonlyMap<number, SvdIrqLookupEntry>;
  readonly peripherals: readonly SvdMmioPeripheralRange[];
  readonly skipped: readonly string[];
}

export type StartupSvdParseError =
  | ParseFailureError<"malformed">
  | ParseFailureError<"unsupported">
  | ParseFailureError<"limit">;

const HEX_UINT32 = /^0[xX]([0-9a-fA-F]{1,8})$/u;
const DEC_UINT32 = /^([0-9]{1,10})$/u;

const parseUint32Bounded = (raw: string | null): number | null => {
  if (raw === null) return null;
  const t = raw.trim();
  const hex = HEX_UINT32.exec(t);
  if (hex !== null) {
    const v = Number.parseInt(hex[1]!, 16);
    return Number.isSafeInteger(v) && v >= 0 && v <= 0xffff_ffff
      ? v >>> 0
      : null;
  }
  const dec = DEC_UINT32.exec(t);
  if (dec !== null) {
    const v = Number.parseInt(dec[1]!, 10);
    return Number.isSafeInteger(v) && v >= 0 && v <= 0xffff_ffff
      ? v >>> 0
      : null;
  }
  return null;
};

const childText = (el: Element, tag: string): string | null => {
  const c = xmlFirstChildNamed(el, tag);
  if (c === undefined) return null;
  const t = (c.textContent ?? "").trim();
  return t.length > 0 ? `${t}` : null;
};

/** Parse both `<interrupt>` bindings and bounded 32-bit `<peripheral>` register maps from CMSIS-SVD XML. */
export const parseStartupSvdProfile = (
  svdXml: string,
  options?: {
    readonly maxXmlNodes?: number;
    readonly maxExpandedChars?: number;
  },
): Result<ParsedStartupSvdProfile, StartupSvdParseError> => {
  const maxXmlNodes = options?.maxXmlNodes ?? DEFAULT_SVD_XML_NODES;
  const maxExpandedChars =
    options?.maxExpandedChars ?? DEFAULT_SVD_EXPANDED_CHARS;

  const irqRes = parseSvdInterruptMap(svdXml, {
    maxXmlNodes,
    maxExpandedChars,
  });
  if (!irqRes.ok) return irqRes;

  const docRes = parseXmlDocumentWithinNodeLimit(svdXml, {
    maximumNodes: maxXmlNodes,
    lineEndings: "normalize",
  });
  if (!docRes.ok) {
    const failure = docRes.error;
    if ("kind" in failure && failure.kind === "node-limit") {
      return err(
        decodeLimit(
          "cmsis-svd",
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
      malformedInput("cmsis-svd", "CMSIS-SVD root element must be <device>."),
    );
  }

  const peripheralsEl = xmlFirstChildNamed(root, "peripherals");
  if (peripheralsEl === undefined) {
    return ok({
      byIrq: irqRes.value.byIrq,
      peripherals: [],
      skipped: irqRes.value.skipped,
    });
  }

  const budget = new Budget(maxExpandedChars);
  const charge = (chars: number): ParseFailureError<"limit"> | null => {
    if (!budget.tryCharge(chars)) {
      return decodeLimit(
        "cmsis-svd",
        `CMSIS-SVD peripheral/register expansion exceeded max_svd_expanded_chars (${String(maxExpandedChars)}).`,
        { name: "max_svd_expanded_chars", maximum: maxExpandedChars },
      );
    }
    return null;
  };

  interface RawP {
    readonly name: string;
    readonly derivedFrom: string | null;
    readonly baseAddress: number;
    readonly ownSpan: number | null;
    readonly ownRegs: ReadonlyMap<number, string> | null;
  }

  const rawList: RawP[] = [];
  const rawByName = new Map<string, RawP>();
  for (const pEl of xmlChildrenNamed(peripheralsEl, "peripheral")) {
    const name = childText(pEl, "name");
    const base = parseUint32Bounded(childText(pEl, "baseAddress"));
    if (name === null || base === null) continue;
    const limP = charge(name.length + 16);
    if (limP !== null) return err(limP);

    const derivedAttr = (pEl.getAttribute("derivedFrom") ?? "").trim();
    const derivedFrom = derivedAttr.length > 0 ? `${derivedAttr}` : null;

    const blocks = xmlChildrenNamed(pEl, "addressBlock");
    let ownSpan: number | null = null;
    if (blocks.length > 0) {
      let maxEnd = 0;
      for (const b of blocks) {
        const off = parseUint32Bounded(childText(b, "offset")) ?? 0;
        const sz = parseUint32Bounded(childText(b, "size")) ?? 0;
        if (sz > 0 && off + sz > maxEnd)
          maxEnd = Math.min(off + sz, 0x1000_0000);
      }
      ownSpan = maxEnd;
    }

    const regsEl = xmlFirstChildNamed(pEl, "registers");
    let ownRegs: Map<number, string> | null = null;
    if (regsEl !== undefined) {
      ownRegs = new Map<number, string>();
      for (const rEl of xmlChildrenNamed(regsEl, "register")) {
        const rName = childText(rEl, "name");
        const rOff = parseUint32Bounded(childText(rEl, "addressOffset"));
        if (rName === null || rOff === null) continue;
        const limR = charge(rName.length + 8);
        if (limR !== null) return err(limR);
        ownRegs.set(rOff, rName);
      }
    }

    const entry: RawP = {
      name,
      derivedFrom,
      baseAddress: base,
      ownSpan,
      ownRegs,
    };
    rawList.push(entry);
    rawByName.set(name, entry);
  }

  const peripherals: SvdMmioPeripheralRange[] = [];
  for (const raw of rawList) {
    let parent: RawP | undefined;
    if (raw.derivedFrom !== null) {
      const seen = new Set<string>([raw.name]);
      let cur = rawByName.get(raw.derivedFrom);
      while (cur !== undefined && !seen.has(cur.name)) {
        seen.add(cur.name);
        parent = cur;
        if (cur.ownRegs !== null || cur.derivedFrom === null) break;
        cur = rawByName.get(cur.derivedFrom);
      }
    }
    const regs = raw.ownRegs ?? parent?.ownRegs ?? new Map<number, string>();
    if (raw.ownRegs === null && regs.size > 0) {
      const lim = charge(regs.size * 6);
      if (lim !== null) return err(lim);
    }
    let maxRegEnd = 0x400;
    for (const off of regs.keys()) {
      if (off + 4 > maxRegEnd) maxRegEnd = off + 4;
    }
    const span =
      raw.ownSpan !== null
        ? raw.ownSpan
        : parent?.ownSpan !== null && parent?.ownSpan !== undefined
          ? parent.ownSpan
          : maxRegEnd;
    if (span <= 0) continue;
    peripherals.push({
      name: raw.name,
      baseAddress: raw.baseAddress,
      sizeBytes: span,
      registers: regs,
    });
  }
  peripherals.sort((a, b) => a.baseAddress - b.baseAddress);

  return ok({
    byIrq: irqRes.value.byIrq,
    peripherals,
    skipped: irqRes.value.skipped,
  });
};

export const lookupStartupMmioAddress = (
  peripherals: readonly SvdMmioPeripheralRange[],
  isArm: boolean,
  addr: number,
): {
  readonly peripheralName: string | null;
  readonly registerName: string | null;
  readonly likelyIrqAck: boolean;
} => {
  const u = addr >>> 0;
  for (const p of peripherals) {
    if (u >= p.baseAddress && u < p.baseAddress + p.sizeBytes) {
      const rel = u - p.baseAddress;
      const reg = p.registers.get(rel) ?? null;
      const ackByReg =
        reg !== null &&
        /^(?:SR|ISR|ICR|IFCR|PR|FPR|RPR|INTCLR|INT_CLR|IRQ_CLR|PENDING|CLAIM)$/iu.test(
          reg,
        );
      return {
        peripheralName: p.name,
        registerName: reg,
        likelyIrqAck: ackByReg,
      };
    }
  }
  if (isArm) {
    if (u >= 0xe000_e280 && u <= 0xe000_e2ff) {
      return {
        peripheralName: "NVIC",
        registerName: `ICPR${String((u - 0xe000_e280) >>> 2)}`,
        likelyIrqAck: true,
      };
    }
    if (u === 0xe000_ed04) {
      return {
        peripheralName: "SCB",
        registerName: "ICSR",
        likelyIrqAck: true,
      };
    }
    if (u === 0xe000_ed08) {
      return {
        peripheralName: "SCB",
        registerName: "VTOR",
        likelyIrqAck: false,
      };
    }
    if (u === 0xe000_ed88) {
      return {
        peripheralName: "SCB",
        registerName: "CPACR",
        likelyIrqAck: false,
      };
    }
  } else {
    if (u >= 0x0c20_0004 && u <= 0x0fff_ffff && (u & 0xfff) === 0x004) {
      return {
        peripheralName: "PLIC",
        registerName: "CLAIM_COMPLETE",
        likelyIrqAck: true,
      };
    }
    if (u >= 0x0200_4000 && u <= 0x0200_bfff) {
      return {
        peripheralName: "CLINT",
        registerName: u < 0x0200_bff8 ? "MTIMECMP" : "MTIME",
        likelyIrqAck: u < 0x0200_bff8,
      };
    }
  }
  return {
    peripheralName: null,
    registerName: null,
    likelyIrqAck: false,
  };
};
