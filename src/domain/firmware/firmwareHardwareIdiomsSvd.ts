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
  DEFAULT_HW_IDIOM_SVD_EXPANDED_CHARS,
  DEFAULT_HW_IDIOM_SVD_XML_NODES,
} from "./firmwareHardwareIdioms.js";

export type SvdAccessKind =
  | "read-only"
  | "write-only"
  | "read-write"
  | "writeOnce"
  | "read-writeOnce";

export interface SvdFieldSpec {
  readonly name: string;
  readonly bitOffset: number;
  readonly bitWidth: number;
  readonly mask: bigint;
}

export interface SvdRegisterSpec {
  readonly name: string;
  readonly offset: bigint;
  readonly sizeBits: number;
  readonly access: SvdAccessKind | null;
  readonly fields: readonly SvdFieldSpec[];
}

export interface SvdBlockRange {
  readonly offset: bigint;
  readonly size: bigint;
}

export interface SvdPeripheralSpec {
  readonly name: string;
  readonly baseAddress: bigint;
  readonly addressBlocks: readonly SvdBlockRange[];
  readonly registers: ReadonlyMap<bigint, SvdRegisterSpec>;
}

export interface ParsedSvdHardwareMap {
  readonly peripherals: readonly SvdPeripheralSpec[];
  readonly skipped: readonly string[];
}

export type SvdHardwareParseError =
  | ParseFailureError<"malformed">
  | ParseFailureError<"unsupported">
  | ParseFailureError<"limit">;

const HEX_UINT = /^0x([0-9a-fA-F]+)$/u;
const DEC_UINT = /^([0-9]+)$/u;
const BIT_RANGE_PATTERN = /^\[(\d+):(\d+)\]$/u;
const MAX_UINT64 = 0xffff_ffff_ffff_ffffn;
const MAX_ADDR_SPACE_END = 0x1_0000_0000_0000_0000n;
const MAX_HEX_SIGNIFICANT = 17;
const MAX_DEC_SIGNIFICANT = 20;
const MAX_SKIPPED_DIAGNOSTICS = 32;
const DEFAULT_UNDECLARED_SPAN = 0x400n;
const CHAR_COST_PER_INTERVAL = 16;

const stripLeadingZeros = (digits: string): string => {
  let idx = 0;
  while (idx < digits.length - 1 && digits.charCodeAt(idx) === 0x30) {
    idx += 1;
  }
  return digits.slice(idx);
};

const parseBoundedBigUint = (
  text: string | null,
  maxAllowed: bigint = MAX_UINT64,
): bigint | null => {
  if (text === null) return null;
  const trimmed = text.trim();
  const hex = HEX_UINT.exec(trimmed);
  if (hex !== null) {
    const sig = stripLeadingZeros(hex[1]!);
    if (sig.length > MAX_HEX_SIGNIFICANT) return null;
    const v = BigInt(`0x${sig}`);
    return v <= maxAllowed ? v : null;
  }
  const dec = DEC_UINT.exec(trimmed);
  if (dec !== null) {
    const sig = stripLeadingZeros(dec[1]!);
    if (sig.length > MAX_DEC_SIGNIFICANT) return null;
    const v = BigInt(sig);
    return v <= maxAllowed ? v : null;
  }
  return null;
};

const trimmedText = (el: Element | undefined): string | null => {
  if (el === undefined) return null;
  const text = (el.textContent ?? "").trim();
  return text.length > 0 ? `${text}` : null;
};

const parseSvdAccess = (text: string | null): SvdAccessKind | null => {
  switch (text) {
    case "read-only":
    case "write-only":
    case "read-write":
    case "writeOnce":
    case "read-writeOnce":
      return text;
    default:
      return null;
  }
};

const parseSvdFieldElement = (
  fEl: Element,
  regBits: number,
): SvdFieldSpec | null => {
  const fName = trimmedText(xmlFirstChildNamed(fEl, "name"));
  if (fName === null) return null;

  let bitOffset: number | null = null;
  let bitWidth: number | null = null;

  const offVal = parseBoundedBigUint(
    trimmedText(xmlFirstChildNamed(fEl, "bitOffset")),
    63n,
  );
  const widthVal = parseBoundedBigUint(
    trimmedText(xmlFirstChildNamed(fEl, "bitWidth")),
    64n,
  );
  if (offVal !== null && widthVal !== null && widthVal >= 1n) {
    bitOffset = Number(offVal);
    bitWidth = Number(widthVal);
  } else {
    const lsbVal = parseBoundedBigUint(
      trimmedText(xmlFirstChildNamed(fEl, "lsb")),
      63n,
    );
    const msbVal = parseBoundedBigUint(
      trimmedText(xmlFirstChildNamed(fEl, "msb")),
      63n,
    );
    if (lsbVal !== null && msbVal !== null && msbVal >= lsbVal) {
      bitOffset = Number(lsbVal);
      bitWidth = Number(msbVal - lsbVal + 1n);
    } else {
      const rangeText = trimmedText(xmlFirstChildNamed(fEl, "bitRange"));
      const m = rangeText === null ? null : BIT_RANGE_PATTERN.exec(rangeText);
      if (m !== null) {
        const msb = Number.parseInt(m[1]!, 10);
        const lsb = Number.parseInt(m[2]!, 10);
        if (
          Number.isSafeInteger(msb) &&
          Number.isSafeInteger(lsb) &&
          lsb >= 0 &&
          msb >= lsb &&
          msb < 64
        ) {
          bitOffset = lsb;
          bitWidth = msb - lsb + 1;
        }
      }
    }
  }

  if (
    bitOffset === null ||
    bitWidth === null ||
    bitOffset < 0 ||
    bitWidth < 1 ||
    bitOffset + bitWidth > regBits
  ) {
    return null;
  }
  const mask = ((1n << BigInt(bitWidth)) - 1n) << BigInt(bitOffset);
  return { name: fName, bitOffset, bitWidth, mask };
};

const coalesceBlocks = (blocks: SvdBlockRange[]): readonly SvdBlockRange[] => {
  if (blocks.length <= 1) return blocks;
  blocks.sort((a, b) =>
    a.offset < b.offset ? -1 : a.offset > b.offset ? 1 : 0,
  );
  const merged: SvdBlockRange[] = [];
  for (const b of blocks) {
    const prev = merged[merged.length - 1];
    if (prev !== undefined && b.offset <= prev.offset + prev.size) {
      const prevEnd = prev.offset + prev.size;
      const curEnd = b.offset + b.size;
      if (curEnd > prevEnd) {
        merged[merged.length - 1] = {
          offset: prev.offset,
          size: curEnd - prev.offset,
        };
      }
    } else {
      merged.push(b);
    }
  }
  return merged;
};

interface IndexedSvdInterval {
  readonly start: bigint;
  readonly end: bigint;
  // not-an-allowance: augmented interval tree running max end coordinate
  prefixMaxEnd: bigint;
  readonly order: number;
  readonly peripheral: SvdPeripheralSpec;
}

const indexCache = new WeakMap<
  readonly SvdPeripheralSpec[],
  readonly IndexedSvdInterval[]
>();

const getOrBuildIndex = (
  peripherals: readonly SvdPeripheralSpec[],
): readonly IndexedSvdInterval[] => {
  const cached = indexCache.get(peripherals);
  if (cached !== undefined) return cached;
  const indexed: IndexedSvdInterval[] = [];
  for (let order = 0; order < peripherals.length; order += 1) {
    const p = peripherals[order]!;
    for (const block of p.addressBlocks) {
      if (block.size <= 0n) continue;
      const start = p.baseAddress + block.offset;
      if (start >= MAX_ADDR_SPACE_END) continue;
      const rawEnd = start + block.size;
      const end = rawEnd > MAX_ADDR_SPACE_END ? MAX_ADDR_SPACE_END : rawEnd;
      indexed.push({ start, end, prefixMaxEnd: 0n, order, peripheral: p });
    }
  }
  indexed.sort((a, b) => {
    if (a.start !== b.start) return a.start < b.start ? -1 : 1;
    if (a.order !== b.order) return a.order - b.order;
    return a.end < b.end ? -1 : a.end > b.end ? 1 : 0;
  });
  let maxEnd = 0n;
  for (const item of indexed) {
    if (item.end > maxEnd) maxEnd = item.end;
    item.prefixMaxEnd = maxEnd;
  }
  indexCache.set(peripherals, indexed);
  return indexed;
};

/** Parse CMSIS-SVD peripherals, registers, access qualifiers, and bitfields within bounded XML and expansion budgets. */
export const parseSvdHardwareMap = (
  svdXml: string,
  options?: {
    readonly maxXmlNodes?: number;
    readonly maxExpandedChars?: number;
  },
): Result<ParsedSvdHardwareMap, SvdHardwareParseError> => {
  const maxXmlNodes = options?.maxXmlNodes ?? DEFAULT_HW_IDIOM_SVD_XML_NODES;
  const maxExpandedChars =
    options?.maxExpandedChars ?? DEFAULT_HW_IDIOM_SVD_EXPANDED_CHARS;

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
  const skipped: string[] = [];
  if (peripheralsEl === undefined) {
    return ok({ peripherals: [], skipped });
  }

  const devSizeVal = parseBoundedBigUint(
    trimmedText(xmlFirstChildNamed(root, "size")),
    64n,
  );
  const deviceDefaultBits =
    devSizeVal === 8n ||
    devSizeVal === 16n ||
    devSizeVal === 32n ||
    devSizeVal === 64n
      ? Number(devSizeVal)
      : 32;
  const deviceDefaultAccess = parseSvdAccess(
    trimmedText(xmlFirstChildNamed(root, "access")),
  );

  const budget = new Budget(maxExpandedChars);
  const chargeChars = (chars: number): SvdHardwareParseError | null => {
    if (!budget.tryCharge(chars)) {
      return decodeLimit(
        "cmsis-svd",
        `CMSIS-SVD peripheral/register/bitfield expansion exceeded max_svd_expanded_chars (${String(maxExpandedChars)}).`,
        {
          name: "max_svd_expanded_chars",
          maximum: maxExpandedChars,
        },
      );
    }
    return null;
  };

  interface RawReg {
    readonly name: string;
    readonly offset: bigint;
    readonly ownBits: number | null;
    readonly ownAccess: SvdAccessKind | null;
    readonly fieldsEl: Element | undefined;
  }

  interface RawPeriph {
    readonly name: string;
    readonly derivedFrom: string | null;
    readonly baseAddress: bigint;
    readonly ownBits: number | null;
    readonly ownAccess: SvdAccessKind | null;
    readonly ownBlocks: readonly SvdBlockRange[] | null;
    readonly ownRawRegs: readonly RawReg[] | null;
  }

  const rawPeripherals: RawPeriph[] = [];
  const byName = new Map<string, RawPeriph>();

  for (const pEl of xmlChildrenNamed(peripheralsEl, "peripheral")) {
    const pName = trimmedText(xmlFirstChildNamed(pEl, "name"));
    const base = parseBoundedBigUint(
      trimmedText(xmlFirstChildNamed(pEl, "baseAddress")),
    );
    if (pName !== null) {
      const e = chargeChars(pName.length);
      if (e !== null) return err(e);
    }
    if (pName === null || base === null) {
      if (skipped.length < MAX_SKIPPED_DIAGNOSTICS) {
        skipped.push(
          `Skipped <peripheral> (${pName ?? "unnamed"}) without a valid 64-bit <baseAddress>.`,
        );
      }
      continue;
    }
    if (byName.has(pName)) {
      return err(
        malformedInput(
          "cmsis-svd",
          `Duplicate CMSIS-SVD <peripheral> name ${pName}.`,
        ),
      );
    }

    const pSizeVal = parseBoundedBigUint(
      trimmedText(xmlFirstChildNamed(pEl, "size")),
      64n,
    );
    const ownBits =
      pSizeVal === 8n ||
      pSizeVal === 16n ||
      pSizeVal === 32n ||
      pSizeVal === 64n
        ? Number(pSizeVal)
        : null;
    const ownAccess = parseSvdAccess(
      trimmedText(xmlFirstChildNamed(pEl, "access")),
    );

    const blockEls = xmlChildrenNamed(pEl, "addressBlock");
    let ownBlocks: readonly SvdBlockRange[] | null = null;
    if (blockEls.length > 0) {
      const blocks: SvdBlockRange[] = [];
      for (const ab of blockEls) {
        const usage = (
          trimmedText(xmlFirstChildNamed(ab, "usage")) ?? ""
        ).toLowerCase();
        if (usage === "reserved") continue;
        const offText = trimmedText(xmlFirstChildNamed(ab, "offset"));
        const abOff = offText === null ? 0n : parseBoundedBigUint(offText);
        const abSize = parseBoundedBigUint(
          trimmedText(xmlFirstChildNamed(ab, "size")),
          MAX_ADDR_SPACE_END,
        );
        if (
          abOff === null ||
          abSize === null ||
          abSize <= 0n ||
          abOff + abSize > MAX_ADDR_SPACE_END
        ) {
          if (skipped.length < MAX_SKIPPED_DIAGNOSTICS) {
            skipped.push(
              `Skipped <addressBlock> in ${pName} with invalid or out-of-range <offset>/<size>.`,
            );
          }
          continue;
        }
        const e = chargeChars(CHAR_COST_PER_INTERVAL);
        if (e !== null) return err(e);
        blocks.push({ offset: abOff, size: abSize });
      }
      ownBlocks = coalesceBlocks(blocks);
    }

    const regsEl = xmlFirstChildNamed(pEl, "registers");
    let ownRawRegs: readonly RawReg[] | null = null;
    if (regsEl !== undefined) {
      const regs: RawReg[] = [];
      for (const rEl of xmlChildrenNamed(regsEl, "register")) {
        const rName = trimmedText(xmlFirstChildNamed(rEl, "name"));
        const rOff = parseBoundedBigUint(
          trimmedText(xmlFirstChildNamed(rEl, "addressOffset")),
        );
        if (rName === null || rOff === null) {
          if (skipped.length < MAX_SKIPPED_DIAGNOSTICS) {
            skipped.push(
              `Skipped <register> (${rName ?? "unnamed"}) in ${pName} without a valid <addressOffset>.`,
            );
          }
          continue;
        }
        const rSizeVal = parseBoundedBigUint(
          trimmedText(xmlFirstChildNamed(rEl, "size")),
          64n,
        );
        const rOwnBits =
          rSizeVal === 8n ||
          rSizeVal === 16n ||
          rSizeVal === 32n ||
          rSizeVal === 64n
            ? Number(rSizeVal)
            : null;
        const rOwnAccess = parseSvdAccess(
          trimmedText(xmlFirstChildNamed(rEl, "access")),
        );
        const e = chargeChars(pName.length + rName.length + 2);
        if (e !== null) return err(e);
        regs.push({
          name: rName,
          offset: rOff,
          ownBits: rOwnBits,
          ownAccess: rOwnAccess,
          fieldsEl: xmlFirstChildNamed(rEl, "fields"),
        });
      }
      ownRawRegs = regs;
    }

    const derivedAttr = pEl.getAttribute("derivedFrom");
    const entry: RawPeriph = {
      name: pName,
      derivedFrom:
        derivedAttr !== null && derivedAttr.trim().length > 0
          ? derivedAttr.trim()
          : null,
      baseAddress: base,
      ownBits,
      ownAccess,
      ownBlocks,
      ownRawRegs,
    };
    rawPeripherals.push(entry);
    byName.set(pName, entry);
  }

  interface ResolvedPeriph {
    readonly effectiveBits: number;
    readonly effectiveAccess: SvdAccessKind | null;
    readonly blocks: readonly SvdBlockRange[] | null;
    readonly regsByName: ReadonlyMap<string, RawReg>;
  }

  const resolvedMemo = new Map<string, ResolvedPeriph>();

  const resolveChain = (
    start: RawPeriph,
  ): Result<ResolvedPeriph, SvdHardwareParseError> => {
    const existing = resolvedMemo.get(start.name);
    if (existing !== undefined) return ok(existing);

    const chain: RawPeriph[] = [];
    const inChain = new Set<string>();
    let cur: RawPeriph | undefined = start;
    while (cur !== undefined && !resolvedMemo.has(cur.name)) {
      if (inChain.has(cur.name)) {
        return err(
          malformedInput(
            "cmsis-svd",
            `CMSIS-SVD derivedFrom cycle detected at <peripheral> ${cur.name}.`,
          ),
        );
      }
      inChain.add(cur.name);
      chain.push(cur);
      if (cur.derivedFrom === null) break;
      const parent = byName.get(cur.derivedFrom);
      if (parent === undefined) {
        return err(
          malformedInput(
            "cmsis-svd",
            `CMSIS-SVD <peripheral> ${cur.name} references missing derivedFrom peripheral ${cur.derivedFrom}.`,
          ),
        );
      }
      cur = parent;
    }

    for (let i = chain.length - 1; i >= 0; i -= 1) {
      const node = chain[i]!;
      const parent =
        node.derivedFrom === null
          ? undefined
          : resolvedMemo.get(node.derivedFrom);
      const effectiveBits =
        node.ownBits ?? parent?.effectiveBits ?? deviceDefaultBits;
      const effectiveAccess =
        node.ownAccess ?? parent?.effectiveAccess ?? deviceDefaultAccess;
      const blocks =
        node.ownBlocks !== null ? node.ownBlocks : (parent?.blocks ?? null);

      let regsByName: ReadonlyMap<string, RawReg>;
      if (node.ownRawRegs === null) {
        regsByName = parent?.regsByName ?? new Map();
      } else if (parent === undefined || parent.regsByName.size === 0) {
        const ownMap = new Map<string, RawReg>();
        for (const r of node.ownRawRegs) ownMap.set(r.name, r);
        regsByName = ownMap;
      } else {
        const e = chargeChars(parent.regsByName.size * 8);
        if (e !== null) return err(e);
        const merged = new Map<string, RawReg>(parent.regsByName);
        for (const r of node.ownRawRegs) merged.set(r.name, r);
        regsByName = merged;
      }

      resolvedMemo.set(node.name, {
        effectiveBits,
        effectiveAccess,
        blocks,
        regsByName,
      });
    }
    return ok(resolvedMemo.get(start.name)!);
  };

  const peripherals: SvdPeripheralSpec[] = [];
  for (const raw of rawPeripherals) {
    const res = resolveChain(raw);
    if (!res.ok) return res;
    const { effectiveBits, effectiveAccess, blocks, regsByName } = res.value;

    const registers = new Map<bigint, SvdRegisterSpec>();
    let maxRegEnd = 4n;
    for (const r of regsByName.values()) {
      const regBits = r.ownBits ?? effectiveBits;
      const byteWidth = BigInt(regBits >> 3);
      if (r.offset + byteWidth > MAX_ADDR_SPACE_END) continue;
      if (r.offset + byteWidth > maxRegEnd) maxRegEnd = r.offset + byteWidth;

      const fields: SvdFieldSpec[] = [];
      if (r.fieldsEl !== undefined) {
        for (const fEl of xmlChildrenNamed(r.fieldsEl, "field")) {
          const parsedField = parseSvdFieldElement(fEl, regBits);
          if (parsedField !== null) {
            const e = chargeChars(parsedField.name.length + 4);
            if (e !== null) return err(e);
            fields.push(parsedField);
          }
        }
        fields.sort((a, b) => a.bitOffset - b.bitOffset);
      }
      const chargeReg = chargeChars(raw.name.length + r.name.length + 4);
      if (chargeReg !== null) return err(chargeReg);
      registers.set(r.offset, {
        name: r.name,
        offset: r.offset,
        sizeBits: regBits,
        access: r.ownAccess ?? effectiveAccess,
        fields,
      });
    }

    const effectiveBlocks: readonly SvdBlockRange[] =
      blocks !== null
        ? blocks
        : [
            {
              offset: 0n,
              size:
                maxRegEnd > DEFAULT_UNDECLARED_SPAN
                  ? maxRegEnd
                  : DEFAULT_UNDECLARED_SPAN,
            },
          ];
    if (raw.ownBlocks === null && effectiveBlocks.length > 0) {
      const e = chargeChars(effectiveBlocks.length * CHAR_COST_PER_INTERVAL);
      if (e !== null) return err(e);
    }

    peripherals.push({
      name: raw.name,
      baseAddress: raw.baseAddress,
      addressBlocks: effectiveBlocks,
      registers,
    });
  }

  peripherals.sort((a, b) =>
    a.baseAddress < b.baseAddress ? -1 : a.baseAddress > b.baseAddress ? 1 : 0,
  );
  getOrBuildIndex(peripherals);
  return ok({ peripherals, skipped });
};

/** Resolve `address` to its enclosing CMSIS-SVD peripheral and optional exact register. */
export const lookupSvdHardwareAddress = (
  peripherals: readonly SvdPeripheralSpec[],
  address: bigint,
): {
  readonly peripheral: SvdPeripheralSpec;
  readonly registerOffset: bigint;
  readonly register: SvdRegisterSpec | undefined;
} | null => {
  if (peripherals.length === 0) return null;
  const intervals = getOrBuildIndex(peripherals);
  if (intervals.length === 0) return null;

  let lo = 0;
  let hi = intervals.length - 1;
  let cand = -1;
  while (lo <= hi) {
    const mid = (lo + hi) >>> 1;
    if (intervals[mid]!.start <= address) {
      cand = mid;
      lo = mid + 1;
    } else {
      hi = mid - 1;
    }
  }
  if (cand < 0) return null;

  let best: IndexedSvdInterval | null = null;
  for (let i = cand; i >= 0; i -= 1) {
    const cur = intervals[i]!;
    if (cur.prefixMaxEnd <= address) break;
    if (address < cur.end) {
      if (best === null || cur.order < best.order) best = cur;
    }
  }
  if (best === null) return null;

  const offset = address - best.peripheral.baseAddress;
  return {
    peripheral: best.peripheral,
    registerOffset: offset,
    register: best.peripheral.registers.get(offset),
  };
};
