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
  DEFAULT_DMA_BUS_SVD_EXPANDED_CHARS,
  DEFAULT_DMA_BUS_SVD_XML_NODES,
  type DmaBusArchitecture,
} from "./firmwareDmaBusTransfers.js";

export type BusControllerKind = "dma" | "spi" | "i2c" | "uart";
export type ControllerLayoutStyle =
  | "stm32_dma_stream"
  | "stm32_dma_channel"
  | "stm32_spi"
  | "sifive_spi"
  | "stm32_i2c_v1"
  | "stm32_i2c_v2"
  | "stm32_usart_v1"
  | "stm32_usart_v2"
  | "pl011_uart"
  | "sifive_uart"
  | "ns16550_uart"
  | "svd_named_registers";

export interface BusControllerSpec {
  readonly name: string;
  readonly kind: BusControllerKind;
  readonly layout: ControllerLayoutStyle;
  readonly baseAddress: bigint;
  readonly sizeBytes: bigint;
  readonly basis: "explicit_svd" | "soc_address_convention";
  readonly registersByOffset: ReadonlyMap<number, string>;
}

export interface ParsedDmaBusSvdCatalog {
  readonly controllers: readonly BusControllerSpec[];
  readonly skipped: readonly string[];
}

export type DmaBusSvdParseError =
  | ParseFailureError<"malformed">
  | ParseFailureError<"unsupported">
  | ParseFailureError<"limit">;

const HEX_BIG = /^0[xX]([0-9a-fA-F]{1,16})$/u;
const DEC_BIG = /^([0-9]{1,20})$/u;
const MAX_U64 = 0xffff_ffff_ffff_ffffn;

const parseBoundedBig = (raw: string | null): bigint | null => {
  if (raw === null) return null;
  const t = raw.trim();
  const h = HEX_BIG.exec(t);
  if (h !== null) {
    const v = BigInt(`0x${h[1]!}`);
    return v <= MAX_U64 ? v : null;
  }
  const d = DEC_BIG.exec(t);
  if (d !== null) {
    const v = BigInt(d[1]!);
    return v <= MAX_U64 ? v : null;
  }
  return null;
};

const childText = (el: Element, tag: string): string | null => {
  const c = xmlFirstChildNamed(el, tag);
  if (c === undefined) return null;
  const t = (c.textContent ?? "").trim();
  return t.length > 0 ? `${t}` : null;
};

const classifyControllerName = (name: string): BusControllerKind | null => {
  if (/^(?:DMA|BDMA|MDMA|GDMA|PDMA|DMAC|EDMA|XDMA)/iu.test(name)) return "dma";
  if (/^(?:SPI|QSPI|OSPI|SPIM)/iu.test(name)) return "spi";
  if (/^(?:I2C|FMPI2C|I3C|TWI|TWIM)/iu.test(name)) return "i2c";
  if (/^(?:USART|UART|LPUART|SCI|UARTE)/iu.test(name)) return "uart";
  return null;
};

const inferSvdLayoutStyle = (
  kind: BusControllerKind,
  regs: ReadonlyMap<number, string>,
): ControllerLayoutStyle => {
  const upperValues = new Set([...regs.values()].map((v) => v.toUpperCase()));
  if (kind === "dma") {
    for (const r of upperValues) {
      if (r.includes("M0AR") || r.includes("S0CR") || r.includes("NDTR")) {
        if (r.includes("M0AR") || r.includes("S0CR")) return "stm32_dma_stream";
      }
      if (r.includes("CCR1") || r.includes("CMAR1") || r.includes("CPAR1")) {
        return "stm32_dma_channel";
      }
    }
    return "svd_named_registers";
  }
  if (kind === "spi") {
    if (upperValues.has("TXDATA") && upperValues.has("SCKDIV"))
      return "sifive_spi";
    if (upperValues.has("CR1") && upperValues.has("DR")) return "stm32_spi";
    return "svd_named_registers";
  }
  if (kind === "i2c") {
    if (upperValues.has("TXDR") || upperValues.has("RXDR"))
      return "stm32_i2c_v2";
    if (upperValues.has("CR1") && upperValues.has("DR")) return "stm32_i2c_v1";
    return "svd_named_registers";
  }
  if (upperValues.has("TDR") || upperValues.has("RDR")) return "stm32_usart_v2";
  if (upperValues.has("TXDATA") && upperValues.has("DIV")) return "sifive_uart";
  if (
    upperValues.has("UARTDR") ||
    (upperValues.has("DR") && upperValues.has("FR"))
  )
    return "pl011_uart";
  if (upperValues.has("SR") && upperValues.has("DR") && upperValues.has("BRR"))
    return "stm32_usart_v1";
  return "svd_named_registers";
};

/** Parse DMA, SPI, I2C, and UART controllers from CMSIS-SVD `<device>` XML. */
export const parseDmaBusSvdCatalog = (
  svdXml: string,
  options?: {
    readonly maxXmlNodes?: number;
    readonly maxExpandedChars?: number;
  },
): Result<ParsedDmaBusSvdCatalog, DmaBusSvdParseError> => {
  const maxXmlNodes = options?.maxXmlNodes ?? DEFAULT_DMA_BUS_SVD_XML_NODES;
  const maxExpandedChars =
    options?.maxExpandedChars ?? DEFAULT_DMA_BUS_SVD_EXPANDED_CHARS;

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
    return ok({ controllers: [], skipped: [] });
  }

  const budget = new Budget(maxExpandedChars);
  const charge = (chars: number): ParseFailureError<"limit"> | null => {
    if (!budget.tryCharge(chars)) {
      return decodeLimit(
        "cmsis-svd",
        `CMSIS-SVD controller/register expansion exceeded max_svd_expanded_chars (${String(maxExpandedChars)}).`,
        { name: "max_svd_expanded_chars", maximum: maxExpandedChars },
      );
    }
    return null;
  };

  interface RawCtrl {
    readonly name: string;
    readonly derivedFrom: string | null;
    readonly baseAddress: bigint;
    readonly ownSize: bigint | null;
    readonly ownRegs: ReadonlyMap<number, string> | null;
  }

  const allRaw: RawCtrl[] = [];
  const rawByName = new Map<string, RawCtrl>();
  const skipped: string[] = [];

  for (const pEl of xmlChildrenNamed(peripheralsEl, "peripheral")) {
    const pName = childText(pEl, "name");
    const base = parseBoundedBig(childText(pEl, "baseAddress"));
    if (pName === null || base === null) {
      if (skipped.length < 32) {
        skipped.push(
          `Skipped CMSIS-SVD <peripheral> (${pName ?? "unnamed"}) with missing or invalid <baseAddress>.`,
        );
      }
      continue;
    }
    const limP = charge(pName.length + 16);
    if (limP !== null) return err(limP);

    const derivedAttr = (pEl.getAttribute("derivedFrom") ?? "").trim();
    const derivedFrom = derivedAttr.length > 0 ? `${derivedAttr}` : null;

    const blocks = xmlChildrenNamed(pEl, "addressBlock");
    let ownSize: bigint | null = null;
    if (blocks.length > 0) {
      let maxEnd = 0n;
      for (const b of blocks) {
        const off = parseBoundedBig(childText(b, "offset")) ?? 0n;
        const sz = parseBoundedBig(childText(b, "size")) ?? 0n;
        if (sz > 0n && off + sz > maxEnd) maxEnd = off + sz;
      }
      ownSize = maxEnd;
    }

    const regsEl = xmlFirstChildNamed(pEl, "registers");
    let ownRegs: Map<number, string> | null = null;
    if (regsEl !== undefined) {
      ownRegs = new Map<number, string>();
      for (const rEl of xmlChildrenNamed(regsEl, "register")) {
        const rName = childText(rEl, "name");
        const rOff = parseBoundedBig(childText(rEl, "addressOffset"));
        if (rName === null || rOff === null || rOff > 0x10_0000n) continue;
        const limR = charge(rName.length + 8);
        if (limR !== null) return err(limR);
        ownRegs.set(Number(rOff), rName);
      }
    }

    const rec: RawCtrl = {
      name: pName,
      derivedFrom,
      baseAddress: base,
      ownSize,
      ownRegs,
    };
    allRaw.push(rec);
    rawByName.set(pName, rec);
  }

  const controllers: BusControllerSpec[] = [];
  for (const raw of allRaw) {
    let parent: RawCtrl | undefined;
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
    const kind =
      classifyControllerName(raw.name) ??
      (parent !== undefined ? classifyControllerName(parent.name) : null);
    if (kind === null) continue;

    const regs = raw.ownRegs ?? parent?.ownRegs ?? new Map<number, string>();
    if (raw.ownRegs === null && regs.size > 0) {
      const lim = charge(regs.size * 6);
      if (lim !== null) return err(lim);
    }
    let maxRegEnd = 0x400n;
    for (const off of regs.keys()) {
      const end = BigInt(off + 4);
      if (end > maxRegEnd) maxRegEnd = end;
    }
    const sizeBytes =
      raw.ownSize !== null
        ? raw.ownSize
        : parent?.ownSize !== null && parent?.ownSize !== undefined
          ? parent.ownSize
          : maxRegEnd;
    if (sizeBytes <= 0n) continue;

    controllers.push({
      name: raw.name,
      kind,
      layout: inferSvdLayoutStyle(kind, regs),
      baseAddress: raw.baseAddress,
      sizeBytes,
      basis: "explicit_svd",
      registersByOffset: regs,
    });
  }

  controllers.sort((a, b) =>
    a.baseAddress < b.baseAddress ? -1 : a.baseAddress > b.baseAddress ? 1 : 0,
  );
  return ok({ controllers, skipped });
};

const EMPTY_REGS: ReadonlyMap<number, string> = new Map();

const BUILTIN_ARM_STM32_CONTROLLERS: readonly BusControllerSpec[] = [
  {
    name: "DMA1",
    kind: "dma",
    layout: "stm32_dma_stream",
    baseAddress: 0x4002_6000n,
    sizeBytes: 0x400n,
    basis: "soc_address_convention",
    registersByOffset: EMPTY_REGS,
  },
  {
    name: "DMA2",
    kind: "dma",
    layout: "stm32_dma_stream",
    baseAddress: 0x4002_6400n,
    sizeBytes: 0x400n,
    basis: "soc_address_convention",
    registersByOffset: EMPTY_REGS,
  },
  {
    name: "SPI1",
    kind: "spi",
    layout: "stm32_spi",
    baseAddress: 0x4001_3000n,
    sizeBytes: 0x400n,
    basis: "soc_address_convention",
    registersByOffset: EMPTY_REGS,
  },
  {
    name: "SPI2",
    kind: "spi",
    layout: "stm32_spi",
    baseAddress: 0x4000_3800n,
    sizeBytes: 0x400n,
    basis: "soc_address_convention",
    registersByOffset: EMPTY_REGS,
  },
  {
    name: "SPI3",
    kind: "spi",
    layout: "stm32_spi",
    baseAddress: 0x4000_3c00n,
    sizeBytes: 0x400n,
    basis: "soc_address_convention",
    registersByOffset: EMPTY_REGS,
  },
  {
    name: "I2C1",
    kind: "i2c",
    layout: "stm32_i2c_v2",
    baseAddress: 0x4000_5400n,
    sizeBytes: 0x400n,
    basis: "soc_address_convention",
    registersByOffset: EMPTY_REGS,
  },
  {
    name: "I2C2",
    kind: "i2c",
    layout: "stm32_i2c_v2",
    baseAddress: 0x4000_5800n,
    sizeBytes: 0x400n,
    basis: "soc_address_convention",
    registersByOffset: EMPTY_REGS,
  },
  {
    name: "USART1",
    kind: "uart",
    layout: "stm32_usart_v1",
    baseAddress: 0x4001_1000n,
    sizeBytes: 0x400n,
    basis: "soc_address_convention",
    registersByOffset: EMPTY_REGS,
  },
  {
    name: "USART2",
    kind: "uart",
    layout: "stm32_usart_v1",
    baseAddress: 0x4000_4400n,
    sizeBytes: 0x400n,
    basis: "soc_address_convention",
    registersByOffset: EMPTY_REGS,
  },
];

const BUILTIN_ARM64_CONTROLLERS: readonly BusControllerSpec[] = [
  {
    name: "PL011_UART0",
    kind: "uart",
    layout: "pl011_uart",
    baseAddress: 0x0900_0000n,
    sizeBytes: 0x1000n,
    basis: "soc_address_convention",
    registersByOffset: EMPTY_REGS,
  },
];

const BUILTIN_RISCV_CONTROLLERS: readonly BusControllerSpec[] = [
  {
    name: "UART16550_0",
    kind: "uart",
    layout: "ns16550_uart",
    baseAddress: 0x1000_0000n,
    sizeBytes: 0x100n,
    basis: "soc_address_convention",
    registersByOffset: EMPTY_REGS,
  },
  {
    name: "UART0",
    kind: "uart",
    layout: "sifive_uart",
    baseAddress: 0x1001_3000n,
    sizeBytes: 0x1000n,
    basis: "soc_address_convention",
    registersByOffset: EMPTY_REGS,
  },
  {
    name: "QSPI0",
    kind: "spi",
    layout: "sifive_spi",
    baseAddress: 0x1001_4000n,
    sizeBytes: 0x1000n,
    basis: "soc_address_convention",
    registersByOffset: EMPTY_REGS,
  },
  {
    name: "SPI1",
    kind: "spi",
    layout: "sifive_spi",
    baseAddress: 0x1002_4000n,
    sizeBytes: 0x1000n,
    basis: "soc_address_convention",
    registersByOffset: EMPTY_REGS,
  },
];

export const resolveBusControllerAddress = (
  arch: DmaBusArchitecture,
  svdControllers: readonly BusControllerSpec[],
  addr: bigint,
): {
  readonly controller: BusControllerSpec;
  readonly regOffset: number;
} | null => {
  for (const c of svdControllers) {
    if (addr >= c.baseAddress && addr < c.baseAddress + c.sizeBytes) {
      return { controller: c, regOffset: Number(addr - c.baseAddress) };
    }
  }
  const builtins =
    arch === "arm-thumb" || arch === "arm-a32"
      ? BUILTIN_ARM_STM32_CONTROLLERS
      : arch === "arm64"
        ? BUILTIN_ARM64_CONTROLLERS
        : BUILTIN_RISCV_CONTROLLERS;
  for (const c of builtins) {
    if (addr >= c.baseAddress && addr < c.baseAddress + c.sizeBytes) {
      return { controller: c, regOffset: Number(addr - c.baseAddress) };
    }
  }
  return null;
};
