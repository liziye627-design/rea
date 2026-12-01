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
import type {
  ClockPinmuxAnomaly,
  ClockPinmuxArchitecture,
  ClockPinmuxAttributionBasis,
} from "./firmwareClockPinmux.js";

export type ClockPinmuxPeripheralKind = "clock" | "flash" | "gpio";

export type ClockPinmuxLayout =
  | "stm32f4_rcc"
  | "stm32f1_rcc"
  | "sifive_prci"
  | "rp2040_pll_sys"
  | "stm32_flash"
  | "stm32_gpio_moder"
  | "stm32f1_gpio_crl"
  | "sifive_gpio"
  | "rp2040_io_bank0"
  | "svd_generic";

export interface ClockPinmuxPeripheralSpec {
  readonly name: string;
  readonly kind: ClockPinmuxPeripheralKind;
  readonly layout: ClockPinmuxLayout;
  readonly baseAddress: bigint;
  readonly spanBytes: number;
  readonly portLetter: string | null;
  readonly basis: ClockPinmuxAttributionBasis;
  readonly registersByOffset: ReadonlyMap<number, string>;
}

const makeRegMap = (
  pairs: readonly (readonly [number, string])[],
): ReadonlyMap<number, string> => new Map(pairs);

const STM32F4_RCC_REGS = makeRegMap([
  [0x00, "CR"],
  [0x04, "PLLCFGR"],
  [0x08, "CFGR"],
  [0x30, "AHB1ENR"],
  [0x40, "APB1ENR"],
  [0x44, "APB2ENR"],
]);

const STM32F1_RCC_REGS = makeRegMap([
  [0x00, "CR"],
  [0x04, "CFGR"],
  [0x18, "APB2ENR"],
  [0x1c, "APB1ENR"],
]);

const STM32_GPIO_MODER_REGS = makeRegMap([
  [0x00, "MODER"],
  [0x04, "OTYPER"],
  [0x08, "OSPEEDR"],
  [0x0c, "PUPDR"],
  [0x10, "IDR"],
  [0x14, "ODR"],
  [0x18, "BSRR"],
  [0x20, "AFRL"],
  [0x24, "AFRH"],
]);

const STM32F1_GPIO_REGS = makeRegMap([
  [0x00, "CRL"],
  [0x04, "CRH"],
  [0x08, "IDR"],
  [0x0c, "ODR"],
  [0x10, "BSRR"],
]);

const SIFIVE_PRCI_REGS = makeRegMap([
  [0x00, "HFROSCCFG"],
  [0x04, "HFXOSCCFG"],
  [0x08, "PLLCFG"],
  [0x0c, "PLLOUTDIV"],
]);

const SIFIVE_GPIO_REGS = makeRegMap([
  [0x04, "INPUT_EN"],
  [0x08, "OUTPUT_EN"],
  [0x0c, "PORT"],
  [0x10, "PUE"],
  [0x38, "IOF_EN"],
  [0x3c, "IOF_SEL"],
]);

const RP2040_PLL_REGS = makeRegMap([
  [0x00, "CS"],
  [0x04, "PWR"],
  [0x08, "FBDIV_INT"],
  [0x0c, "PRIM"],
]);

const buildArmCatalog = (): readonly ClockPinmuxPeripheralSpec[] => {
  const specs: ClockPinmuxPeripheralSpec[] = [
    {
      name: "RCC",
      kind: "clock",
      layout: "stm32f4_rcc",
      baseAddress: 0x4002_3800n,
      spanBytes: 0x100,
      portLetter: null,
      basis: "architecture_catalog",
      registersByOffset: STM32F4_RCC_REGS,
    },
    {
      name: "FLASH",
      kind: "flash",
      layout: "stm32_flash",
      baseAddress: 0x4002_3c00n,
      spanBytes: 0x40,
      portLetter: null,
      basis: "architecture_catalog",
      registersByOffset: makeRegMap([[0x00, "ACR"]]),
    },
    {
      name: "RCC_F1",
      kind: "clock",
      layout: "stm32f1_rcc",
      baseAddress: 0x4002_1000n,
      spanBytes: 0x80,
      portLetter: null,
      basis: "architecture_catalog",
      registersByOffset: STM32F1_RCC_REGS,
    },
    {
      name: "FLASH_F1",
      kind: "flash",
      layout: "stm32_flash",
      baseAddress: 0x4002_2000n,
      spanBytes: 0x40,
      portLetter: null,
      basis: "architecture_catalog",
      registersByOffset: makeRegMap([[0x00, "ACR"]]),
    },
    {
      name: "PLL_SYS",
      kind: "clock",
      layout: "rp2040_pll_sys",
      baseAddress: 0x4002_8000n,
      spanBytes: 0x40,
      portLetter: null,
      basis: "architecture_catalog",
      registersByOffset: RP2040_PLL_REGS,
    },
    {
      name: "IO_BANK0",
      kind: "gpio",
      layout: "rp2040_io_bank0",
      baseAddress: 0x4001_4000n,
      spanBytes: 0x100,
      portLetter: "GP",
      basis: "architecture_catalog",
      registersByOffset: new Map(),
    },
  ];
  const letters = ["A", "B", "C", "D", "E", "F", "G", "H", "I"];
  for (let i = 0; i < letters.length; i += 1) {
    const letter = letters[i]!;
    specs.push({
      name: `GPIO${letter}`,
      kind: "gpio",
      layout: "stm32_gpio_moder",
      baseAddress: 0x4002_0000n + BigInt(i * 0x400),
      spanBytes: 0x400,
      portLetter: `P${letter}`,
      basis: "architecture_catalog",
      registersByOffset: STM32_GPIO_MODER_REGS,
    });
  }
  const f1Letters = ["A", "B", "C", "D", "E"];
  for (let i = 0; i < f1Letters.length; i += 1) {
    const letter = f1Letters[i]!;
    specs.push({
      name: `GPIO${letter}_F1`,
      kind: "gpio",
      layout: "stm32f1_gpio_crl",
      baseAddress: 0x4001_0800n + BigInt(i * 0x400),
      spanBytes: 0x400,
      portLetter: `P${letter}`,
      basis: "architecture_catalog",
      registersByOffset: STM32F1_GPIO_REGS,
    });
  }
  return specs;
};

const ARM_CATALOG = buildArmCatalog();

const RISCV_CATALOG: readonly ClockPinmuxPeripheralSpec[] = [
  {
    name: "PRCI",
    kind: "clock",
    layout: "sifive_prci",
    baseAddress: 0x1000_8000n,
    spanBytes: 0x40,
    portLetter: null,
    basis: "architecture_catalog",
    registersByOffset: SIFIVE_PRCI_REGS,
  },
  {
    name: "GPIO0",
    kind: "gpio",
    layout: "sifive_gpio",
    baseAddress: 0x1001_2000n,
    spanBytes: 0x80,
    portLetter: "GPIO",
    basis: "architecture_catalog",
    registersByOffset: SIFIVE_GPIO_REGS,
  },
  ...ARM_CATALOG,
];

/** Infer well-known alternate-function peripheral signal names (explicitly labelled inferred). */
export const inferAlternateFunctionSignal = (
  layout: ClockPinmuxLayout,
  pinName: string,
  afNumber: number,
): string | null => {
  if (layout === "stm32_gpio_moder") {
    const key = `${pinName}:AF${String(afNumber)}`;
    const stm32Signals: Readonly<Record<string, string>> = {
      "PA13:AF0": "JTMS_SWDIO",
      "PA14:AF0": "JTCK_SWCLK",
      "PA0:AF1": "TIM2_CH1",
      "PA1:AF1": "TIM2_CH2",
      "PB6:AF4": "I2C1_SCL",
      "PB7:AF4": "I2C1_SDA",
      "PB8:AF4": "I2C1_SCL",
      "PB9:AF4": "I2C1_SDA",
      "PB10:AF4": "I2C2_SCL",
      "PB11:AF4": "I2C2_SDA",
      "PA4:AF5": "SPI1_NSS",
      "PA5:AF5": "SPI1_SCK",
      "PA6:AF5": "SPI1_MISO",
      "PA7:AF5": "SPI1_MOSI",
      "PB13:AF5": "SPI2_SCK",
      "PB14:AF5": "SPI2_MISO",
      "PB15:AF5": "SPI2_MOSI",
      "PC10:AF6": "SPI3_SCK",
      "PC11:AF6": "SPI3_MISO",
      "PC12:AF6": "SPI3_MOSI",
      "PA2:AF7": "USART2_TX",
      "PA3:AF7": "USART2_RX",
      "PA9:AF7": "USART1_TX",
      "PA10:AF7": "USART1_RX",
      "PB6:AF7": "USART1_TX",
      "PB7:AF7": "USART1_RX",
      "PB10:AF7": "USART3_TX",
      "PB11:AF7": "USART3_RX",
      "PC6:AF8": "USART6_TX",
      "PC7:AF8": "USART6_RX",
      "PA11:AF9": "CAN1_RX",
      "PA12:AF9": "CAN1_TX",
      "PA11:AF10": "OTG_FS_DM",
      "PA12:AF10": "OTG_FS_DP",
    };
    return stm32Signals[key] ?? null;
  }
  if (layout === "sifive_gpio" && afNumber === 0) {
    const sifiveIof0: Readonly<Record<string, string>> = {
      GPIO2: "QSPI1_CS0",
      GPIO3: "QSPI1_MOSI",
      GPIO4: "QSPI1_MISO",
      GPIO5: "QSPI1_SCK",
      GPIO12: "I2C0_SDA",
      GPIO13: "I2C0_SCL",
      GPIO16: "UART0_RX",
      GPIO17: "UART0_TX",
      GPIO18: "UART1_TX",
      GPIO23: "UART1_RX",
    };
    return sifiveIof0[pinName] ?? null;
  }
  if (layout === "rp2040_io_bank0") {
    const funcs: Readonly<Record<number, string>> = {
      1: "SPI",
      2: "UART",
      3: "I2C",
      4: "PWM",
      5: "SIO",
      6: "PIO0",
      7: "PIO1",
    };
    const fn = funcs[afNumber];
    return fn === undefined ? null : `${pinName}_${fn}`;
  }
  return null;
};

const parseSvdUnsigned = (text: string): bigint | null => {
  const s = text.trim();
  if (/^0x[0-9a-fA-F]+$/u.test(s)) return BigInt(s);
  if (/^[0-9]+$/u.test(s)) return BigInt(s);
  return null;
};

const childText = (parent: Element, tagName: string): string | null => {
  const el = xmlFirstChildNamed(parent, tagName);
  return el === undefined ? null : (el.textContent ?? "").trim();
};

const classifySvdPeripheral = (
  name: string,
  regs: ReadonlyMap<number, string>,
): {
  readonly kind: ClockPinmuxPeripheralKind;
  readonly layout: ClockPinmuxLayout;
  readonly portLetter: string | null;
} | null => {
  const upper = name.toUpperCase();
  const regNames = new Set([...regs.values()].map((r) => r.toUpperCase()));
  if (
    upper.startsWith("RCC") ||
    upper.includes("PRCI") ||
    upper.includes("PLL") ||
    upper.includes("CLOCK")
  ) {
    if (regNames.has("PLLCFGR")) {
      return { kind: "clock", layout: "stm32f4_rcc", portLetter: null };
    }
    if (regNames.has("HFROSCCFG") || regNames.has("PLLCFG")) {
      return { kind: "clock", layout: "sifive_prci", portLetter: null };
    }
    if (regNames.has("CFGR")) {
      return { kind: "clock", layout: "stm32f1_rcc", portLetter: null };
    }
    return { kind: "clock", layout: "svd_generic", portLetter: null };
  }
  if (upper.startsWith("FLASH")) {
    return { kind: "flash", layout: "stm32_flash", portLetter: null };
  }
  if (
    upper.startsWith("GPIO") ||
    upper.startsWith("IO_BANK") ||
    upper.startsWith("IOMUX")
  ) {
    const m = /^GPIO([A-Z])$/u.exec(upper);
    const portLetter = m !== null ? `P${m[1]!}` : "GPIO";
    if (regNames.has("MODER") || regNames.has("AFRL")) {
      return { kind: "gpio", layout: "stm32_gpio_moder", portLetter };
    }
    if (regNames.has("CRL") || regNames.has("CRH")) {
      return { kind: "gpio", layout: "stm32f1_gpio_crl", portLetter };
    }
    if (regNames.has("IOF_EN")) {
      return { kind: "gpio", layout: "sifive_gpio", portLetter: "GPIO" };
    }
    return { kind: "gpio", layout: "stm32_gpio_moder", portLetter };
  }
  return null;
};

export type ClockPinmuxSvdParseError =
  | ParseFailureError<"malformed">
  | ParseFailureError<"unsupported">
  | ParseFailureError<"limit">;

/** Parse CMSIS-SVD XML into bounded clock, flash, and GPIO peripheral definitions. */
export const parseSvdClockPinmuxSpecs = (options: {
  readonly svdXml: string;
  readonly maxXmlNodes: number;
  readonly maxExpandedChars: number;
}): Result<
  {
    readonly peripherals: readonly ClockPinmuxPeripheralSpec[];
    readonly anomalies: readonly ClockPinmuxAnomaly[];
  },
  ClockPinmuxSvdParseError
> => {
  const { svdXml, maxXmlNodes, maxExpandedChars } = options;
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

  const peripheralsContainer = xmlFirstChildNamed(root, "peripherals");
  if (peripheralsContainer === undefined) {
    return ok({ peripherals: [], anomalies: [] });
  }

  const charBudget = new Budget(maxExpandedChars);
  const peripheralEls = xmlChildrenNamed(peripheralsContainer, "peripheral");

  const byName = new Map<
    string,
    { readonly baseAddress: bigint; readonly regs: Map<number, string> }
  >();
  const anomalies: ClockPinmuxAnomaly[] = [];
  const specs: ClockPinmuxPeripheralSpec[] = [];

  for (const pEl of peripheralEls) {
    const name = childText(pEl, "name");
    const baseText = childText(pEl, "baseAddress");
    const derivedFrom = (pEl.getAttribute("derivedFrom") ?? "").trim();
    if (
      name === null ||
      name.length === 0 ||
      baseText === null ||
      baseText.length === 0
    ) {
      anomalies.push({
        kind: "svd_declaration_invalid",
        file_offset: null,
        address: null,
        detail: "CMSIS-SVD <peripheral> missing <name> or <baseAddress>.",
      });
      continue;
    }
    const baseAddr = parseSvdUnsigned(baseText);
    if (baseAddr === null) {
      anomalies.push({
        kind: "svd_declaration_invalid",
        file_offset: null,
        address: null,
        detail: `CMSIS-SVD peripheral ${name} has invalid baseAddress ${baseText}.`,
      });
      continue;
    }

    const inherited =
      derivedFrom.length > 0 ? byName.get(derivedFrom)?.regs : undefined;
    const regs = new Map<number, string>(inherited ?? []);

    for (const regContainer of xmlChildrenNamed(pEl, "registers")) {
      for (const rEl of xmlChildrenNamed(regContainer, "register")) {
        const rName = childText(rEl, "name");
        const rOffText = childText(rEl, "addressOffset");
        if (rName === null || rOffText === null) continue;
        const rOff = parseSvdUnsigned(rOffText);
        if (rOff === null || rOff > 0x10_000n) continue;
        if (!charBudget.tryCharge(name.length + rName.length + 8)) {
          return err(
            decodeLimit(
              "cmsis-svd",
              `CMSIS-SVD expanded characters exceeded max_svd_expanded_chars (${String(maxExpandedChars)}).`,
              { name: "max_svd_expanded_chars", maximum: maxExpandedChars },
            ),
          );
        }
        regs.set(Number(rOff), rName);
      }
    }
    byName.set(name, { baseAddress: baseAddr, regs });

    const classified = classifySvdPeripheral(name, regs);
    if (classified === null) continue;
    specs.push({
      name,
      kind: classified.kind,
      layout: classified.layout,
      baseAddress: baseAddr,
      spanBytes: 0x400,
      portLetter: classified.portLetter,
      basis: "explicit_svd",
      registersByOffset: regs,
    });
  }

  return ok({ peripherals: specs, anomalies });
};

/** Resolve a target MMIO address to an SVD or architecture-catalog clock/flash/GPIO block. */
export const resolveClockPinmuxAddress = (
  targetAddress: bigint,
  architecture: ClockPinmuxArchitecture,
  svdPeripherals: readonly ClockPinmuxPeripheralSpec[],
): {
  readonly peripheral: ClockPinmuxPeripheralSpec;
  readonly regOffset: number;
} | null => {
  for (const p of svdPeripherals) {
    if (
      targetAddress >= p.baseAddress &&
      targetAddress < p.baseAddress + BigInt(p.spanBytes)
    ) {
      return {
        peripheral: p,
        regOffset: Number(targetAddress - p.baseAddress),
      };
    }
  }
  const catalog =
    architecture === "riscv32" || architecture === "riscv64"
      ? RISCV_CATALOG
      : ARM_CATALOG;
  for (const p of catalog) {
    if (
      targetAddress >= p.baseAddress &&
      targetAddress < p.baseAddress + BigInt(p.spanBytes)
    ) {
      return {
        peripheral: p,
        regOffset: Number(targetAddress - p.baseAddress),
      };
    }
  }
  return null;
};
