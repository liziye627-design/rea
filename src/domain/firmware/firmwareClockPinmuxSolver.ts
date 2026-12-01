import { Budget } from "../budget.js";
import { decodeLimit, type ParseFailureError } from "../parseFailure.js";
import { err, ok, type Result } from "../result.js";
import {
  inferAlternateFunctionSignal,
  type ClockPinmuxPeripheralSpec,
} from "./firmwareClockPinmuxCatalog.js";
import type { ClockPinmuxRegWrite } from "./firmwareClockPinmuxDecoders.js";
import {
  FIRMWARE_CLOCK_PINMUX_FORMAT,
  formatClockHexBig,
  sanitizeClockCIdent,
  sanitizeClockRustIdent,
  type ClockDomainRow,
  type ClockPinmuxAnomaly,
  type ClockPinmuxTargetLanguage,
  type ConfiguredPinRow,
  type FrequencyBasis,
  type GpioOutputType,
  type GpioPinMode,
  type GpioPull,
  type GpioSpeed,
  type PllParameters,
} from "./firmwareClockPinmux.js";

interface RegShadow {
  value: bigint;
  explicitMask: bigint;
  firstOffset: number;
  lastOffset: number;
  firstAddr: bigint;
}

interface PeripheralState {
  readonly spec: ClockPinmuxPeripheralSpec;
  readonly regs: Map<number, RegShadow>;
}

const applyRegWrite = (
  state: PeripheralState,
  wr: ClockPinmuxRegWrite,
): void => {
  const existing = state.regs.get(wr.regOffset);
  if (existing === undefined) {
    const val =
      wr.constantValue !== null ? wr.constantValue : wr.setMask & 0xffff_ffffn;
    const exp =
      wr.constantValue !== null
        ? 0xffff_ffffn
        : (wr.clearMask | wr.setMask) & 0xffff_ffffn;
    state.regs.set(wr.regOffset, {
      value: val,
      explicitMask: exp,
      firstOffset: wr.fileOffset,
      lastOffset: wr.endFileOffset,
      firstAddr: wr.insnAddress,
    });
    return;
  }
  if (wr.constantValue !== null) {
    existing.value = wr.constantValue;
    existing.explicitMask = 0xffff_ffffn;
  } else {
    existing.value =
      ((existing.value & ~wr.clearMask) | wr.setMask) & 0xffff_ffffn;
    existing.explicitMask |= (wr.clearMask | wr.setMask) & 0xffff_ffffn;
  }
  existing.lastOffset = Math.max(existing.lastOffset, wr.endFileOffset);
};

const STM32_AHB_DIV_TABLE: Readonly<Record<number, number>> = {
  8: 2,
  9: 4,
  10: 8,
  11: 16,
  12: 64,
  13: 128,
  14: 256,
  15: 512,
};

const STM32_APB_DIV_TABLE: Readonly<Record<number, number>> = {
  4: 2,
  5: 4,
  6: 8,
  7: 16,
};

interface SolvedClockTree {
  readonly pll: PllParameters | null;
  readonly domains: readonly ClockDomainRow[];
  readonly enabledGpioPorts: ReadonlySet<string> | null;
  readonly anomalies: readonly ClockPinmuxAnomaly[];
}

const solveStm32F4Rcc = (
  pState: PeripheralState,
  flashWaitStates: number | null,
  externalCrystalHz: number | null,
): SolvedClockTree => {
  const pllcfgr = pState.regs.get(0x04);
  const cfgr = pState.regs.get(0x08);
  const ahb1enr = pState.regs.get(0x30);
  const anomalies: ClockPinmuxAnomaly[] = [];

  let enabledPorts: Set<string> | null = null;
  if (ahb1enr !== undefined) {
    enabledPorts = new Set<string>();
    const letters = ["A", "B", "C", "D", "E", "F", "G", "H", "I"];
    for (let i = 0; i < letters.length; i += 1) {
      if (((ahb1enr.value >> BigInt(i)) & 1n) === 1n) {
        enabledPorts.add(`P${letters[i]!}`);
      }
    }
  }

  const swBits = cfgr !== undefined ? Number(cfgr.value & 3n) : 0;
  const hpreBits = cfgr !== undefined ? Number((cfgr.value >> 4n) & 0xfn) : 0;
  const ppre1Bits = cfgr !== undefined ? Number((cfgr.value >> 10n) & 7n) : 0;
  const ppre2Bits = cfgr !== undefined ? Number((cfgr.value >> 13n) & 7n) : 0;
  const ahbDiv = STM32_AHB_DIV_TABLE[hpreBits] ?? 1;
  const apb1Div = STM32_APB_DIV_TABLE[ppre1Bits] ?? 1;
  const apb2Div = STM32_APB_DIV_TABLE[ppre2Bits] ?? 1;

  let pll: PllParameters | null = null;
  let pllSysHz: number | null = null;
  let pll48Hz: number | null = null;
  let pllBasis: FrequencyBasis = "internal_oscillator_manual";
  let pllSrcLabel = "HSI";
  let pllFormula = "HSI(16000000)";

  if (pllcfgr !== undefined) {
    const v = pllcfgr.value;
    const pllM = Number(v & 0x3fn);
    const pllN = Number((v >> 6n) & 0x1ffn);
    const pllPCode = Number((v >> 16n) & 3n);
    const pllP = (pllPCode + 1) * 2;
    const pllSrcHse = ((v >> 22n) & 1n) === 1n;
    const pllQ = Number((v >> 24n) & 0xfn);
    pllSrcLabel = pllSrcHse ? "HSE" : "HSI";

    const inHz = pllSrcHse ? externalCrystalHz : 16_000_000;
    pllBasis = pllSrcHse
      ? externalCrystalHz !== null
        ? "caller_supplied_crystal"
        : "unknown_external_crystal"
      : "internal_oscillator_manual";

    if (pllSrcHse && externalCrystalHz === null) {
      anomalies.push({
        kind: "external_crystal_frequency_unknown",
        file_offset: pllcfgr.firstOffset,
        address: formatClockHexBig(pllcfgr.firstAddr),
        detail:
          "RCC_PLLCFGR selects external crystal HSE (PLLSRC=1), and external_crystal_hz was not supplied; derived Hz remains null.",
      });
    }
    if (pllM < 2 || pllN < 2) {
      anomalies.push({
        kind: "invalid_pll_divider",
        file_offset: pllcfgr.firstOffset,
        address: formatClockHexBig(pllcfgr.firstAddr),
        detail: `RCC_PLLCFGR programmed out-of-range divider PLLM=${String(pllM)}, PLLN=${String(pllN)}.`,
      });
    } else if (inHz !== null) {
      const vco = Math.floor((inHz * pllN) / pllM);
      pllSysHz = Math.floor(vco / pllP);
      pll48Hz = pllQ >= 2 ? Math.floor(vco / pllQ) : null;
      pll = {
        controller_name: pState.spec.name,
        input_source: pllSrcLabel,
        pll_m: pllM,
        pll_n: pllN,
        pll_p: pllP,
        pll_q: pllQ >= 2 ? pllQ : null,
        pll_r: null,
        vco_hz: vco,
        flash_wait_states: flashWaitStates,
      };
    } else {
      pll = {
        controller_name: pState.spec.name,
        input_source: pllSrcLabel,
        pll_m: pllM,
        pll_n: pllN,
        pll_p: pllP,
        pll_q: pllQ >= 2 ? pllQ : null,
        pll_r: null,
        vco_hz: null,
        flash_wait_states: flashWaitStates,
      };
    }
    pllFormula = `${pllSrcLabel}(${inHz !== null ? String(inHz) : "?"}) / PLLM(${String(pllM)}) * PLLN(${String(pllN)}) / PLLP(${String(pllP)})`;
  }

  let sysSource: string;
  let sysHz: number | null;
  let sysBasis: FrequencyBasis;
  let sysFormula: string;

  if (swBits === 2 || (cfgr === undefined && pllcfgr !== undefined)) {
    sysSource = `PLL_${pllSrcLabel}`;
    sysHz = pllSysHz;
    sysBasis = pllBasis;
    sysFormula = pllFormula;
  } else if (swBits === 1) {
    sysSource = "HSE";
    sysHz = externalCrystalHz;
    sysBasis =
      externalCrystalHz !== null
        ? "caller_supplied_crystal"
        : "unknown_external_crystal";
    sysFormula = `HSE(${externalCrystalHz !== null ? String(externalCrystalHz) : "?"})`;
    if (externalCrystalHz === null && cfgr !== undefined) {
      anomalies.push({
        kind: "external_crystal_frequency_unknown",
        file_offset: cfgr.firstOffset,
        address: formatClockHexBig(cfgr.firstAddr),
        detail:
          "RCC_CFGR selects external crystal HSE (SW=0b01), and external_crystal_hz was not supplied; derived Hz remains null.",
      });
    }
  } else {
    sysSource = "HSI";
    sysHz = 16_000_000;
    sysBasis = "internal_oscillator_manual";
    sysFormula = "HSI(16000000)";
  }

  const hclkHz = sysHz !== null ? Math.floor(sysHz / ahbDiv) : null;
  const pclk1Hz = hclkHz !== null ? Math.floor(hclkHz / apb1Div) : null;
  const pclk2Hz = hclkHz !== null ? Math.floor(hclkHz / apb2Div) : null;
  const baseHex = formatClockHexBig(pState.spec.baseAddress);
  const ctrlName = sanitizeClockCIdent(pState.spec.name, "RCC");

  const domains: ClockDomainRow[] = [
    {
      domain_index: 0,
      domain_name: "SYSCLK",
      controller_name: ctrlName,
      controller_base_address: baseHex,
      source: sysSource,
      frequency_hz: sysHz,
      frequency_basis: sysBasis,
      prescaler_div: 1,
      formula: sysFormula,
      attribution_basis: pState.spec.basis,
      confidence: "derived",
    },
    {
      domain_index: 1,
      domain_name: "HCLK",
      controller_name: ctrlName,
      controller_base_address: baseHex,
      source: "SYSCLK",
      frequency_hz: hclkHz,
      frequency_basis: sysBasis,
      prescaler_div: ahbDiv,
      formula: `SYSCLK / ${String(ahbDiv)}`,
      attribution_basis: pState.spec.basis,
      confidence: "derived",
    },
    {
      domain_index: 2,
      domain_name: "PCLK1",
      controller_name: ctrlName,
      controller_base_address: baseHex,
      source: "HCLK",
      frequency_hz: pclk1Hz,
      frequency_basis: sysBasis,
      prescaler_div: apb1Div,
      formula: `HCLK / ${String(apb1Div)}`,
      attribution_basis: pState.spec.basis,
      confidence: "derived",
    },
    {
      domain_index: 3,
      domain_name: "PCLK2",
      controller_name: ctrlName,
      controller_base_address: baseHex,
      source: "HCLK",
      frequency_hz: pclk2Hz,
      frequency_basis: sysBasis,
      prescaler_div: apb2Div,
      formula: `HCLK / ${String(apb2Div)}`,
      attribution_basis: pState.spec.basis,
      confidence: "derived",
    },
  ];
  if (pll48Hz !== null && pll !== null && pll.pll_q !== null) {
    domains.push({
      domain_index: domains.length,
      domain_name: "PLL48CLK",
      controller_name: ctrlName,
      controller_base_address: baseHex,
      source: `PLL_${pllSrcLabel}`,
      frequency_hz: pll48Hz,
      frequency_basis: pllBasis,
      prescaler_div: pll.pll_q,
      formula: `VCO / PLLQ(${String(pll.pll_q)})`,
      attribution_basis: pState.spec.basis,
      confidence: "derived",
    });
  }

  return { pll, domains, enabledGpioPorts: enabledPorts, anomalies };
};

const solveStm32F1Rcc = (
  pState: PeripheralState,
  flashWaitStates: number | null,
  externalCrystalHz: number | null,
): SolvedClockTree => {
  const cfgr = pState.regs.get(0x04);
  const apb2enr = pState.regs.get(0x18);
  const anomalies: ClockPinmuxAnomaly[] = [];

  let enabledPorts: Set<string> | null = null;
  if (apb2enr !== undefined) {
    enabledPorts = new Set<string>();
    const letters = ["A", "B", "C", "D", "E"];
    for (let i = 0; i < letters.length; i += 1) {
      if (((apb2enr.value >> BigInt(i + 2)) & 1n) === 1n) {
        enabledPorts.add(`P${letters[i]!}`);
      }
    }
  }

  const v = cfgr?.value ?? 0n;
  const sw = Number(v & 3n);
  const hpre = Number((v >> 4n) & 0xfn);
  const ppre1 = Number((v >> 8n) & 7n);
  const ppre2 = Number((v >> 11n) & 7n);
  const pllSrcHse = ((v >> 16n) & 1n) === 1n;
  const pllXtp = ((v >> 17n) & 1n) === 1n;
  const pllMul = Math.min(Number((v >> 18n) & 0xfn) + 2, 16);

  const ahbDiv = STM32_AHB_DIV_TABLE[hpre] ?? 1;
  const apb1Div = STM32_APB_DIV_TABLE[ppre1] ?? 1;
  const apb2Div = STM32_APB_DIV_TABLE[ppre2] ?? 1;

  let sysSource = "HSI";
  let sysHz: number | null = 8_000_000;
  let sysBasis: FrequencyBasis = "internal_oscillator_manual";
  let sysFormula = "HSI(8000000)";
  let pll: PllParameters | null = null;

  if (sw === 2) {
    const hseDiv = pllXtp ? 2 : 1;
    sysSource = pllSrcHse ? "PLL_HSE" : "PLL_HSI_DIV2";
    if (pllSrcHse) {
      if (externalCrystalHz === null) {
        sysHz = null;
        sysBasis = "unknown_external_crystal";
        sysFormula = `HSE(?) / ${String(hseDiv)} * PLLMUL(${String(pllMul)})`;
        if (cfgr !== undefined) {
          anomalies.push({
            kind: "external_crystal_frequency_unknown",
            file_offset: cfgr.firstOffset,
            address: formatClockHexBig(cfgr.firstAddr),
            detail:
              "STM32F1 RCC_CFGR selects HSE for PLL without external_crystal_hz; derived Hz remains null.",
          });
        }
      } else {
        sysHz = Math.floor((externalCrystalHz / hseDiv) * pllMul);
        sysBasis = "caller_supplied_crystal";
        sysFormula = `HSE(${String(externalCrystalHz)}) / ${String(hseDiv)} * PLLMUL(${String(pllMul)})`;
      }
    } else {
      sysHz = 4_000_000 * pllMul;
      sysFormula = `HSI(8000000) / 2 * PLLMUL(${String(pllMul)})`;
    }
    pll = {
      controller_name: pState.spec.name,
      input_source: pllSrcHse ? "HSE" : "HSI_DIV2",
      pll_m: pllSrcHse ? hseDiv : 2,
      pll_n: pllMul,
      pll_p: 1,
      pll_q: null,
      pll_r: null,
      vco_hz: sysHz,
      flash_wait_states: flashWaitStates,
    };
  }

  const hclk = sysHz !== null ? Math.floor(sysHz / ahbDiv) : null;
  const baseHex = formatClockHexBig(pState.spec.baseAddress);
  const ctrlName = sanitizeClockCIdent(pState.spec.name, "RCC");

  return {
    pll,
    domains: [
      {
        domain_index: 0,
        domain_name: "SYSCLK",
        controller_name: ctrlName,
        controller_base_address: baseHex,
        source: sysSource,
        frequency_hz: sysHz,
        frequency_basis: sysBasis,
        prescaler_div: 1,
        formula: sysFormula,
        attribution_basis: pState.spec.basis,
        confidence: "derived",
      },
      {
        domain_index: 1,
        domain_name: "HCLK",
        controller_name: ctrlName,
        controller_base_address: baseHex,
        source: "SYSCLK",
        frequency_hz: hclk,
        frequency_basis: sysBasis,
        prescaler_div: ahbDiv,
        formula: `SYSCLK / ${String(ahbDiv)}`,
        attribution_basis: pState.spec.basis,
        confidence: "derived",
      },
      {
        domain_index: 2,
        domain_name: "PCLK1",
        controller_name: ctrlName,
        controller_base_address: baseHex,
        source: "HCLK",
        frequency_hz: hclk !== null ? Math.floor(hclk / apb1Div) : null,
        frequency_basis: sysBasis,
        prescaler_div: apb1Div,
        formula: `HCLK / ${String(apb1Div)}`,
        attribution_basis: pState.spec.basis,
        confidence: "derived",
      },
      {
        domain_index: 3,
        domain_name: "PCLK2",
        controller_name: ctrlName,
        controller_base_address: baseHex,
        source: "HCLK",
        frequency_hz: hclk !== null ? Math.floor(hclk / apb2Div) : null,
        frequency_basis: sysBasis,
        prescaler_div: apb2Div,
        formula: `HCLK / ${String(apb2Div)}`,
        attribution_basis: pState.spec.basis,
        confidence: "derived",
      },
    ],
    enabledGpioPorts: enabledPorts,
    anomalies,
  };
};

const solveSifivePrci = (
  pState: PeripheralState,
  externalCrystalHz: number | null,
): SolvedClockTree => {
  const pllcfg = pState.regs.get(0x08);
  const pllout = pState.regs.get(0x0c);
  const anomalies: ClockPinmuxAnomaly[] = [];
  const baseHex = formatClockHexBig(pState.spec.baseAddress);
  const ctrlName = sanitizeClockCIdent(pState.spec.name, "PRCI");

  if (pllcfg === undefined) {
    return {
      pll: null,
      domains: [
        {
          domain_index: 0,
          domain_name: "CORECLK",
          controller_name: ctrlName,
          controller_base_address: baseHex,
          source: "HFROSC",
          frequency_hz: null,
          frequency_basis: "internal_oscillator_manual",
          prescaler_div: 1,
          formula: "HFROSC(trimmed)",
          attribution_basis: pState.spec.basis,
          confidence: "inferred",
        },
      ],
      enabledGpioPorts: null,
      anomalies,
    };
  }

  const v = pllcfg.value;
  const pllR = Number(v & 7n) + 1;
  const pllF = (Number((v >> 4n) & 0x3fn) + 1) * 2;
  const pllQ = 1 << Number((v >> 10n) & 3n);
  const refSelHfxosc = ((v >> 17n) & 1n) === 1n;
  const outDivBy1 = pllout === undefined || ((pllout.value >> 8n) & 1n) === 1n;
  const outDiv =
    outDivBy1 || pllout === undefined
      ? 1
      : (Number(pllout.value & 0x3fn) + 1) * 2;

  let refHz: number | null;
  let basis: FrequencyBasis;
  if (refSelHfxosc) {
    refHz = externalCrystalHz;
    basis =
      externalCrystalHz !== null
        ? "caller_supplied_crystal"
        : "unknown_external_crystal";
    if (externalCrystalHz === null) {
      anomalies.push({
        kind: "external_crystal_frequency_unknown",
        file_offset: pllcfg.firstOffset,
        address: formatClockHexBig(pllcfg.firstAddr),
        detail:
          "SiFive PRCI PLLCFG selects HFXOSC (PLLREFSEL=1) without external_crystal_hz; derived CORECLK Hz remains null.",
      });
    }
  } else {
    refHz = 72_000_000 / 5; // nominal untrimmed 14.4 MHz is approximate -> use 16 MHz only if not claimed; keep 16 MHz? Wait: FE310 HFROSC default /5 is ~14.4 MHz untrimmed, keep null or 16 MHz? Wait: FE310 manual states HFROSC nominal 72 MHz / (div+1)! Let's check HFROSCCFG!
    const hfrosc = pState.regs.get(0x00);
    const hfDiv = hfrosc !== undefined ? Number(hfrosc.value & 0x3fn) + 1 : 5;
    refHz = Math.floor(72_000_000 / hfDiv);
    basis = "internal_oscillator_manual";
  }

  const vcoHz = refHz !== null ? Math.floor((refHz * pllF) / pllR) : null;
  const coreHz = vcoHz !== null ? Math.floor(vcoHz / (pllQ * outDiv)) : null;
  const srcName = refSelHfxosc ? "PLL_HFXOSC" : "PLL_HFROSC";

  return {
    pll: {
      controller_name: ctrlName,
      input_source: refSelHfxosc ? "HFXOSC" : "HFROSC",
      pll_m: pllR,
      pll_n: pllF,
      pll_p: pllQ,
      pll_q: pllQ,
      pll_r: outDiv,
      vco_hz: vcoHz,
      flash_wait_states: null,
    },
    domains: [
      {
        domain_index: 0,
        domain_name: "CORECLK",
        controller_name: ctrlName,
        controller_base_address: baseHex,
        source: srcName,
        frequency_hz: coreHz,
        frequency_basis: basis,
        prescaler_div: outDiv,
        formula: `${refSelHfxosc ? "HFXOSC" : "HFROSC"}(${refHz !== null ? String(refHz) : "?"}) / R(${String(pllR)}) * F(${String(pllF)}) / Q(${String(pllQ)}) / OUTDIV(${String(outDiv)})`,
        attribution_basis: pState.spec.basis,
        confidence: refSelHfxosc ? "derived" : "inferred",
      },
    ],
    enabledGpioPorts: null,
    anomalies,
  };
};

interface RawPinExtraction {
  readonly pinName: string;
  readonly portName: string;
  readonly portLetter: string;
  readonly portBaseAddress: string;
  readonly bitNumber: number;
  readonly mode: GpioPinMode;
  readonly outputType: GpioOutputType | null;
  readonly pull: GpioPull | null;
  readonly speed: GpioSpeed | null;
  readonly alternateFunction: number | null;
  readonly inferredSignal: string | null;
  readonly basis: ClockPinmuxPeripheralSpec["basis"];
  readonly firstOffset: number;
  readonly lastOffset: number;
  readonly firstAddr: string;
}

const extractGpioPins = (
  pState: PeripheralState,
): readonly RawPinExtraction[] => {
  const { spec, regs } = pState;
  const out: RawPinExtraction[] = [];
  const portName = sanitizeClockCIdent(spec.name, "GPIO");
  const portHex = formatClockHexBig(spec.baseAddress);
  const prefix = spec.portLetter ?? "P";

  let minOff = Number.MAX_SAFE_INTEGER;
  let maxOff = 0;
  let firstAddr = 0n;
  for (const sh of regs.values()) {
    if (sh.firstOffset < minOff) {
      minOff = sh.firstOffset;
      firstAddr = sh.firstAddr;
    }
    if (sh.lastOffset > maxOff) maxOff = sh.lastOffset;
  }
  if (minOff === Number.MAX_SAFE_INTEGER) return out;
  const firstAddrHex = formatClockHexBig(firstAddr);

  if (spec.layout === "stm32_gpio_moder") {
    const moder = regs.get(0x00);
    const otyper = regs.get(0x04);
    const ospeedr = regs.get(0x08);
    const pupdr = regs.get(0x0c);
    const odr = regs.get(0x14);
    const bsrr = regs.get(0x18);
    const afrl = regs.get(0x20);
    const afrh = regs.get(0x24);

    for (let pin = 0; pin < 16; pin += 1) {
      const shift2 = BigInt(pin * 2);
      const moderBits =
        moder !== undefined ? Number((moder.value >> shift2) & 3n) : 0;
      const moderExplicitRmw =
        moder !== undefined &&
        moder.explicitMask !== 0xffff_ffffn &&
        ((moder.explicitMask >> shift2) & 3n) !== 0n;
      const pupdBits =
        pupdr !== undefined ? Number((pupdr.value >> shift2) & 3n) : 0;
      const afrReg = pin < 8 ? afrl : afrh;
      const afrShift = BigInt((pin % 8) * 4);
      const afVal =
        afrReg !== undefined ? Number((afrReg.value >> afrShift) & 0xfn) : 0;
      const afrTouched =
        afrReg !== undefined &&
        (afVal !== 0 ||
          (afrReg.explicitMask !== 0xffff_ffffn &&
            ((afrReg.explicitMask >> afrShift) & 0xfn) !== 0n));
      const outBitTouched =
        (odr !== undefined && ((odr.value >> BigInt(pin)) & 1n) === 1n) ||
        (bsrr !== undefined &&
          (((bsrr.value >> BigInt(pin)) & 1n) === 1n ||
            ((bsrr.value >> BigInt(pin + 16)) & 1n) === 1n));

      const pinConfigured =
        moderBits !== 0 ||
        moderExplicitRmw ||
        pupdBits !== 0 ||
        afrTouched ||
        outBitTouched;
      if (!pinConfigured) continue;

      const mode: GpioPinMode =
        moderBits === 1
          ? "output"
          : moderBits === 2
            ? "alternate_function"
            : moderBits === 3
              ? "analog"
              : "input";
      const outputType: GpioOutputType | null =
        mode === "output" || mode === "alternate_function"
          ? otyper !== undefined && ((otyper.value >> BigInt(pin)) & 1n) === 1n
            ? "open_drain"
            : "push_pull"
          : null;
      const pull: GpioPull =
        pupdBits === 1
          ? "pull_up"
          : pupdBits === 2
            ? "pull_down"
            : pupdBits === 3
              ? "reserved"
              : "none";
      const spBits =
        ospeedr !== undefined ? Number((ospeedr.value >> shift2) & 3n) : null;
      const speed: GpioSpeed | null =
        spBits === null
          ? null
          : spBits === 0
            ? "low"
            : spBits === 1
              ? "medium"
              : spBits === 2
                ? "high"
                : "very_high";
      const pinName = `${prefix}${String(pin)}`;
      const afNumber = mode === "alternate_function" ? afVal : null;

      out.push({
        pinName,
        portName,
        portLetter: prefix,
        portBaseAddress: portHex,
        bitNumber: pin,
        mode,
        outputType,
        pull,
        speed,
        alternateFunction: afNumber,
        inferredSignal:
          afNumber !== null
            ? inferAlternateFunctionSignal(spec.layout, pinName, afNumber)
            : null,
        basis: spec.basis,
        firstOffset: minOff,
        lastOffset: maxOff,
        firstAddr: firstAddrHex,
      });
    }
    return out;
  }

  if (spec.layout === "stm32f1_gpio_crl") {
    const crl = regs.get(0x00);
    const crh = regs.get(0x04);
    for (let pin = 0; pin < 16; pin += 1) {
      const reg = pin < 8 ? crl : crh;
      if (reg === undefined) continue;
      const shift4 = BigInt((pin % 8) * 4);
      const nibble = Number((reg.value >> shift4) & 0xfn);
      // Reset state of STM32F1 CRL/CRH is 0x4 (floating input)
      if (nibble === 0x4 || (nibble === 0 && reg.explicitMask === 0xffff_ffffn))
        continue;
      const modeBits = nibble & 3;
      const cnfBits = (nibble >>> 2) & 3;
      const mode: GpioPinMode =
        modeBits === 0
          ? cnfBits === 0
            ? "analog"
            : "input"
          : cnfBits >= 2
            ? "alternate_function"
            : "output";
      const outputType: GpioOutputType | null =
        modeBits > 0
          ? (cnfBits & 1) === 1
            ? "open_drain"
            : "push_pull"
          : null;
      const pull: GpioPull =
        modeBits === 0 && cnfBits === 2 ? "pull_up" : "none";
      const pinName = `${prefix}${String(pin)}`;
      out.push({
        pinName,
        portName,
        portLetter: prefix,
        portBaseAddress: portHex,
        bitNumber: pin,
        mode,
        outputType,
        pull,
        speed:
          modeBits === 1
            ? "medium"
            : modeBits === 2
              ? "low"
              : modeBits === 3
                ? "high"
                : null,
        alternateFunction: mode === "alternate_function" ? 0 : null,
        inferredSignal: null,
        basis: spec.basis,
        firstOffset: minOff,
        lastOffset: maxOff,
        firstAddr: firstAddrHex,
      });
    }
    return out;
  }

  if (spec.layout === "sifive_gpio") {
    const inEn = regs.get(0x04)?.value ?? 0n;
    const outEn = regs.get(0x08)?.value ?? 0n;
    const pue = regs.get(0x10)?.value ?? 0n;
    const iofEn = regs.get(0x38)?.value ?? 0n;
    const iofSel = regs.get(0x3c)?.value ?? 0n;
    const activeMask = inEn | outEn | iofEn;
    for (let pin = 0; pin < 32; pin += 1) {
      const bit = 1n << BigInt(pin);
      if ((activeMask & bit) === 0n) continue;
      const isIof = (iofEn & bit) !== 0n;
      const isOut = !isIof && (outEn & bit) !== 0n;
      const mode: GpioPinMode = isIof
        ? "alternate_function"
        : isOut
          ? "output"
          : "input";
      const afNum = isIof ? ((iofSel & bit) !== 0n ? 1 : 0) : null;
      const pinName = `GPIO${String(pin)}`;
      out.push({
        pinName,
        portName,
        portLetter: "GPIO",
        portBaseAddress: portHex,
        bitNumber: pin,
        mode,
        outputType: isOut || isIof ? "push_pull" : null,
        pull: (pue & bit) !== 0n ? "pull_up" : "none",
        speed: null,
        alternateFunction: afNum,
        inferredSignal:
          afNum !== null
            ? inferAlternateFunctionSignal(spec.layout, pinName, afNum)
            : null,
        basis: spec.basis,
        firstOffset: minOff,
        lastOffset: maxOff,
        firstAddr: firstAddrHex,
      });
    }
    return out;
  }

  if (spec.layout === "rp2040_io_bank0") {
    for (const [regOff, sh] of regs.entries()) {
      if (regOff >= 4 && (regOff - 4) % 8 === 0) {
        const pin = (regOff - 4) / 8;
        if (pin > 29) continue;
        const funcsel = Number(sh.value & 0x1fn);
        if (funcsel === 0x1f) continue;
        const mode: GpioPinMode =
          funcsel === 5 ? "output" : "alternate_function";
        const pinName = `GP${String(pin)}`;
        out.push({
          pinName,
          portName,
          portLetter: "GP",
          portBaseAddress: portHex,
          bitNumber: pin,
          mode,
          outputType: "push_pull",
          pull: "none",
          speed: null,
          alternateFunction: funcsel,
          inferredSignal: inferAlternateFunctionSignal(
            spec.layout,
            pinName,
            funcsel,
          ),
          basis: spec.basis,
          firstOffset: sh.firstOffset,
          lastOffset: sh.lastOffset,
          firstAddr: formatClockHexBig(sh.firstAddr),
        });
      }
    }
  }

  return out;
};

export interface SynthesizedClockPinmuxBundle {
  readonly pll: PllParameters | null;
  readonly clockDomains: readonly ClockDomainRow[];
  readonly pinConfigs: readonly ConfiguredPinRow[];
  readonly c11Source: string | null;
  readonly rustSource: string | null;
  readonly matchedSvdPeripherals: number;
  readonly anomalies: readonly ClockPinmuxAnomaly[];
}

/** Solve clock domains + GPIO pinmux and synthesize C11 HAL and `#![no_std]` Embedded Rust sources. */
export const solveAndSynthesizeClockPinmux = (options: {
  readonly writes: readonly ClockPinmuxRegWrite[];
  readonly targetLanguage: ClockPinmuxTargetLanguage;
  readonly externalCrystalHz: number | null;
  readonly maxItems: number;
  readonly maxRepresentationBytes: number;
}): Result<SynthesizedClockPinmuxBundle, ParseFailureError<"limit">> => {
  const {
    writes,
    targetLanguage,
    externalCrystalHz,
    maxItems,
    maxRepresentationBytes,
  } = options;
  const emitC11 = targetLanguage === "c11" || targetLanguage === "both";
  const emitRust = targetLanguage === "rust" || targetLanguage === "both";

  const states = new Map<string, PeripheralState>();
  const svdMatched = new Set<string>();
  for (const wr of writes) {
    const key = `${wr.peripheral.name}:${wr.peripheral.baseAddress.toString(16)}`;
    let st = states.get(key);
    if (st === undefined) {
      st = { spec: wr.peripheral, regs: new Map() };
      states.set(key, st);
    }
    if (wr.peripheral.basis === "explicit_svd") {
      svdMatched.add(wr.peripheral.name);
    }
    applyRegWrite(st, wr);
  }

  let flashWaitStates: number | null = null;
  for (const st of states.values()) {
    if (st.spec.kind === "flash") {
      const acr = st.regs.get(0x00);
      if (acr !== undefined) flashWaitStates = Number(acr.value & 0xfn);
    }
  }

  let pll: PllParameters | null = null;
  const clockDomains: ClockDomainRow[] = [];
  const anomalies: ClockPinmuxAnomaly[] = [];
  let enabledGpioPorts: ReadonlySet<string> | null = null;

  for (const st of states.values()) {
    if (st.spec.kind !== "clock") continue;
    let solved: SolvedClockTree | null = null;
    if (st.spec.layout === "stm32f4_rcc") {
      solved = solveStm32F4Rcc(st, flashWaitStates, externalCrystalHz);
    } else if (st.spec.layout === "stm32f1_rcc") {
      solved = solveStm32F1Rcc(st, flashWaitStates, externalCrystalHz);
    } else if (st.spec.layout === "sifive_prci") {
      solved = solveSifivePrci(st, externalCrystalHz);
    }
    if (solved !== null) {
      pll ??= solved.pll;
      if (solved.enabledGpioPorts !== null) {
        enabledGpioPorts = solved.enabledGpioPorts;
      }
      anomalies.push(...solved.anomalies);
      for (const d of solved.domains) {
        clockDomains.push({ ...d, domain_index: clockDomains.length });
      }
    }
  }

  const rawPins: RawPinExtraction[] = [];
  for (const st of states.values()) {
    if (st.spec.kind !== "gpio") continue;
    rawPins.push(...extractGpioPins(st));
  }
  rawPins.sort((a, b) =>
    a.portName !== b.portName
      ? a.portName.localeCompare(b.portName)
      : a.bitNumber - b.bitNumber,
  );

  const totalItems = clockDomains.length + rawPins.length;
  if (totalItems > maxItems) {
    return err(
      decodeLimit(
        FIRMWARE_CLOCK_PINMUX_FORMAT,
        `Reconstructed clock domains and GPIO pins (${String(totalItems)}) exceeded max_items (${String(maxItems)}).`,
        { name: "max_items", maximum: maxItems, required: totalItems },
      ),
    );
  }

  const budget = new Budget(maxRepresentationBytes);
  const charge = (bytes: number): ParseFailureError<"limit"> | null => {
    if (!budget.tryCharge(bytes)) {
      return decodeLimit(
        FIRMWARE_CLOCK_PINMUX_FORMAT,
        `Synthesized clock and pinmux sources exceeded max_representation_bytes (${String(maxRepresentationBytes)}).`,
        {
          name: "max_representation_bytes",
          maximum: maxRepresentationBytes,
        },
      );
    }
    return null;
  };

  const c11Lines: string[] = [
    "#pragma once",
    "#include <stdbool.h>",
    "#include <stdint.h>",
    "",
    "typedef enum { REA_PIN_INPUT = 0, REA_PIN_OUTPUT = 1, REA_PIN_ALT_FN = 2, REA_PIN_ANALOG = 3 } rea_pin_mode_t;",
    "typedef enum { REA_PULL_NONE = 0, REA_PULL_UP = 1, REA_PULL_DOWN = 2 } rea_pin_pull_t;",
    "typedef struct {",
    "    uintptr_t port_base;",
    "    uint8_t pin;",
    "    rea_pin_mode_t mode;",
    "    rea_pin_pull_t pull;",
    "    bool open_drain;",
    "    uint8_t alternate_fn;",
    "} rea_gpio_pin_config_t;",
    "",
    "void rea_apply_gpio_pinmux(const rea_gpio_pin_config_t *cfg);",
    "",
    "static inline void rea_configure_clocks_and_pinmux(void) {",
  ];

  const rustLines: string[] = [
    "#![no_std]",
    "#![allow(dead_code, unused_variables)]",
    "",
    "#[derive(Clone, Copy, Debug)]",
    "pub enum PinMode { Input, OutputPushPull, OutputOpenDrain, Alternate(u8), Analog }",
    "",
    "#[derive(Clone, Copy, Debug)]",
    "pub enum PinPull { Floating, PullUp, PullDown }",
    "",
    "#[derive(Clone, Copy, Debug)]",
    "pub struct BoardPinConfig {",
    "    pub port_base: usize,",
    "    pub pin: u8,",
    "    pub mode: PinMode,",
    "    pub pull: PinPull,",
    "}",
    "",
    "pub fn configure_board_clocks_and_pins(mut apply_pin: impl FnMut(BoardPinConfig)) {",
  ];

  for (const dom of clockDomains) {
    const hzText =
      dom.frequency_hz !== null
        ? `${String(dom.frequency_hz)} Hz`
        : "unknown Hz";
    const lineComment = `${dom.domain_name} = ${hzText} [${dom.source}: ${dom.formula}]`;
    if (emitC11) c11Lines.push(`    /* Clock: ${lineComment} */`);
    if (emitRust) rustLines.push(`    // Clock: ${lineComment}`);
  }
  if (pll !== null && pll.flash_wait_states !== null) {
    if (emitC11) {
      c11Lines.push(
        `    /* Flash latency: ${String(pll.flash_wait_states)} wait state(s) */`,
      );
    }
    if (emitRust) {
      rustLines.push(
        `    // Flash latency: ${String(pll.flash_wait_states)} wait state(s)`,
      );
    }
  }

  const pinConfigs: ConfiguredPinRow[] = [];
  for (let idx = 0; idx < rawPins.length; idx += 1) {
    const p = rawPins[idx]!;
    const portClockEnabled =
      enabledGpioPorts === null ? null : enabledGpioPorts.has(p.portLetter);
    if (portClockEnabled === false) {
      anomalies.push({
        kind: "pin_configured_without_port_clock",
        file_offset: p.firstOffset,
        address: p.firstAddr,
        detail: `Pin ${p.pinName} (${p.portName}) was configured without setting its port clock enable bit in RCC.`,
      });
    }

    const cMode =
      p.mode === "output"
        ? "REA_PIN_OUTPUT"
        : p.mode === "alternate_function"
          ? "REA_PIN_ALT_FN"
          : p.mode === "analog"
            ? "REA_PIN_ANALOG"
            : "REA_PIN_INPUT";
    const cPull =
      p.pull === "pull_up"
        ? "REA_PULL_UP"
        : p.pull === "pull_down"
          ? "REA_PULL_DOWN"
          : "REA_PULL_NONE";

    const rMode =
      p.mode === "alternate_function"
        ? `PinMode::Alternate(${String(p.alternateFunction ?? 0)})`
        : p.mode === "output"
          ? p.outputType === "open_drain"
            ? "PinMode::OutputOpenDrain"
            : "PinMode::OutputPushPull"
          : p.mode === "analog"
            ? "PinMode::Analog"
            : "PinMode::Input";
    const rPull =
      p.pull === "pull_up"
        ? "PinPull::PullUp"
        : p.pull === "pull_down"
          ? "PinPull::PullDown"
          : "PinPull::Floating";

    const sigSuffix =
      p.inferredSignal !== null ? ` -> ${p.inferredSignal}` : "";
    const cSnippet = emitC11
      ? `rea_apply_gpio_pinmux(&(const rea_gpio_pin_config_t){ .port_base = ${p.portBaseAddress}u, .pin = ${String(p.bitNumber)}u, .mode = ${cMode}, .pull = ${cPull}, .open_drain = ${String(p.outputType === "open_drain")}, .alternate_fn = ${String(p.alternateFunction ?? 0)}u });`
      : null;
    const rSnippet = emitRust
      ? `apply_pin(BoardPinConfig { port_base: ${p.portBaseAddress}, pin: ${String(p.bitNumber)}, mode: ${rMode}, pull: ${rPull} }); // ${sanitizeClockRustIdent(p.pinName, "pin")}${sigSuffix}`
      : null;

    if (emitC11 && cSnippet !== null) {
      c11Lines.push(`    /* ${p.pinName}${sigSuffix} */`, `    ${cSnippet}`);
    }
    if (emitRust && rSnippet !== null) {
      rustLines.push(`    ${rSnippet}`);
    }

    const lim = charge((cSnippet?.length ?? 0) + (rSnippet?.length ?? 0) + 128);
    if (lim !== null) return err(lim);

    pinConfigs.push({
      pin_index: idx,
      pin_name: p.pinName,
      port_name: p.portName,
      port_base_address: p.portBaseAddress,
      bit_number: p.bitNumber,
      mode: p.mode,
      output_type: p.outputType,
      pull: p.pull,
      speed: p.speed,
      alternate_function: p.alternateFunction,
      inferred_peripheral_signal: p.inferredSignal,
      port_clock_enabled: portClockEnabled,
      attribution_basis: p.basis,
      confidence: p.inferredSignal !== null ? "inferred" : "derived",
      first_file_offset: p.firstOffset,
      last_file_offset: p.lastOffset,
      first_address: p.firstAddr,
      c11_pin_snippet: cSnippet,
      rust_pin_snippet: rSnippet,
    });
  }

  c11Lines.push("}");
  rustLines.push("}");

  const c11Source = emitC11 ? c11Lines.join("\n") : null;
  const rustSource = emitRust ? rustLines.join("\n") : null;
  const finalLim = charge((c11Source?.length ?? 0) + (rustSource?.length ?? 0));
  if (finalLim !== null) return err(finalLim);

  return ok({
    pll,
    clockDomains,
    pinConfigs,
    c11Source,
    rustSource,
    matchedSvdPeripherals: svdMatched.size,
    anomalies,
  });
};
