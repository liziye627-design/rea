import { readUint16At, readUint32At } from "../binaryContainer.js";
import type { TimersAndWatchdogsArchitecture } from "./firmwareTimersAndWatchdogs.js";
import type { SvdWatchdogSpec } from "./firmwareTimersAndWatchdogsCatalog.js";

export type ArmSysTickWriteEvent = {
  readonly kind: "arm_systick";
  readonly insnAddress: bigint;
  /** Offset from 0xE000E010: 0x00 CSR, 0x04 RVR, 0x08 CVR. */
  readonly offset: number;
  readonly value: number | null;
};

export type ArmNvicWriteEvent = {
  readonly kind: "arm_nvic";
  readonly insnAddress: bigint;
  readonly registerBank: "iser" | "icer" | "ipr";
  readonly offset: number;
  readonly accessBytes: 1 | 4;
  readonly value: number | null;
};

export type ArmAircrWriteEvent = {
  readonly kind: "arm_aircr";
  readonly insnAddress: bigint;
  readonly value: number | null;
};

export type WatchdogMmioWriteEvent = {
  readonly kind: "watchdog_mmio";
  readonly insnAddress: bigint;
  readonly peripheralName: string;
  readonly baseAddress: bigint;
  readonly offset: number;
  readonly value: number | null;
};

export type RiscvClintWriteEvent = {
  readonly kind: "riscv_clint";
  readonly insnAddress: bigint;
  readonly clintBase: bigint;
  /** "mtimecmp_lo" | "mtimecmp_hi" | "mtimecmp_64" | "mtime_lo" | "mtime_hi" | "mtime_64" */
  readonly target:
    | "mtimecmp_lo"
    | "mtimecmp_hi"
    | "mtimecmp_64"
    | "mtime_lo"
    | "mtime_hi"
    | "mtime_64";
  readonly value: bigint | null;
};

export type RiscvPlicWriteEvent = {
  readonly kind: "riscv_plic";
  readonly insnAddress: bigint;
  readonly plicBase: bigint;
  readonly region: "priority" | "enable" | "threshold";
  readonly offset: number;
  readonly value: number | null;
};

export type RiscvInterruptCsrEvent = {
  readonly kind: "riscv_csr";
  readonly insnAddress: bigint;
  readonly csrAddress: number;
  readonly csrName: "mstatus" | "mie";
  readonly op: "write" | "set" | "clear";
  readonly operand: bigint | null;
};

export type TimerWatchdogWriteEvent =
  | ArmSysTickWriteEvent
  | ArmNvicWriteEvent
  | ArmAircrWriteEvent
  | WatchdogMmioWriteEvent
  | RiscvClintWriteEvent
  | RiscvPlicWriteEvent
  | RiscvInterruptCsrEvent;

export interface DecodedTimerWatchdogStream {
  readonly decodedInstructions: number;
  readonly events: readonly TimerWatchdogWriteEvent[];
}

const YIELD_STEP_BYTES = 32_768;
const MASK32 = 0xffff_ffffn;
const MASK64 = 0xffff_ffff_ffff_ffffn;

const SYSTICK_BASE = 0xe000_e010;
const NVIC_ISER_BASE = 0xe000_e100;
const NVIC_ICER_BASE = 0xe000_e180;
const NVIC_IPR_BASE = 0xe000_e400;
const SCB_AIRCR_ADDR = 0xe000_ed0c;
const DEFAULT_STM32_IWDG_BASE = 0x4000_3000n;
const WATCHDOG_SPAN = 0x20n;

const signExtend = (value: number, bits: number): bigint => {
  const shift = 32 - bits;
  return BigInt((value << shift) >> shift);
};

const ror32 = (val: number, shift: number): number => {
  const s = shift & 31;
  return s === 0 ? val >>> 0 : ((val >>> s) | (val << (32 - s))) >>> 0;
};

const decodeThumbModifiedImm = (imm12: number): number => {
  const top2 = (imm12 >>> 10) & 0x3;
  if (top2 === 0) {
    const sub = (imm12 >>> 8) & 0x3;
    const imm8 = imm12 & 0xff;
    switch (sub) {
      case 0:
        return imm8;
      case 1:
        return (((imm8 << 16) >>> 0) | imm8) >>> 0;
      case 2:
        return (((imm8 << 24) >>> 0) | (imm8 << 8)) >>> 0;
      default:
        return (((imm8 << 24) >>> 0) | (imm8 << 16) | (imm8 << 8) | imm8) >>> 0;
    }
  }
  const unrotated = 0x80 | (imm12 & 0x7f);
  const rot = (imm12 >>> 7) & 0x1f;
  return ror32(unrotated, rot);
};

const classifyWatchdogStore = (
  addr: bigint,
  svdWatchdogs: readonly SvdWatchdogSpec[],
): {
  readonly name: string;
  readonly base: bigint;
  readonly offset: number;
} | null => {
  for (const w of svdWatchdogs) {
    if (addr >= w.baseAddress && addr < w.baseAddress + WATCHDOG_SPAN) {
      return {
        name: w.name,
        base: w.baseAddress,
        offset: Number(addr - w.baseAddress),
      };
    }
  }
  if (
    addr >= DEFAULT_STM32_IWDG_BASE &&
    addr < DEFAULT_STM32_IWDG_BASE + WATCHDOG_SPAN
  ) {
    return {
      name: "IWDG",
      base: DEFAULT_STM32_IWDG_BASE,
      offset: Number(addr - DEFAULT_STM32_IWDG_BASE),
    };
  }
  return null;
};

const classifyArmMmioStore = (
  insnAddress: bigint,
  targetAddr: number,
  accessBytes: 1 | 4,
  value: number | null,
  svdWatchdogs: readonly SvdWatchdogSpec[],
): TimerWatchdogWriteEvent | null => {
  const u = targetAddr >>> 0;
  if (
    accessBytes === 4 &&
    u >= SYSTICK_BASE &&
    u <= SYSTICK_BASE + 0x08 &&
    (u & 3) === 0
  ) {
    return {
      kind: "arm_systick",
      insnAddress,
      offset: u - SYSTICK_BASE,
      value: value === null ? null : value >>> 0,
    };
  }
  if (accessBytes === 4 && u === SCB_AIRCR_ADDR) {
    return {
      kind: "arm_aircr",
      insnAddress,
      value: value === null ? null : value >>> 0,
    };
  }
  if (
    accessBytes === 4 &&
    u >= NVIC_ISER_BASE &&
    u < NVIC_ISER_BASE + 0x40 &&
    (u & 3) === 0
  ) {
    return {
      kind: "arm_nvic",
      insnAddress,
      registerBank: "iser",
      offset: u - NVIC_ISER_BASE,
      accessBytes: 4,
      value: value === null ? null : value >>> 0,
    };
  }
  if (
    accessBytes === 4 &&
    u >= NVIC_ICER_BASE &&
    u < NVIC_ICER_BASE + 0x40 &&
    (u & 3) === 0
  ) {
    return {
      kind: "arm_nvic",
      insnAddress,
      registerBank: "icer",
      offset: u - NVIC_ICER_BASE,
      accessBytes: 4,
      value: value === null ? null : value >>> 0,
    };
  }
  if (u >= NVIC_IPR_BASE && u < NVIC_IPR_BASE + 0x1f0) {
    if (accessBytes === 1 || (u & 3) === 0) {
      return {
        kind: "arm_nvic",
        insnAddress,
        registerBank: "ipr",
        offset: u - NVIC_IPR_BASE,
        accessBytes,
        value:
          value === null
            ? null
            : accessBytes === 1
              ? value & 0xff
              : value >>> 0,
      };
    }
  }
  if (accessBytes === 4 && (u & 3) === 0) {
    const wdg = classifyWatchdogStore(BigInt(u), svdWatchdogs);
    if (wdg !== null) {
      return {
        kind: "watchdog_mmio",
        insnAddress,
        peripheralName: wdg.name,
        baseAddress: wdg.base,
        offset: wdg.offset,
        value: value === null ? null : value >>> 0,
      };
    }
  }
  return null;
};

const readLiteralWord = (
  scanBytes: Uint8Array,
  literalBytes: Uint8Array,
  scanEnd: number,
  fileOffset: number,
): number | null => {
  if (fileOffset < 0 || (fileOffset & 3) !== 0) return null;
  if (fileOffset + 4 <= scanBytes.length) {
    return readUint32At(scanBytes, fileOffset, true) ?? null;
  }
  const extraOffset = fileOffset - scanEnd;
  if (extraOffset >= 0 && extraOffset + 4 <= literalBytes.length) {
    return readUint32At(literalBytes, extraOffset, true) ?? null;
  }
  return null;
};

const getReg32 = (
  regs: readonly (number | null)[],
  idx: number,
): number | null => regs[idx] ?? null;

const getRegRv = (
  regs: readonly (bigint | null)[],
  idx: number,
): bigint | null => (idx === 0 ? 0n : (regs[idx] ?? null));

function* decodeArmThumbStream(options: {
  readonly scanBytes: Uint8Array;
  readonly literalBytes: Uint8Array;
  readonly baseAddress: bigint;
  readonly scanOffset: number;
  readonly svdWatchdogs: readonly SvdWatchdogSpec[];
}): Generator<void, DecodedTimerWatchdogStream, void> {
  const { scanBytes, literalBytes, baseAddress, scanOffset, svdWatchdogs } =
    options;
  const regs: (number | null)[] = Array.from({ length: 16 }, () => null);
  const events: TimerWatchdogWriteEvent[] = [];
  let decodedInstructions = 0;
  let pos = 0;
  let nextYield = YIELD_STEP_BYTES;
  const scanEnd = scanBytes.length;

  while (pos + 2 <= scanEnd) {
    if (pos >= nextYield) {
      nextYield += YIELD_STEP_BYTES;
      yield;
    }
    const hw1 = readUint16At(scanBytes, pos, true);
    if (hw1 === undefined) break;
    const insnAddr = baseAddress + BigInt(scanOffset + pos);
    const is32Bit =
      (hw1 & 0xf800) === 0xe800 ||
      (hw1 & 0xf800) === 0xf000 ||
      (hw1 & 0xf800) === 0xf800;

    if (is32Bit) {
      if (pos + 4 > scanEnd) break;
      const hw2 = readUint16At(scanBytes, pos + 2, true);
      if (hw2 === undefined) break;
      decodedInstructions += 1;

      // MOVW Rd, #imm16: 11110 i 100100 imm4 0 imm3 Rd imm8
      if ((hw1 & 0xfbf0) === 0xf240 && (hw2 & 0x8000) === 0) {
        const i = (hw1 >>> 10) & 1;
        const imm4 = hw1 & 0xf;
        const imm3 = (hw2 >>> 12) & 0x7;
        const rd = (hw2 >>> 8) & 0xf;
        const imm8 = hw2 & 0xff;
        regs[rd] = ((imm4 << 12) | (i << 11) | (imm3 << 8) | imm8) >>> 0;
      } else if ((hw1 & 0xfbf0) === 0xf2c0 && (hw2 & 0x8000) === 0) {
        // MOVT Rd, #imm16
        const i = (hw1 >>> 10) & 1;
        const imm4 = hw1 & 0xf;
        const imm3 = (hw2 >>> 12) & 0x7;
        const rd = (hw2 >>> 8) & 0xf;
        const imm8 = hw2 & 0xff;
        const imm16 = ((imm4 << 12) | (i << 11) | (imm3 << 8) | imm8) >>> 0;
        const low = (regs[rd] ?? 0) & 0xffff;
        regs[rd] = (((imm16 << 16) >>> 0) | low) >>> 0;
      } else if ((hw1 & 0xfbef) === 0xf04f && (hw2 & 0x8000) === 0) {
        // MOV.W Rd, #modimm
        const i = (hw1 >>> 10) & 1;
        const imm3 = (hw2 >>> 12) & 0x7;
        const rd = (hw2 >>> 8) & 0xf;
        const imm8 = hw2 & 0xff;
        regs[rd] = decodeThumbModifiedImm((i << 11) | (imm3 << 8) | imm8);
      } else if ((hw1 & 0xfbf0) === 0xf040 && (hw2 & 0x8000) === 0) {
        // ORR.W Rd, Rn, #modimm
        const rn = hw1 & 0xf;
        const i = (hw1 >>> 10) & 1;
        const imm3 = (hw2 >>> 12) & 0x7;
        const rd = (hw2 >>> 8) & 0xf;
        const imm8 = hw2 & 0xff;
        const imm = decodeThumbModifiedImm((i << 11) | (imm3 << 8) | imm8);
        const src = getReg32(regs, rn);
        regs[rd] = src !== null ? (src | imm) >>> 0 : null;
      } else if ((hw1 & 0xfbf0) === 0xf020 && (hw2 & 0x8000) === 0) {
        // BIC.W Rd, Rn, #modimm
        const rn = hw1 & 0xf;
        const i = (hw1 >>> 10) & 1;
        const imm3 = (hw2 >>> 12) & 0x7;
        const rd = (hw2 >>> 8) & 0xf;
        const imm8 = hw2 & 0xff;
        const imm = decodeThumbModifiedImm((i << 11) | (imm3 << 8) | imm8);
        const src = getReg32(regs, rn);
        regs[rd] = src !== null ? (src & ~imm) >>> 0 : null;
      } else if ((hw1 & 0xff7f) === 0xf85f) {
        // LDR.W Rt, [PC, #+-imm12]
        const u = (hw1 >>> 7) & 1;
        const rt = (hw2 >>> 12) & 0xf;
        const imm12 = hw2 & 0xfff;
        const pcAligned = (pos + 4) & ~3;
        const targetOff = u === 1 ? pcAligned + imm12 : pcAligned - imm12;
        regs[rt] = readLiteralWord(scanBytes, literalBytes, scanEnd, targetOff);
      } else if ((hw1 & 0xfff0) === 0xf8c0) {
        // STR.W Rt, [Rn, #imm12]
        const rn = hw1 & 0xf;
        const rt = (hw2 >>> 12) & 0xf;
        const imm12 = hw2 & 0xfff;
        const base = getReg32(regs, rn);
        if (base !== null) {
          const ev = classifyArmMmioStore(
            insnAddr,
            (base + imm12) >>> 0,
            4,
            getReg32(regs, rt),
            svdWatchdogs,
          );
          if (ev !== null) events.push(ev);
        }
      } else if ((hw1 & 0xfff0) === 0xf880) {
        // STRB.W Rt, [Rn, #imm12]
        const rn = hw1 & 0xf;
        const rt = (hw2 >>> 12) & 0xf;
        const imm12 = hw2 & 0xfff;
        const base = getReg32(regs, rn);
        if (base !== null) {
          const ev = classifyArmMmioStore(
            insnAddr,
            (base + imm12) >>> 0,
            1,
            getReg32(regs, rt),
            svdWatchdogs,
          );
          if (ev !== null) events.push(ev);
        }
      }

      pos += 4;
      continue;
    }

    decodedInstructions += 1;
    if ((hw1 & 0xf800) === 0x2000) {
      // MOVS Rd, #imm8
      const rd = (hw1 >>> 8) & 0x7;
      regs[rd] = hw1 & 0xff;
    } else if ((hw1 & 0xf800) === 0x4800) {
      // LDR Rd, [PC, #imm8*4]
      const rd = (hw1 >>> 8) & 0x7;
      const imm8 = (hw1 & 0xff) * 4;
      const pcAligned = (pos + 4) & ~3;
      regs[rd] = readLiteralWord(
        scanBytes,
        literalBytes,
        scanEnd,
        pcAligned + imm8,
      );
    } else if ((hw1 & 0xf800) === 0x0000 && ((hw1 >>> 6) & 0x1f) !== 0) {
      // LSLS Rd, Rm, #imm5
      const imm5 = (hw1 >>> 6) & 0x1f;
      const rm = (hw1 >>> 3) & 0x7;
      const rd = hw1 & 0x7;
      const src = getReg32(regs, rm);
      regs[rd] = src !== null ? (src << imm5) >>> 0 : null;
    } else if ((hw1 & 0xffc0) === 0x4300) {
      // ORRS Rdn, Rm
      const rm = (hw1 >>> 3) & 0x7;
      const rdn = hw1 & 0x7;
      const v1 = getReg32(regs, rdn);
      const v2 = getReg32(regs, rm);
      regs[rdn] = v1 !== null && v2 !== null ? (v1 | v2) >>> 0 : null;
    } else if ((hw1 & 0xffc0) === 0x4380) {
      // BICS Rdn, Rm
      const rm = (hw1 >>> 3) & 0x7;
      const rdn = hw1 & 0x7;
      const v1 = getReg32(regs, rdn);
      const v2 = getReg32(regs, rm);
      regs[rdn] = v1 !== null && v2 !== null ? (v1 & ~v2) >>> 0 : null;
    } else if ((hw1 & 0xf800) === 0x6000) {
      // STR Rt, [Rn, #imm5*4]
      const imm = ((hw1 >>> 6) & 0x1f) * 4;
      const rn = (hw1 >>> 3) & 0x7;
      const rt = hw1 & 0x7;
      const base = getReg32(regs, rn);
      if (base !== null) {
        const ev = classifyArmMmioStore(
          insnAddr,
          (base + imm) >>> 0,
          4,
          getReg32(regs, rt),
          svdWatchdogs,
        );
        if (ev !== null) events.push(ev);
      }
    } else if ((hw1 & 0xf800) === 0x7000) {
      // STRB Rt, [Rn, #imm5]
      const imm = (hw1 >>> 6) & 0x1f;
      const rn = (hw1 >>> 3) & 0x7;
      const rt = hw1 & 0x7;
      const base = getReg32(regs, rn);
      if (base !== null) {
        const ev = classifyArmMmioStore(
          insnAddr,
          (base + imm) >>> 0,
          1,
          getReg32(regs, rt),
          svdWatchdogs,
        );
        if (ev !== null) events.push(ev);
      }
    }

    pos += 2;
  }

  return { decodedInstructions, events };
}

function* decodeArmA32Stream(options: {
  readonly scanBytes: Uint8Array;
  readonly literalBytes: Uint8Array;
  readonly baseAddress: bigint;
  readonly scanOffset: number;
  readonly svdWatchdogs: readonly SvdWatchdogSpec[];
}): Generator<void, DecodedTimerWatchdogStream, void> {
  const { scanBytes, literalBytes, baseAddress, scanOffset, svdWatchdogs } =
    options;
  const regs: (number | null)[] = Array.from({ length: 16 }, () => null);
  const events: TimerWatchdogWriteEvent[] = [];
  let decodedInstructions = 0;
  let pos = 0;
  let nextYield = YIELD_STEP_BYTES;
  const scanEnd = scanBytes.length;

  while (pos + 4 <= scanEnd) {
    if (pos >= nextYield) {
      nextYield += YIELD_STEP_BYTES;
      yield;
    }
    const word = readUint32At(scanBytes, pos, true);
    if (word === undefined) break;
    decodedInstructions += 1;
    const insnAddr = baseAddress + BigInt(scanOffset + pos);
    const cond = (word >>> 28) & 0xf;
    if (cond === 0xf) {
      pos += 4;
      continue;
    }

    if ((word & 0x0ff0_0000) === 0x0300_0000) {
      // MOVW Rd, #imm16
      const rd = (word >>> 12) & 0xf;
      const imm4 = (word >>> 16) & 0xf;
      const imm12 = word & 0xfff;
      regs[rd] = ((imm4 << 12) | imm12) >>> 0;
    } else if ((word & 0x0ff0_0000) === 0x0340_0000) {
      // MOVT Rd, #imm16
      const rd = (word >>> 12) & 0xf;
      const imm4 = (word >>> 16) & 0xf;
      const imm12 = word & 0xfff;
      const low = (regs[rd] ?? 0) & 0xffff;
      regs[rd] = (((((imm4 << 12) | imm12) << 16) >>> 0) | low) >>> 0;
    } else if ((word & 0x0fef_0000) === 0x03a0_0000) {
      // MOV Rd, #rot_imm8
      const rd = (word >>> 12) & 0xf;
      const rot = ((word >>> 8) & 0xf) * 2;
      regs[rd] = ror32(word & 0xff, rot);
    } else if ((word & 0x0fe0_0000) === 0x0380_0000) {
      // ORR Rd, Rn, #rot_imm8
      const rn = (word >>> 16) & 0xf;
      const rd = (word >>> 12) & 0xf;
      const rot = ((word >>> 8) & 0xf) * 2;
      const imm = ror32(word & 0xff, rot);
      const src = getReg32(regs, rn);
      regs[rd] = src !== null ? (src | imm) >>> 0 : null;
    } else if ((word & 0x0f7f_0000) === 0x051f_0000) {
      // LDR Rd, [PC, #+-imm12]
      const u = (word >>> 23) & 1;
      const rd = (word >>> 12) & 0xf;
      const imm12 = word & 0xfff;
      const pc = pos + 8;
      const targetOff = u === 1 ? pc + imm12 : pc - imm12;
      regs[rd] = readLiteralWord(scanBytes, literalBytes, scanEnd, targetOff);
    } else if ((word & 0x0f70_0000) === 0x0500_0000) {
      // STR Rd, [Rn, #+-imm12]
      const u = (word >>> 23) & 1;
      const rn = (word >>> 16) & 0xf;
      const rd = (word >>> 12) & 0xf;
      const imm12 = word & 0xfff;
      const base = getReg32(regs, rn);
      if (base !== null) {
        const target = u === 1 ? (base + imm12) >>> 0 : (base - imm12) >>> 0;
        const ev = classifyArmMmioStore(
          insnAddr,
          target,
          4,
          getReg32(regs, rd),
          svdWatchdogs,
        );
        if (ev !== null) events.push(ev);
      }
    } else if ((word & 0x0f70_0000) === 0x0540_0000) {
      // STRB Rd, [Rn, #+-imm12]
      const u = (word >>> 23) & 1;
      const rn = (word >>> 16) & 0xf;
      const rd = (word >>> 12) & 0xf;
      const imm12 = word & 0xfff;
      const base = getReg32(regs, rn);
      if (base !== null) {
        const target = u === 1 ? (base + imm12) >>> 0 : (base - imm12) >>> 0;
        const ev = classifyArmMmioStore(
          insnAddr,
          target,
          1,
          getReg32(regs, rd),
          svdWatchdogs,
        );
        if (ev !== null) events.push(ev);
      }
    }

    pos += 4;
  }

  return { decodedInstructions, events };
}

const classifyRiscvMmioStore = (options: {
  readonly insnAddress: bigint;
  readonly targetAddr: bigint;
  readonly accessBytes: 4 | 8;
  readonly value: bigint | null;
  readonly clintBase: bigint;
  readonly plicBase: bigint;
  readonly svdWatchdogs: readonly SvdWatchdogSpec[];
}): TimerWatchdogWriteEvent | null => {
  const {
    insnAddress,
    targetAddr,
    accessBytes,
    value,
    clintBase,
    plicBase,
    svdWatchdogs,
  } = options;
  const mtimecmpBase = clintBase + 0x4000n;
  const mtimeBase = clintBase + 0xbff8n;

  if (accessBytes === 8 && targetAddr === mtimecmpBase) {
    return {
      kind: "riscv_clint",
      insnAddress,
      clintBase,
      target: "mtimecmp_64",
      value: value === null ? null : value & MASK64,
    };
  }
  if (accessBytes === 4 && targetAddr === mtimecmpBase) {
    return {
      kind: "riscv_clint",
      insnAddress,
      clintBase,
      target: "mtimecmp_lo",
      value: value === null ? null : value & MASK32,
    };
  }
  if (accessBytes === 4 && targetAddr === mtimecmpBase + 4n) {
    return {
      kind: "riscv_clint",
      insnAddress,
      clintBase,
      target: "mtimecmp_hi",
      value: value === null ? null : value & MASK32,
    };
  }
  if (accessBytes === 8 && targetAddr === mtimeBase) {
    return {
      kind: "riscv_clint",
      insnAddress,
      clintBase,
      target: "mtime_64",
      value: value === null ? null : value & MASK64,
    };
  }
  if (accessBytes === 4 && targetAddr === mtimeBase) {
    return {
      kind: "riscv_clint",
      insnAddress,
      clintBase,
      target: "mtime_lo",
      value: value === null ? null : value & MASK32,
    };
  }
  if (accessBytes === 4 && targetAddr === mtimeBase + 4n) {
    return {
      kind: "riscv_clint",
      insnAddress,
      clintBase,
      target: "mtime_hi",
      value: value === null ? null : value & MASK32,
    };
  }

  // PLIC: priority [base + 4 .. base + 0x1000), enable [base + 0x2000 .. base + 0x2100), threshold [base + 0x200000]
  if (
    accessBytes === 4 &&
    targetAddr >= plicBase + 4n &&
    targetAddr < plicBase + 0x1000n &&
    (targetAddr & 3n) === 0n
  ) {
    return {
      kind: "riscv_plic",
      insnAddress,
      plicBase,
      region: "priority",
      offset: Number(targetAddr - plicBase),
      value: value === null ? null : Number(value & MASK32) >>> 0,
    };
  }
  if (
    accessBytes === 4 &&
    targetAddr >= plicBase + 0x2000n &&
    targetAddr < plicBase + 0x2100n &&
    (targetAddr & 3n) === 0n
  ) {
    return {
      kind: "riscv_plic",
      insnAddress,
      plicBase,
      region: "enable",
      offset: Number(targetAddr - (plicBase + 0x2000n)),
      value: value === null ? null : Number(value & MASK32) >>> 0,
    };
  }
  if (
    accessBytes === 4 &&
    (targetAddr === plicBase + 0x20_0000n ||
      targetAddr === plicBase + 0x20_1000n)
  ) {
    return {
      kind: "riscv_plic",
      insnAddress,
      plicBase,
      region: "threshold",
      offset: Number(targetAddr - plicBase),
      value: value === null ? null : Number(value & MASK32) >>> 0,
    };
  }

  if (accessBytes === 4 && (targetAddr & 3n) === 0n) {
    const wdg = classifyWatchdogStore(targetAddr, svdWatchdogs);
    if (wdg !== null) {
      return {
        kind: "watchdog_mmio",
        insnAddress,
        peripheralName: wdg.name,
        baseAddress: wdg.base,
        offset: wdg.offset,
        value: value === null ? null : Number(value & MASK32) >>> 0,
      };
    }
  }

  return null;
};

function* decodeRiscvStream(options: {
  readonly scanBytes: Uint8Array;
  readonly is64Bit: boolean;
  readonly baseAddress: bigint;
  readonly scanOffset: number;
  readonly clintBase: bigint;
  readonly plicBase: bigint;
  readonly svdWatchdogs: readonly SvdWatchdogSpec[];
}): Generator<void, DecodedTimerWatchdogStream, void> {
  const {
    scanBytes,
    is64Bit,
    baseAddress,
    scanOffset,
    clintBase,
    plicBase,
    svdWatchdogs,
  } = options;
  const xlenMask = is64Bit ? MASK64 : MASK32;
  const regs: (bigint | null)[] = Array.from({ length: 32 }, (_, idx) =>
    idx === 0 ? 0n : null,
  );
  const setReg = (rd: number, val: bigint | null): void => {
    if (rd === 0) return;
    regs[rd] = val === null ? null : val & xlenMask;
  };
  const events: TimerWatchdogWriteEvent[] = [];
  let decodedInstructions = 0;
  let pos = 0;
  let nextYield = YIELD_STEP_BYTES;
  const scanEnd = scanBytes.length;

  while (pos + 2 <= scanEnd) {
    if (pos >= nextYield) {
      nextYield += YIELD_STEP_BYTES;
      yield;
    }
    const hw = readUint16At(scanBytes, pos, true);
    if (hw === undefined) break;
    const insnAddr = baseAddress + BigInt(scanOffset + pos);

    if ((hw & 0x3) !== 0x3) {
      // 16-bit RVC
      decodedInstructions += 1;
      const op = hw & 0x3;
      const funct3 = (hw >>> 13) & 0x7;
      if (op === 0x1 && funct3 === 0x2) {
        // C.LI rd, imm
        const rd = (hw >>> 7) & 0x1f;
        const imm = (((hw >>> 12) & 1) << 5) | ((hw >>> 2) & 0x1f);
        setReg(rd, signExtend(imm, 6));
      } else if (op === 0x1 && funct3 === 0x3) {
        const rd = (hw >>> 7) & 0x1f;
        if (rd !== 0 && rd !== 2) {
          // C.LUI rd, nzimm
          const imm =
            ((((hw >>> 12) & 1) << 17) | (((hw >>> 2) & 0x1f) << 12)) >>> 0;
          setReg(rd, signExtend(imm, 18));
        }
      } else if (op === 0x1 && funct3 === 0x0) {
        // C.ADDI rd, nzimm
        const rd = (hw >>> 7) & 0x1f;
        const imm = (((hw >>> 12) & 1) << 5) | ((hw >>> 2) & 0x1f);
        const cur = getRegRv(regs, rd);
        if (cur !== null) setReg(rd, cur + signExtend(imm, 6));
      } else if (op === 0x0 && funct3 === 0x6) {
        // C.SW rs2', uimm(rs1')
        const rs1 = 8 + ((hw >>> 7) & 0x7);
        const rs2 = 8 + ((hw >>> 2) & 0x7);
        const uimm =
          (((hw >>> 5) & 1) << 6) |
          (((hw >>> 10) & 0x7) << 3) |
          (((hw >>> 6) & 1) << 2);
        const base = getRegRv(regs, rs1);
        if (base !== null) {
          const ev = classifyRiscvMmioStore({
            insnAddress: insnAddr,
            targetAddr: (base + BigInt(uimm)) & xlenMask,
            accessBytes: 4,
            value: getRegRv(regs, rs2),
            clintBase,
            plicBase,
            svdWatchdogs,
          });
          if (ev !== null) events.push(ev);
        }
      }
      pos += 2;
      continue;
    }

    if (pos + 4 > scanEnd) break;
    const word = readUint32At(scanBytes, pos, true);
    if (word === undefined) break;
    decodedInstructions += 1;

    const opcode = word & 0x7f;
    const rd = (word >>> 7) & 0x1f;
    const funct3 = (word >>> 12) & 0x7;
    const rs1 = (word >>> 15) & 0x1f;
    const rs2 = (word >>> 20) & 0x1f;

    if (opcode === 0x37) {
      // LUI
      const imm = word & 0xffff_f000;
      setReg(rd, signExtend(imm, 32));
    } else if (opcode === 0x17) {
      // AUIPC
      const imm = word & 0xffff_f000;
      setReg(rd, insnAddr + signExtend(imm, 32));
    } else if (opcode === 0x13) {
      // OP-IMM
      const imm = signExtend(word >>> 20, 12);
      const src = getRegRv(regs, rs1);
      if (funct3 === 0x0) {
        // ADDI
        setReg(rd, src === null ? null : src + imm);
      } else if (funct3 === 0x6) {
        // ORI
        setReg(rd, src === null ? null : src | imm);
      } else if (funct3 === 0x7) {
        // ANDI
        setReg(rd, src === null ? null : src & imm);
      } else if (funct3 === 0x1) {
        // SLLI
        const shamt = (word >>> 20) & (is64Bit ? 0x3f : 0x1f);
        setReg(rd, src === null ? null : src << BigInt(shamt));
      }
    } else if (opcode === 0x33) {
      // OP
      const v1 = getRegRv(regs, rs1);
      const v2 = getRegRv(regs, rs2);
      const funct7 = (word >>> 25) & 0x7f;
      if (funct3 === 0x0 && funct7 === 0x00) {
        setReg(rd, v1 !== null && v2 !== null ? v1 + v2 : null);
      } else if (funct3 === 0x6 && funct7 === 0x00) {
        setReg(rd, v1 !== null && v2 !== null ? v1 | v2 : null);
      }
    } else if (
      opcode === 0x23 &&
      (funct3 === 0x2 || (is64Bit && funct3 === 0x3))
    ) {
      // SW / SD
      const imm = signExtend(
        (((word >>> 25) & 0x7f) << 5) | ((word >>> 7) & 0x1f),
        12,
      );
      const base = getRegRv(regs, rs1);
      const val = getRegRv(regs, rs2);
      if (base !== null) {
        const ev = classifyRiscvMmioStore({
          insnAddress: insnAddr,
          targetAddr: (base + imm) & xlenMask,
          accessBytes: funct3 === 0x3 ? 8 : 4,
          value: val,
          clintBase,
          plicBase,
          svdWatchdogs,
        });
        if (ev !== null) events.push(ev);
      }
    } else if (opcode === 0x73 && funct3 >= 1 && funct3 <= 7 && funct3 !== 4) {
      // CSRRW/CSRRS/CSRRC/CSRRWI/CSRRSI/CSRRCI
      const csr = (word >>> 20) & 0xfff;
      if (csr === 0x300 || csr === 0x304) {
        const isImm = (funct3 & 0x4) !== 0;
        const operand = isImm ? BigInt(rs1) : getRegRv(regs, rs1);
        const low2 = funct3 & 0x3;
        const op: "write" | "set" | "clear" =
          low2 === 1 ? "write" : low2 === 2 ? "set" : "clear";
        if (!(op !== "write" && rs1 === 0)) {
          events.push({
            kind: "riscv_csr",
            insnAddress: insnAddr,
            csrAddress: csr,
            csrName: csr === 0x300 ? "mstatus" : "mie",
            op,
            operand,
          });
        }
      }
      if (rd !== 0) setReg(rd, null);
    }

    pos += 4;
  }

  return { decodedInstructions, events };
}

export function* decodeTimerWatchdogInstructionStream(options: {
  readonly architecture: TimersAndWatchdogsArchitecture;
  readonly scanBytes: Uint8Array;
  readonly literalBytes: Uint8Array;
  readonly baseAddress: bigint;
  readonly scanOffset: number;
  readonly clintBase: bigint;
  readonly plicBase: bigint;
  readonly svdWatchdogs: readonly SvdWatchdogSpec[];
}): Generator<void, DecodedTimerWatchdogStream, void> {
  switch (options.architecture) {
    case "arm-thumb":
      return yield* decodeArmThumbStream(options);
    case "arm-a32":
      return yield* decodeArmA32Stream(options);
    case "riscv32":
      return yield* decodeRiscvStream({ ...options, is64Bit: false });
    case "riscv64":
      return yield* decodeRiscvStream({ ...options, is64Bit: true });
  }
}
