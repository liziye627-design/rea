import { readUint16At, readUint32At } from "../binaryContainer.js";
import type { FirmwareHardwareIdiomArch } from "./firmwareHardwareIdioms.js";

export type RawIdiomEvent =
  | {
      readonly kind: "mmio_rmw";
      readonly confidence: "observed" | "derived";
      readonly startOffset: number;
      readonly endOffset: number;
      readonly startAddress: bigint;
      readonly mnemonics: readonly string[];
      readonly targetAddress: bigint;
      readonly widthBytes: 1 | 2 | 4 | 8;
      readonly clearMask: bigint;
      readonly setMask: bigint;
      readonly toggleMask: bigint;
    }
  | {
      readonly kind: "bitband_write";
      readonly confidence: "derived";
      readonly startOffset: number;
      readonly endOffset: number;
      readonly startAddress: bigint;
      readonly mnemonics: readonly string[];
      readonly aliasAddress: bigint;
      readonly targetAddress: bigint;
      readonly bitIndex: number;
      readonly bitValue: 0 | 1 | null;
    }
  | {
      readonly kind: "mmio_poll";
      readonly confidence: "inferred";
      readonly startOffset: number;
      readonly endOffset: number;
      readonly startAddress: bigint;
      readonly mnemonics: readonly string[];
      readonly targetAddress: bigint;
      readonly widthBytes: 1 | 2 | 4 | 8;
      readonly testMask: bigint;
      readonly waitUntilSet: boolean;
    }
  | {
      readonly kind: "mmio_access";
      readonly confidence: "observed";
      readonly startOffset: number;
      readonly endOffset: number;
      readonly startAddress: bigint;
      readonly mnemonics: readonly string[];
      readonly targetAddress: bigint;
      readonly widthBytes: 1 | 2 | 4 | 8;
      readonly direction: "read" | "write";
      readonly writeConstant: bigint | null;
    }
  | {
      readonly kind: "cpu_intrinsic";
      readonly confidence: "observed";
      readonly startOffset: number;
      readonly endOffset: number;
      readonly startAddress: bigint;
      readonly mnemonics: readonly string[];
      readonly intrinsicId:
        | "disable_irq"
        | "enable_irq"
        | "dsb"
        | "dmb"
        | "isb"
        | "wfi"
        | "wfe"
        | "fence"
        | "fence_i"
        | "msr_sysreg"
        | "mrs_sysreg"
        | "csr_write"
        | "csr_set"
        | "csr_clear";
      readonly operandName: string | null;
      readonly immediateMask: bigint | null;
    };

export interface DecodedHardwareIdiomStream {
  readonly decodedInstructions: number;
  readonly events: readonly RawIdiomEvent[];
}

const MASK64 = 0xffff_ffff_ffff_ffffn;
const MASK32 = 0xffff_ffffn;
const YIELD_STEP_BYTES = 32_768;

const signExtend = (val: bigint, bits: number): bigint => {
  const shift = BigInt(bits - 1);
  return (val & (1n << shift)) !== 0n ? val - (1n << BigInt(bits)) : val;
};

const ror32 = (val: number, rot: number): number => {
  const s = rot & 31;
  return s === 0 ? val >>> 0 : ((val >>> s) | (val << (32 - s))) >>> 0;
};

const decodeThumbModifiedImm = (imm12: number): number => {
  if ((imm12 & 0xc00) === 0) {
    const imm8 = imm12 & 0xff;
    switch ((imm12 >>> 8) & 3) {
      case 0:
        return imm8;
      case 1:
        return ((imm8 << 16) | imm8) >>> 0;
      case 2:
        return ((imm8 << 24) | (imm8 << 8)) >>> 0;
      default:
        return ((imm8 << 24) | (imm8 << 16) | (imm8 << 8) | imm8) >>> 0;
    }
  }
  const unrotated = 0x80 | (imm12 & 0x7f);
  return ror32(unrotated, (imm12 >>> 7) & 0x1f);
};

interface RegLoadProvenance {
  readonly loadOffset: number;
  readonly loadEndOffset: number;
  readonly loadAddress: bigint;
  readonly loadMnemonic: string;
  readonly mmioAddress: bigint;
  readonly widthBytes: 1 | 2 | 4 | 8;
  readonly clearMask: bigint;
  readonly setMask: bigint;
  readonly toggleMask: bigint;
  readonly extraMnemonics: readonly string[];
  readonly state: { consumed: boolean };
}

class RegisterTracker {
  readonly #constants = new Map<number, bigint>();
  readonly #loads = new Map<number, RegLoadProvenance>();
  readonly #pendingStandalone: RegLoadProvenance[] = [];

  setConstant(reg: number, val: bigint, mask: bigint): void {
    this.#loads.delete(reg);
    this.#constants.set(reg, val & mask);
  }

  getConstant(reg: number): bigint | undefined {
    return this.#constants.get(reg);
  }

  recordLoad(reg: number, prov: RegLoadProvenance): void {
    this.#constants.delete(reg);
    this.#loads.set(reg, prov);
    this.#pendingStandalone.push(prov);
  }

  getLoad(reg: number): RegLoadProvenance | undefined {
    return this.#loads.get(reg);
  }

  updateBitwise(
    dst: number,
    src: number,
    op: "or" | "and_not" | "and" | "xor",
    imm: bigint,
    widthMask: bigint,
    mnemonic: string,
  ): void {
    const c = this.#constants.get(src);
    if (c !== undefined) {
      let next = c;
      if (op === "or") next = (c | imm) & widthMask;
      else if (op === "and_not") next = c & (~imm & widthMask) & widthMask;
      else if (op === "and") next = c & imm & widthMask;
      else next = (c ^ imm) & widthMask;
      this.setConstant(dst, next, widthMask);
      return;
    }
    const prov = this.#loads.get(src);
    if (prov !== undefined) {
      let clearMask = prov.clearMask;
      let setMask = prov.setMask;
      let toggleMask = prov.toggleMask;
      const m = imm & widthMask;
      if (op === "or") {
        setMask = (setMask | m) & widthMask;
        toggleMask &= ~m;
      } else if (op === "and_not") {
        clearMask = (clearMask | m) & widthMask;
        setMask &= ~m;
        toggleMask &= ~m;
      } else if (op === "and") {
        const clr = ~m & widthMask;
        clearMask = (clearMask | clr) & widthMask;
        setMask &= m;
        toggleMask &= m;
      } else {
        toggleMask = (toggleMask ^ m) & widthMask;
      }
      const updated: RegLoadProvenance = {
        ...prov,
        clearMask,
        setMask,
        toggleMask,
        extraMnemonics: [...prov.extraMnemonics, mnemonic],
      };
      this.#constants.delete(dst);
      this.#loads.set(dst, updated);
      return;
    }
    this.clobber(dst);
  }

  clobber(reg: number): void {
    this.#constants.delete(reg);
    this.#loads.delete(reg);
  }

  flushAndClear(emitStandalone: (prov: RegLoadProvenance) => void): void {
    for (const p of this.#pendingStandalone) {
      if (!p.state.consumed) {
        p.state.consumed = true;
        emitStandalone(p);
      }
    }
    this.#pendingStandalone.length = 0;
    this.#constants.clear();
    this.#loads.clear();
  }

  flushPendingLoads(emitStandalone: (prov: RegLoadProvenance) => void): void {
    for (const p of this.#pendingStandalone) {
      if (!p.state.consumed) {
        p.state.consumed = true;
        emitStandalone(p);
      }
    }
    this.#pendingStandalone.length = 0;
  }
}

const isCandidateMmioAddress = (
  arch: FirmwareHardwareIdiomArch,
  addr: bigint,
  imageStart: bigint,
  imageEnd: bigint,
  isSvdMatch: (a: bigint) => boolean,
): boolean => {
  if (isSvdMatch(addr)) return true;
  if (addr >= imageStart && addr < imageEnd) return false;
  if (arch === "arm-thumb") {
    if (addr >= 0x4000_0000n && addr <= 0x5fff_ffffn) return true;
    if (addr >= 0xe000_0000n && addr <= 0xe00f_ffffn) return true;
    return false;
  }
  if (arch === "arm-a32" || arch === "arm64") {
    if (addr >= 0x0800_0000n && addr <= 0x1fff_ffffn) return true;
    if (addr >= 0x3f00_0000n && addr <= 0x5fff_ffffn) return true;
    if (addr >= 0xf800_0000n && addr <= 0xffff_ffffn) return true;
    return false;
  }
  // riscv32 / riscv64
  if (addr >= 0x0200_0000n && addr <= 0x0200_ffffn) return true; // CLINT
  if (addr >= 0x0c00_0000n && addr <= 0x1fff_ffffn) return true; // PLIC + SoC UART/GPIO/SPI
  if (addr >= 0x4000_0000n && addr <= 0x600f_ffffn) return true; // GD32VF103 / ESP32-C3/C6 MMIO
  return false;
};

const invertCortexMBitband = (
  addr: bigint,
): { readonly targetAddress: bigint; readonly bitIndex: number } | null => {
  if (addr < 0x4200_0000n || addr > 0x43ff_ffffn || (addr & 3n) !== 0n) {
    return null;
  }
  const delta = addr - 0x4200_0000n;
  const wordOffset = (delta >> 7n) << 2n;
  const bitIndex = Number((delta >> 2n) & 31n);
  return {
    targetAddress: 0x4000_0000n + wordOffset,
    bitIndex,
  };
};

const armSpecRegName = (sysm: number): string => {
  switch (sysm & 0xff) {
    case 0:
      return "apsr";
    case 8:
      return "msp";
    case 9:
      return "psp";
    case 16:
      return "primask";
    case 17:
      return "basepri";
    case 19:
      return "faultmask";
    case 20:
      return "control";
    default:
      return `sysm_${String(sysm & 0xff)}`;
  }
};

const riscvCsrName = (csr: number): string => {
  switch (csr & 0xfff) {
    case 0x300:
      return "mstatus";
    case 0x304:
      return "mie";
    case 0x305:
      return "mtvec";
    case 0x340:
      return "mscratch";
    case 0x341:
      return "mepc";
    case 0x342:
      return "mcause";
    case 0x344:
      return "mip";
    case 0x100:
      return "sstatus";
    case 0x104:
      return "sie";
    case 0x105:
      return "stvec";
    case 0x180:
      return "satp";
    default:
      return `csr_0x${(csr & 0xfff).toString(16)}`;
  }
};

interface PendingFlagTest {
  readonly prov: RegLoadProvenance;
  readonly testMask: bigint;
  readonly testMnemonic: string;
}

function* decodeArmThumbIdiomsSteps(
  fileBytes: Buffer,
  baseAddress: bigint,
  scanStart: number,
  scanEnd: number,
  imageStart: bigint,
  imageEnd: bigint,
  isSvdMatch: (a: bigint) => boolean,
  onEvent: (ev: RawIdiomEvent) => boolean,
): Generator<"step", number, void> {
  const tracker = new RegisterTracker();
  let lastFlagTest: PendingFlagTest | null = null;
  let decoded = 0;
  let nextYield = scanStart + YIELD_STEP_BYTES;

  const emitStandalone = (prov: RegLoadProvenance): boolean =>
    onEvent({
      kind: "mmio_access",
      confidence: "observed",
      startOffset: prov.loadOffset,
      endOffset: prov.loadEndOffset,
      startAddress: prov.loadAddress,
      mnemonics: [prov.loadMnemonic],
      targetAddress: prov.mmioAddress,
      widthBytes: prov.widthBytes,
      direction: "read",
      writeConstant: null,
    });

  let haltedByLimit = false;
  const pushEv = (ev: RawIdiomEvent): boolean => {
    if (!onEvent(ev)) {
      haltedByLimit = true;
      return false;
    }
    return true;
  };
  const resetBlock = () => {
    lastFlagTest = null;
    tracker.flushAndClear((p) => {
      if (!haltedByLimit) emitStandalone(p);
    });
  };

  // Pre-scan Thumb conditional/unconditional branch targets inside [scanStart, scanEnd) to clear at join labels
  const spanBytes = Math.max(0, scanEnd - scanStart);
  const joinWordSet = new Uint32Array(Math.ceil((spanBytes + 4) / 64) + 1);
  const markJoin = (targetOff: number) => {
    if (
      targetOff >= scanStart &&
      targetOff < scanEnd &&
      (targetOff & 1) === 0
    ) {
      const hw = (targetOff - scanStart) >>> 1;
      joinWordSet[hw >>> 5]! |= 1 << (hw & 31);
    }
  };
  const isJoin = (off: number): boolean => {
    const hw = (off - scanStart) >>> 1;
    return (joinWordSet[hw >>> 5]! & (1 << (hw & 31))) !== 0;
  };

  for (let p = scanStart; p + 2 <= scanEnd;) {
    const hw1 = readUint16At(fileBytes, p, true);
    const is32 = (hw1 & 0xf800) >= 0xe800;
    if (is32) {
      if (p + 4 > scanEnd) break;
      p += 4;
      continue;
    }
    if ((hw1 & 0xf000) === 0xd000 && (hw1 & 0x0e00) !== 0x0e00) {
      const imm8 = ((hw1 & 0xff) << 24) >> 23;
      const tgt = p + 4 + imm8;
      if (tgt > p) markJoin(tgt);
    } else if ((hw1 & 0xf800) === 0xe000) {
      const imm11 = ((hw1 & 0x7ff) << 21) >> 20;
      const tgt = p + 4 + imm11;
      if (tgt > p) markJoin(tgt);
    } else if ((hw1 & 0xf500) === 0xb100) {
      // CBZ / CBNZ (forward only)
      const i = (hw1 >>> 9) & 1;
      const imm5 = (hw1 >>> 3) & 0x1f;
      const disp = ((i << 6) | (imm5 << 1)) >>> 0;
      markJoin(p + 4 + disp);
    }
    p += 2;
  }

  let off = scanStart;
  while (off + 2 <= scanEnd && !haltedByLimit) {
    if (off >= nextYield) {
      yield "step";
      nextYield = off + YIELD_STEP_BYTES;
    }
    if (isJoin(off)) {
      resetBlock();
    }

    const hw1 = readUint16At(fileBytes, off, true);
    const insnAddr = (baseAddress + BigInt(off)) & MASK32;
    const isThumb2 = (hw1 & 0xf800) >= 0xe800;

    if (!isThumb2) {
      decoded += 1;
      // CPSID / CPSIE: 1011 0110 011 im 0 a i f
      if ((hw1 & 0xffe8) === 0xb660) {
        const disable = ((hw1 >>> 4) & 1) === 1;
        const mnem = disable ? "cpsid" : "cpsie";
        pushEv({
          kind: "cpu_intrinsic",
          confidence: "observed",
          startOffset: off,
          endOffset: off + 2,
          startAddress: insnAddr,
          mnemonics: [mnem],
          intrinsicId: disable ? "disable_irq" : "enable_irq",
          operandName: (hw1 & 1) !== 0 ? "faultmask" : "primask",
          immediateMask: null,
        });
        off += 2;
        continue;
      }
      // WFI (0xbf30) / WFE (0xbf20)
      if (hw1 === 0xbf30 || hw1 === 0xbf20) {
        const isWfi = hw1 === 0xbf30;
        pushEv({
          kind: "cpu_intrinsic",
          confidence: "observed",
          startOffset: off,
          endOffset: off + 2,
          startAddress: insnAddr,
          mnemonics: [isWfi ? "wfi" : "wfe"],
          intrinsicId: isWfi ? "wfi" : "wfe",
          operandName: null,
          immediateMask: null,
        });
        off += 2;
        continue;
      }
      // Thumb-1 LDR Rt, [PC, #imm8*4]: 01001 Rt[10:8] imm8[7:0]
      if ((hw1 & 0xf800) === 0x4800) {
        const rt = (hw1 >>> 8) & 7;
        const imm = (hw1 & 0xff) * 4;
        const poolAddr = ((insnAddr + 4n) & ~3n) + BigInt(imm);
        const poolOff = Number(poolAddr - baseAddress);
        if (poolOff >= 0 && poolOff + 4 <= fileBytes.length) {
          const val = BigInt(readUint32At(fileBytes, poolOff, true));
          tracker.setConstant(rt, val, MASK32);
        } else {
          tracker.clobber(rt);
        }
        lastFlagTest = null;
        off += 2;
        continue;
      }
      // MOVS Rd, #imm8: 00100 Rd[10:8] imm8[7:0]
      if ((hw1 & 0xf800) === 0x2000) {
        const rd = (hw1 >>> 8) & 7;
        tracker.setConstant(rd, BigInt(hw1 & 0xff), MASK32);
        lastFlagTest = null;
        off += 2;
        continue;
      }
      // LSLS Rd, Rm, #imm5: 00000 imm5[10:6] Rm[5:3] Rd[2:0]
      if ((hw1 & 0xf800) === 0x0000) {
        const imm5 = (hw1 >>> 6) & 0x1f;
        const rm = (hw1 >>> 3) & 7;
        const rd = hw1 & 7;
        const c = tracker.getConstant(rm);
        if (c !== undefined) {
          tracker.setConstant(rd, (c << BigInt(imm5)) & MASK32, MASK32);
          lastFlagTest = null;
        } else {
          const prov = tracker.getLoad(rm);
          // LSLS Rd, Rm, #k sets N flag to bit (31 - k) of Rm (classic Cortex-M BMI/BPL bit test!)
          if (prov !== undefined && imm5 > 0) {
            lastFlagTest = {
              prov,
              testMask: 1n << BigInt(31 - imm5),
              testMnemonic: "lsls",
            };
          } else {
            lastFlagTest = null;
          }
          if (rd !== rm || imm5 !== 0) tracker.clobber(rd);
        }
        off += 2;
        continue;
      }
      // ORRS / ANDS / EORS / BICS / TST (010000 op[9:6] Rm[5:3] Rdn[2:0])
      if ((hw1 & 0xfc00) === 0x4000) {
        const sub = (hw1 >>> 6) & 0x0f;
        const rm = (hw1 >>> 3) & 7;
        const rdn = hw1 & 7;
        const maskConst = tracker.getConstant(rm);
        if (sub === 0x08) {
          // TST Rn, Rm
          const prov = tracker.getLoad(rdn);
          if (prov !== undefined && maskConst !== undefined) {
            lastFlagTest = { prov, testMask: maskConst, testMnemonic: "tst" };
          } else {
            lastFlagTest = null;
          }
        } else if (maskConst !== undefined) {
          lastFlagTest = null;
          if (sub === 0x0c) {
            tracker.updateBitwise(rdn, rdn, "or", maskConst, MASK32, "orrs");
          } else if (sub === 0x0e) {
            tracker.updateBitwise(
              rdn,
              rdn,
              "and_not",
              maskConst,
              MASK32,
              "bics",
            );
          } else if (sub === 0x00) {
            const prov = tracker.getLoad(rdn);
            if (prov !== undefined) {
              lastFlagTest = {
                prov,
                testMask: maskConst,
                testMnemonic: "ands",
              };
            }
            tracker.updateBitwise(rdn, rdn, "and", maskConst, MASK32, "ands");
          } else if (sub === 0x01) {
            tracker.updateBitwise(rdn, rdn, "xor", maskConst, MASK32, "eors");
          } else {
            tracker.clobber(rdn);
          }
        } else {
          lastFlagTest = null;
          if (sub !== 0x0a && sub !== 0x0b) tracker.clobber(rdn);
        }
        off += 2;
        continue;
      }
      // Thumb-1 immediate LDR/STR/LDRB/STRB/LDRH/STRH [Rn, #imm5*scale]
      // 011 B[12] L[11] imm5[10:6] Rn[5:3] Rt[2:0] or 1000 L[11] imm5 Rn Rt
      const isWordByte = (hw1 & 0xe000) === 0x6000;
      const isHalf = (hw1 & 0xf000) === 0x8000;
      if (isWordByte || isHalf) {
        const isLoad = ((hw1 >>> 11) & 1) === 1;
        const widthBytes: 1 | 2 | 4 = isHalf
          ? 2
          : ((hw1 >>> 12) & 1) === 1
            ? 1
            : 4;
        const imm5 = (hw1 >>> 6) & 0x1f;
        const rn = (hw1 >>> 3) & 7;
        const rt = hw1 & 7;
        const byteDisp = BigInt(imm5 * widthBytes);
        const baseVal = tracker.getConstant(rn);
        lastFlagTest = null;
        if (baseVal !== undefined) {
          const targetAddr = (baseVal + byteDisp) & MASK32;
          const mnem = isLoad
            ? widthBytes === 1
              ? "ldrb"
              : widthBytes === 2
                ? "ldrh"
                : "ldr"
            : widthBytes === 1
              ? "strb"
              : widthBytes === 2
                ? "strh"
                : "str";
          if (!isLoad) {
            const bitband =
              widthBytes === 4 || widthBytes === 1
                ? invertCortexMBitband(targetAddr)
                : null;
            if (bitband !== null) {
              const written = tracker.getConstant(rt);
              pushEv({
                kind: "bitband_write",
                confidence: "derived",
                startOffset: off,
                endOffset: off + 2,
                startAddress: insnAddr,
                mnemonics: [mnem],
                aliasAddress: targetAddr,
                targetAddress: bitband.targetAddress,
                bitIndex: bitband.bitIndex,
                bitValue:
                  written === undefined ? null : (written & 1n) === 1n ? 1 : 0,
              });
              off += 2;
              continue;
            }
          }
          if (
            isCandidateMmioAddress(
              "arm-thumb",
              targetAddr,
              imageStart,
              imageEnd,
              isSvdMatch,
            )
          ) {
            if (isLoad) {
              tracker.recordLoad(rt, {
                loadOffset: off,
                loadEndOffset: off + 2,
                loadAddress: insnAddr,
                loadMnemonic: mnem,
                mmioAddress: targetAddr,
                widthBytes,
                clearMask: 0n,
                setMask: 0n,
                toggleMask: 0n,
                extraMnemonics: [],
                state: { consumed: false },
              });
            } else {
              const rmw = tracker.getLoad(rt);
              if (
                rmw !== undefined &&
                rmw.mmioAddress === targetAddr &&
                rmw.widthBytes === widthBytes &&
                (rmw.clearMask !== 0n ||
                  rmw.setMask !== 0n ||
                  rmw.toggleMask !== 0n)
              ) {
                rmw.state.consumed = true;
                pushEv({
                  kind: "mmio_rmw",
                  confidence: "observed",
                  startOffset: rmw.loadOffset,
                  endOffset: off + 2,
                  startAddress: rmw.loadAddress,
                  mnemonics: [rmw.loadMnemonic, ...rmw.extraMnemonics, mnem],
                  targetAddress: targetAddr,
                  widthBytes,
                  clearMask: rmw.clearMask,
                  setMask: rmw.setMask,
                  toggleMask: rmw.toggleMask,
                });
              } else {
                pushEv({
                  kind: "mmio_access",
                  confidence: "observed",
                  startOffset: off,
                  endOffset: off + 2,
                  startAddress: insnAddr,
                  mnemonics: [mnem],
                  targetAddress: targetAddr,
                  widthBytes,
                  direction: "write",
                  writeConstant: tracker.getConstant(rt) ?? null,
                });
              }
            }
            off += 2;
            continue;
          }
        }
        if (isLoad) tracker.clobber(rt);
        off += 2;
        continue;
      }
      // Conditional branch B<cond>: 1101 cond[11:8] imm8[7:0]
      if ((hw1 & 0xf000) === 0xd000 && (hw1 & 0x0e00) !== 0x0e00) {
        const cond = (hw1 >>> 8) & 0x0f;
        const disp = ((hw1 & 0xff) << 24) >> 23;
        const targetOff = off + 4 + disp;
        if (
          lastFlagTest !== null &&
          targetOff <= lastFlagTest.prov.loadOffset &&
          targetOff >= off - 16 &&
          (cond === 0x00 || cond === 0x01 || cond === 0x04 || cond === 0x05)
        ) {
          // cond 0x00 (BEQ: Z==1 -> loop while bit==0 -> waitUntilSet=true)
          // cond 0x01 (BNE: Z==0 -> loop while bit!=0 -> waitUntilSet=false)
          // cond 0x05 (BPL: N==0 -> loop while shifted bit==0 -> waitUntilSet=true)
          // cond 0x04 (BMI: N==1 -> loop while shifted bit==1 -> waitUntilSet=false)
          const waitUntilSet = cond === 0x00 || cond === 0x05;
          const p = lastFlagTest.prov;
          p.state.consumed = true;
          const bMnem =
            cond === 0x00
              ? "beq"
              : cond === 0x01
                ? "bne"
                : cond === 0x05
                  ? "bpl"
                  : "bmi";
          pushEv({
            kind: "mmio_poll",
            confidence: "inferred",
            startOffset: p.loadOffset,
            endOffset: off + 2,
            startAddress: p.loadAddress,
            mnemonics: [p.loadMnemonic, lastFlagTest.testMnemonic, bMnem],
            targetAddress: p.mmioAddress,
            widthBytes: p.widthBytes,
            testMask: lastFlagTest.testMask,
            waitUntilSet,
          });
        }
        resetBlock();
        off += 2;
        continue;
      }
      // Unconditional branch / BX / BLX / POP {.., pc}
      if (
        (hw1 & 0xf800) === 0xe000 ||
        (hw1 & 0xff00) === 0x4700 ||
        (hw1 & 0xff00) === 0xbd00 ||
        (hw1 & 0xf500) === 0xb100
      ) {
        resetBlock();
        off += 2;
        continue;
      }
      // Clobber destination register for common 16-bit Thumb ALU/MOV ops
      if ((hw1 & 0xe000) === 0x2000) {
        tracker.clobber((hw1 >>> 8) & 7);
      } else if ((hw1 & 0xfc00) === 0x4400 && ((hw1 >>> 8) & 3) === 2) {
        // MOV high register
        const rd = ((hw1 & 0x80) >>> 4) | (hw1 & 7);
        const rm = (hw1 >>> 3) & 0x0f;
        const c = tracker.getConstant(rm);
        if (c !== undefined) tracker.setConstant(rd, c, MASK32);
        else tracker.clobber(rd);
      } else if ((hw1 & 0xe000) === 0x0000) {
        tracker.clobber(hw1 & 7);
      }
      lastFlagTest = null;
      off += 2;
      continue;
    }

    // 32-bit Thumb-2 instruction
    if (off + 4 > scanEnd) break;
    const hw2 = readUint16At(fileBytes, off + 2, true);
    decoded += 1;

    // DSB / DMB / ISB: hw1 === 0xf3bf, (hw2 & 0xff00) === 0x8f00
    if (hw1 === 0xf3bf && (hw2 & 0xff00) === 0x8f00) {
      const op = (hw2 >>> 4) & 0x0f;
      if (op === 4 || op === 5 || op === 6) {
        const id = op === 4 ? "dsb" : op === 5 ? "dmb" : "isb";
        pushEv({
          kind: "cpu_intrinsic",
          confidence: "observed",
          startOffset: off,
          endOffset: off + 4,
          startAddress: insnAddr,
          mnemonics: [id],
          intrinsicId: id,
          operandName: null,
          immediateMask: null,
        });
      }
      off += 4;
      continue;
    }
    // MSR spec_reg, Rn: hw1 = 0xf380..0xf38f, (hw2 & 0xff00) === 0x8800
    if ((hw1 & 0xfff0) === 0xf380 && (hw2 & 0xfc00) === 0x8800) {
      pushEv({
        kind: "cpu_intrinsic",
        confidence: "observed",
        startOffset: off,
        endOffset: off + 4,
        startAddress: insnAddr,
        mnemonics: ["msr"],
        intrinsicId: "msr_sysreg",
        operandName: armSpecRegName(hw2 & 0xff),
        immediateMask: tracker.getConstant(hw1 & 0x0f) ?? null,
      });
      off += 4;
      continue;
    }
    // MRS Rd, spec_reg: hw1 === 0xf3ef, (hw2 & 0xf000) === 0x8000
    if (hw1 === 0xf3ef && (hw2 & 0xf000) === 0x8000) {
      const rd = (hw2 >>> 8) & 0x0f;
      tracker.clobber(rd);
      pushEv({
        kind: "cpu_intrinsic",
        confidence: "observed",
        startOffset: off,
        endOffset: off + 4,
        startAddress: insnAddr,
        mnemonics: ["mrs"],
        intrinsicId: "mrs_sysreg",
        operandName: armSpecRegName(hw2 & 0xff),
        immediateMask: null,
      });
      off += 4;
      continue;
    }
    // MOVW Rd, #imm16: 11110 i[10] 100100 imm4[3:0] | 0 imm3[14:12] Rd[11:8] imm8[7:0]
    if ((hw1 & 0xfbf0) === 0xf240 && (hw2 & 0x8000) === 0) {
      const i = (hw1 >>> 10) & 1;
      const imm4 = hw1 & 0x0f;
      const imm3 = (hw2 >>> 12) & 7;
      const rd = (hw2 >>> 8) & 0x0f;
      const imm8 = hw2 & 0xff;
      const imm16 = (imm4 << 12) | (i << 11) | (imm3 << 8) | imm8;
      tracker.setConstant(rd, BigInt(imm16 >>> 0), MASK32);
      lastFlagTest = null;
      off += 4;
      continue;
    }
    // MOVT Rd, #imm16: 11110 i[10] 101100 imm4[3:0] | 0 imm3[14:12] Rd[11:8] imm8[7:0]
    if ((hw1 & 0xfbf0) === 0xf2c0 && (hw2 & 0x8000) === 0) {
      const i = (hw1 >>> 10) & 1;
      const imm4 = hw1 & 0x0f;
      const imm3 = (hw2 >>> 12) & 7;
      const rd = (hw2 >>> 8) & 0x0f;
      const imm8 = hw2 & 0xff;
      const imm16 = ((imm4 << 12) | (i << 11) | (imm3 << 8) | imm8) >>> 0;
      const low = tracker.getConstant(rd) ?? 0n;
      tracker.setConstant(
        rd,
        ((low & 0xffffn) | (BigInt(imm16) << 16n)) & MASK32,
        MASK32,
      );
      lastFlagTest = null;
      off += 4;
      continue;
    }
    // Thumb-2 LDR.W Rt, [PC, #+-imm12]: hw1 = 0xf8df (add) or 0xf85f (sub)
    if (hw1 === 0xf8df || hw1 === 0xf85f) {
      const rt = (hw2 >>> 12) & 0x0f;
      const imm12 = hw2 & 0xfff;
      const alignedPc = (insnAddr + 4n) & ~3n;
      const poolAddr =
        hw1 === 0xf8df ? alignedPc + BigInt(imm12) : alignedPc - BigInt(imm12);
      const poolOff = Number(poolAddr - baseAddress);
      if (poolOff >= 0 && poolOff + 4 <= fileBytes.length && rt < 15) {
        tracker.setConstant(
          rt,
          BigInt(readUint32At(fileBytes, poolOff, true)),
          MASK32,
        );
      } else if (rt < 15) {
        tracker.clobber(rt);
      }
      lastFlagTest = null;
      off += 4;
      continue;
    }
    // Thumb-2 modified immediate ALU: 11110 i[10] 0 op[8:5] S[4] Rn[3:0] | 0 imm3[14:12] Rd[11:8] imm8[7:0]
    if ((hw1 & 0xfa00) === 0xf000 && (hw2 & 0x8000) === 0) {
      const op = (hw1 >>> 5) & 0x0f;
      const s = (hw1 >>> 4) & 1;
      const rn = hw1 & 0x0f;
      const rd = (hw2 >>> 8) & 0x0f;
      const imm12 =
        (((hw1 >>> 10) & 1) << 11) | (((hw2 >>> 12) & 7) << 8) | (hw2 & 0xff);
      const immVal = BigInt(decodeThumbModifiedImm(imm12));
      lastFlagTest = null;
      if (op === 0x00) {
        // AND / TST (when rd === 15 && s === 1)
        if (rd === 15 && s === 1) {
          const prov = tracker.getLoad(rn);
          if (prov !== undefined) {
            lastFlagTest = { prov, testMask: immVal, testMnemonic: "tst.w" };
          }
        } else {
          if (s === 1) {
            const prov = tracker.getLoad(rn);
            if (prov !== undefined) {
              lastFlagTest = { prov, testMask: immVal, testMnemonic: "ands.w" };
            }
          }
          tracker.updateBitwise(rd, rn, "and", immVal, MASK32, "and.w");
        }
      } else if (op === 0x01) {
        tracker.updateBitwise(rd, rn, "and_not", immVal, MASK32, "bic.w");
      } else if (op === 0x02) {
        if (rn === 15) tracker.setConstant(rd, immVal, MASK32);
        else tracker.updateBitwise(rd, rn, "or", immVal, MASK32, "orr.w");
      } else if (op === 0x04) {
        tracker.updateBitwise(rd, rn, "xor", immVal, MASK32, "eor.w");
      } else if (rd < 15) {
        tracker.clobber(rd);
      }
      off += 4;
      continue;
    }
    // Thumb-2 BFC / BFI: hw1 = 11110 0 11011 0 Rn[3:0] (0xf360..0xf36f), (hw2 & 0x8000) === 0
    if ((hw1 & 0xfff0) === 0xf360 && (hw2 & 0x8000) === 0) {
      const rn = hw1 & 0x0f;
      const rd = (hw2 >>> 8) & 0x0f;
      const lsb = (((hw2 >>> 12) & 7) << 2) | ((hw2 >>> 6) & 3);
      const msb = hw2 & 0x1f;
      if (msb >= lsb) {
        const width = msb - lsb + 1;
        const fieldMask =
          (((1n << BigInt(width)) - 1n) << BigInt(lsb)) & MASK32;
        if (rn === 15) {
          // BFC Rd, #lsb, #width
          tracker.updateBitwise(rd, rd, "and_not", fieldMask, MASK32, "bfc");
        } else {
          const insConst = tracker.getConstant(rn);
          if (insConst !== undefined) {
            const shifted = (insConst << BigInt(lsb)) & fieldMask & MASK32;
            tracker.updateBitwise(rd, rd, "and_not", fieldMask, MASK32, "bfi");
            tracker.updateBitwise(rd, rd, "or", shifted, MASK32, "bfi");
          } else {
            tracker.clobber(rd);
          }
        }
      }
      lastFlagTest = null;
      off += 4;
      continue;
    }
    // Thumb-2 LDR/STR.W Rt, [Rn, #imm12]: 11111 00 0 1 size[6:5] L[4] Rn[3:0] | Rt[15:12] imm12[11:0]
    if ((hw1 & 0xff00) === 0xf800 && (hw1 & 0x0080) !== 0) {
      const sizeCode = (hw1 >>> 5) & 3;
      const isLoad = ((hw1 >>> 4) & 1) === 1;
      const rn = hw1 & 0x0f;
      const rt = (hw2 >>> 12) & 0x0f;
      const imm12 = hw2 & 0xfff;
      if (sizeCode <= 2 && rn < 15 && rt < 15) {
        const widthBytes: 1 | 2 | 4 =
          sizeCode === 0 ? 1 : sizeCode === 1 ? 2 : 4;
        const baseVal = tracker.getConstant(rn);
        lastFlagTest = null;
        if (baseVal !== undefined) {
          const targetAddr = (baseVal + BigInt(imm12)) & MASK32;
          const mnem = isLoad
            ? widthBytes === 1
              ? "ldrb.w"
              : widthBytes === 2
                ? "ldrh.w"
                : "ldr.w"
            : widthBytes === 1
              ? "strb.w"
              : widthBytes === 2
                ? "strh.w"
                : "str.w";
          if (!isLoad) {
            const bitband =
              widthBytes === 4 || widthBytes === 1
                ? invertCortexMBitband(targetAddr)
                : null;
            if (bitband !== null) {
              const written = tracker.getConstant(rt);
              pushEv({
                kind: "bitband_write",
                confidence: "derived",
                startOffset: off,
                endOffset: off + 4,
                startAddress: insnAddr,
                mnemonics: [mnem],
                aliasAddress: targetAddr,
                targetAddress: bitband.targetAddress,
                bitIndex: bitband.bitIndex,
                bitValue:
                  written === undefined ? null : (written & 1n) === 1n ? 1 : 0,
              });
              off += 4;
              continue;
            }
          }
          if (
            isCandidateMmioAddress(
              "arm-thumb",
              targetAddr,
              imageStart,
              imageEnd,
              isSvdMatch,
            )
          ) {
            if (isLoad) {
              tracker.recordLoad(rt, {
                loadOffset: off,
                loadEndOffset: off + 4,
                loadAddress: insnAddr,
                loadMnemonic: mnem,
                mmioAddress: targetAddr,
                widthBytes,
                clearMask: 0n,
                setMask: 0n,
                toggleMask: 0n,
                extraMnemonics: [],
                state: { consumed: false },
              });
            } else {
              const rmw = tracker.getLoad(rt);
              if (
                rmw !== undefined &&
                rmw.mmioAddress === targetAddr &&
                rmw.widthBytes === widthBytes &&
                (rmw.clearMask !== 0n ||
                  rmw.setMask !== 0n ||
                  rmw.toggleMask !== 0n)
              ) {
                rmw.state.consumed = true;
                pushEv({
                  kind: "mmio_rmw",
                  confidence: "observed",
                  startOffset: rmw.loadOffset,
                  endOffset: off + 4,
                  startAddress: rmw.loadAddress,
                  mnemonics: [rmw.loadMnemonic, ...rmw.extraMnemonics, mnem],
                  targetAddress: targetAddr,
                  widthBytes,
                  clearMask: rmw.clearMask,
                  setMask: rmw.setMask,
                  toggleMask: rmw.toggleMask,
                });
              } else {
                pushEv({
                  kind: "mmio_access",
                  confidence: "observed",
                  startOffset: off,
                  endOffset: off + 4,
                  startAddress: insnAddr,
                  mnemonics: [mnem],
                  targetAddress: targetAddr,
                  widthBytes,
                  direction: "write",
                  writeConstant: tracker.getConstant(rt) ?? null,
                });
              }
            }
            off += 4;
            continue;
          }
        }
        if (isLoad) tracker.clobber(rt);
        off += 4;
        continue;
      }
    }
    // Thumb-2 branches / calls: 11110 ... | 10 x 0 ... or 11 x 1 ...
    if ((hw1 & 0xf800) === 0xf000 && (hw2 & 0x8000) !== 0) {
      resetBlock();
      off += 4;
      continue;
    }
    lastFlagTest = null;
    off += 4;
  }

  tracker.flushPendingLoads((p) => {
    if (!haltedByLimit) emitStandalone(p);
  });
  return decoded;
}

function* decodeArmA32IdiomsSteps(
  fileBytes: Buffer,
  baseAddress: bigint,
  scanStart: number,
  scanEnd: number,
  imageStart: bigint,
  imageEnd: bigint,
  isSvdMatch: (a: bigint) => boolean,
  onEvent: (ev: RawIdiomEvent) => boolean,
): Generator<"step", number, void> {
  const tracker = new RegisterTracker();
  let lastFlagTest: PendingFlagTest | null = null;
  let decoded = 0;
  let nextYield = scanStart + YIELD_STEP_BYTES;
  let halted = false;
  const pushEv = (ev: RawIdiomEvent) => {
    if (!onEvent(ev)) halted = true;
  };
  const emitStandalone = (prov: RegLoadProvenance) =>
    pushEv({
      kind: "mmio_access",
      confidence: "observed",
      startOffset: prov.loadOffset,
      endOffset: prov.loadEndOffset,
      startAddress: prov.loadAddress,
      mnemonics: [prov.loadMnemonic],
      targetAddress: prov.mmioAddress,
      widthBytes: prov.widthBytes,
      direction: "read",
      writeConstant: null,
    });
  const resetBlock = () => {
    lastFlagTest = null;
    tracker.flushAndClear((p) => {
      if (!halted) emitStandalone(p);
    });
  };

  for (let off = scanStart; off + 4 <= scanEnd && !halted; off += 4) {
    if (off >= nextYield) {
      yield "step";
      nextYield = off + YIELD_STEP_BYTES;
    }
    const insn = readUint32At(fileBytes, off, true);
    const insnAddr = (baseAddress + BigInt(off)) & MASK32;
    decoded += 1;

    // Unconditional 0xf57ff0xx barriers: DSB (0x4f), DMB (0x5f), ISB (0x6f)
    if ((insn & 0xffff_ff00) >>> 0 === 0xf57f_f000) {
      const low = insn & 0xf0;
      if (low === 0x40 || low === 0x50 || low === 0x60) {
        const id = low === 0x40 ? "dsb" : low === 0x50 ? "dmb" : "isb";
        pushEv({
          kind: "cpu_intrinsic",
          confidence: "observed",
          startOffset: off,
          endOffset: off + 4,
          startAddress: insnAddr,
          mnemonics: [id],
          intrinsicId: id,
          operandName: null,
          immediateMask: null,
        });
      }
      continue;
    }
    // CPSID / CPSIE in A32: 0xf1080080 (cpsie i) / 0xf10c0080 (cpsid i)
    if (
      (insn & 0xfff1_fe00) >>> 0 === 0xf100_0000 &&
      ((insn >>> 18) & 3) >= 2
    ) {
      const disable = ((insn >>> 18) & 1) === 1;
      pushEv({
        kind: "cpu_intrinsic",
        confidence: "observed",
        startOffset: off,
        endOffset: off + 4,
        startAddress: insnAddr,
        mnemonics: [disable ? "cpsid" : "cpsie"],
        intrinsicId: disable ? "disable_irq" : "enable_irq",
        operandName: "cpsr_i",
        immediateMask: null,
      });
      continue;
    }

    const cond = (insn >>> 28) & 0x0f;
    // Branch B / BL: cond 101 L imm24
    if (((insn >>> 25) & 7) === 5) {
      const isLink = ((insn >>> 24) & 1) === 1;
      const disp = ((insn & 0x00ff_ffff) << 8) >> 6;
      const targetOff = off + 8 + disp;
      if (
        !isLink &&
        lastFlagTest !== null &&
        targetOff <= lastFlagTest.prov.loadOffset &&
        targetOff >= off - 20 &&
        (cond === 0x00 || cond === 0x01)
      ) {
        const p = lastFlagTest.prov;
        p.state.consumed = true;
        pushEv({
          kind: "mmio_poll",
          confidence: "inferred",
          startOffset: p.loadOffset,
          endOffset: off + 4,
          startAddress: p.loadAddress,
          mnemonics: [
            p.loadMnemonic,
            lastFlagTest.testMnemonic,
            cond === 0x00 ? "beq" : "bne",
          ],
          targetAddress: p.mmioAddress,
          widthBytes: p.widthBytes,
          testMask: lastFlagTest.testMask,
          waitUntilSet: cond === 0x00,
        });
      }
      resetBlock();
      continue;
    }
    if (cond !== 0x0e) {
      resetBlock();
      continue;
    }
    if ((insn & 0x0fff_fff0) === 0x012f_ff10) {
      // BX Rn
      resetBlock();
      continue;
    }
    // MOVW (0x03000000) / MOVT (0x03400000)
    if ((insn & 0x0fb0_0000) === 0x0300_0000) {
      const isTop = ((insn >>> 22) & 1) === 1;
      const rd = (insn >>> 12) & 0x0f;
      const imm16 = (((insn >>> 16) & 0x0f) << 12) | (insn & 0xfff);
      if (rd < 15) {
        if (!isTop) tracker.setConstant(rd, BigInt(imm16 >>> 0), MASK32);
        else {
          const low = tracker.getConstant(rd) ?? 0n;
          tracker.setConstant(
            rd,
            ((low & 0xffffn) | (BigInt(imm16 >>> 0) << 16n)) & MASK32,
            MASK32,
          );
        }
      }
      lastFlagTest = null;
      continue;
    }
    // Data-processing immediate: 001 opcode[24:21] S[20] Rn[19:16] Rd[15:12] rot[11:8] imm8[7:0]
    if (((insn >>> 25) & 7) === 1) {
      const opcode = (insn >>> 21) & 0x0f;
      const s = (insn >>> 20) & 1;
      const rn = (insn >>> 16) & 0x0f;
      const rd = (insn >>> 12) & 0x0f;
      const rot = ((insn >>> 8) & 0x0f) * 2;
      const imm = BigInt(ror32(insn & 0xff, rot));
      lastFlagTest = null;
      if (opcode === 0x08 && s === 1) {
        // TST Rn, #imm
        const prov = tracker.getLoad(rn);
        if (prov !== undefined) {
          lastFlagTest = { prov, testMask: imm, testMnemonic: "tst" };
        }
      } else if (opcode === 0x0d && rd < 15) {
        tracker.setConstant(rd, imm, MASK32);
      } else if (opcode === 0x0c && rd < 15) {
        tracker.updateBitwise(rd, rn, "or", imm, MASK32, "orr");
      } else if (opcode === 0x0e && rd < 15) {
        tracker.updateBitwise(rd, rn, "and_not", imm, MASK32, "bic");
      } else if (opcode === 0x00 && rd < 15) {
        if (s === 1) {
          const prov = tracker.getLoad(rn);
          if (prov !== undefined) {
            lastFlagTest = { prov, testMask: imm, testMnemonic: "ands" };
          }
        }
        tracker.updateBitwise(rd, rn, "and", imm, MASK32, "and");
      } else if (opcode === 0x01 && rd < 15) {
        tracker.updateBitwise(rd, rn, "xor", imm, MASK32, "eor");
      } else if (rd < 15) {
        tracker.clobber(rd);
      }
      continue;
    }
    // Single data transfer immediate: 010 P[24]=1 U[23] B[22] W[21]=0 L[20] Rn[19:16] Rt[15:12] imm12[11:0]
    if (
      ((insn >>> 25) & 7) === 2 &&
      ((insn >>> 24) & 1) === 1 &&
      ((insn >>> 21) & 1) === 0
    ) {
      const add = ((insn >>> 23) & 1) === 1;
      const isByte = ((insn >>> 22) & 1) === 1;
      const isLoad = ((insn >>> 20) & 1) === 1;
      const rn = (insn >>> 16) & 0x0f;
      const rt = (insn >>> 12) & 0x0f;
      const imm12 = insn & 0xfff;
      lastFlagTest = null;
      if (rn === 15 && isLoad && !isByte && rt < 15) {
        const pc = insnAddr + 8n;
        const poolAddr = add ? pc + BigInt(imm12) : pc - BigInt(imm12);
        const poolOff = Number(poolAddr - baseAddress);
        if (poolOff >= 0 && poolOff + 4 <= fileBytes.length) {
          tracker.setConstant(
            rt,
            BigInt(readUint32At(fileBytes, poolOff, true)),
            MASK32,
          );
        } else {
          tracker.clobber(rt);
        }
        continue;
      }
      if (rn < 15 && rt < 15) {
        const baseVal = tracker.getConstant(rn);
        const widthBytes: 1 | 4 = isByte ? 1 : 4;
        if (baseVal !== undefined) {
          const targetAddr =
            (add ? baseVal + BigInt(imm12) : baseVal - BigInt(imm12)) & MASK32;
          if (
            isCandidateMmioAddress(
              "arm-a32",
              targetAddr,
              imageStart,
              imageEnd,
              isSvdMatch,
            )
          ) {
            const mnem = isLoad
              ? isByte
                ? "ldrb"
                : "ldr"
              : isByte
                ? "strb"
                : "str";
            if (isLoad) {
              tracker.recordLoad(rt, {
                loadOffset: off,
                loadEndOffset: off + 4,
                loadAddress: insnAddr,
                loadMnemonic: mnem,
                mmioAddress: targetAddr,
                widthBytes,
                clearMask: 0n,
                setMask: 0n,
                toggleMask: 0n,
                extraMnemonics: [],
                state: { consumed: false },
              });
            } else {
              const rmw = tracker.getLoad(rt);
              if (
                rmw !== undefined &&
                rmw.mmioAddress === targetAddr &&
                rmw.widthBytes === widthBytes &&
                (rmw.clearMask !== 0n ||
                  rmw.setMask !== 0n ||
                  rmw.toggleMask !== 0n)
              ) {
                rmw.state.consumed = true;
                pushEv({
                  kind: "mmio_rmw",
                  confidence: "observed",
                  startOffset: rmw.loadOffset,
                  endOffset: off + 4,
                  startAddress: rmw.loadAddress,
                  mnemonics: [rmw.loadMnemonic, ...rmw.extraMnemonics, mnem],
                  targetAddress: targetAddr,
                  widthBytes,
                  clearMask: rmw.clearMask,
                  setMask: rmw.setMask,
                  toggleMask: rmw.toggleMask,
                });
              } else {
                pushEv({
                  kind: "mmio_access",
                  confidence: "observed",
                  startOffset: off,
                  endOffset: off + 4,
                  startAddress: insnAddr,
                  mnemonics: [mnem],
                  targetAddress: targetAddr,
                  widthBytes,
                  direction: "write",
                  writeConstant: tracker.getConstant(rt) ?? null,
                });
              }
            }
            continue;
          }
        }
        if (isLoad) tracker.clobber(rt);
      }
    }
  }
  tracker.flushPendingLoads((p) => {
    if (!halted) emitStandalone(p);
  });
  return decoded;
}

const decodeA64LogicalImm = (
  sf: number,
  n: number,
  immr: number,
  imms: number,
): bigint | null => {
  const len =
    n === 1
      ? 6
      : (imms & 0x20) === 0
        ? 5
        : (imms & 0x10) === 0
          ? 4
          : (imms & 0x08) === 0
            ? 3
            : (imms & 0x04) === 0
              ? 2
              : (imms & 0x02) === 0
                ? 1
                : 0;
  if (len === 0) return null;
  const esize = 1 << len;
  if (sf === 0 && esize > 32) return null;
  const levels = esize - 1;
  const s = imms & levels;
  if (s === levels) return null;
  const r = immr & levels;
  const welem = (1n << BigInt(s + 1)) - 1n;
  const maskElem = (1n << BigInt(esize)) - 1n;
  const rotated =
    r === 0
      ? welem
      : ((welem >> BigInt(r)) | (welem << BigInt(esize - r))) & maskElem;
  const totalBits = sf === 1 ? 64 : 32;
  let result = 0n;
  for (let pos = 0; pos < totalBits; pos += esize) {
    result |= rotated << BigInt(pos);
  }
  return result;
};

function* decodeArm64IdiomsSteps(
  fileBytes: Buffer,
  baseAddress: bigint,
  scanStart: number,
  scanEnd: number,
  imageStart: bigint,
  imageEnd: bigint,
  isSvdMatch: (a: bigint) => boolean,
  onEvent: (ev: RawIdiomEvent) => boolean,
): Generator<"step", number, void> {
  const tracker = new RegisterTracker();
  let decoded = 0;
  let nextYield = scanStart + YIELD_STEP_BYTES;
  let halted = false;
  const pushEv = (ev: RawIdiomEvent) => {
    if (!onEvent(ev)) halted = true;
  };
  const emitStandalone = (prov: RegLoadProvenance) =>
    pushEv({
      kind: "mmio_access",
      confidence: "observed",
      startOffset: prov.loadOffset,
      endOffset: prov.loadEndOffset,
      startAddress: prov.loadAddress,
      mnemonics: [prov.loadMnemonic],
      targetAddress: prov.mmioAddress,
      widthBytes: prov.widthBytes,
      direction: "read",
      writeConstant: null,
    });
  const resetBlock = () => {
    tracker.flushAndClear((p) => {
      if (!halted) emitStandalone(p);
    });
  };

  for (let off = scanStart; off + 4 <= scanEnd && !halted; off += 4) {
    if (off >= nextYield) {
      yield "step";
      nextYield = off + YIELD_STEP_BYTES;
    }
    const insn = readUint32At(fileBytes, off, true);
    const insnAddr = (baseAddress + BigInt(off)) & MASK64;
    decoded += 1;

    // Barriers: DSB (0xd503309f | CRm<<8), DMB (0xd50330bf | CRm<<8), ISB (0xd5033fdf)
    if ((insn & 0xffff_f09f) >>> 0 === 0xd503_309f) {
      const op2 = (insn >>> 5) & 7;
      if (op2 === 4 || op2 === 5 || op2 === 6) {
        const id = op2 === 4 ? "dsb" : op2 === 5 ? "dmb" : "isb";
        pushEv({
          kind: "cpu_intrinsic",
          confidence: "observed",
          startOffset: off,
          endOffset: off + 4,
          startAddress: insnAddr,
          mnemonics: [id],
          intrinsicId: id,
          operandName: null,
          immediateMask: null,
        });
      }
      continue;
    }
    if (insn === 0xd503_207f || insn === 0xd503_205f) {
      const isWfi = insn === 0xd503_207f;
      pushEv({
        kind: "cpu_intrinsic",
        confidence: "observed",
        startOffset: off,
        endOffset: off + 4,
        startAddress: insnAddr,
        mnemonics: [isWfi ? "wfi" : "wfe"],
        intrinsicId: isWfi ? "wfi" : "wfe",
        operandName: null,
        immediateMask: null,
      });
      continue;
    }
    // MSR DAIFSet / DAIFClr, #imm4: 0xd50340df (DAIFSet op2=6 -> 0xd50340df | crm<<8 | op2<<5)
    if (
      (insn & 0xffff_f0ff) >>> 0 === 0xd503_40df ||
      (insn & 0xffff_f0ff) >>> 0 === 0xd503_40ff
    ) {
      const isSet = (insn & 0xff) === 0xdf;
      const crm = (insn >>> 8) & 0x0f;
      pushEv({
        kind: "cpu_intrinsic",
        confidence: "observed",
        startOffset: off,
        endOffset: off + 4,
        startAddress: insnAddr,
        mnemonics: ["msr"],
        intrinsicId: isSet ? "disable_irq" : "enable_irq",
        operandName: isSet ? "daifset" : "daifclr",
        immediateMask: BigInt(crm),
      });
      continue;
    }

    // TBZ / TBNZ: b5[31] 011011 op[24] b40[23:19] imm14[18:5] Rt[4:0]
    if (((insn >>> 25) & 0x3f) === 0x1b) {
      const isTbnz = ((insn >>> 24) & 1) === 1;
      const bit = (((insn >>> 31) & 1) << 5) | ((insn >>> 19) & 0x1f);
      const imm14 = Number(signExtend(BigInt((insn >>> 5) & 0x3fff), 14)) * 4;
      const rt = insn & 0x1f;
      const targetOff = off + imm14;
      const prov = tracker.getLoad(rt);
      if (
        prov !== undefined &&
        targetOff <= prov.loadOffset &&
        targetOff >= off - 16
      ) {
        prov.state.consumed = true;
        pushEv({
          kind: "mmio_poll",
          confidence: "inferred",
          startOffset: prov.loadOffset,
          endOffset: off + 4,
          startAddress: prov.loadAddress,
          mnemonics: [prov.loadMnemonic, isTbnz ? "tbnz" : "tbz"],
          targetAddress: prov.mmioAddress,
          widthBytes: prov.widthBytes,
          testMask: 1n << BigInt(bit),
          waitUntilSet: !isTbnz,
        });
      }
      resetBlock();
      continue;
    }
    // B / BL / B.cond / CBZ / CBNZ / RET / BR / BLR
    if (
      ((insn >>> 26) & 0x1f) === 0x05 ||
      ((insn >>> 25) & 0x7f) === 0x2a ||
      ((insn >>> 25) & 0x3f) === 0x1a ||
      ((insn >>> 25) & 0x7f) === 0x6b
    ) {
      resetBlock();
      continue;
    }
    // ADRP Xd, page: 1 immlo[30:29] 10000 immhi[23:5] Rd[4:0]
    if ((insn & 0x9f00_0000) >>> 0 === 0x9000_0000) {
      const rd = insn & 0x1f;
      if (rd < 31) {
        const immlo = (insn >>> 29) & 3;
        const immhi = (insn >>> 5) & 0x7ffff;
        const pageDisp = signExtend(BigInt((immhi << 2) | immlo), 21) << 12n;
        const page = ((insnAddr & ~0xfffn) + pageDisp) & MASK64;
        tracker.setConstant(rd, page, MASK64);
      }
      continue;
    }
    // ADD Xd, Xn, #imm12: sf[31] 0 0 100010 sh[22] imm12[21:10] Rn[9:5] Rd[4:0]
    if ((insn & 0x7f80_0000) === 0x1100_0000) {
      const sf = (insn >>> 31) & 1;
      const sh = (insn >>> 22) & 1;
      const imm12 = BigInt((insn >>> 10) & 0xfff) << (sh === 1 ? 12n : 0n);
      const rn = (insn >>> 5) & 0x1f;
      const rd = insn & 0x1f;
      if (rd < 31) {
        const base = rn === 31 ? undefined : tracker.getConstant(rn);
        if (base !== undefined) {
          tracker.setConstant(rd, base + imm12, sf === 1 ? MASK64 : MASK32);
        } else {
          tracker.clobber(rd);
        }
      }
      continue;
    }
    // MOVZ Rd, #imm16, LSL #(hw*16): sf 10 100101 hw[22:21] imm16[20:5] Rd[4:0]
    if ((insn & 0x7f80_0000) === 0x5280_0000) {
      const sf = (insn >>> 31) & 1;
      const hw = (insn >>> 21) & 3;
      const imm16 = BigInt((insn >>> 5) & 0xffff);
      const rd = insn & 0x1f;
      if (rd < 31) {
        tracker.setConstant(
          rd,
          imm16 << BigInt(hw * 16),
          sf === 1 ? MASK64 : MASK32,
        );
      }
      continue;
    }
    // Logical immediate: sf opc[30:29] 100100 N[22] immr[21:16] imms[15:10] Rn[9:5] Rd[4:0]
    if ((insn & 0x1f80_0000) === 0x1200_0000) {
      const sf = (insn >>> 31) & 1;
      const opc = (insn >>> 29) & 3;
      const n = (insn >>> 22) & 1;
      const immr = (insn >>> 16) & 0x3f;
      const imms = (insn >>> 10) & 0x3f;
      const rn = (insn >>> 5) & 0x1f;
      const rd = insn & 0x1f;
      const mask = decodeA64LogicalImm(sf, n, immr, imms);
      const wMask = sf === 1 ? MASK64 : MASK32;
      if (mask !== null && rd < 31) {
        if (opc === 1 && rn === 31) {
          tracker.setConstant(rd, mask, wMask);
        } else if (opc === 0 || opc === 3) {
          tracker.updateBitwise(
            rd,
            rn,
            "and",
            mask,
            wMask,
            opc === 3 ? "ands" : "and",
          );
        } else if (opc === 1) {
          tracker.updateBitwise(rd, rn, "or", mask, wMask, "orr");
        } else if (opc === 2) {
          tracker.updateBitwise(rd, rn, "xor", mask, wMask, "eor");
        }
      } else if (rd < 31) {
        tracker.clobber(rd);
      }
      continue;
    }
    // Unsigned offset LDR/STR: size[31:30] 111 0 01 opc[23:22] imm12[21:10] Rn[9:5] Rt[4:0]
    if ((insn & 0x3b00_0000) === 0x3900_0000) {
      const sizeCode = (insn >>> 30) & 3;
      const opc = (insn >>> 22) & 3;
      const imm12 = (insn >>> 10) & 0xfff;
      const rn = (insn >>> 5) & 0x1f;
      const rt = insn & 0x1f;
      if (opc <= 1 && rn < 31 && rt < 31) {
        const isLoad = opc === 1;
        const widthBytes = (1 << sizeCode) as 1 | 2 | 4 | 8;
        const baseVal = tracker.getConstant(rn);
        if (baseVal !== undefined) {
          const targetAddr =
            (baseVal + BigInt(imm12) * BigInt(widthBytes)) & MASK64;
          if (
            isCandidateMmioAddress(
              "arm64",
              targetAddr,
              imageStart,
              imageEnd,
              isSvdMatch,
            )
          ) {
            const mnem = isLoad
              ? widthBytes === 1
                ? "ldrb"
                : widthBytes === 2
                  ? "ldrh"
                  : "ldr"
              : widthBytes === 1
                ? "strb"
                : widthBytes === 2
                  ? "strh"
                  : "str";
            if (isLoad) {
              tracker.recordLoad(rt, {
                loadOffset: off,
                loadEndOffset: off + 4,
                loadAddress: insnAddr,
                loadMnemonic: mnem,
                mmioAddress: targetAddr,
                widthBytes,
                clearMask: 0n,
                setMask: 0n,
                toggleMask: 0n,
                extraMnemonics: [],
                state: { consumed: false },
              });
            } else {
              const rmw = tracker.getLoad(rt);
              if (
                rmw !== undefined &&
                rmw.mmioAddress === targetAddr &&
                rmw.widthBytes === widthBytes &&
                (rmw.clearMask !== 0n ||
                  rmw.setMask !== 0n ||
                  rmw.toggleMask !== 0n)
              ) {
                rmw.state.consumed = true;
                pushEv({
                  kind: "mmio_rmw",
                  confidence: "observed",
                  startOffset: rmw.loadOffset,
                  endOffset: off + 4,
                  startAddress: rmw.loadAddress,
                  mnemonics: [rmw.loadMnemonic, ...rmw.extraMnemonics, mnem],
                  targetAddress: targetAddr,
                  widthBytes,
                  clearMask: rmw.clearMask,
                  setMask: rmw.setMask,
                  toggleMask: rmw.toggleMask,
                });
              } else {
                pushEv({
                  kind: "mmio_access",
                  confidence: "observed",
                  startOffset: off,
                  endOffset: off + 4,
                  startAddress: insnAddr,
                  mnemonics: [mnem],
                  targetAddress: targetAddr,
                  widthBytes,
                  direction: "write",
                  writeConstant: tracker.getConstant(rt) ?? null,
                });
              }
            }
            continue;
          }
        }
        if (isLoad) tracker.clobber(rt);
      }
    }
  }
  tracker.flushPendingLoads((p) => {
    if (!halted) emitStandalone(p);
  });
  return decoded;
}

function* decodeRiscvIdiomsSteps(
  fileBytes: Buffer,
  arch: "riscv32" | "riscv64",
  baseAddress: bigint,
  scanStart: number,
  scanEnd: number,
  imageStart: bigint,
  imageEnd: bigint,
  isSvdMatch: (a: bigint) => boolean,
  onEvent: (ev: RawIdiomEvent) => boolean,
): Generator<"step", number, void> {
  const is64 = arch === "riscv64";
  const addrMask = is64 ? MASK64 : MASK32;
  const tracker = new RegisterTracker();
  let decoded = 0;
  let nextYield = scanStart + YIELD_STEP_BYTES;
  let halted = false;
  const pushEv = (ev: RawIdiomEvent) => {
    if (!onEvent(ev)) halted = true;
  };
  const emitStandalone = (prov: RegLoadProvenance) =>
    pushEv({
      kind: "mmio_access",
      confidence: "observed",
      startOffset: prov.loadOffset,
      endOffset: prov.loadEndOffset,
      startAddress: prov.loadAddress,
      mnemonics: [prov.loadMnemonic],
      targetAddress: prov.mmioAddress,
      widthBytes: prov.widthBytes,
      direction: "read",
      writeConstant: null,
    });
  const resetBlock = () => {
    tracker.flushAndClear((p) => {
      if (!halted) emitStandalone(p);
    });
  };

  let off = scanStart;
  while (off + 2 <= scanEnd && !halted) {
    if (off >= nextYield) {
      yield "step";
      nextYield = off + YIELD_STEP_BYTES;
    }
    const hw = readUint16At(fileBytes, off, true);
    const insnAddr = (baseAddress + BigInt(off)) & addrMask;

    if ((hw & 3) !== 3) {
      // 16-bit RVC compressed instruction
      decoded += 1;
      const quadrant = hw & 3;
      const funct3 = (hw >>> 13) & 7;
      // C.J / C.BEQZ / C.BNEZ / C.JAL (RV32 only) / C.JR / C.JALR
      if (
        (quadrant === 1 &&
          (funct3 === 5 ||
            funct3 === 6 ||
            funct3 === 7 ||
            (!is64 && funct3 === 1))) ||
        (quadrant === 2 && funct3 === 4 && (hw & 0x7f) === 0x02)
      ) {
        if (quadrant === 1 && (funct3 === 6 || funct3 === 7)) {
          // C.BEQZ / C.BNEZ rs1', offset
          const rs1 = 8 + ((hw >>> 7) & 7);
          const imm =
            (((hw >>> 12) & 1) << 8) |
            (((hw >>> 5) & 3) << 6) |
            (((hw >>> 2) & 1) << 5) |
            (((hw >>> 10) & 3) << 3) |
            (((hw >>> 3) & 3) << 1);
          const disp = Number(signExtend(BigInt(imm), 9));
          const targetOff = off + disp;
          const prov = tracker.getLoad(rs1);
          if (
            prov !== undefined &&
            prov.clearMask !== 0n &&
            targetOff <= prov.loadOffset &&
            targetOff >= off - 16
          ) {
            const testMask = ~prov.clearMask & addrMask;
            prov.state.consumed = true;
            pushEv({
              kind: "mmio_poll",
              confidence: "inferred",
              startOffset: prov.loadOffset,
              endOffset: off + 2,
              startAddress: prov.loadAddress,
              mnemonics: [
                prov.loadMnemonic,
                ...prov.extraMnemonics,
                funct3 === 6 ? "c.beqz" : "c.bnez",
              ],
              targetAddress: prov.mmioAddress,
              widthBytes: prov.widthBytes,
              testMask,
              waitUntilSet: funct3 === 6,
            });
          }
        }
        resetBlock();
        off += 2;
        continue;
      }
      // C.LI rd, imm6: quadrant 1, funct3 = 2
      if (quadrant === 1 && funct3 === 2) {
        const rd = (hw >>> 7) & 0x1f;
        const imm = signExtend(
          BigInt((((hw >>> 12) & 1) << 5) | ((hw >>> 2) & 0x1f)),
          6,
        );
        if (rd !== 0) tracker.setConstant(rd, imm & addrMask, addrMask);
      }
      off += 2;
      continue;
    }

    if (off + 4 > scanEnd) break;
    const insn = readUint32At(fileBytes, off, true);
    decoded += 1;
    const opcode = insn & 0x7f;
    const rd = (insn >>> 7) & 0x1f;
    const funct3 = (insn >>> 12) & 7;
    const rs1 = (insn >>> 15) & 0x1f;
    const rs2 = (insn >>> 20) & 0x1f;

    // SYSTEM (0x73): WFI (0x10500073) and CSR ops (funct3 = 1..3, 5..7)
    if (opcode === 0x73) {
      if (insn === 0x1050_0073) {
        pushEv({
          kind: "cpu_intrinsic",
          confidence: "observed",
          startOffset: off,
          endOffset: off + 4,
          startAddress: insnAddr,
          mnemonics: ["wfi"],
          intrinsicId: "wfi",
          operandName: null,
          immediateMask: null,
        });
      } else if (funct3 >= 1 && funct3 !== 4) {
        const csr = (insn >>> 20) & 0xfff;
        const isImm = funct3 >= 5;
        const baseOp = isImm ? funct3 - 4 : funct3;
        const id =
          baseOp === 1 ? "csr_write" : baseOp === 2 ? "csr_set" : "csr_clear";
        const immVal = isImm
          ? BigInt(rs1)
          : rs1 === 0
            ? 0n
            : (tracker.getConstant(rs1) ?? null);
        if (rd !== 0) tracker.clobber(rd);
        pushEv({
          kind: "cpu_intrinsic",
          confidence: "observed",
          startOffset: off,
          endOffset: off + 4,
          startAddress: insnAddr,
          mnemonics: [
            isImm
              ? baseOp === 1
                ? "csrrwi"
                : baseOp === 2
                  ? "csrrsi"
                  : "csrrci"
              : baseOp === 1
                ? "csrrw"
                : baseOp === 2
                  ? "csrrs"
                  : "csrrc",
          ],
          intrinsicId: id,
          operandName: riscvCsrName(csr),
          immediateMask: immVal,
        });
      }
      off += 4;
      continue;
    }
    // MISC-MEM (0x0f): FENCE / FENCE.I
    if (opcode === 0x0f && (funct3 === 0 || funct3 === 1)) {
      pushEv({
        kind: "cpu_intrinsic",
        confidence: "observed",
        startOffset: off,
        endOffset: off + 4,
        startAddress: insnAddr,
        mnemonics: [funct3 === 0 ? "fence" : "fence.i"],
        intrinsicId: funct3 === 0 ? "fence" : "fence_i",
        operandName: null,
        immediateMask: null,
      });
      off += 4;
      continue;
    }
    // LUI (0x37)
    if (opcode === 0x37) {
      if (rd !== 0) {
        const upper32 = BigInt((insn & 0xffff_f000) >>> 0);
        const val = is64 ? signExtend(upper32, 32) : upper32;
        tracker.setConstant(rd, val & addrMask, addrMask);
      }
      off += 4;
      continue;
    }
    // OP-IMM (0x13): ADDI (0), XORI (4), ORI (6), ANDI (7)
    if (opcode === 0x13) {
      const imm12 = signExtend(BigInt((insn >>> 20) & 0xfff), 12);
      if (rd !== 0) {
        if (funct3 === 0) {
          if (rs1 === 0) {
            tracker.setConstant(rd, imm12 & addrMask, addrMask);
          } else {
            const base = tracker.getConstant(rs1);
            if (base !== undefined) {
              tracker.setConstant(rd, (base + imm12) & addrMask, addrMask);
            } else {
              tracker.clobber(rd);
            }
          }
        } else if (funct3 === 6) {
          tracker.updateBitwise(
            rd,
            rs1,
            "or",
            imm12 & addrMask,
            addrMask,
            "ori",
          );
        } else if (funct3 === 7) {
          tracker.updateBitwise(
            rd,
            rs1,
            "and",
            imm12 & addrMask,
            addrMask,
            "andi",
          );
        } else if (funct3 === 4) {
          tracker.updateBitwise(
            rd,
            rs1,
            "xor",
            imm12 & addrMask,
            addrMask,
            "xori",
          );
        } else {
          tracker.clobber(rd);
        }
      }
      off += 4;
      continue;
    }
    // OP (0x33): OR (funct3=6), AND (funct3=7), XOR (funct3=4) with constant rs2
    if (opcode === 0x33 && ((insn >>> 25) & 0x7f) === 0 && rd !== 0) {
      const c2 = rs2 === 0 ? 0n : tracker.getConstant(rs2);
      if (c2 !== undefined && (funct3 === 6 || funct3 === 7 || funct3 === 4)) {
        tracker.updateBitwise(
          rd,
          rs1,
          funct3 === 6 ? "or" : funct3 === 7 ? "and" : "xor",
          c2,
          addrMask,
          funct3 === 6 ? "or" : funct3 === 7 ? "and" : "xor",
        );
      } else {
        tracker.clobber(rd);
      }
      off += 4;
      continue;
    }
    // LOAD (0x03)
    if (opcode === 0x03) {
      const imm12 = signExtend(BigInt((insn >>> 20) & 0xfff), 12);
      const widthBytes: 1 | 2 | 4 | 8 | null =
        funct3 === 0 || funct3 === 4
          ? 1
          : funct3 === 1 || funct3 === 5
            ? 2
            : funct3 === 2 || funct3 === 6
              ? 4
              : is64 && funct3 === 3
                ? 8
                : null;
      if (widthBytes !== null && rd !== 0) {
        const baseVal = rs1 === 0 ? 0n : tracker.getConstant(rs1);
        if (baseVal !== undefined) {
          const targetAddr = (baseVal + imm12) & addrMask;
          if (
            isCandidateMmioAddress(
              arch,
              targetAddr,
              imageStart,
              imageEnd,
              isSvdMatch,
            )
          ) {
            const mnem =
              widthBytes === 1
                ? funct3 === 4
                  ? "lbu"
                  : "lb"
                : widthBytes === 2
                  ? funct3 === 5
                    ? "lhu"
                    : "lh"
                  : widthBytes === 4
                    ? funct3 === 6
                      ? "lwu"
                      : "lw"
                    : "ld";
            tracker.recordLoad(rd, {
              loadOffset: off,
              loadEndOffset: off + 4,
              loadAddress: insnAddr,
              loadMnemonic: mnem,
              mmioAddress: targetAddr,
              widthBytes,
              clearMask: 0n,
              setMask: 0n,
              toggleMask: 0n,
              extraMnemonics: [],
              state: { consumed: false },
            });
            off += 4;
            continue;
          }
        }
        tracker.clobber(rd);
      }
      off += 4;
      continue;
    }
    // STORE (0x23)
    if (opcode === 0x23) {
      const immS = signExtend(
        BigInt((((insn >>> 25) & 0x7f) << 5) | ((insn >>> 7) & 0x1f)),
        12,
      );
      const widthBytes: 1 | 2 | 4 | 8 | null =
        funct3 === 0
          ? 1
          : funct3 === 1
            ? 2
            : funct3 === 2
              ? 4
              : is64 && funct3 === 3
                ? 8
                : null;
      if (widthBytes !== null) {
        const baseVal = rs1 === 0 ? 0n : tracker.getConstant(rs1);
        if (baseVal !== undefined) {
          const targetAddr = (baseVal + immS) & addrMask;
          if (
            isCandidateMmioAddress(
              arch,
              targetAddr,
              imageStart,
              imageEnd,
              isSvdMatch,
            )
          ) {
            const mnem =
              widthBytes === 1
                ? "sb"
                : widthBytes === 2
                  ? "sh"
                  : widthBytes === 4
                    ? "sw"
                    : "sd";
            const rmw = rs2 === 0 ? undefined : tracker.getLoad(rs2);
            if (
              rmw !== undefined &&
              rmw.mmioAddress === targetAddr &&
              rmw.widthBytes === widthBytes &&
              (rmw.clearMask !== 0n ||
                rmw.setMask !== 0n ||
                rmw.toggleMask !== 0n)
            ) {
              rmw.state.consumed = true;
              pushEv({
                kind: "mmio_rmw",
                confidence: "observed",
                startOffset: rmw.loadOffset,
                endOffset: off + 4,
                startAddress: rmw.loadAddress,
                mnemonics: [rmw.loadMnemonic, ...rmw.extraMnemonics, mnem],
                targetAddress: targetAddr,
                widthBytes,
                clearMask: rmw.clearMask,
                setMask: rmw.setMask,
                toggleMask: rmw.toggleMask,
              });
            } else {
              const writeConst =
                rs2 === 0 ? 0n : (tracker.getConstant(rs2) ?? null);
              pushEv({
                kind: "mmio_access",
                confidence: "observed",
                startOffset: off,
                endOffset: off + 4,
                startAddress: insnAddr,
                mnemonics: [mnem],
                targetAddress: targetAddr,
                widthBytes,
                direction: "write",
                writeConstant: writeConst,
              });
            }
          }
        }
      }
      off += 4;
      continue;
    }
    // BRANCH (0x63): BEQ (0) / BNE (1)
    if (opcode === 0x63) {
      const bImm =
        (((insn >>> 31) & 1) << 12) |
        (((insn >>> 7) & 1) << 11) |
        (((insn >>> 25) & 0x3f) << 5) |
        (((insn >>> 8) & 0x0f) << 1);
      const disp = Number(signExtend(BigInt(bImm), 13));
      const targetOff = off + disp;
      if ((funct3 === 0 || funct3 === 1) && rs2 === 0) {
        const prov = tracker.getLoad(rs1);
        if (
          prov !== undefined &&
          prov.clearMask !== 0n &&
          targetOff <= prov.loadOffset &&
          targetOff >= off - 20
        ) {
          const widthMask = (1n << BigInt(prov.widthBytes * 8)) - 1n;
          const testMask = ~prov.clearMask & widthMask;
          if (testMask !== 0n) {
            prov.state.consumed = true;
            pushEv({
              kind: "mmio_poll",
              confidence: "inferred",
              startOffset: prov.loadOffset,
              endOffset: off + 4,
              startAddress: prov.loadAddress,
              mnemonics: [
                prov.loadMnemonic,
                ...prov.extraMnemonics,
                funct3 === 0 ? "beq" : "bne",
              ],
              targetAddress: prov.mmioAddress,
              widthBytes: prov.widthBytes,
              testMask,
              waitUntilSet: funct3 === 0,
            });
          }
        }
      }
      resetBlock();
      off += 4;
      continue;
    }
    if (opcode === 0x6f || opcode === 0x67) {
      resetBlock();
      off += 4;
      continue;
    }
    if (rd !== 0) tracker.clobber(rd);
    off += 4;
  }
  tracker.flushPendingLoads((p) => {
    if (!halted) emitStandalone(p);
  });
  return decoded;
}

/** Decode machine-code instructions into raw low-level hardware idiom events. */
export function* decodeHardwareIdiomsStreamSteps(options: {
  readonly fileBytes: Buffer;
  readonly architecture: FirmwareHardwareIdiomArch;
  readonly baseAddress: bigint;
  readonly scanStart: number;
  readonly scanEnd: number;
  readonly imageRange?: { readonly start: bigint; readonly end: bigint };
  readonly isSvdMatch: (addr: bigint) => boolean;
  readonly onEvent: (ev: RawIdiomEvent) => boolean;
}): Generator<"step", number, void> {
  const {
    fileBytes,
    architecture,
    baseAddress,
    scanStart,
    scanEnd,
    imageRange,
    isSvdMatch,
    onEvent,
  } = options;
  const imageStart = imageRange?.start ?? baseAddress;
  const imageEnd = imageRange?.end ?? baseAddress + BigInt(fileBytes.length);
  if (architecture === "arm-thumb") {
    return yield* decodeArmThumbIdiomsSteps(
      fileBytes,
      baseAddress,
      scanStart,
      scanEnd,
      imageStart,
      imageEnd,
      isSvdMatch,
      onEvent,
    );
  }
  if (architecture === "arm-a32") {
    return yield* decodeArmA32IdiomsSteps(
      fileBytes,
      baseAddress,
      scanStart,
      scanEnd,
      imageStart,
      imageEnd,
      isSvdMatch,
      onEvent,
    );
  }
  if (architecture === "arm64") {
    return yield* decodeArm64IdiomsSteps(
      fileBytes,
      baseAddress,
      scanStart,
      scanEnd,
      imageStart,
      imageEnd,
      isSvdMatch,
      onEvent,
    );
  }
  return yield* decodeRiscvIdiomsSteps(
    fileBytes,
    architecture,
    baseAddress,
    scanStart,
    scanEnd,
    imageStart,
    imageEnd,
    isSvdMatch,
    onEvent,
  );
}
