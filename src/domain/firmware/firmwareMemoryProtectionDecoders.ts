import { readUint16At, readUint32At } from "../binaryContainer.js";
import type { MemoryProtectionArchitecture } from "./firmwareMemoryProtection.js";

export type ArmMpuRegWriteEvent = {
  readonly kind: "arm_mpu_mmio";
  readonly insnAddress: bigint;
  readonly isNonSecureAlias: boolean;
  /** Offset relative to 0xE000ED90 (or 0xE002ED90), in 0x00..0x34. */
  readonly mpuOffset: number;
  readonly value: number | null;
  readonly clearMask: number;
  readonly setMask: number;
};

export type RiscvPmpCsrWriteEvent = {
  readonly kind: "riscv_pmp_csr";
  readonly insnAddress: bigint;
  readonly csrAddress: number;
  readonly csrKind: "pmpcfg" | "pmpaddr";
  readonly csrIndex: number;
  readonly op: "write" | "set" | "clear";
  readonly operand: bigint | null;
};

export type ProtectionWriteEvent = ArmMpuRegWriteEvent | RiscvPmpCsrWriteEvent;

export interface DecodedMemoryProtectionStream {
  readonly decodedInstructions: number;
  readonly events: readonly ProtectionWriteEvent[];
  readonly barriers: {
    readonly dsb: boolean;
    readonly isb: boolean;
    readonly fence_i: boolean;
  };
}

const MASK32 = 0xffff_ffffn;
const MASK64 = 0xffff_ffff_ffff_ffffn;
const YIELD_STEP_BYTES = 32_768;

const MPU_SECURE_BASE = 0xe000_ed90;
const MPU_NONSECURE_BASE = 0xe002_ed90;
const MPU_SPAN_BYTES = 0x38;

const classifyArmMpuAddress = (
  addr32: number,
): {
  readonly mpuOffset: number;
  readonly isNonSecureAlias: boolean;
} | null => {
  const u = addr32 >>> 0;
  if (
    u >= MPU_SECURE_BASE &&
    u < MPU_SECURE_BASE + MPU_SPAN_BYTES &&
    (u & 3) === 0
  ) {
    return { mpuOffset: u - MPU_SECURE_BASE, isNonSecureAlias: false };
  }
  if (
    u >= MPU_NONSECURE_BASE &&
    u < MPU_NONSECURE_BASE + MPU_SPAN_BYTES &&
    (u & 3) === 0
  ) {
    return { mpuOffset: u - MPU_NONSECURE_BASE, isNonSecureAlias: true };
  }
  return null;
};

const ror32 = (val: number, rot: number): number => {
  const s = rot & 31;
  return s === 0 ? val >>> 0 : ((val >>> s) | (val << (32 - s))) >>> 0;
};

const decodeThumbModImm = (imm12: number): number => {
  if ((imm12 & 0xc00) === 0) {
    const imm8 = imm12 & 0xff;
    switch ((imm12 >>> 8) & 3) {
      case 0:
        return imm8 >>> 0;
      case 1:
        return ((imm8 << 16) | imm8) >>> 0;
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

interface ArmRegVal {
  value: number | null;
  mmioMpuOffset: number | null;
  mmioNonSecure: boolean;
  clearMask: number;
  setMask: number;
}

const emptyArmRegs = (): ArmRegVal[] =>
  Array.from({ length: 16 }, () => ({
    value: null,
    mmioMpuOffset: null,
    mmioNonSecure: false,
    clearMask: 0,
    setMask: 0,
  }));

const setArmConst = (regs: ArmRegVal[], rd: number, val: number): void => {
  if (rd < 0 || rd >= 15) return;
  regs[rd] = {
    value: val >>> 0,
    mmioMpuOffset: null,
    mmioNonSecure: false,
    clearMask: 0,
    setMask: 0,
  };
};

const clearArmRegs = (regs: ArmRegVal[]): void => {
  for (let i = 0; i < 16; i += 1) {
    regs[i] = {
      value: null,
      mmioMpuOffset: null,
      mmioNonSecure: false,
      clearMask: 0,
      setMask: 0,
    };
  }
};

const emitArmMpuStore = (
  events: ProtectionWriteEvent[],
  insnAddress: bigint,
  targetAddr: number,
  rtState: ArmRegVal,
): void => {
  const mpu = classifyArmMpuAddress(targetAddr);
  if (mpu === null) return;
  if (rtState.value !== null) {
    events.push({
      kind: "arm_mpu_mmio",
      insnAddress,
      isNonSecureAlias: mpu.isNonSecureAlias,
      mpuOffset: mpu.mpuOffset,
      value: rtState.value >>> 0,
      clearMask: 0xffff_ffff,
      setMask: rtState.value >>> 0,
    });
    return;
  }
  if (
    rtState.mmioMpuOffset === mpu.mpuOffset &&
    rtState.mmioNonSecure === mpu.isNonSecureAlias &&
    (rtState.clearMask !== 0 || rtState.setMask !== 0)
  ) {
    events.push({
      kind: "arm_mpu_mmio",
      insnAddress,
      isNonSecureAlias: mpu.isNonSecureAlias,
      mpuOffset: mpu.mpuOffset,
      value: null,
      clearMask: rtState.clearMask >>> 0,
      setMask: rtState.setMask >>> 0,
    });
  }
};

function* decodeArmThumbStream(
  windowBytes: Uint8Array,
  windowFileStart: number,
  scanStart: number,
  scanEnd: number,
  baseAddress: bigint,
): Generator<undefined, DecodedMemoryProtectionStream, void> {
  const regs = emptyArmRegs();
  const events: ProtectionWriteEvent[] = [];
  let decodedInstructions = 0;
  let dsb = false;
  let isb = false;
  let offset = scanStart;
  let sinceYield = 0;

  const readLit32 = (targetFileOff: number): number | null => {
    const rel = targetFileOff - windowFileStart;
    if (rel < 0 || rel + 4 > windowBytes.byteLength) return null;
    return readUint32At(windowBytes, rel, true) ?? null;
  };

  while (offset + 2 <= scanEnd) {
    const rel = offset - windowFileStart;
    const hw1 = readUint16At(windowBytes, rel, true);
    if (hw1 === undefined) break;
    const insnAddr = baseAddress + BigInt(offset);
    const is32Bit =
      (hw1 & 0xf800) === 0xe800 ||
      (hw1 & 0xf800) === 0xf000 ||
      (hw1 & 0xf800) === 0xf800;

    if (is32Bit) {
      if (offset + 4 > scanEnd) break;
      const hw2 = readUint16At(windowBytes, rel + 2, true);
      if (hw2 === undefined) break;
      decodedInstructions += 1;
      sinceYield += 4;

      if (hw1 === 0xf3bf && (hw2 & 0xfff0) === 0x8f40) {
        dsb = true;
      } else if (hw1 === 0xf3bf && (hw2 & 0xfff0) === 0x8f60) {
        isb = true;
      } else if ((hw1 & 0xff7f) === 0xf85f) {
        // LDR.W Rt, [PC, #+-imm12]
        const add = (hw1 & 0x0080) !== 0;
        const rt = (hw2 >>> 12) & 0xf;
        const imm12 = hw2 & 0xfff;
        const pcAligned = (offset + 4) & ~3;
        const litOff = add ? pcAligned + imm12 : pcAligned - imm12;
        const loaded = readLit32(litOff);
        if (loaded !== null) setArmConst(regs, rt, loaded);
      } else if ((hw1 & 0xfbf0) === 0xf240 && (hw2 & 0x8000) === 0) {
        // MOVW Rd, #imm16
        const i = (hw1 >>> 10) & 1;
        const imm4 = hw1 & 0xf;
        const imm3 = (hw2 >>> 12) & 0x7;
        const rd = (hw2 >>> 8) & 0xf;
        const imm8 = hw2 & 0xff;
        const imm16 = (imm4 << 12) | (i << 11) | (imm3 << 8) | imm8;
        setArmConst(regs, rd, imm16);
      } else if ((hw1 & 0xfbf0) === 0xf2c0 && (hw2 & 0x8000) === 0) {
        // MOVT Rd, #imm16
        const i = (hw1 >>> 10) & 1;
        const imm4 = hw1 & 0xf;
        const imm3 = (hw2 >>> 12) & 0x7;
        const rd = (hw2 >>> 8) & 0xf;
        const imm8 = hw2 & 0xff;
        const imm16 = (imm4 << 12) | (i << 11) | (imm3 << 8) | imm8;
        const prev = regs[rd]?.value ?? 0;
        setArmConst(regs, rd, (((imm16 << 16) >>> 0) | (prev & 0xffff)) >>> 0);
      } else if ((hw1 & 0xfbef) === 0xf04f && (hw2 & 0x8000) === 0) {
        // MOV.W Rd, #mod_imm12
        const i = (hw1 >>> 10) & 1;
        const imm3 = (hw2 >>> 12) & 0x7;
        const rd = (hw2 >>> 8) & 0xf;
        const imm8 = hw2 & 0xff;
        const imm = decodeThumbModImm((i << 11) | (imm3 << 8) | imm8);
        setArmConst(regs, rd, imm);
      } else if (
        (hw1 & 0xfbe0) === 0xf040 &&
        (hw1 & 0xf) !== 0xf &&
        (hw2 & 0x8000) === 0
      ) {
        // ORR.W Rd, Rn, #mod_imm12
        const rn = hw1 & 0xf;
        const i = (hw1 >>> 10) & 1;
        const imm3 = (hw2 >>> 12) & 0x7;
        const rd = (hw2 >>> 8) & 0xf;
        const imm8 = hw2 & 0xff;
        const imm = decodeThumbModImm((i << 11) | (imm3 << 8) | imm8);
        const src = regs[rn]!;
        if (src.value !== null) {
          setArmConst(regs, rd, (src.value | imm) >>> 0);
        } else if (src.mmioMpuOffset !== null && rd < 15) {
          regs[rd] = {
            value: null,
            mmioMpuOffset: src.mmioMpuOffset,
            mmioNonSecure: src.mmioNonSecure,
            clearMask: src.clearMask,
            setMask: (src.setMask | imm) >>> 0,
          };
        }
      } else if ((hw1 & 0xfbe0) === 0xf020 && (hw2 & 0x8000) === 0) {
        // BIC.W Rd, Rn, #mod_imm12
        const rn = hw1 & 0xf;
        const i = (hw1 >>> 10) & 1;
        const imm3 = (hw2 >>> 12) & 0x7;
        const rd = (hw2 >>> 8) & 0xf;
        const imm8 = hw2 & 0xff;
        const imm = decodeThumbModImm((i << 11) | (imm3 << 8) | imm8);
        const src = regs[rn]!;
        if (src.value !== null) {
          setArmConst(regs, rd, (src.value & ~imm) >>> 0);
        } else if (src.mmioMpuOffset !== null && rd < 15) {
          regs[rd] = {
            value: null,
            mmioMpuOffset: src.mmioMpuOffset,
            mmioNonSecure: src.mmioNonSecure,
            clearMask: (src.clearMask | imm) >>> 0,
            setMask: (src.setMask & ~imm) >>> 0,
          };
        }
      } else if ((hw1 & 0xfff0) === 0xf8d0) {
        // LDR.W Rt, [Rn, #imm12]
        const rn = hw1 & 0xf;
        const rt = (hw2 >>> 12) & 0xf;
        const imm12 = hw2 & 0xfff;
        const baseVal = regs[rn]?.value ?? null;
        if (baseVal !== null && rt < 15) {
          const mpu = classifyArmMpuAddress((baseVal + imm12) >>> 0);
          regs[rt] =
            mpu === null
              ? {
                  value: null,
                  mmioMpuOffset: null,
                  mmioNonSecure: false,
                  clearMask: 0,
                  setMask: 0,
                }
              : {
                  value: null,
                  mmioMpuOffset: mpu.mpuOffset,
                  mmioNonSecure: mpu.isNonSecureAlias,
                  clearMask: 0,
                  setMask: 0,
                };
        }
      } else if ((hw1 & 0xfff0) === 0xf8c0) {
        // STR.W Rt, [Rn, #imm12]
        const rn = hw1 & 0xf;
        const rt = (hw2 >>> 12) & 0xf;
        const imm12 = hw2 & 0xfff;
        const baseVal = regs[rn]?.value ?? null;
        if (baseVal !== null) {
          emitArmMpuStore(events, insnAddr, (baseVal + imm12) >>> 0, regs[rt]!);
        }
      } else if ((hw1 & 0xffd0) === 0xe880) {
        // STMIA.W Rn(!), {reglist}
        const writeback = (hw1 & 0x0020) !== 0;
        const rn = hw1 & 0xf;
        const regList = hw2 & 0x5fff;
        const baseVal = regs[rn]?.value ?? null;
        if (baseVal !== null) {
          let cursor = baseVal >>> 0;
          for (let r = 0; r < 15; r += 1) {
            if ((regList & (1 << r)) !== 0) {
              emitArmMpuStore(events, insnAddr, cursor, regs[r]!);
              cursor = (cursor + 4) >>> 0;
            }
          }
          if (writeback && rn < 15) setArmConst(regs, rn, cursor);
        }
      } else if ((hw1 & 0xf800) === 0xf000 && (hw2 & 0x8000) !== 0) {
        // B.W / BL
        if ((hw2 & 0x5000) === 0x1000) clearArmRegs(regs);
      }

      offset += 4;
    } else {
      decodedInstructions += 1;
      sinceYield += 2;

      if ((hw1 & 0xf800) === 0x4800) {
        // LDR Rt, [PC, #imm8*4]
        const rt = (hw1 >>> 8) & 0x7;
        const imm8 = (hw1 & 0xff) * 4;
        const pcAligned = (offset + 4) & ~3;
        const loaded = readLit32(pcAligned + imm8);
        if (loaded !== null) setArmConst(regs, rt, loaded);
      } else if ((hw1 & 0xf800) === 0x2000) {
        // MOVS Rd, #imm8
        const rd = (hw1 >>> 8) & 0x7;
        setArmConst(regs, rd, hw1 & 0xff);
      } else if ((hw1 & 0xf800) === 0x0000 && (hw1 & 0x07c0) !== 0) {
        // LSLS Rd, Rm, #imm5
        const imm5 = (hw1 >>> 6) & 0x1f;
        const rm = (hw1 >>> 3) & 0x7;
        const rd = hw1 & 0x7;
        const rmVal = regs[rm]?.value ?? null;
        if (rmVal !== null) setArmConst(regs, rd, (rmVal << imm5) >>> 0);
      } else if ((hw1 & 0xfc00) === 0x4000 && ((hw1 >>> 6) & 0xf) === 0xc) {
        // ORRS Rdn, Rm
        const rm = (hw1 >>> 3) & 0x7;
        const rdn = hw1 & 0x7;
        const rmVal = regs[rm]?.value ?? null;
        const rdnState = regs[rdn]!;
        if (rmVal !== null && rdnState.value !== null) {
          setArmConst(regs, rdn, (rdnState.value | rmVal) >>> 0);
        } else if (rmVal !== null && rdnState.mmioMpuOffset !== null) {
          regs[rdn] = {
            ...rdnState,
            setMask: (rdnState.setMask | rmVal) >>> 0,
          };
        }
      } else if ((hw1 & 0xfc00) === 0x4000 && ((hw1 >>> 6) & 0xf) === 0xe) {
        // BICS Rdn, Rm
        const rm = (hw1 >>> 3) & 0x7;
        const rdn = hw1 & 0x7;
        const rmVal = regs[rm]?.value ?? null;
        const rdnState = regs[rdn]!;
        if (rmVal !== null && rdnState.value !== null) {
          setArmConst(regs, rdn, (rdnState.value & ~rmVal) >>> 0);
        } else if (rmVal !== null && rdnState.mmioMpuOffset !== null) {
          regs[rdn] = {
            ...rdnState,
            clearMask: (rdnState.clearMask | rmVal) >>> 0,
            setMask: (rdnState.setMask & ~rmVal) >>> 0,
          };
        }
      } else if ((hw1 & 0xf800) === 0x3000) {
        // ADDS Rdn, #imm8
        const rdn = (hw1 >>> 8) & 0x7;
        const prev = regs[rdn]?.value ?? null;
        if (prev !== null) setArmConst(regs, rdn, (prev + (hw1 & 0xff)) >>> 0);
      } else if ((hw1 & 0xf800) === 0x6800) {
        // LDR Rt, [Rn, #imm5*4]
        const imm = ((hw1 >>> 6) & 0x1f) * 4;
        const rn = (hw1 >>> 3) & 0x7;
        const rt = hw1 & 0x7;
        const baseVal = regs[rn]?.value ?? null;
        if (baseVal !== null) {
          const mpu = classifyArmMpuAddress((baseVal + imm) >>> 0);
          regs[rt] =
            mpu === null
              ? {
                  value: null,
                  mmioMpuOffset: null,
                  mmioNonSecure: false,
                  clearMask: 0,
                  setMask: 0,
                }
              : {
                  value: null,
                  mmioMpuOffset: mpu.mpuOffset,
                  mmioNonSecure: mpu.isNonSecureAlias,
                  clearMask: 0,
                  setMask: 0,
                };
        }
      } else if ((hw1 & 0xf800) === 0x6000) {
        // STR Rt, [Rn, #imm5*4]
        const imm = ((hw1 >>> 6) & 0x1f) * 4;
        const rn = (hw1 >>> 3) & 0x7;
        const rt = hw1 & 0x7;
        const baseVal = regs[rn]?.value ?? null;
        if (baseVal !== null) {
          emitArmMpuStore(events, insnAddr, (baseVal + imm) >>> 0, regs[rt]!);
        }
      } else if ((hw1 & 0xf800) === 0xc000) {
        // STMIA Rn!, {reglist8}
        const rn = (hw1 >>> 8) & 0x7;
        const regList = hw1 & 0xff;
        const baseVal = regs[rn]?.value ?? null;
        if (baseVal !== null) {
          let cursor = baseVal >>> 0;
          for (let r = 0; r < 8; r += 1) {
            if ((regList & (1 << r)) !== 0) {
              emitArmMpuStore(events, insnAddr, cursor, regs[r]!);
              cursor = (cursor + 4) >>> 0;
            }
          }
          setArmConst(regs, rn, cursor);
        }
      } else if (
        (hw1 & 0xff80) === 0x4700 ||
        (hw1 & 0xff00) === 0xbd00 ||
        (hw1 & 0xf800) === 0xe000
      ) {
        clearArmRegs(regs);
      }

      offset += 2;
    }

    if (sinceYield >= YIELD_STEP_BYTES) {
      sinceYield = 0;
      yield;
    }
  }

  return {
    decodedInstructions,
    events,
    barriers: { dsb, isb, fence_i: false },
  };
}

function* decodeArmA32Stream(
  windowBytes: Uint8Array,
  windowFileStart: number,
  scanStart: number,
  scanEnd: number,
  baseAddress: bigint,
): Generator<undefined, DecodedMemoryProtectionStream, void> {
  const regs = emptyArmRegs();
  const events: ProtectionWriteEvent[] = [];
  let decodedInstructions = 0;
  let dsb = false;
  let isb = false;
  let sinceYield = 0;

  const readLit32 = (targetFileOff: number): number | null => {
    const rel = targetFileOff - windowFileStart;
    if (rel < 0 || rel + 4 > windowBytes.byteLength) return null;
    return readUint32At(windowBytes, rel, true) ?? null;
  };

  for (let offset = scanStart; offset + 4 <= scanEnd; offset += 4) {
    const word = readUint32At(windowBytes, offset - windowFileStart, true);
    if (word === undefined) break;
    decodedInstructions += 1;
    sinceYield += 4;
    const insnAddr = baseAddress + BigInt(offset);

    if ((word & 0xffff_fff0) === 0xf57f_f040) {
      dsb = true;
    } else if ((word & 0xffff_fff0) === 0xf57f_f060) {
      isb = true;
    } else {
      const cond = (word >>> 28) & 0xf;
      if (cond !== 0xf) {
        const op1 = (word >>> 20) & 0xff;
        if ((op1 & 0xf5) === 0x51 && ((word >>> 16) & 0xf) === 0xf) {
          // LDR Rd, [PC, #+-imm12]
          const up = (word & 0x0080_0000) !== 0;
          const rd = (word >>> 12) & 0xf;
          const imm12 = word & 0xfff;
          const pcVal = offset + 8;
          const litOff = up ? pcVal + imm12 : pcVal - imm12;
          const loaded = readLit32(litOff);
          if (loaded !== null) setArmConst(regs, rd, loaded);
        } else if ((word & 0x0ff0_0000) === 0x0300_0000) {
          // MOVW Rd, #imm16
          const rd = (word >>> 12) & 0xf;
          const imm16 = (((word >>> 16) & 0xf) << 12) | (word & 0xfff);
          setArmConst(regs, rd, imm16);
        } else if ((word & 0x0ff0_0000) === 0x0340_0000) {
          // MOVT Rd, #imm16
          const rd = (word >>> 12) & 0xf;
          const imm16 = (((word >>> 16) & 0xf) << 12) | (word & 0xfff);
          const prev = regs[rd]?.value ?? 0;
          setArmConst(
            regs,
            rd,
            (((imm16 << 16) >>> 0) | (prev & 0xffff)) >>> 0,
          );
        } else if ((word & 0x0fe0_0000) === 0x03a0_0000) {
          // MOV Rd, #rot_imm
          const rd = (word >>> 12) & 0xf;
          const rot = ((word >>> 8) & 0xf) * 2;
          setArmConst(regs, rd, ror32(word & 0xff, rot));
        } else if ((word & 0x0fe0_0000) === 0x0380_0000) {
          // ORR Rd, Rn, #rot_imm
          const rn = (word >>> 16) & 0xf;
          const rd = (word >>> 12) & 0xf;
          const imm = ror32(word & 0xff, ((word >>> 8) & 0xf) * 2);
          const src = regs[rn]!;
          if (src.value !== null) {
            setArmConst(regs, rd, (src.value | imm) >>> 0);
          } else if (src.mmioMpuOffset !== null && rd < 15) {
            regs[rd] = {
              ...src,
              setMask: (src.setMask | imm) >>> 0,
            };
          }
        } else if ((word & 0x0fe0_0000) === 0x03c0_0000) {
          // BIC Rd, Rn, #rot_imm
          const rn = (word >>> 16) & 0xf;
          const rd = (word >>> 12) & 0xf;
          const imm = ror32(word & 0xff, ((word >>> 8) & 0xf) * 2);
          const src = regs[rn]!;
          if (src.value !== null) {
            setArmConst(regs, rd, (src.value & ~imm) >>> 0);
          } else if (src.mmioMpuOffset !== null && rd < 15) {
            regs[rd] = {
              ...src,
              clearMask: (src.clearMask | imm) >>> 0,
              setMask: (src.setMask & ~imm) >>> 0,
            };
          }
        } else if ((word & 0x0f70_0000) === 0x0510_0000) {
          // LDR Rd, [Rn, #+-imm12]
          const up = (word & 0x0080_0000) !== 0;
          const rn = (word >>> 16) & 0xf;
          const rd = (word >>> 12) & 0xf;
          const imm12 = word & 0xfff;
          const baseVal = regs[rn]?.value ?? null;
          if (baseVal !== null && rd < 15) {
            const addr = up ? (baseVal + imm12) >>> 0 : (baseVal - imm12) >>> 0;
            const mpu = classifyArmMpuAddress(addr);
            regs[rd] =
              mpu === null
                ? {
                    value: null,
                    mmioMpuOffset: null,
                    mmioNonSecure: false,
                    clearMask: 0,
                    setMask: 0,
                  }
                : {
                    value: null,
                    mmioMpuOffset: mpu.mpuOffset,
                    mmioNonSecure: mpu.isNonSecureAlias,
                    clearMask: 0,
                    setMask: 0,
                  };
          }
        } else if ((word & 0x0f70_0000) === 0x0500_0000) {
          // STR Rd, [Rn, #+-imm12]
          const up = (word & 0x0080_0000) !== 0;
          const rn = (word >>> 16) & 0xf;
          const rd = (word >>> 12) & 0xf;
          const imm12 = word & 0xfff;
          const baseVal = regs[rn]?.value ?? null;
          if (baseVal !== null) {
            const addr = up ? (baseVal + imm12) >>> 0 : (baseVal - imm12) >>> 0;
            emitArmMpuStore(events, insnAddr, addr, regs[rd]!);
          }
        } else if ((word & 0x0fff_fff0) === 0x012f_ff10) {
          clearArmRegs(regs);
        }
      }
    }

    if (sinceYield >= YIELD_STEP_BYTES) {
      sinceYield = 0;
      yield;
    }
  }

  return {
    decodedInstructions,
    events,
    barriers: { dsb, isb, fence_i: false },
  };
}

const signExtendBig = (val: bigint, bits: number): bigint => {
  const signBit = 1n << BigInt(bits - 1);
  const mask = (1n << BigInt(bits)) - 1n;
  const v = val & mask;
  return (v & signBit) !== 0n ? v - (1n << BigInt(bits)) : v;
};

function* decodeRiscvStream(
  windowBytes: Uint8Array,
  windowFileStart: number,
  scanStart: number,
  scanEnd: number,
  baseAddress: bigint,
  is64Bit: boolean,
): Generator<undefined, DecodedMemoryProtectionStream, void> {
  const mask = is64Bit ? MASK64 : MASK32;
  const regs: (bigint | null)[] = Array.from({ length: 32 }, (_, idx) =>
    idx === 0 ? 0n : null,
  );
  const setReg = (rd: number, val: bigint | null): void => {
    if (rd === 0) return;
    regs[rd] = val === null ? null : val & mask;
  };
  const clearRegs = (): void => {
    for (let i = 1; i < 32; i += 1) regs[i] = null;
  };

  const events: ProtectionWriteEvent[] = [];
  let decodedInstructions = 0;
  let fenceI = false;
  let offset = scanStart;
  let sinceYield = 0;

  while (offset + 2 <= scanEnd) {
    const rel = offset - windowFileStart;
    const hw = readUint16At(windowBytes, rel, true);
    if (hw === undefined) break;
    const insnAddr = baseAddress + BigInt(offset);

    if ((hw & 0x3) !== 0x3) {
      // 16-bit RVC instruction
      decodedInstructions += 1;
      sinceYield += 2;
      const quad = hw & 0x3;
      const funct3 = (hw >>> 13) & 0x7;
      const rd = (hw >>> 7) & 0x1f;

      if (quad === 0x1 && funct3 === 0x2 && rd !== 0) {
        // C.LI rd, imm6
        const imm6 = (((hw >>> 12) & 1) << 5) | ((hw >>> 2) & 0x1f);
        setReg(rd, signExtendBig(BigInt(imm6), 6));
      } else if (quad === 0x1 && funct3 === 0x3 && rd !== 0 && rd !== 2) {
        // C.LUI rd, nzimm18
        const imm6 = (((hw >>> 12) & 1) << 5) | ((hw >>> 2) & 0x1f);
        const signed = signExtendBig(BigInt(imm6) << 12n, 18);
        setReg(rd, signed);
      } else if (quad === 0x1 && funct3 === 0x0 && rd !== 0) {
        // C.ADDI rd, imm6
        const imm6 = (((hw >>> 12) & 1) << 5) | ((hw >>> 2) & 0x1f);
        const cur = regs[rd] ?? null;
        if (cur !== null) {
          const sum = cur + signExtendBig(BigInt(imm6), 6);
          setReg(rd, is64Bit ? sum : sum & MASK32);
        }
      } else if (quad === 0x2 && funct3 === 0x0 && rd !== 0) {
        // C.SLLI rd, shamt6
        const shamt = (((hw >>> 12) & 1) << 5) | ((hw >>> 2) & 0x1f);
        const cur = regs[rd] ?? null;
        if (cur !== null) setReg(rd, cur << BigInt(shamt));
      } else if (
        quad === 0x1 &&
        funct3 === 0x4 &&
        ((hw >>> 10) & 0x3) === 0x0
      ) {
        // C.SRLI rd', shamt6
        const rdp = 8 + ((hw >>> 7) & 0x7);
        const shamt = (((hw >>> 12) & 1) << 5) | ((hw >>> 2) & 0x1f);
        const cur = regs[rdp] ?? null;
        if (cur !== null) setReg(rdp, (cur & mask) >> BigInt(shamt));
      } else if (
        (quad === 0x1 && (funct3 === 0x5 || funct3 === 0x1)) ||
        (quad === 0x2 && funct3 === 0x4 && ((hw >>> 2) & 0x1f) === 0)
      ) {
        clearRegs();
      }

      offset += 2;
    } else {
      if (offset + 4 > scanEnd) break;
      const word = readUint32At(windowBytes, rel, true);
      if (word === undefined) break;
      decodedInstructions += 1;
      sinceYield += 4;

      const opcode = word & 0x7f;
      const rd = (word >>> 7) & 0x1f;
      const funct3 = (word >>> 12) & 0x7;
      const rs1 = (word >>> 15) & 0x1f;
      const rs2 = (word >>> 20) & 0x1f;

      if (opcode === 0x37) {
        // LUI
        const imm20 = BigInt(word & 0xffff_f000);
        setReg(rd, is64Bit ? signExtendBig(imm20, 32) : imm20);
      } else if (opcode === 0x17) {
        // AUIPC
        const imm20 = signExtendBig(BigInt(word & 0xffff_f000), 32);
        setReg(rd, insnAddr + imm20);
      } else if (opcode === 0x13) {
        const imm12 = signExtendBig(BigInt((word >>> 20) & 0xfff), 12);
        const src = rs1 === 0 ? 0n : (regs[rs1] ?? null);
        if (src !== null) {
          if (funct3 === 0x0) {
            setReg(rd, src + imm12);
          } else if (funct3 === 0x6) {
            setReg(rd, src | (imm12 & mask));
          } else if (funct3 === 0x4) {
            setReg(rd, src ^ (imm12 & mask));
          } else if (funct3 === 0x7) {
            setReg(rd, src & (imm12 & mask));
          } else if (funct3 === 0x1) {
            const shamt = (word >>> 20) & (is64Bit ? 0x3f : 0x1f);
            setReg(rd, src << BigInt(shamt));
          } else if (funct3 === 0x5 && ((word >>> 30) & 1) === 0) {
            const shamt = (word >>> 20) & (is64Bit ? 0x3f : 0x1f);
            setReg(rd, (src & mask) >> BigInt(shamt));
          } else {
            setReg(rd, null);
          }
        } else {
          setReg(rd, null);
        }
      } else if (is64Bit && opcode === 0x1b && funct3 === 0x0) {
        // ADDIW
        const imm12 = signExtendBig(BigInt((word >>> 20) & 0xfff), 12);
        const src = rs1 === 0 ? 0n : (regs[rs1] ?? null);
        if (src !== null) {
          setReg(rd, signExtendBig((src + imm12) & MASK32, 32));
        } else {
          setReg(rd, null);
        }
      } else if (opcode === 0x33 && word >>> 25 === 0x00) {
        const v1 = rs1 === 0 ? 0n : (regs[rs1] ?? null);
        const v2 = rs2 === 0 ? 0n : (regs[rs2] ?? null);
        if (v1 !== null && v2 !== null) {
          if (funct3 === 0x0) setReg(rd, v1 + v2);
          else if (funct3 === 0x6) setReg(rd, v1 | v2);
          else if (funct3 === 0x7) setReg(rd, v1 & v2);
          else setReg(rd, null);
        } else {
          setReg(rd, null);
        }
      } else if (opcode === 0x0f && funct3 === 0x1) {
        fenceI = true;
      } else if (opcode === 0x73) {
        if (funct3 === 0x0 && word >>> 25 === 0x09) {
          fenceI = true;
        } else if (
          funct3 === 0x1 ||
          funct3 === 0x2 ||
          funct3 === 0x3 ||
          funct3 === 0x5 ||
          funct3 === 0x6 ||
          funct3 === 0x7
        ) {
          const csr = (word >>> 20) & 0xfff;
          const isImm = funct3 >= 5;
          const operand: bigint | null = isImm
            ? BigInt(rs1)
            : rs1 === 0
              ? 0n
              : (regs[rs1] ?? null);
          const lowFunct = funct3 & 0x3;
          const mutatesCsr = lowFunct === 1 || rs1 !== 0;

          if (mutatesCsr && csr >= 0x3a0 && csr <= 0x3ef) {
            const csrKind = csr < 0x3b0 ? "pmpcfg" : "pmpaddr";
            const csrIndex = csr < 0x3b0 ? csr - 0x3a0 : csr - 0x3b0;
            const op =
              lowFunct === 1 ? "write" : lowFunct === 2 ? "set" : "clear";
            events.push({
              kind: "riscv_pmp_csr",
              insnAddress: insnAddr,
              csrAddress: csr,
              csrKind,
              csrIndex,
              op,
              operand,
            });
          }
          setReg(rd, null);
        }
      } else if (opcode === 0x6f || opcode === 0x67) {
        clearRegs();
      }

      offset += 4;
    }

    if (sinceYield >= YIELD_STEP_BYTES) {
      sinceYield = 0;
      yield;
    }
  }

  return {
    decodedInstructions,
    events,
    barriers: { dsb: false, isb: false, fence_i: fenceI },
  };
}

export function* decodeMemoryProtectionStream(options: {
  readonly architecture: MemoryProtectionArchitecture;
  readonly windowBytes: Uint8Array;
  readonly windowFileStart: number;
  readonly scanStart: number;
  readonly scanEnd: number;
  readonly baseAddress: bigint;
}): Generator<undefined, DecodedMemoryProtectionStream, void> {
  switch (options.architecture) {
    case "arm-thumb":
      return yield* decodeArmThumbStream(
        options.windowBytes,
        options.windowFileStart,
        options.scanStart,
        options.scanEnd,
        options.baseAddress,
      );
    case "arm-a32":
      return yield* decodeArmA32Stream(
        options.windowBytes,
        options.windowFileStart,
        options.scanStart,
        options.scanEnd,
        options.baseAddress,
      );
    case "riscv32":
      return yield* decodeRiscvStream(
        options.windowBytes,
        options.windowFileStart,
        options.scanStart,
        options.scanEnd,
        options.baseAddress,
        false,
      );
    case "riscv64":
      return yield* decodeRiscvStream(
        options.windowBytes,
        options.windowFileStart,
        options.scanStart,
        options.scanEnd,
        options.baseAddress,
        true,
      );
  }
}
