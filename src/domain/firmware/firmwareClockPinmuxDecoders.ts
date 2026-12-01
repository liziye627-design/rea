import { readUint16At, readUint32At } from "../binaryContainer.js";
import {
  resolveClockPinmuxAddress,
  type ClockPinmuxPeripheralSpec,
} from "./firmwareClockPinmuxCatalog.js";
import type { ClockPinmuxArchitecture } from "./firmwareClockPinmux.js";

export interface ClockPinmuxRegWrite {
  readonly fileOffset: number;
  readonly endFileOffset: number;
  readonly insnAddress: bigint;
  readonly peripheral: ClockPinmuxPeripheralSpec;
  readonly regOffset: number;
  readonly constantValue: bigint | null;
  readonly clearMask: bigint;
  readonly setMask: bigint;
}

const MASK32 = 0xffff_ffffn;
const MASK64 = 0xffff_ffff_ffff_ffffn;
const YIELD_STEP_BYTES = 32_768;

const signExtendBig = (val: bigint, bits: number): bigint => {
  const s = BigInt(bits - 1);
  return (val & (1n << s)) !== 0n ? val - (1n << BigInt(bits)) : val;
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
        return imm8;
      case 1:
        return ((imm8 << 16) | imm8) >>> 0;
      case 2:
        return ((imm8 << 24) | (imm8 << 8)) >>> 0;
      default:
        return ((imm8 << 24) | (imm8 << 16) | (imm8 << 8) | imm8) >>> 0;
    }
  }
  return ror32(0x80 | (imm12 & 0x7f), (imm12 >>> 7) & 0x1f);
};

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
  let out = 0n;
  for (let pos = 0; pos < totalBits; pos += esize) {
    out |= rotated << BigInt(pos);
  }
  return out;
};

interface RmwShadow {
  readonly addr: bigint;
  readonly clearMask: bigint;
  readonly setMask: bigint;
}

/** Cooperative instruction scanner extracting MMIO writes and RMW bitmasks to clock/flash/GPIO peripherals. */
export function* scanClockAndPinmuxWritesSteps(options: {
  readonly fileBytes: Buffer;
  readonly architecture: ClockPinmuxArchitecture;
  readonly baseAddress: bigint;
  readonly scanStart: number;
  readonly scanEnd: number;
  readonly svdPeripherals: readonly ClockPinmuxPeripheralSpec[];
  readonly onWrite: (ev: ClockPinmuxRegWrite) => void;
}): Generator<"step", number, void> {
  const {
    fileBytes,
    architecture,
    baseAddress,
    scanStart,
    scanEnd,
    svdPeripherals,
    onWrite,
  } = options;

  const consts = new Map<number, bigint>();
  const shadows = new Map<number, RmwShadow>();
  let decoded = 0;
  let nextYield = scanStart + YIELD_STEP_BYTES;

  const resetState = (): void => {
    consts.clear();
    shadows.clear();
  };

  const setConst = (reg: number, val: bigint, mask = MASK32): void => {
    consts.set(reg, val & mask);
    shadows.delete(reg);
  };

  const clearReg = (reg: number): void => {
    consts.delete(reg);
    shadows.delete(reg);
  };

  const applyBitClear = (rd: number, rn: number, clearBits: bigint): void => {
    const c = consts.get(rn);
    if (c !== undefined) {
      setConst(rd, c & ~clearBits);
      return;
    }
    const sh = shadows.get(rn);
    if (sh !== undefined) {
      shadows.set(rd, {
        addr: sh.addr,
        clearMask: (sh.clearMask | clearBits) & MASK32,
        setMask: sh.setMask & ~clearBits & MASK32,
      });
      consts.delete(rd);
    } else {
      clearReg(rd);
    }
  };

  const applyBitOr = (rd: number, rn: number, setBits: bigint): void => {
    const c = consts.get(rn);
    if (c !== undefined) {
      setConst(rd, c | setBits);
      return;
    }
    const sh = shadows.get(rn);
    if (sh !== undefined) {
      shadows.set(rd, {
        addr: sh.addr,
        clearMask: sh.clearMask & ~setBits & MASK32,
        setMask: (sh.setMask | setBits) & MASK32,
      });
      consts.delete(rd);
    } else {
      clearReg(rd);
    }
  };

  const recordLoad = (rt: number, targetAddr: bigint): void => {
    const hit = resolveClockPinmuxAddress(
      targetAddr,
      architecture,
      svdPeripherals,
    );
    if (hit !== null) {
      shadows.set(rt, { addr: targetAddr, clearMask: 0n, setMask: 0n });
      consts.delete(rt);
    } else {
      clearReg(rt);
    }
  };

  const recordStore = (
    fileOffset: number,
    endFileOffset: number,
    insnAddress: bigint,
    rt: number,
    targetAddr: bigint,
    zeroRegConst: bigint | null = null,
  ): void => {
    const hit = resolveClockPinmuxAddress(
      targetAddr,
      architecture,
      svdPeripherals,
    );
    if (hit === null) return;
    const directConst = zeroRegConst ?? consts.get(rt);
    if (directConst !== undefined) {
      onWrite({
        fileOffset,
        endFileOffset,
        insnAddress,
        peripheral: hit.peripheral,
        regOffset: hit.regOffset,
        constantValue: directConst & MASK32,
        clearMask: MASK32,
        setMask: directConst & MASK32,
      });
      return;
    }
    const sh = shadows.get(rt);
    if (sh !== undefined && (sh.clearMask !== 0n || sh.setMask !== 0n)) {
      onWrite({
        fileOffset,
        endFileOffset,
        insnAddress,
        peripheral: hit.peripheral,
        regOffset: hit.regOffset,
        constantValue: null,
        clearMask: sh.clearMask,
        setMask: sh.setMask,
      });
    }
  };

  if (architecture === "arm-thumb") {
    let off = scanStart & ~1;
    while (off + 2 <= scanEnd) {
      if (off >= nextYield) {
        yield "step";
        nextYield = off + YIELD_STEP_BYTES;
      }
      const hw1 = readUint16At(fileBytes, off, true);
      if (hw1 === undefined) break;
      const pcAddr = baseAddress + BigInt(off);
      const isThumb32 =
        (hw1 & 0xf800) === 0xe800 ||
        (hw1 & 0xf800) === 0xf000 ||
        (hw1 & 0xf800) === 0xf800;

      if (isThumb32) {
        if (off + 4 > scanEnd) break;
        const hw2 = readUint16At(fileBytes, off + 2, true);
        if (hw2 === undefined) break;
        decoded += 1;

        if ((hw1 & 0xfbf0) === 0xf240 && (hw2 & 0x8000) === 0) {
          const rd = (hw2 >>> 8) & 0xf;
          const imm16 =
            (((hw1 >>> 10) & 1) << 11) |
            ((hw1 & 0xf) << 12) |
            (((hw2 >>> 12) & 7) << 8) |
            (hw2 & 0xff);
          setConst(rd, BigInt(imm16 >>> 0));
        } else if ((hw1 & 0xfbf0) === 0xf2c0 && (hw2 & 0x8000) === 0) {
          const rd = (hw2 >>> 8) & 0xf;
          const imm16 =
            (((hw1 >>> 10) & 1) << 11) |
            ((hw1 & 0xf) << 12) |
            (((hw2 >>> 12) & 7) << 8) |
            (hw2 & 0xff);
          const low = (consts.get(rd) ?? 0n) & 0xffffn;
          setConst(rd, (BigInt(imm16 >>> 0) << 16n) | low);
        } else if ((hw1 & 0xff7f) === 0xf85f) {
          const rt = (hw2 >>> 12) & 0xf;
          const u = (hw1 >>> 7) & 1;
          const imm12 = hw2 & 0xfff;
          const litAddr =
            ((pcAddr + 4n) & ~3n) + (u === 1 ? BigInt(imm12) : -BigInt(imm12));
          const litOff = Number(litAddr - baseAddress);
          if (litOff >= 0 && litOff + 4 <= fileBytes.length) {
            const w = readUint32At(fileBytes, litOff, true);
            if (w !== undefined) setConst(rt, BigInt(w >>> 0));
          }
        } else if ((hw1 & 0xfbe0) === 0xf040 && (hw2 & 0x8000) === 0) {
          const rn = hw1 & 0xf;
          const rd = (hw2 >>> 8) & 0xf;
          const imm12 =
            (((hw1 >>> 10) & 1) << 11) |
            (((hw2 >>> 12) & 7) << 8) |
            (hw2 & 0xff);
          const imm = BigInt(decodeThumbModImm(imm12));
          if (rn === 15) setConst(rd, imm);
          else applyBitOr(rd, rn, imm);
        } else if ((hw1 & 0xfbe0) === 0xf020 && (hw2 & 0x8000) === 0) {
          const rn = hw1 & 0xf;
          const rd = (hw2 >>> 8) & 0xf;
          const imm12 =
            (((hw1 >>> 10) & 1) << 11) |
            (((hw2 >>> 12) & 7) << 8) |
            (hw2 & 0xff);
          applyBitClear(rd, rn, BigInt(decodeThumbModImm(imm12)));
        } else if ((hw1 & 0xfbe0) === 0xf000 && (hw2 & 0x8000) === 0) {
          const rn = hw1 & 0xf;
          const rd = (hw2 >>> 8) & 0xf;
          const imm12 =
            (((hw1 >>> 10) & 1) << 11) |
            (((hw2 >>> 12) & 7) << 8) |
            (hw2 & 0xff);
          const keep = BigInt(decodeThumbModImm(imm12));
          if (rd !== 15) applyBitClear(rd, rn, ~keep & MASK32);
        } else if ((hw1 & 0xfff0) === 0xf8d0 || (hw1 & 0xfff0) === 0xf8c0) {
          const isLoad = (hw1 & 0x0010) !== 0;
          const rn = hw1 & 0xf;
          const rt = (hw2 >>> 12) & 0xf;
          const imm12 = hw2 & 0xfff;
          const base = consts.get(rn);
          if (base !== undefined) {
            const addr = (base + BigInt(imm12)) & MASK32;
            if (isLoad) recordLoad(rt, addr);
            else recordStore(off, off + 4, pcAddr, rt, addr);
          } else if (isLoad) {
            clearReg(rt);
          }
        } else if ((hw1 & 0xf800) === 0xf000 && (hw2 & 0x8000) !== 0) {
          resetState();
        }

        off += 4;
        continue;
      }

      decoded += 1;
      if ((hw1 & 0xf800) === 0x4800) {
        const rt = (hw1 >>> 8) & 7;
        const imm8 = (hw1 & 0xff) << 2;
        const litAddr = ((pcAddr + 4n) & ~3n) + BigInt(imm8);
        const litOff = Number(litAddr - baseAddress);
        if (litOff >= 0 && litOff + 4 <= fileBytes.length) {
          const w = readUint32At(fileBytes, litOff, true);
          if (w !== undefined) setConst(rt, BigInt(w >>> 0));
        }
      } else if ((hw1 & 0xf800) === 0x2000) {
        setConst((hw1 >>> 8) & 7, BigInt(hw1 & 0xff));
      } else if ((hw1 & 0xf800) === 0x0000 && ((hw1 >>> 6) & 0x1f) !== 0) {
        const imm5 = (hw1 >>> 6) & 0x1f;
        const rm = (hw1 >>> 3) & 7;
        const rd = hw1 & 7;
        const v = consts.get(rm);
        if (v !== undefined) setConst(rd, (v << BigInt(imm5)) & MASK32);
        else clearReg(rd);
      } else if ((hw1 & 0xffc0) === 0x4300) {
        const rm = (hw1 >>> 3) & 7;
        const rdn = hw1 & 7;
        const m = consts.get(rm);
        if (m !== undefined) applyBitOr(rdn, rdn, m);
        else clearReg(rdn);
      } else if ((hw1 & 0xffc0) === 0x4380) {
        const rm = (hw1 >>> 3) & 7;
        const rdn = hw1 & 7;
        const m = consts.get(rm);
        if (m !== undefined) applyBitClear(rdn, rdn, m);
        else clearReg(rdn);
      } else if ((hw1 & 0xf800) === 0x6800 || (hw1 & 0xf800) === 0x6000) {
        const isLoad = (hw1 & 0x0800) !== 0;
        const imm5 = ((hw1 >>> 6) & 0x1f) * 4;
        const rn = (hw1 >>> 3) & 7;
        const rt = hw1 & 7;
        const base = consts.get(rn);
        if (base !== undefined) {
          const addr = (base + BigInt(imm5)) & MASK32;
          if (isLoad) recordLoad(rt, addr);
          else recordStore(off, off + 2, pcAddr, rt, addr);
        } else if (isLoad) {
          clearReg(rt);
        }
      } else if (
        (hw1 & 0xf000) === 0xd000 ||
        (hw1 & 0xf800) === 0xe000 ||
        (hw1 & 0xff00) === 0x4700 ||
        (hw1 & 0xff00) === 0xbd00
      ) {
        resetState();
      }
      off += 2;
    }
    return decoded;
  }

  if (architecture === "arm-a32") {
    let off = scanStart & ~3;
    while (off + 4 <= scanEnd) {
      if (off >= nextYield) {
        yield "step";
        nextYield = off + YIELD_STEP_BYTES;
      }
      const word = readUint32At(fileBytes, off, true);
      if (word === undefined) break;
      decoded += 1;
      const pcAddr = baseAddress + BigInt(off);
      const cond = (word >>> 28) & 0xf;
      if (cond === 0xf) {
        off += 4;
        continue;
      }
      if ((word & 0x0ff0_0000) === 0x0300_0000) {
        const rd = (word >>> 12) & 0xf;
        const imm16 = ((word >>> 4) & 0xf000) | (word & 0xfff);
        setConst(rd, BigInt(imm16 >>> 0));
      } else if ((word & 0x0ff0_0000) === 0x0340_0000) {
        const rd = (word >>> 12) & 0xf;
        const imm16 = ((word >>> 4) & 0xf000) | (word & 0xfff);
        const low = (consts.get(rd) ?? 0n) & 0xffffn;
        setConst(rd, (BigInt(imm16 >>> 0) << 16n) | low);
      } else if ((word & 0x0fe0_0000) === 0x03a0_0000) {
        const rd = (word >>> 12) & 0xf;
        const imm = ror32(word & 0xff, ((word >>> 8) & 0xf) * 2);
        setConst(rd, BigInt(imm));
      } else if ((word & 0x0fe0_0000) === 0x0380_0000) {
        const rn = (word >>> 16) & 0xf;
        const rd = (word >>> 12) & 0xf;
        const imm = BigInt(ror32(word & 0xff, ((word >>> 8) & 0xf) * 2));
        applyBitOr(rd, rn, imm);
      } else if ((word & 0x0fe0_0000) === 0x03c0_0000) {
        const rn = (word >>> 16) & 0xf;
        const rd = (word >>> 12) & 0xf;
        const imm = BigInt(ror32(word & 0xff, ((word >>> 8) & 0xf) * 2));
        applyBitClear(rd, rn, imm);
      } else if ((word & 0x0c00_0000) === 0x0400_0000) {
        const isLoad = (word & 0x0010_0000) !== 0;
        const u = (word & 0x0080_0000) !== 0;
        const rn = (word >>> 16) & 0xf;
        const rt = (word >>> 12) & 0xf;
        const imm12 = word & 0xfff;
        if (rn === 15 && isLoad) {
          const litAddr = pcAddr + 8n + (u ? BigInt(imm12) : -BigInt(imm12));
          const litOff = Number(litAddr - baseAddress);
          if (litOff >= 0 && litOff + 4 <= fileBytes.length) {
            const w = readUint32At(fileBytes, litOff, true);
            if (w !== undefined) setConst(rt, BigInt(w >>> 0));
          }
        } else {
          const base = consts.get(rn);
          if (base !== undefined) {
            const addr = (base + (u ? BigInt(imm12) : -BigInt(imm12))) & MASK32;
            if (isLoad) recordLoad(rt, addr);
            else recordStore(off, off + 4, pcAddr, rt, addr);
          }
        }
      } else if ((word & 0x0e00_0000) === 0x0a00_0000) {
        resetState();
      }
      off += 4;
    }
    return decoded;
  }

  if (architecture === "arm64") {
    let off = scanStart & ~3;
    while (off + 4 <= scanEnd) {
      if (off >= nextYield) {
        yield "step";
        nextYield = off + YIELD_STEP_BYTES;
      }
      const word = readUint32At(fileBytes, off, true);
      if (word === undefined) break;
      decoded += 1;
      const pcAddr = baseAddress + BigInt(off);

      if ((word & 0x7f80_0000) === 0x5280_0000) {
        const sf = (word >>> 31) & 1;
        const hw = (word >>> 21) & 3;
        const imm16 = (word >>> 5) & 0xffff;
        const rd = word & 0x1f;
        if (rd !== 31) {
          setConst(
            rd,
            BigInt(imm16) << BigInt(hw * 16),
            sf === 1 ? MASK64 : MASK32,
          );
        }
      } else if ((word & 0x7f80_0000) === 0x7280_0000) {
        const sf = (word >>> 31) & 1;
        const hw = (word >>> 21) & 3;
        const imm16 = (word >>> 5) & 0xffff;
        const rd = word & 0x1f;
        if (rd !== 31) {
          const shift = BigInt(hw * 16);
          const prev = consts.get(rd) ?? 0n;
          setConst(
            rd,
            (prev & ~(0xffffn << shift)) | (BigInt(imm16) << shift),
            sf === 1 ? MASK64 : MASK32,
          );
        }
      } else if ((word & 0x7f80_0000) === 0x3200_0000) {
        const sf = (word >>> 31) & 1;
        const n = (word >>> 22) & 1;
        const immr = (word >>> 16) & 0x3f;
        const imms = (word >>> 10) & 0x3f;
        const rn = (word >>> 5) & 0x1f;
        const rd = word & 0x1f;
        const mask = decodeA64LogicalImm(sf, n, immr, imms);
        if (mask !== null && rd !== 31) {
          if (rn === 31) setConst(rd, mask, sf === 1 ? MASK64 : MASK32);
          else applyBitOr(rd, rn, mask);
        }
      } else if ((word & 0x7f80_0000) === 0x1200_0000) {
        const sf = (word >>> 31) & 1;
        const n = (word >>> 22) & 1;
        const immr = (word >>> 16) & 0x3f;
        const imms = (word >>> 10) & 0x3f;
        const rn = (word >>> 5) & 0x1f;
        const rd = word & 0x1f;
        const keep = decodeA64LogicalImm(sf, n, immr, imms);
        if (keep !== null && rd !== 31 && rn !== 31) {
          applyBitClear(rd, rn, ~keep & MASK32);
        }
      } else if ((word & 0x3b00_0000) === 0x3900_0000) {
        const size = (word >>> 30) & 3;
        const opc = (word >>> 22) & 3;
        const imm12 = (word >>> 10) & 0xfff;
        const rn = (word >>> 5) & 0x1f;
        const rt = word & 0x1f;
        const base = consts.get(rn);
        if (base !== undefined) {
          const addr = base + BigInt(imm12 << size);
          if (opc === 0) {
            recordStore(off, off + 4, pcAddr, rt, addr, rt === 31 ? 0n : null);
          } else if (opc === 1 && rt !== 31) {
            recordLoad(rt, addr);
          }
        }
      } else if ((word & 0x7c00_0000) === 0x1400_0000 || word === 0xd65f_03c0) {
        resetState();
      }
      off += 4;
    }
    return decoded;
  }

  // RISC-V 32 / 64
  const rvMask = architecture === "riscv64" ? MASK64 : MASK32;
  let off = scanStart & ~1;
  while (off + 2 <= scanEnd) {
    if (off >= nextYield) {
      yield "step";
      nextYield = off + YIELD_STEP_BYTES;
    }
    const hw = readUint16At(fileBytes, off, true);
    if (hw === undefined) break;
    const pcAddr = baseAddress + BigInt(off);

    if ((hw & 3) !== 3) {
      decoded += 1;
      const op = hw & 3;
      const funct3 = (hw >>> 13) & 7;
      if (op === 0 && funct3 === 2) {
        const rs1 = 8 + ((hw >>> 7) & 7);
        const rd = 8 + ((hw >>> 2) & 7);
        const uimm =
          (((hw >>> 5) & 1) << 6) |
          (((hw >>> 10) & 7) << 3) |
          (((hw >>> 6) & 1) << 2);
        const base = consts.get(rs1);
        if (base !== undefined) recordLoad(rd, (base + BigInt(uimm)) & rvMask);
        else clearReg(rd);
      } else if (op === 0 && funct3 === 6) {
        const rs1 = 8 + ((hw >>> 7) & 7);
        const rs2 = 8 + ((hw >>> 2) & 7);
        const uimm =
          (((hw >>> 5) & 1) << 6) |
          (((hw >>> 10) & 7) << 3) |
          (((hw >>> 6) & 1) << 2);
        const base = consts.get(rs1);
        if (base !== undefined) {
          recordStore(
            off,
            off + 2,
            pcAddr,
            rs2,
            (base + BigInt(uimm)) & rvMask,
          );
        }
      } else if (op === 1 && (funct3 === 5 || funct3 === 6 || funct3 === 7)) {
        resetState();
      }
      off += 2;
      continue;
    }

    if (off + 4 > scanEnd) break;
    const word = readUint32At(fileBytes, off, true);
    if (word === undefined) break;
    decoded += 1;
    const opcode = word & 0x7f;
    const rd = (word >>> 7) & 0x1f;
    const funct3 = (word >>> 12) & 7;
    const rs1 = (word >>> 15) & 0x1f;
    const rs2 = (word >>> 20) & 0x1f;

    if (opcode === 0x37 && rd !== 0) {
      const u = signExtendBig(BigInt(word & 0xffff_f000), 32);
      setConst(rd, u, rvMask);
    } else if (opcode === 0x17 && rd !== 0) {
      const u = signExtendBig(BigInt(word & 0xffff_f000), 32);
      setConst(rd, pcAddr + u, rvMask);
    } else if (opcode === 0x13 && rd !== 0) {
      const imm12 = signExtendBig(BigInt((word >>> 20) & 0xfff), 12);
      const src = rs1 === 0 ? 0n : consts.get(rs1);
      if (funct3 === 0 && src !== undefined) {
        setConst(rd, src + imm12, rvMask);
      } else if (funct3 === 6) {
        applyBitOr(rd, rs1, imm12 & MASK32);
      } else if (funct3 === 7) {
        applyBitClear(rd, rs1, ~(imm12 & MASK32) & MASK32);
      }
    } else if (opcode === 0x33 && rd !== 0) {
      const m = rs2 === 0 ? 0n : consts.get(rs2);
      if (funct3 === 6 && m !== undefined) {
        applyBitOr(rd, rs1, m & MASK32);
      } else if (funct3 === 7 && m !== undefined) {
        applyBitClear(rd, rs1, ~(m & MASK32) & MASK32);
      } else {
        clearReg(rd);
      }
    } else if (opcode === 0x03 && rd !== 0) {
      const imm12 = signExtendBig(BigInt((word >>> 20) & 0xfff), 12);
      const base = rs1 === 0 ? 0n : consts.get(rs1);
      if (base !== undefined) {
        recordLoad(rd, (base + imm12) & rvMask);
      } else {
        clearReg(rd);
      }
    } else if (opcode === 0x23) {
      const immS = signExtendBig(
        BigInt((((word >>> 25) & 0x7f) << 5) | ((word >>> 7) & 0x1f)),
        12,
      );
      const base = rs1 === 0 ? 0n : consts.get(rs1);
      if (base !== undefined) {
        recordStore(
          off,
          off + 4,
          pcAddr,
          rs2,
          (base + immS) & rvMask,
          rs2 === 0 ? 0n : null,
        );
      }
    } else if (opcode === 0x63 || opcode === 0x6f || opcode === 0x67) {
      resetState();
    }

    off += 4;
  }
  return decoded;
}
