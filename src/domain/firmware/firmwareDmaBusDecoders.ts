import { readUint16At, readUint32At } from "../binaryContainer.js";
import {
  resolveBusControllerAddress,
  type BusControllerSpec,
} from "./firmwareDmaBusCatalog.js";
import type { DmaBusArchitecture } from "./firmwareDmaBusTransfers.js";

export interface RawBusRegAccess {
  readonly fileOffset: number;
  readonly endFileOffset: number;
  readonly insnAddress: bigint;
  readonly controller: BusControllerSpec;
  readonly regOffset: number;
  readonly widthBytes: 1 | 2 | 4 | 8;
  readonly direction: "read" | "write";
  readonly constantValue: bigint | null;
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

/** Cooperative instruction scanner extracting MMIO accesses to DMA, SPI, I2C, and UART controllers. */
export function* scanDmaAndBusRegisterAccessesSteps(options: {
  readonly fileBytes: Buffer;
  readonly architecture: DmaBusArchitecture;
  readonly baseAddress: bigint;
  readonly scanStart: number;
  readonly scanEnd: number;
  readonly svdControllers: readonly BusControllerSpec[];
  readonly onAccess: (ev: RawBusRegAccess) => void;
  readonly onBoundary: (fileOffset: number) => void;
}): Generator<"step", number, void> {
  const {
    fileBytes,
    architecture,
    baseAddress,
    scanStart,
    scanEnd,
    svdControllers,
    onAccess,
    onBoundary,
  } = options;

  const consts = new Map<number, bigint>();
  const rmwShadows = new Map<
    number,
    { readonly addr: bigint; val: bigint | null }
  >();
  let decoded = 0;
  let nextYield = scanStart + YIELD_STEP_BYTES;

  const recordMemOp = (
    off: number,
    endOff: number,
    insnAddr: bigint,
    targetAddr: bigint,
    widthBytes: 1 | 2 | 4 | 8,
    isLoad: boolean,
    rt: number,
  ) => {
    const hit = resolveBusControllerAddress(
      architecture,
      svdControllers,
      targetAddr,
    );
    if (hit !== null) {
      if (isLoad) {
        consts.delete(rt);
        rmwShadows.set(rt, { addr: targetAddr, val: 0n });
        onAccess({
          fileOffset: off,
          endFileOffset: endOff,
          insnAddress: insnAddr,
          controller: hit.controller,
          regOffset: hit.regOffset,
          widthBytes,
          direction: "read",
          constantValue: null,
        });
      } else {
        const directConst = consts.get(rt);
        const shadow = rmwShadows.get(rt);
        const effectiveConst =
          directConst !== undefined
            ? directConst
            : shadow !== undefined && shadow.addr === targetAddr
              ? shadow.val
              : null;
        onAccess({
          fileOffset: off,
          endFileOffset: endOff,
          insnAddress: insnAddr,
          controller: hit.controller,
          regOffset: hit.regOffset,
          widthBytes,
          direction: "write",
          constantValue: effectiveConst,
        });
      }
    } else if (isLoad) {
      consts.delete(rt);
      rmwShadows.delete(rt);
    }
  };

  if (architecture === "arm-thumb") {
    let off = scanStart;
    while (off + 2 <= scanEnd) {
      if (off >= nextYield) {
        yield "step";
        nextYield = off + YIELD_STEP_BYTES;
      }
      const hw1 = readUint16At(fileBytes, off, true);
      const insnAddr = (baseAddress + BigInt(off)) & MASK32;
      const isThumb2 = (hw1 & 0xf800) >= 0xe800;

      if (!isThumb2) {
        decoded += 1;
        // Return / unconditional jump flushes controller transaction
        if (
          hw1 === 0x4770 ||
          (hw1 & 0xff00) === 0xbd00 ||
          (hw1 & 0xf800) === 0xe000
        ) {
          consts.clear();
          rmwShadows.clear();
          onBoundary(off);
          off += 2;
          continue;
        }
        // Conditional branch: preserve base constants across tight status-poll spinloops (disp in [-12, 0])
        if ((hw1 & 0xf000) === 0xd000 && (hw1 & 0x0e00) !== 0x0e00) {
          const disp = ((hw1 & 0xff) << 24) >> 23;
          if (disp < -16 || disp > 16) {
            consts.clear();
            rmwShadows.clear();
            onBoundary(off);
          }
          off += 2;
          continue;
        }
        // Literal load LDR Rt, [PC, #imm8*4]
        if ((hw1 & 0xf800) === 0x4800) {
          const rt = (hw1 >>> 8) & 7;
          const poolAddr = ((insnAddr + 4n) & ~3n) + BigInt((hw1 & 0xff) * 4);
          const poolOff = Number(poolAddr - baseAddress);
          if (poolOff >= 0 && poolOff + 4 <= fileBytes.length) {
            consts.set(rt, BigInt(readUint32At(fileBytes, poolOff, true)));
            rmwShadows.delete(rt);
          } else {
            consts.delete(rt);
          }
          off += 2;
          continue;
        }
        // MOVS Rd, #imm8
        if ((hw1 & 0xf800) === 0x2000) {
          const rd = (hw1 >>> 8) & 7;
          consts.set(rd, BigInt(hw1 & 0xff));
          rmwShadows.delete(rd);
          off += 2;
          continue;
        }
        // LSLS Rd, Rm, #imm5
        if ((hw1 & 0xf800) === 0x0000) {
          const imm5 = (hw1 >>> 6) & 0x1f;
          const rm = (hw1 >>> 3) & 7;
          const rd = hw1 & 7;
          const c = consts.get(rm);
          if (c !== undefined) {
            consts.set(rd, (c << BigInt(imm5)) & MASK32);
          } else if (rd !== rm || imm5 !== 0) {
            consts.delete(rd);
          }
          off += 2;
          continue;
        }
        // ADDS Rdn, #imm8
        if ((hw1 & 0xf800) === 0x3000) {
          const rdn = (hw1 >>> 8) & 7;
          const c = consts.get(rdn);
          if (c !== undefined) {
            consts.set(rdn, (c + BigInt(hw1 & 0xff)) & MASK32);
          }
          off += 2;
          continue;
        }
        // ORRS / BICS / ANDS
        if ((hw1 & 0xfc00) === 0x4000) {
          const sub = (hw1 >>> 6) & 0x0f;
          const rm = (hw1 >>> 3) & 7;
          const rdn = hw1 & 7;
          const mc = consts.get(rm);
          const rc = consts.get(rdn);
          const sh = rmwShadows.get(rdn);
          if (mc !== undefined && rc !== undefined) {
            if (sub === 0x0c) consts.set(rdn, (rc | mc) & MASK32);
            else if (sub === 0x0e)
              consts.set(rdn, rc & (~mc & MASK32) & MASK32);
            else if (sub === 0x00) consts.set(rdn, rc & mc & MASK32);
          } else if (mc !== undefined && sh !== undefined && sh.val !== null) {
            if (sub === 0x0c) sh.val = (sh.val | mc) & MASK32;
            else if (sub === 0x0e) sh.val = sh.val & (~mc & MASK32) & MASK32;
          } else if (sub !== 0x08 && sub !== 0x0a && sub !== 0x0b) {
            consts.delete(rdn);
          }
          off += 2;
          continue;
        }
        // Immediate LDR/STR/LDRB/STRB/LDRH/STRH [Rn, #imm5*scale]
        const isWB = (hw1 & 0xe000) === 0x6000;
        const isH = (hw1 & 0xf000) === 0x8000;
        if (isWB || isH) {
          const isLoad = ((hw1 >>> 11) & 1) === 1;
          const widthBytes: 1 | 2 | 4 = isH
            ? 2
            : ((hw1 >>> 12) & 1) === 1
              ? 1
              : 4;
          const imm5 = (hw1 >>> 6) & 0x1f;
          const rn = (hw1 >>> 3) & 7;
          const rt = hw1 & 7;
          const baseVal = consts.get(rn);
          if (baseVal !== undefined) {
            const targetAddr = (baseVal + BigInt(imm5 * widthBytes)) & MASK32;
            recordMemOp(
              off,
              off + 2,
              insnAddr,
              targetAddr,
              widthBytes,
              isLoad,
              rt,
            );
          } else if (isLoad) {
            consts.delete(rt);
          }
          off += 2;
          continue;
        }
        off += 2;
        continue;
      }

      if (off + 4 > scanEnd) break;
      const hw2 = readUint16At(fileBytes, off + 2, true);
      decoded += 1;

      // Thumb-2 LDR.W Rt, [PC, #+-imm12]
      if (hw1 === 0xf8df || hw1 === 0xf85f) {
        const add = hw1 === 0xf8df;
        const rt = (hw2 >>> 12) & 0x0f;
        const imm12 = BigInt(hw2 & 0xfff);
        const pcAligned = (insnAddr + 4n) & ~3n;
        const poolAddr = (add ? pcAligned + imm12 : pcAligned - imm12) & MASK32;
        const poolOff = Number(poolAddr - baseAddress);
        if (rt < 15 && poolOff >= 0 && poolOff + 4 <= fileBytes.length) {
          consts.set(rt, BigInt(readUint32At(fileBytes, poolOff, true)));
          rmwShadows.delete(rt);
        }
        off += 4;
        continue;
      }
      // Thumb-2 MOVW / MOVT
      if (
        (hw1 & 0xfbf0) === 0xf240 ||
        ((hw1 & 0xfbf0) === 0xf2c0 && (hw2 & 0x8000) === 0)
      ) {
        const isTop = (hw1 & 0x0080) !== 0;
        const rd = (hw2 >>> 8) & 0x0f;
        const imm16 = BigInt(
          (((hw1 & 0x0f) << 12) |
            (((hw1 >>> 10) & 1) << 11) |
            (((hw2 >>> 12) & 7) << 8) |
            (hw2 & 0xff)) >>>
            0,
        );
        if (rd < 15) {
          if (!isTop) {
            consts.set(rd, imm16);
          } else {
            const lo = consts.get(rd) ?? 0n;
            consts.set(rd, ((lo & 0xffffn) | (imm16 << 16n)) & MASK32);
          }
          rmwShadows.delete(rd);
        }
        off += 4;
        continue;
      }
      // Thumb-2 modified immediate MOV.W / ORR.W / BIC.W
      if ((hw1 & 0xfbe0) === 0xf000 && (hw2 & 0x8000) === 0) {
        const op = (hw1 >>> 5) & 0x0f;
        const rn = hw1 & 0x0f;
        const rd = (hw2 >>> 8) & 0x0f;
        const imm12 =
          (((hw1 >>> 10) & 1) << 11) | (((hw2 >>> 12) & 7) << 8) | (hw2 & 0xff);
        const immVal = BigInt(decodeThumbModImm(imm12));
        if (op === 0x02 && rn === 15 && rd < 15) {
          consts.set(rd, immVal);
        } else if (op === 0x02 && rd < 15) {
          const c = consts.get(rn);
          if (c !== undefined) consts.set(rd, (c | immVal) & MASK32);
          else {
            const sh = rmwShadows.get(rn);
            if (sh !== undefined && sh.val !== null) {
              rmwShadows.set(rd, {
                addr: sh.addr,
                val: (sh.val | immVal) & MASK32,
              });
            }
          }
        }
        off += 4;
        continue;
      }
      // Thumb-2 LDR/STR.W Rt, [Rn, #imm12]
      if ((hw1 & 0xff00) === 0xf800 && (hw1 & 0x0080) !== 0) {
        const sizeCode = (hw1 >>> 5) & 3;
        const isLoad = ((hw1 >>> 4) & 1) === 1;
        const rn = hw1 & 0x0f;
        const rt = (hw2 >>> 12) & 0x0f;
        const imm12 = hw2 & 0xfff;
        if (sizeCode <= 2 && rn < 15 && rt < 15) {
          const widthBytes: 1 | 2 | 4 =
            sizeCode === 0 ? 1 : sizeCode === 1 ? 2 : 4;
          const baseVal = consts.get(rn);
          if (baseVal !== undefined) {
            const targetAddr = (baseVal + BigInt(imm12)) & MASK32;
            recordMemOp(
              off,
              off + 4,
              insnAddr,
              targetAddr,
              widthBytes,
              isLoad,
              rt,
            );
          } else if (isLoad) {
            consts.delete(rt);
          }
          off += 4;
          continue;
        }
      }
      // Thumb-2 BL / B.W
      if ((hw1 & 0xf800) === 0xf000 && (hw2 & 0x8000) !== 0) {
        consts.clear();
        rmwShadows.clear();
        onBoundary(off);
      }
      off += 4;
    }
    onBoundary(scanEnd);
    return decoded;
  }

  if (architecture === "arm-a32") {
    for (let off = scanStart; off + 4 <= scanEnd; off += 4) {
      if (off >= nextYield) {
        yield "step";
        nextYield = off + YIELD_STEP_BYTES;
      }
      const insn = readUint32At(fileBytes, off, true);
      const insnAddr = (baseAddress + BigInt(off)) & MASK32;
      decoded += 1;
      const cond = (insn >>> 28) & 0x0f;
      if (((insn >>> 25) & 7) === 5) {
        const disp = ((insn & 0x00ff_ffff) << 8) >> 6;
        if (cond === 0x0e || disp < -24 || disp > 24) {
          consts.clear();
          rmwShadows.clear();
          onBoundary(off);
        }
        continue;
      }
      if (cond !== 0x0e) continue;
      if ((insn & 0x0fff_fff0) === 0x012f_ff10) {
        consts.clear();
        rmwShadows.clear();
        onBoundary(off);
        continue;
      }
      // MOVW / MOVT
      if ((insn & 0x0fb0_0000) === 0x0300_0000) {
        const isTop = ((insn >>> 22) & 1) === 1;
        const rd = (insn >>> 12) & 0x0f;
        const imm16 = BigInt((((insn >>> 16) & 0x0f) << 12) | (insn & 0xfff));
        if (rd < 15) {
          if (!isTop) consts.set(rd, imm16);
          else {
            const lo = consts.get(rd) ?? 0n;
            consts.set(rd, ((lo & 0xffffn) | (imm16 << 16n)) & MASK32);
          }
        }
        continue;
      }
      // Data-processing imm: MOV (0xd), ORR (0xc)
      if (((insn >>> 25) & 7) === 1) {
        const op = (insn >>> 21) & 0x0f;
        const rn = (insn >>> 16) & 0x0f;
        const rd = (insn >>> 12) & 0x0f;
        const imm = BigInt(ror32(insn & 0xff, ((insn >>> 8) & 0x0f) * 2));
        if (op === 0x0d && rd < 15) consts.set(rd, imm);
        else if (op === 0x0c && rd < 15) {
          const c = consts.get(rn);
          if (c !== undefined) consts.set(rd, (c | imm) & MASK32);
        }
        continue;
      }
      // LDR/STR [Rn, #+-imm12]
      if (((insn >>> 26) & 3) === 1 && ((insn >>> 25) & 1) === 0) {
        const isPre = ((insn >>> 24) & 1) === 1;
        const isUp = ((insn >>> 23) & 1) === 1;
        const isByte = ((insn >>> 22) & 1) === 1;
        const isLoad = ((insn >>> 20) & 1) === 1;
        const rn = (insn >>> 16) & 0x0f;
        const rt = (insn >>> 12) & 0x0f;
        const imm12 = insn & 0xfff;
        if (isPre && rn === 15 && isLoad && !isByte && rt < 15) {
          const poolAddr =
            (insnAddr + 8n + (isUp ? BigInt(imm12) : -BigInt(imm12))) & MASK32;
          const poolOff = Number(poolAddr - baseAddress);
          if (poolOff >= 0 && poolOff + 4 <= fileBytes.length) {
            consts.set(rt, BigInt(readUint32At(fileBytes, poolOff, true)));
          }
          continue;
        }
        if (isPre && rn < 15 && rt < 15) {
          const b = consts.get(rn);
          if (b !== undefined) {
            const addr = (b + (isUp ? BigInt(imm12) : -BigInt(imm12))) & MASK32;
            recordMemOp(
              off,
              off + 4,
              insnAddr,
              addr,
              isByte ? 1 : 4,
              isLoad,
              rt,
            );
          }
        }
      }
    }
    onBoundary(scanEnd);
    return decoded;
  }

  if (architecture === "arm64") {
    for (let off = scanStart; off + 4 <= scanEnd; off += 4) {
      if (off >= nextYield) {
        yield "step";
        nextYield = off + YIELD_STEP_BYTES;
      }
      const insn = readUint32At(fileBytes, off, true);
      const insnAddr = (baseAddress + BigInt(off)) & MASK64;
      decoded += 1;
      // RET / B / BL
      if (
        (insn & 0xffff_fc1f) >>> 0 === 0xd65f_0000 ||
        ((insn >>> 26) & 0x1f) === 0x05
      ) {
        consts.clear();
        rmwShadows.clear();
        onBoundary(off);
        continue;
      }
      // ADRP
      if ((insn & 0x9f00_0000) >>> 0 === 0x9000_0000) {
        const rd = insn & 0x1f;
        const immlo = (insn >>> 29) & 3;
        const immhi = (insn >>> 5) & 0x7ffff;
        const pages = signExtendBig(BigInt((immhi << 2) | immlo), 21);
        if (rd < 31)
          consts.set(rd, ((insnAddr & ~0xfffn) + (pages << 12n)) & MASK64);
        continue;
      }
      // ADD imm
      if ((insn & 0x7f80_0000) === 0x1100_0000) {
        const sf = (insn >>> 31) & 1;
        const sh = (insn >>> 22) & 1;
        const imm12 = BigInt((insn >>> 10) & 0xfff) << (sh === 1 ? 12n : 0n);
        const rn = (insn >>> 5) & 0x1f;
        const rd = insn & 0x1f;
        const c = consts.get(rn);
        if (rd < 31 && c !== undefined) {
          consts.set(rd, (c + imm12) & (sf === 1 ? MASK64 : MASK32));
        }
        continue;
      }
      // MOVZ / MOVK
      if ((insn & 0x1f80_0000) === 0x1280_0000) {
        const sf = (insn >>> 31) & 1;
        const opc = (insn >>> 29) & 3;
        const hw = (insn >>> 21) & 3;
        const imm16 = BigInt((insn >>> 5) & 0xffff);
        const rd = insn & 0x1f;
        const sh = BigInt(hw * 16);
        const m = sf === 1 ? MASK64 : MASK32;
        if (rd < 31) {
          if (opc === 2) consts.set(rd, (imm16 << sh) & m);
          else if (opc === 3) {
            const p = consts.get(rd) ?? 0n;
            consts.set(rd, ((p & ~(0xffffn << sh)) | (imm16 << sh)) & m);
          }
        }
        continue;
      }
      // ORR logical imm (includes MOV Wt, #imm via Rn=31)
      if ((insn & 0x7f80_0000) === 0x3200_0000) {
        const sf = (insn >>> 31) & 1;
        const n = (insn >>> 22) & 1;
        const immr = (insn >>> 16) & 0x3f;
        const imms = (insn >>> 10) & 0x3f;
        const rn = (insn >>> 5) & 0x1f;
        const rd = insn & 0x1f;
        const imm = decodeA64LogicalImm(sf, n, immr, imms);
        if (imm !== null && rd < 31) {
          if (rn === 31) consts.set(rd, imm);
          else {
            const c = consts.get(rn);
            if (c !== undefined) consts.set(rd, c | imm);
          }
        }
        continue;
      }
      // Unsigned offset LDR/STR
      if ((insn & 0x3b00_0000) === 0x3900_0000) {
        const size = (insn >>> 30) & 3;
        const opc = (insn >>> 22) & 3;
        if (opc === 0 || opc === 1) {
          const isLoad = opc === 1;
          const widthBytes: 1 | 2 | 4 | 8 =
            size === 0 ? 1 : size === 1 ? 2 : size === 2 ? 4 : 8;
          const imm12 = (insn >>> 10) & 0xfff;
          const rn = (insn >>> 5) & 0x1f;
          const rt = insn & 0x1f;
          const b = consts.get(rn);
          if (b !== undefined) {
            const addr = (b + BigInt(imm12 * widthBytes)) & MASK64;
            if (rt === 31 && !isLoad) {
              consts.set(31, 0n);
              recordMemOp(off, off + 4, insnAddr, addr, widthBytes, false, 31);
              consts.delete(31);
            } else if (rt < 31) {
              recordMemOp(off, off + 4, insnAddr, addr, widthBytes, isLoad, rt);
            }
          }
        }
      }
    }
    onBoundary(scanEnd);
    return decoded;
  }

  // riscv32 / riscv64
  const is64 = architecture === "riscv64";
  const addrMask = is64 ? MASK64 : MASK32;
  consts.set(0, 0n);
  let off = scanStart;
  while (off + 2 <= scanEnd) {
    if (off >= nextYield) {
      yield "step";
      nextYield = off + YIELD_STEP_BYTES;
    }
    const hw = readUint16At(fileBytes, off, true);
    const insnAddr = (baseAddress + BigInt(off)) & addrMask;
    if ((hw & 3) !== 3) {
      decoded += 1;
      // C.JR / C.JALR / C.J flush
      const q = hw & 3;
      const f3 = (hw >>> 13) & 7;
      if ((q === 1 && f3 === 5) || (q === 2 && f3 === 4 && (hw & 0x7c) === 0)) {
        consts.clear();
        consts.set(0, 0n);
        rmwShadows.clear();
        onBoundary(off);
      } else if (q === 1 && f3 === 2) {
        const rd = (hw >>> 7) & 0x1f;
        const imm = signExtendBig(
          BigInt((((hw >>> 12) & 1) << 5) | ((hw >>> 2) & 0x1f)),
          6,
        );
        if (rd !== 0) consts.set(rd, imm & addrMask);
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

    if (opcode === 0x6f || opcode === 0x67) {
      consts.clear();
      consts.set(0, 0n);
      rmwShadows.clear();
      onBoundary(off);
      off += 4;
      continue;
    }
    if (opcode === 0x37) {
      if (rd !== 0) {
        consts.set(
          rd,
          signExtendBig(BigInt(insn & 0xffff_f000), 32) & addrMask,
        );
      }
      off += 4;
      continue;
    }
    if (opcode === 0x13) {
      const imm = signExtendBig(BigInt((insn >>> 20) & 0xfff), 12);
      const src = consts.get(rs1);
      if (rd !== 0 && src !== undefined) {
        if (funct3 === 0) consts.set(rd, (src + imm) & addrMask);
        else if (funct3 === 6)
          consts.set(rd, (src | (imm & addrMask)) & addrMask);
      }
      off += 4;
      continue;
    }
    if (opcode === 0x03) {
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
      const b = consts.get(rs1);
      if (widthBytes !== null && b !== undefined) {
        const imm = signExtendBig(BigInt((insn >>> 20) & 0xfff), 12);
        recordMemOp(
          off,
          off + 4,
          insnAddr,
          (b + imm) & addrMask,
          widthBytes,
          true,
          rd,
        );
        consts.set(0, 0n);
      } else if (rd !== 0) {
        consts.delete(rd);
      }
      off += 4;
      continue;
    }
    if (opcode === 0x23) {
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
      const b = consts.get(rs1);
      if (widthBytes !== null && b !== undefined) {
        const imm = signExtendBig(
          BigInt((((insn >>> 25) & 0x7f) << 5) | ((insn >>> 7) & 0x1f)),
          12,
        );
        recordMemOp(
          off,
          off + 4,
          insnAddr,
          (b + imm) & addrMask,
          widthBytes,
          false,
          rs2,
        );
      }
      off += 4;
      continue;
    }
    off += 4;
  }
  onBoundary(scanEnd);
  return decoded;
}
