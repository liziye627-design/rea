import { readUint16At, readUint32At } from "../binaryContainer.js";
import {
  formatStartupHex,
  type StartupArchitecture,
  type StartupEarlyHardwareWrite,
  type StartupSectionLoop,
} from "./firmwareStartupAndLinker.js";

export interface DecodedStartupFacts {
  readonly initialStackPointer: bigint | null;
  readonly resetEntryAddress: bigint | null;
  readonly globalPointerAddress: bigint | null;
  readonly vtorRelocatedAddress: bigint | null;
  readonly fpuAccessState:
    | "enabled_full"
    | "enabled_privileged"
    | "not_observed";
  readonly fpuUsedBeforeEnableAddress: bigint | null;
  readonly mainCallTarget: bigint | null;
  readonly sectionLoops: readonly StartupSectionLoop[];
  readonly earlyWrites: readonly StartupEarlyHardwareWrite[];
  readonly decodedInstructionCount: number;
}

const signExtend = (val: number, bits: number): bigint => {
  const shift = 32 - bits;
  return BigInt((val << shift) >> shift);
};

const readPoolWord32 = (
  scanBytes: Buffer,
  literalBytes: Buffer,
  scanOffset: number,
  targetFileOffset: number,
): number | null => {
  const rel = targetFileOffset - scanOffset;
  if (rel >= 0 && rel + 4 <= scanBytes.length) {
    return readUint32At(scanBytes, rel, true);
  }
  const litRel = rel - scanBytes.length;
  if (litRel >= 0 && litRel + 4 <= literalBytes.length) {
    return readUint32At(literalBytes, litRel, true);
  }
  return null;
};

interface CmpSnapshot {
  readonly lhsReg: number;
  readonly rhsReg: number;
  readonly lhsConst: bigint | null;
  readonly rhsConst: bigint | null;
}

const recordSectionLoop = (
  loops: StartupSectionLoop[],
  seenKeys: Set<string>,
  kind: "data_copy" | "bss_zero",
  insnOffset: number,
  insnAddr: bigint,
  lma: bigint | null,
  vmaStart: bigint,
  vmaEnd: bigint,
  width: 1 | 2 | 4 | 8,
): void => {
  if (vmaEnd < vmaStart) return;
  const byteLenBig = vmaEnd - vmaStart;
  if (byteLenBig > 0x7fff_ffffn) return;
  const dedupKey = `${kind}:${vmaStart.toString(16)}:${vmaEnd.toString(16)}:${lma === null ? "none" : lma.toString(16)}`;
  if (seenKeys.has(dedupKey)) return;
  seenKeys.add(dedupKey);
  loops.push({
    loop_id: `loop_${String(loops.length)}`,
    kind,
    instruction_offset: insnOffset,
    instruction_address: formatStartupHex(insnAddr),
    lma_start_address: lma === null ? null : formatStartupHex(lma),
    vma_start_address: formatStartupHex(vmaStart),
    vma_end_address: formatStartupHex(vmaEnd),
    byte_length: Number(byteLenBig),
    access_width_bytes: width,
    basis: "observed_register_loop",
  });
};

const decodeArmThumbStartup = (options: {
  readonly scanBytes: Buffer;
  readonly literalBytes: Buffer;
  readonly scanOffset: number;
  readonly baseAddress: bigint;
}): DecodedStartupFacts => {
  const { scanBytes, literalBytes, scanOffset, baseAddress } = options;
  let initialSp: bigint | null = null;
  let resetEntry: bigint | null = null;
  let startCursor = 0;

  // At offset 0, Cortex-M images begin with [InitialSP, Reset_Handler | 1, ...]
  if (scanOffset === 0 && scanBytes.length >= 8) {
    const spWord = BigInt(readUint32At(scanBytes, 0, true));
    const resetWord = BigInt(readUint32At(scanBytes, 4, true));
    const looksLikeThumbReset =
      (resetWord & 1n) === 1n &&
      resetWord - 1n >= baseAddress &&
      resetWord - 1n <
        baseAddress + BigInt(scanBytes.length + literalBytes.length);
    if (looksLikeThumbReset) {
      initialSp = spWord;
      resetEntry = resetWord & ~1n;
      const resetOff = Number(resetEntry - baseAddress);
      if (
        resetOff >= 8 &&
        resetOff < scanBytes.length &&
        (resetOff & 1) === 0
      ) {
        startCursor = resetOff;
      }
    }
  }

  const regs = new Map<number, bigint>();
  const zeroRegs = new Set<number>();
  const loops: StartupSectionLoop[] = [];
  const seenLoops = new Set<string>();
  const earlyWrites: StartupEarlyHardwareWrite[] = [];

  let vtorRelocated: bigint | null = null;
  let fpuState: "enabled_full" | "enabled_privileged" | "not_observed" =
    "not_observed";
  let fpuBeforeEnable: bigint | null = null;
  let mainTarget: bigint | null = null;
  let lastCmp: CmpSnapshot | null = null;

  // Track recent loop body effects between backward branch target and branch site
  let pendingLoadSrcReg: number | null = null;
  let pendingStoreDstReg: number | null = null;
  let pendingStoreValReg: number | null = null;
  let pendingWidth: 1 | 2 | 4 | 8 = 4;
  let decodedCount = 0;

  let pcOff = startCursor;
  while (pcOff + 2 <= scanBytes.length) {
    const hw1 = readUint16At(scanBytes, pcOff, true);
    const insnFileOff = scanOffset + pcOff;
    const insnAddr = baseAddress + BigInt(insnFileOff);
    const is32Bit =
      (hw1 & 0xf800) === 0xe800 ||
      (hw1 & 0xf800) === 0xf000 ||
      (hw1 & 0xf800) === 0xf800;

    if (is32Bit) {
      if (pcOff + 4 > scanBytes.length) break;
      const hw2 = readUint16At(scanBytes, pcOff + 2, true);
      decodedCount += 1;

      // Coprocessor CP10/CP11 VFP/FPU instructions: hw1 0xEC00..0xEFff or 0xFC00..0xFFff with coproc 10/11
      const coproc = (hw2 >>> 8) & 0xf;
      if (
        ((hw1 & 0xfe00) === 0xec00 || (hw1 & 0xfe00) === 0xee00) &&
        (coproc === 10 || coproc === 11)
      ) {
        if (fpuState === "not_observed" && fpuBeforeEnable === null) {
          fpuBeforeEnable = insnAddr;
        }
      }

      // 32-bit BL <target>: hw1 = 11110 S imm10, hw2 = 11 J1 1 J2 imm11
      if ((hw1 & 0xf800) === 0xf000 && (hw2 & 0xd000) === 0xd000) {
        const s = (hw1 >>> 10) & 1;
        const j1 = (hw2 >>> 13) & 1;
        const j2 = (hw2 >>> 11) & 1;
        const i1 = ~(j1 ^ s) & 1;
        const i2 = ~(j2 ^ s) & 1;
        const imm10 = hw1 & 0x3ff;
        const imm11 = hw2 & 0x7ff;
        const raw25 =
          (s << 24) | (i1 << 23) | (i2 << 22) | (imm10 << 12) | (imm11 << 1);
        const disp = signExtend(raw25, 25);
        const target = (insnAddr + 4n + disp) & 0xffff_ffffn;
        mainTarget = target;
      }
      // Thumb-2 LDR.W Rt, [PC, #+-imm12]: hw1 = 0xF8DF (U=1) or 0xF85F (U=0)
      else if ((hw1 & 0xff7f) === 0xf85f) {
        const add = (hw1 & 0x0080) !== 0;
        const rt = (hw2 >>> 12) & 0xf;
        const imm12 = hw2 & 0xfff;
        const alignedPc = (insnFileOff + 4) & ~3;
        const poolOff = add ? alignedPc + imm12 : alignedPc - imm12;
        const word = readPoolWord32(
          scanBytes,
          literalBytes,
          scanOffset,
          poolOff,
        );
        if (word !== null) {
          const val = BigInt(word >>> 0);
          regs.set(rt, val);
          if (val === 0n) zeroRegs.add(rt);
          else zeroRegs.delete(rt);
          if (rt === 13 && initialSp === null) initialSp = val;
        }
      }
      // Thumb-2 MOVW Rd, #imm16: hw1 1111 0 i 10 0100 imm4, hw2 0 imm3 Rd imm8
      else if ((hw1 & 0xfbf0) === 0xf240 && (hw2 & 0x8000) === 0) {
        const i = (hw1 >>> 10) & 1;
        const imm4 = hw1 & 0xf;
        const imm3 = (hw2 >>> 12) & 0x7;
        const rd = (hw2 >>> 8) & 0xf;
        const imm8 = hw2 & 0xff;
        const imm16 = BigInt((imm4 << 12) | (i << 11) | (imm3 << 8) | imm8);
        regs.set(rd, imm16);
        if (imm16 === 0n) zeroRegs.add(rd);
        else zeroRegs.delete(rd);
      }
      // Thumb-2 MOVT Rd, #imm16: hw1 1111 0 i 10 1100 imm4, hw2 0 imm3 Rd imm8
      else if ((hw1 & 0xfbf0) === 0xf2c0 && (hw2 & 0x8000) === 0) {
        const i = (hw1 >>> 10) & 1;
        const imm4 = hw1 & 0xf;
        const imm3 = (hw2 >>> 12) & 0x7;
        const rd = (hw2 >>> 8) & 0xf;
        const imm8 = hw2 & 0xff;
        const hi = BigInt((imm4 << 12) | (i << 11) | (imm3 << 8) | imm8) << 16n;
        const lo = (regs.get(rd) ?? 0n) & 0xffffn;
        const full = (hi | lo) & 0xffff_ffffn;
        regs.set(rd, full);
        if (full === 0n) zeroRegs.add(rd);
        else zeroRegs.delete(rd);
      }
      // Thumb-2 ORR.W Rd, Rn, #modified_imm (commonly sets CPACR bits 20..23 = 0x00F00000)
      else if ((hw1 & 0xfbe0) === 0xf040 && (hw2 & 0x8000) === 0) {
        const i = (hw1 >>> 10) & 1;
        const rn = hw1 & 0xf;
        const imm3 = (hw2 >>> 12) & 0x7;
        const rd = (hw2 >>> 8) & 0xf;
        const imm8 = hw2 & 0xff;
        const code = (i << 11) | (imm3 << 8) | imm8;
        let expanded = 0;
        if (code >>> 8 === 0) expanded = imm8;
        else if (code >>> 8 === 1) expanded = (imm8 << 16) | imm8;
        else if (code >>> 8 === 2) expanded = (imm8 << 24) | (imm8 << 8);
        else if (code >>> 8 === 3)
          expanded = (imm8 << 24) | (imm8 << 16) | (imm8 << 8) | imm8;
        else {
          const rot = code >>> 7;
          const unrot = 0x80 | (imm8 & 0x7f);
          expanded = ((unrot >>> rot) | (unrot << (32 - rot))) >>> 0;
        }
        const baseVal = rn === 0xf ? 0n : (regs.get(rn) ?? 0n);
        const nextVal = (baseVal | BigInt(expanded >>> 0)) & 0xffff_ffffn;
        regs.set(rd, nextVal);
        if (nextVal === 0n) zeroRegs.add(rd);
        else zeroRegs.delete(rd);
      }
      // Post-indexed / immediate Thumb-2 LDR Rt, [Rn], #4: hw1 = 0xF850 | Rn, hw2 = Rt<<12 | 0x0B04
      else if ((hw1 & 0xfff0) === 0xf850 && (hw2 & 0x0f00) === 0x0b00) {
        const rn = hw1 & 0xf;
        const rt = (hw2 >>> 12) & 0xf;
        pendingLoadSrcReg = rn;
        pendingWidth = 4;
        zeroRegs.delete(rt);
      }
      // Post-indexed Thumb-2 STR Rt, [Rn], #4: hw1 = 0xF840 | Rn, hw2 = Rt<<12 | 0x0B04
      else if ((hw1 & 0xfff0) === 0xf840 && (hw2 & 0x0f00) === 0x0b00) {
        const rn = hw1 & 0xf;
        const rt = (hw2 >>> 12) & 0xf;
        pendingStoreDstReg = rn;
        pendingStoreValReg = rt;
        pendingWidth = 4;
      }
      // Thumb-2 STR.W Rt, [Rn, #imm12]: hw1 = 0xF8C0 | Rn
      else if ((hw1 & 0xfff0) === 0xf8c0) {
        const rn = hw1 & 0xf;
        const rt = (hw2 >>> 12) & 0xf;
        const imm12 = BigInt(hw2 & 0xfff);
        const base = regs.get(rn);
        const val = regs.get(rt);
        if (base !== undefined && val !== undefined) {
          const addr = (base + imm12) & 0xffff_ffffn;
          recordArmScbWrite(
            addr,
            val,
            insnFileOff,
            insnAddr,
            earlyWrites,
            (v) => {
              vtorRelocated = v;
            },
            (s) => {
              fpuState = s;
            },
          );
        }
      }

      pcOff += 4;
      continue;
    }

    // 16-bit Thumb instructions
    decodedCount += 1;

    // LDR Rt, [PC, #imm8*4]: 01001 Rt imm8
    if ((hw1 & 0xf800) === 0x4800) {
      const rt = (hw1 >>> 8) & 0x7;
      const imm8 = (hw1 & 0xff) * 4;
      const alignedPc = (insnFileOff + 4) & ~3;
      const word = readPoolWord32(
        scanBytes,
        literalBytes,
        scanOffset,
        alignedPc + imm8,
      );
      if (word !== null) {
        const val = BigInt(word >>> 0);
        regs.set(rt, val);
        if (val === 0n) zeroRegs.add(rt);
        else zeroRegs.delete(rt);
      }
    }
    // MOVS Rd, #imm8: 00100 Rd imm8
    else if ((hw1 & 0xf800) === 0x2000) {
      const rd = (hw1 >>> 8) & 0x7;
      const imm8 = BigInt(hw1 & 0xff);
      regs.set(rd, imm8);
      if (imm8 === 0n) zeroRegs.add(rd);
      else zeroRegs.delete(rd);
    }
    // CMP Rn, Rm: 010000 1010 Rm Rn (0x4280..0x42bf)
    else if ((hw1 & 0xffc0) === 0x4280) {
      const rm = (hw1 >>> 3) & 0x7;
      const rn = hw1 & 0x7;
      lastCmp = {
        lhsReg: rn,
        rhsReg: rm,
        lhsConst: regs.get(rn) ?? null,
        rhsConst: regs.get(rm) ?? null,
      };
    }
    // LDMIA Rn!, {reglist} (Cortex-M copy loop idiom): 11001 Rn reglist
    else if ((hw1 & 0xf800) === 0xc800) {
      const rn = (hw1 >>> 8) & 0x7;
      pendingLoadSrcReg = rn;
      pendingWidth = 4;
    }
    // STMIA Rn!, {reglist} (Cortex-M copy/zero loop idiom): 11000 Rn reglist
    else if ((hw1 & 0xf800) === 0xc000) {
      const rn = (hw1 >>> 8) & 0x7;
      const reglist = hw1 & 0xff;
      pendingStoreDstReg = rn;
      pendingWidth = 4;
      let firstReg = -1;
      for (let r = 0; r < 8; r += 1) {
        if ((reglist & (1 << r)) !== 0) {
          firstReg = r;
          break;
        }
      }
      pendingStoreValReg = firstReg >= 0 ? firstReg : null;
    }
    // LDR Rt, [Rn, #imm5*4]: 01101 imm5 Rn Rt  OR  LDR Rt, [Rn, Rm]: 0101100 Rm Rn Rt
    else if ((hw1 & 0xf800) === 0x6800 || (hw1 & 0xfe00) === 0x5800) {
      const rn = (hw1 >>> 3) & 0x7;
      const rt = hw1 & 0x7;
      if ((hw1 & 0xf800) === 0x6800 && ((hw1 >>> 6) & 0x1f) === 0) {
        pendingLoadSrcReg = rn;
        pendingWidth = 4;
      } else if ((hw1 & 0xfe00) === 0x5800) {
        pendingLoadSrcReg = rn;
        pendingWidth = 4;
      }
      zeroRegs.delete(rt);
    }
    // LDRB Rt, [Rn, #0]: 01111 00000 Rn Rt
    else if ((hw1 & 0xffc0) === 0x7800) {
      pendingLoadSrcReg = (hw1 >>> 3) & 0x7;
      pendingWidth = 1;
      zeroRegs.delete(hw1 & 0x7);
    }
    // STR Rt, [Rn, #imm5*4]: 01100 imm5 Rn Rt  OR  STR Rt, [Rn, Rm]: 0101000 Rm Rn Rt
    else if ((hw1 & 0xf800) === 0x6000 || (hw1 & 0xfe00) === 0x5000) {
      const rn = (hw1 >>> 3) & 0x7;
      const rt = hw1 & 0x7;
      if ((hw1 & 0xf800) === 0x6000) {
        const immBytes = BigInt(((hw1 >>> 6) & 0x1f) * 4);
        const base = regs.get(rn);
        const val = regs.get(rt);
        if (base !== undefined && val !== undefined) {
          recordArmScbWrite(
            (base + immBytes) & 0xffff_ffffn,
            val,
            insnFileOff,
            insnAddr,
            earlyWrites,
            (v) => {
              vtorRelocated = v;
            },
            (s) => {
              fpuState = s;
            },
          );
        }
        if (immBytes === 0n) {
          pendingStoreDstReg = rn;
          pendingStoreValReg = rt;
          pendingWidth = 4;
        }
      } else {
        pendingStoreDstReg = rn;
        pendingStoreValReg = rt;
        pendingWidth = 4;
      }
    }
    // STRB Rt, [Rn, #0]: 01110 00000 Rn Rt
    else if ((hw1 & 0xffc0) === 0x7000) {
      pendingStoreDstReg = (hw1 >>> 3) & 0x7;
      pendingStoreValReg = hw1 & 0x7;
      pendingWidth = 1;
    }
    // Unconditional B <imm11> (11100 imm11) or conditional B<cc> <imm8> (1101 cc imm8)
    else if (
      (hw1 & 0xf800) === 0xe000 ||
      ((hw1 & 0xf000) === 0xd000 && (hw1 & 0x0e00) !== 0x0e00)
    ) {
      const disp =
        (hw1 & 0xf800) === 0xe000
          ? Number(signExtend((hw1 & 0x7ff) << 1, 12))
          : Number(signExtend((hw1 & 0xff) << 1, 9));
      const targetPcOff = pcOff + 4 + disp;
      if (
        disp < 0 &&
        targetPcOff >= startCursor &&
        lastCmp !== null &&
        pendingStoreDstReg !== null
      ) {
        // Resolve VMA start & end from CMP registers
        let vmaStart: bigint | null = null;
        let vmaEnd: bigint | null = null;
        if (
          lastCmp.lhsReg === pendingStoreDstReg &&
          lastCmp.lhsConst !== null &&
          lastCmp.rhsConst !== null
        ) {
          vmaStart = lastCmp.lhsConst;
          vmaEnd = lastCmp.rhsConst;
        } else if (
          lastCmp.rhsReg === pendingStoreDstReg &&
          lastCmp.rhsConst !== null &&
          lastCmp.lhsConst !== null
        ) {
          vmaStart = lastCmp.rhsConst;
          vmaEnd = lastCmp.lhsConst;
        }
        if (vmaStart !== null && vmaEnd !== null) {
          const isZeroStore =
            pendingStoreValReg !== null &&
            zeroRegs.has(pendingStoreValReg) &&
            pendingLoadSrcReg === null;
          if (isZeroStore) {
            recordSectionLoop(
              loops,
              seenLoops,
              "bss_zero",
              scanOffset + targetPcOff,
              baseAddress + BigInt(scanOffset + targetPcOff),
              null,
              vmaStart,
              vmaEnd,
              pendingWidth,
            );
          } else if (pendingLoadSrcReg !== null) {
            const lma = regs.get(pendingLoadSrcReg) ?? null;
            recordSectionLoop(
              loops,
              seenLoops,
              "data_copy",
              scanOffset + targetPcOff,
              baseAddress + BigInt(scanOffset + targetPcOff),
              lma,
              vmaStart,
              vmaEnd,
              pendingWidth,
            );
          }
        }
        pendingLoadSrcReg = null;
        pendingStoreDstReg = null;
        pendingStoreValReg = null;
        lastCmp = null;
      }
    }

    pcOff += 2;
  }

  return {
    initialStackPointer: initialSp,
    resetEntryAddress: resetEntry,
    globalPointerAddress: null,
    vtorRelocatedAddress: vtorRelocated,
    fpuAccessState: fpuState,
    fpuUsedBeforeEnableAddress: fpuBeforeEnable,
    mainCallTarget: mainTarget,
    sectionLoops: loops,
    earlyWrites,
    decodedInstructionCount: decodedCount,
  };
};

const recordArmScbWrite = (
  addr: bigint,
  val: bigint,
  insnOffset: number,
  insnAddr: bigint,
  earlyWrites: StartupEarlyHardwareWrite[],
  onVtor: (v: bigint) => void,
  onFpu: (s: "enabled_full" | "enabled_privileged") => void,
): void => {
  if (addr === 0xe000_ed08n) {
    onVtor(val);
    earlyWrites.push({
      write_id: `write_${String(earlyWrites.length)}`,
      subsystem: "scb_vtor",
      instruction_offset: insnOffset,
      instruction_address: formatStartupHex(insnAddr),
      target_register_or_address: "SCB->VTOR (0xe000ed08)",
      written_value: formatStartupHex(val),
    });
  } else if (addr === 0xe000_ed88n) {
    const cp1011 = Number((val >> 20n) & 0xfn);
    if (cp1011 === 0xf) onFpu("enabled_full");
    else if ((cp1011 & 0x5) === 0x5) onFpu("enabled_privileged");
    earlyWrites.push({
      write_id: `write_${String(earlyWrites.length)}`,
      subsystem: "scb_cpacr_fpu",
      instruction_offset: insnOffset,
      instruction_address: formatStartupHex(insnAddr),
      target_register_or_address: "SCB->CPACR (0xe000ed88)",
      written_value: formatStartupHex(val),
    });
  } else if (addr === 0xe000_ed14n) {
    earlyWrites.push({
      write_id: `write_${String(earlyWrites.length)}`,
      subsystem: "scb_ccr",
      instruction_offset: insnOffset,
      instruction_address: formatStartupHex(insnAddr),
      target_register_or_address: "SCB->CCR (0xe000ed14)",
      written_value: formatStartupHex(val),
    });
  }
};

const decodeArmA32Startup = (options: {
  readonly scanBytes: Buffer;
  readonly literalBytes: Buffer;
  readonly scanOffset: number;
  readonly baseAddress: bigint;
}): DecodedStartupFacts => {
  const { scanBytes, literalBytes, scanOffset, baseAddress } = options;
  const regs = new Map<number, bigint>();
  const zeroRegs = new Set<number>();
  const loops: StartupSectionLoop[] = [];
  const seenLoops = new Set<string>();
  const earlyWrites: StartupEarlyHardwareWrite[] = [];

  let initialSp: bigint | null = null;
  let resetEntry: bigint | null = scanOffset === 0 ? baseAddress : null;
  let vtorRelocated: bigint | null = null;
  let fpuState: "enabled_full" | "enabled_privileged" | "not_observed" =
    "not_observed";
  let fpuBeforeEnable: bigint | null = null;
  let mainTarget: bigint | null = null;
  let lastCmp: CmpSnapshot | null = null;
  let pendingLoadSrcReg: number | null = null;
  let pendingStoreDstReg: number | null = null;
  let pendingStoreValReg: number | null = null;
  let decodedCount = 0;

  for (let pcOff = 0; pcOff + 4 <= scanBytes.length; pcOff += 4) {
    const word = readUint32At(scanBytes, pcOff, true);
    const insnFileOff = scanOffset + pcOff;
    const insnAddr = baseAddress + BigInt(insnFileOff);
    decodedCount += 1;

    const cond = (word >>> 28) & 0xf;
    if (cond === 0xf) continue;

    // Leading reset B <target> at offset 0
    if (pcOff === 0 && scanOffset === 0 && ((word >>> 24) & 0xf) === 0xa) {
      const disp = signExtend((word & 0xff_ffff) << 2, 26);
      resetEntry = (insnAddr + 8n + disp) & 0xffff_ffffn;
    }

    // BL <target>: cond 1011 imm24
    if (((word >>> 24) & 0xf) === 0xb) {
      const disp = signExtend((word & 0xff_ffff) << 2, 26);
      mainTarget = (insnAddr + 8n + disp) & 0xffff_ffffn;
      continue;
    }

    // LDR Rd, [PC, #+-imm12]: cond 0101 U 001 1111 Rd imm12
    if ((word & 0x0f7f_0000) === 0x051f_0000) {
      const u = (word & 0x0080_0000) !== 0;
      const rd = (word >>> 12) & 0xf;
      const imm12 = word & 0xfff;
      const poolOff = u ? insnFileOff + 8 + imm12 : insnFileOff + 8 - imm12;
      const loaded = readPoolWord32(
        scanBytes,
        literalBytes,
        scanOffset,
        poolOff,
      );
      if (loaded !== null) {
        const val = BigInt(loaded >>> 0);
        regs.set(rd, val);
        if (val === 0n) zeroRegs.add(rd);
        else zeroRegs.delete(rd);
        if (rd === 13 && initialSp === null) initialSp = val;
      }
      continue;
    }

    // MOV Rd, #imm8 (cond 0011 101S 0000 Rd rot imm8)
    if ((word & 0x0fef_0000) === 0x03a0_0000) {
      const rd = (word >>> 12) & 0xf;
      const rot = ((word >>> 8) & 0xf) * 2;
      const imm8 = word & 0xff;
      const rotated =
        rot === 0 ? imm8 : ((imm8 >>> rot) | (imm8 << (32 - rot))) >>> 0;
      const val = BigInt(rotated);
      regs.set(rd, val);
      if (val === 0n) zeroRegs.add(rd);
      else zeroRegs.delete(rd);
      if (rd === 13 && initialSp === null) initialSp = val;
      continue;
    }

    // CMP Rn, Rm: cond 0001 0101 Rn 0000 00000000 Rm
    if ((word & 0x0ff0_fff0) === 0x0150_0000) {
      const rn = (word >>> 16) & 0xf;
      const rm = word & 0xf;
      lastCmp = {
        lhsReg: rn,
        rhsReg: rm,
        lhsConst: regs.get(rn) ?? null,
        rhsConst: regs.get(rm) ?? null,
      };
      continue;
    }

    // Post-indexed LDR Rd, [Rn], #4 (0x0490_0004) or pre/zero LDR Rd, [Rn]
    if (
      (word & 0x0ff0_0fff) === 0x0490_0004 ||
      (word & 0x0ff0_0fff) === 0x0590_0000
    ) {
      pendingLoadSrcReg = (word >>> 16) & 0xf;
      zeroRegs.delete((word >>> 12) & 0xf);
      continue;
    }

    // Post-indexed STR Rd, [Rn], #4 (0x0480_0004) or STR Rd, [Rn, #imm12]
    if ((word & 0x0ff0_0fff) === 0x0480_0004) {
      pendingStoreDstReg = (word >>> 16) & 0xf;
      pendingStoreValReg = (word >>> 12) & 0xf;
      continue;
    }
    if ((word & 0x0f70_0000) === 0x0500_0000) {
      const u = (word & 0x0080_0000) !== 0;
      const rn = (word >>> 16) & 0xf;
      const rd = (word >>> 12) & 0xf;
      const imm12 = BigInt(word & 0xfff);
      const base = regs.get(rn);
      const val = regs.get(rd);
      if (base !== undefined && val !== undefined) {
        const eff = u
          ? (base + imm12) & 0xffff_ffffn
          : (base - imm12) & 0xffff_ffffn;
        recordArmScbWrite(
          eff,
          val,
          insnFileOff,
          insnAddr,
          earlyWrites,
          (v) => {
            vtorRelocated = v;
          },
          (s) => {
            fpuState = s;
          },
        );
      }
      if (imm12 === 0n) {
        pendingStoreDstReg = rn;
        pendingStoreValReg = rd;
      }
      continue;
    }

    // Backward B / B<cc>: cond 1010 imm24
    if (((word >>> 24) & 0xf) === 0xa) {
      const disp = Number(signExtend((word & 0xff_ffff) << 2, 26));
      const targetPcOff = pcOff + 8 + disp;
      if (
        disp < 0 &&
        targetPcOff >= 0 &&
        lastCmp !== null &&
        pendingStoreDstReg !== null
      ) {
        const vmaStart =
          lastCmp.lhsReg === pendingStoreDstReg
            ? lastCmp.lhsConst
            : lastCmp.rhsReg === pendingStoreDstReg
              ? lastCmp.rhsConst
              : null;
        const vmaEnd =
          lastCmp.lhsReg === pendingStoreDstReg
            ? lastCmp.rhsConst
            : lastCmp.rhsReg === pendingStoreDstReg
              ? lastCmp.lhsConst
              : null;
        if (vmaStart !== null && vmaEnd !== null) {
          const isZero =
            pendingStoreValReg !== null &&
            zeroRegs.has(pendingStoreValReg) &&
            pendingLoadSrcReg === null;
          if (isZero) {
            recordSectionLoop(
              loops,
              seenLoops,
              "bss_zero",
              scanOffset + targetPcOff,
              baseAddress + BigInt(scanOffset + targetPcOff),
              null,
              vmaStart,
              vmaEnd,
              4,
            );
          } else if (pendingLoadSrcReg !== null) {
            recordSectionLoop(
              loops,
              seenLoops,
              "data_copy",
              scanOffset + targetPcOff,
              baseAddress + BigInt(scanOffset + targetPcOff),
              regs.get(pendingLoadSrcReg) ?? null,
              vmaStart,
              vmaEnd,
              4,
            );
          }
        }
        pendingLoadSrcReg = null;
        pendingStoreDstReg = null;
        pendingStoreValReg = null;
        lastCmp = null;
      }
    }
  }

  return {
    initialStackPointer: initialSp,
    resetEntryAddress: resetEntry,
    globalPointerAddress: null,
    vtorRelocatedAddress: vtorRelocated,
    fpuAccessState: fpuState,
    fpuUsedBeforeEnableAddress: fpuBeforeEnable,
    mainCallTarget: mainTarget,
    sectionLoops: loops,
    earlyWrites,
    decodedInstructionCount: decodedCount,
  };
};

const decodeRiscvStartup = (options: {
  readonly scanBytes: Buffer;
  readonly scanOffset: number;
  readonly baseAddress: bigint;
  readonly is64Bit: boolean;
}): DecodedStartupFacts => {
  const { scanBytes, scanOffset, baseAddress, is64Bit } = options;
  const addrMask = is64Bit ? 0xffff_ffff_ffff_ffffn : 0xffff_ffffn;
  const regs = new Map<number, bigint>([[0, 0n]]);
  const initialConsts = new Map<number, bigint>([[0, 0n]]);
  const loops: StartupSectionLoop[] = [];
  const seenLoops = new Set<string>();
  const earlyWrites: StartupEarlyHardwareWrite[] = [];

  let initialSp: bigint | null = null;
  let globalGp: bigint | null = null;
  let vtorRelocated: bigint | null = null;
  let fpuState: "enabled_full" | "enabled_privileged" | "not_observed" =
    "not_observed";
  let fpuBeforeEnable: bigint | null = null;
  let mainTarget: bigint | null = null;

  let pendingLoadSrcReg: number | null = null;
  let pendingStoreDstReg: number | null = null;
  let pendingStoreValReg: number | null = null;
  let pendingWidth: 1 | 2 | 4 | 8 = is64Bit ? 8 : 4;
  let lastFwdExitBranch: CmpSnapshot | null = null;
  let decodedCount = 0;

  let pcOff = 0;
  while (pcOff + 2 <= scanBytes.length) {
    const hw = readUint16At(scanBytes, pcOff, true);
    const insnFileOff = scanOffset + pcOff;
    const insnAddr = (baseAddress + BigInt(insnFileOff)) & addrMask;

    if ((hw & 0x3) !== 0x3) {
      // 16-bit RVC step; detect C.FLW / C.FLD (quadrant 0/2 float loads)
      decodedCount += 1;
      pcOff += 2;
      continue;
    }
    if (pcOff + 4 > scanBytes.length) break;
    const word = readUint32At(scanBytes, pcOff, true);
    decodedCount += 1;
    const opcode = word & 0x7f;
    const rd = (word >>> 7) & 0x1f;
    const funct3 = (word >>> 12) & 0x7;
    const rs1 = (word >>> 15) & 0x1f;
    const rs2 = (word >>> 20) & 0x1f;

    // Floating-point load/store/compute opcodes: LOAD-FP (0x07), STORE-FP (0x27), OP-FP (0x53)
    if (opcode === 0x07 || opcode === 0x27 || opcode === 0x53) {
      if (fpuState === "not_observed" && fpuBeforeEnable === null) {
        fpuBeforeEnable = insnAddr;
      }
    }
    // LUI rd, upper20 (0x37) or AUIPC rd, upper20 (0x17)
    else if (opcode === 0x37 || opcode === 0x17) {
      const upper = signExtend(word & 0xffff_f000, 32);
      const val =
        opcode === 0x37 ? upper & addrMask : (insnAddr + upper) & addrMask;
      if (rd !== 0) {
        regs.set(rd, val);
        initialConsts.set(rd, val);
      }
    }
    // OP-IMM ADDI / ORI (0x13)
    else if (opcode === 0x13 && (funct3 === 0 || funct3 === 6)) {
      const simm12 = signExtend(word >>> 20, 12);
      const base = rs1 === 0 ? 0n : regs.get(rs1);
      if (rd !== 0 && base !== undefined) {
        // Distinguish loop pointer bump (`addi a1, a1, 4`) from initial materialization
        const isSelfBump =
          rd === rs1 &&
          (simm12 === 1n || simm12 === 2n || simm12 === 4n || simm12 === 8n) &&
          (pendingStoreDstReg === rd || pendingLoadSrcReg === rd);
        if (!isSelfBump) {
          const val =
            funct3 === 0
              ? (base + simm12) & addrMask
              : (base | (simm12 & 0xfffn)) & addrMask;
          regs.set(rd, val);
          initialConsts.set(rd, val);
          if (rd === 2) {
            initialSp = val;
            earlyWrites.push({
              write_id: `write_${String(earlyWrites.length)}`,
              subsystem: "riscv_sp",
              instruction_offset: insnFileOff,
              instruction_address: formatStartupHex(insnAddr),
              target_register_or_address: "sp (x2)",
              written_value: formatStartupHex(val),
            });
          } else if (rd === 3) {
            globalGp = val;
            earlyWrites.push({
              write_id: `write_${String(earlyWrites.length)}`,
              subsystem: "riscv_gp",
              instruction_offset: insnFileOff,
              instruction_address: formatStartupHex(insnAddr),
              target_register_or_address: "gp (x3)",
              written_value: formatStartupHex(val),
            });
          }
        }
      }
    }
    // SYSTEM CSRRW / CSRRS / CSRRWI / CSRRSI (0x73)
    else if (opcode === 0x73 && funct3 >= 1 && funct3 <= 6) {
      const csr = (word >>> 20) & 0xfff;
      const isImm = funct3 >= 5;
      const srcVal = isImm ? BigInt(rs1) : regs.get(rs1);
      if (srcVal !== undefined) {
        if (csr === 0x305) {
          vtorRelocated = srcVal & ~3n;
          earlyWrites.push({
            write_id: `write_${String(earlyWrites.length)}`,
            subsystem: "riscv_mtvec",
            instruction_offset: insnFileOff,
            instruction_address: formatStartupHex(insnAddr),
            target_register_or_address: "mtvec (0x305)",
            written_value: formatStartupHex(srcVal),
          });
        } else if (csr === 0x300) {
          const fsBits = (srcVal >> 13n) & 0x3n;
          if (fsBits !== 0n) fpuState = "enabled_full";
          earlyWrites.push({
            write_id: `write_${String(earlyWrites.length)}`,
            subsystem: "riscv_mstatus_fs",
            instruction_offset: insnFileOff,
            instruction_address: formatStartupHex(insnAddr),
            target_register_or_address: "mstatus (0x300)",
            written_value: formatStartupHex(srcVal),
          });
        }
      }
    }
    // LOAD (0x03): LB/LH/LW/LD/LBU/LHU
    else if (opcode === 0x03) {
      pendingLoadSrcReg = rs1;
      pendingWidth =
        funct3 === 0 || funct3 === 4
          ? 1
          : funct3 === 1 || funct3 === 5
            ? 2
            : funct3 === 3
              ? 8
              : 4;
      if (rd !== 0) regs.delete(rd);
    }
    // STORE (0x23): SB/SH/SW/SD
    else if (opcode === 0x23) {
      pendingStoreDstReg = rs1;
      pendingStoreValReg = rs2;
      pendingWidth = funct3 === 0 ? 1 : funct3 === 1 ? 2 : funct3 === 3 ? 8 : 4;
    }
    // JAL (0x6F)
    else if (opcode === 0x6f) {
      const imm20 = (word >>> 31) & 1;
      const imm10_1 = (word >>> 21) & 0x3ff;
      const imm11 = (word >>> 20) & 1;
      const imm19_12 = (word >>> 12) & 0xff;
      const raw21 =
        (imm20 << 20) | (imm19_12 << 12) | (imm11 << 11) | (imm10_1 << 1);
      const disp = Number(signExtend(raw21, 21));
      if (rd === 1) {
        mainTarget = (insnAddr + BigInt(disp)) & addrMask;
      } else if (
        rd === 0 &&
        disp < 0 &&
        lastFwdExitBranch !== null &&
        pendingStoreDstReg !== null
      ) {
        const targetPcOff = pcOff + disp;
        const vmaStart =
          lastFwdExitBranch.lhsReg === pendingStoreDstReg
            ? lastFwdExitBranch.lhsConst
            : lastFwdExitBranch.rhsReg === pendingStoreDstReg
              ? lastFwdExitBranch.rhsConst
              : null;
        const vmaEnd =
          lastFwdExitBranch.lhsReg === pendingStoreDstReg
            ? lastFwdExitBranch.rhsConst
            : lastFwdExitBranch.rhsReg === pendingStoreDstReg
              ? lastFwdExitBranch.lhsConst
              : null;
        if (targetPcOff >= 0 && vmaStart !== null && vmaEnd !== null) {
          if (pendingStoreValReg === 0 && pendingLoadSrcReg === null) {
            recordSectionLoop(
              loops,
              seenLoops,
              "bss_zero",
              scanOffset + targetPcOff,
              (baseAddress + BigInt(scanOffset + targetPcOff)) & addrMask,
              null,
              vmaStart,
              vmaEnd,
              pendingWidth,
            );
          } else if (pendingLoadSrcReg !== null) {
            recordSectionLoop(
              loops,
              seenLoops,
              "data_copy",
              scanOffset + targetPcOff,
              (baseAddress + BigInt(scanOffset + targetPcOff)) & addrMask,
              initialConsts.get(pendingLoadSrcReg) ?? null,
              vmaStart,
              vmaEnd,
              pendingWidth,
            );
          }
        }
        pendingLoadSrcReg = null;
        pendingStoreDstReg = null;
        pendingStoreValReg = null;
        lastFwdExitBranch = null;
      }
    }
    // BRANCH (0x63): BEQ/BNE/BLT/BGE/BLTU/BGEU
    else if (opcode === 0x63) {
      const b12 = (word >>> 31) & 1;
      const b10_5 = (word >>> 25) & 0x3f;
      const b4_1 = (word >>> 8) & 0xf;
      const b11 = (word >>> 7) & 1;
      const raw13 = (b12 << 12) | (b11 << 11) | (b10_5 << 5) | (b4_1 << 1);
      const disp = Number(signExtend(raw13, 13));
      if (disp > 0) {
        lastFwdExitBranch = {
          lhsReg: rs1,
          rhsReg: rs2,
          lhsConst: initialConsts.get(rs1) ?? null,
          rhsConst: initialConsts.get(rs2) ?? null,
        };
      } else if (disp < 0 && pendingStoreDstReg !== null) {
        const targetPcOff = pcOff + disp;
        const c1 = initialConsts.get(rs1) ?? null;
        const c2 = initialConsts.get(rs2) ?? null;
        const vmaStart =
          rs1 === pendingStoreDstReg
            ? c1
            : rs2 === pendingStoreDstReg
              ? c2
              : null;
        const vmaEnd =
          rs1 === pendingStoreDstReg
            ? c2
            : rs2 === pendingStoreDstReg
              ? c1
              : null;
        if (targetPcOff >= 0 && vmaStart !== null && vmaEnd !== null) {
          if (pendingStoreValReg === 0 && pendingLoadSrcReg === null) {
            recordSectionLoop(
              loops,
              seenLoops,
              "bss_zero",
              scanOffset + targetPcOff,
              (baseAddress + BigInt(scanOffset + targetPcOff)) & addrMask,
              null,
              vmaStart,
              vmaEnd,
              pendingWidth,
            );
          } else if (pendingLoadSrcReg !== null) {
            recordSectionLoop(
              loops,
              seenLoops,
              "data_copy",
              scanOffset + targetPcOff,
              (baseAddress + BigInt(scanOffset + targetPcOff)) & addrMask,
              initialConsts.get(pendingLoadSrcReg) ?? null,
              vmaStart,
              vmaEnd,
              pendingWidth,
            );
          }
        }
        pendingLoadSrcReg = null;
        pendingStoreDstReg = null;
        pendingStoreValReg = null;
        lastFwdExitBranch = null;
      }
    }

    pcOff += 4;
  }

  return {
    initialStackPointer: initialSp,
    resetEntryAddress: scanOffset === 0 ? baseAddress : null,
    globalPointerAddress: globalGp,
    vtorRelocatedAddress: vtorRelocated,
    fpuAccessState: fpuState,
    fpuUsedBeforeEnableAddress: fpuBeforeEnable,
    mainCallTarget: mainTarget,
    sectionLoops: loops,
    earlyWrites,
    decodedInstructionCount: decodedCount,
  };
};

export const decodeFirmwareStartupStream = (options: {
  readonly architecture: StartupArchitecture;
  readonly scanBytes: Buffer;
  readonly literalBytes: Buffer;
  readonly scanOffset: number;
  readonly baseAddress: bigint;
}): DecodedStartupFacts => {
  switch (options.architecture) {
    case "arm-thumb":
      return decodeArmThumbStartup(options);
    case "arm-a32":
      return decodeArmA32Startup(options);
    case "riscv32":
      return decodeRiscvStartup({ ...options, is64Bit: false });
    case "riscv64":
      return decodeRiscvStartup({ ...options, is64Bit: true });
  }
};
