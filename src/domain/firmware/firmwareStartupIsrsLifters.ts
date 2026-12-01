import { readUint16At, readUint32At } from "../binaryContainer.js";
import {
  formatHex32,
  type IsrMmioOperation,
  type RecoveredBssSection,
  type RecoveredDataSection,
  type StartupInitStage,
} from "./firmwareStartupIsrs.js";
import {
  lookupStartupMmioAddress,
  type SvdMmioPeripheralRange,
} from "./firmwareStartupIsrsSvdMmio.js";

type RegOrigin =
  | { readonly kind: "const"; readonly value: number }
  | { readonly kind: "ptr"; readonly base: number };

const signExtend = (val: number, bits: number): number => {
  const shift = 32 - bits;
  return (val << shift) >> shift;
};

const decodeThumbBlTarget = (
  pcAddr: number,
  hw1: number,
  hw2: number,
): number => {
  const s = (hw1 >>> 10) & 1;
  const imm10 = hw1 & 0x3ff;
  const j1 = (hw2 >>> 13) & 1;
  const j2 = (hw2 >>> 11) & 1;
  const imm11 = hw2 & 0x7ff;
  const i1 = ~(j1 ^ s) & 1;
  const i2 = ~(j2 ^ s) & 1;
  const raw25 =
    (s << 24) | (i1 << 23) | (i2 << 22) | (imm10 << 12) | (imm11 << 1);
  const disp = signExtend(raw25, 25);
  return (pcAddr + 4 + disp) >>> 0;
};

const decodeRiscvJalDisp = (insn: number): number => {
  const imm20 = (insn >>> 31) & 1;
  const imm10_1 = (insn >>> 21) & 0x3ff;
  const imm11 = (insn >>> 20) & 1;
  const imm19_12 = (insn >>> 12) & 0xff;
  const raw = (imm20 << 20) | (imm19_12 << 12) | (imm11 << 11) | (imm10_1 << 1);
  return signExtend(raw, 21);
};

const decodeRiscvBranchDisp = (insn: number): number => {
  const b12 = (insn >>> 31) & 1;
  const b10_5 = (insn >>> 25) & 0x3f;
  const b4_1 = (insn >>> 8) & 0x0f;
  const b11 = (insn >>> 7) & 1;
  const raw = (b12 << 12) | (b11 << 11) | (b10_5 << 5) | (b4_1 << 1);
  return signExtend(raw, 13);
};

const isLikelyRamAddr = (
  addr: number,
  imageStart: number,
  imageEnd: number,
): boolean => {
  const u = addr >>> 0;
  if (u >= imageStart && u < imageEnd) return false;
  // ARM Cortex-M SRAM (0x2000_0000..0x3fff_ffff), ITCM/DTCM (0x0000_0000..0x07ff_ffff or 0x1000_0000..0x1fff_ffff),
  // or RISC-V SRAM (0x8000_0000+ outside ROM image, or 0x2000_0000..0x3fff_ffff, or 0x4000_0000..)
  if (u >= 0x1000_0000 && u <= 0x3fff_ffff) return true;
  if (u >= 0x8000_0000 && u <= 0x8fff_ffff) return true;
  return false;
};

const isLikelyMmioAddr = (
  isArm: boolean,
  addr: number,
  imageStart: number,
  imageEnd: number,
  svdPeripherals: readonly SvdMmioPeripheralRange[],
): boolean => {
  const u = addr >>> 0;
  for (const p of svdPeripherals) {
    if (u >= p.baseAddress && u < p.baseAddress + p.sizeBytes) return true;
  }
  if (u >= imageStart && u < imageEnd) return false;
  if (isArm) {
    return (
      (u >= 0x4000_0000 && u <= 0x5fff_ffff) ||
      (u >= 0xe000_0000 && u <= 0xe00f_ffff)
    );
  }
  return (
    (u >= 0x0200_0000 && u <= 0x1fff_ffff) ||
    (u >= 0x4000_0000 && u <= 0x600f_ffff)
  );
};

export interface LiftedStartupResult {
  readonly examinedBytes: number;
  readonly stages: readonly StartupInitStage[];
  readonly dataSection: RecoveredDataSection | null;
  readonly bssSection: RecoveredBssSection | null;
  readonly globalPointer: string | null;
  readonly explicitStackPointer: string | null;
  readonly fpuEnabled: boolean;
  readonly vtorOrMtvecConfigured: string | null;
  readonly bootCallees: readonly {
    readonly target_address: string;
    readonly role_hint:
      | "system_init_candidate"
      | "runtime_or_main_candidate"
      | "helper_call";
  }[];
}

interface LoopObservation {
  readonly offset: number;
  readonly loadBase: number | null;
  readonly storeBase: number | null;
  readonly storedZero: boolean;
}

const baseOf = (o: RegOrigin | undefined): number | null =>
  o === undefined ? null : o.kind === "const" ? o.value : o.base;

/** Lift ARM Thumb/Thumb-2 `Reset_Handler` or RISC-V `_start` initialization stages. */
export const liftStartupRoutine = (options: {
  readonly fileBytes: Buffer;
  readonly isArm: boolean;
  readonly baseAddress: number;
  readonly entryOffset: number;
  readonly maxScanBytes: number;
  readonly emitC11: boolean;
  readonly emitRust: boolean;
}): LiftedStartupResult => {
  const {
    fileBytes,
    isArm,
    baseAddress,
    entryOffset,
    maxScanBytes,
    emitC11,
    emitRust,
  } = options;
  const imageEnd = baseAddress + fileBytes.length;
  const scanEnd = Math.min(fileBytes.length, entryOffset + maxScanBytes);

  const regs = new Map<number, RegOrigin>();
  const stages: StartupInitStage[] = [];
  const loopObs: LoopObservation[] = [];
  const rawCalls: {
    readonly off: number;
    readonly callerAddr: number;
    readonly targetAddr: number;
    readonly afterMemoryInit: boolean;
  }[] = [];

  let dataSection: RecoveredDataSection | null = null;
  let bssSection: RecoveredBssSection | null = null;
  let globalPointer: string | null = null;
  let explicitStackPointer: string | null = null;
  let fpuEnabled = false;
  let vtorOrMtvecConfigured: string | null = null;
  let lastCmpPair: { readonly a: number; readonly b: number } | null = null;

  const pushStage = (
    s: Omit<
      StartupInitStage,
      "stage_index" | "c11_snippet" | "rust_snippet"
    > & {
      readonly c11: string;
      readonly rust: string;
    },
  ) => {
    stages.push({
      stage_index: stages.length,
      kind: s.kind,
      confidence: s.confidence,
      file_offset: s.file_offset,
      address: s.address,
      summary: s.summary,
      c11_snippet: emitC11 ? s.c11 : null,
      rust_snippet: emitRust ? s.rust : null,
    });
  };

  const evaluateBackwardLoop = (
    branchOff: number,
    branchAddr: number,
    targetOff: number,
    cmpA: number,
    cmpB: number,
  ) => {
    const loPtr = Math.min(cmpA >>> 0, cmpB >>> 0);
    const hiPtr = Math.max(cmpA >>> 0, cmpB >>> 0);
    if (
      !isLikelyRamAddr(loPtr, baseAddress, imageEnd) ||
      hiPtr < loPtr ||
      hiPtr - loPtr > 64 * 1024 * 1024
    ) {
      return;
    }
    const bodyOps = loopObs.filter(
      (o) => o.offset >= targetOff && o.offset <= branchOff,
    );
    const matchingStore = bodyOps.find(
      (o) => o.storeBase !== null && o.storeBase >>> 0 === loPtr,
    );
    if (matchingStore === undefined) return;

    const flashLoad = bodyOps.find(
      (o) =>
        o.loadBase !== null &&
        o.loadBase >>> 0 !== loPtr &&
        !isLikelyRamAddr(o.loadBase >>> 0, baseAddress, imageEnd),
    );
    if (
      flashLoad !== undefined &&
      flashLoad.loadBase !== null &&
      dataSection === null
    ) {
      const lma = formatHex32(flashLoad.loadBase);
      const vmaStart = formatHex32(loPtr);
      const vmaEnd = formatHex32(hiPtr);
      const sz = hiPtr - loPtr;
      dataSection = {
        lma_flash_address: lma,
        vma_ram_start: vmaStart,
        vma_ram_end: vmaEnd,
        size_bytes: sz,
        confidence: "derived",
      };
      pushStage({
        kind: "data_section_copy",
        confidence: "derived",
        file_offset: targetOff,
        address: formatHex32(baseAddress + targetOff),
        summary: `Copy initialized .data (${String(sz)} bytes) from Flash LMA ${lma} to RAM [${vmaStart}, ${vmaEnd})`,
        c11: "for (uint32_t *dst = &_sdata, *src = &_sidata; dst < &_edata; ) { *dst++ = *src++; }",
        rust: "unsafe { r0::init_data(&mut _sdata, &_edata, &_sidata); }",
      });
      return;
    }

    if (matchingStore.storedZero && bssSection === null) {
      const vmaStart = formatHex32(loPtr);
      const vmaEnd = formatHex32(hiPtr);
      const sz = hiPtr - loPtr;
      bssSection = {
        vma_ram_start: vmaStart,
        vma_ram_end: vmaEnd,
        size_bytes: sz,
        confidence: "derived",
      };
      pushStage({
        kind: "bss_section_zero",
        confidence: "derived",
        file_offset: targetOff,
        address: formatHex32(baseAddress + targetOff),
        summary: `Zero-initialize .bss (${String(sz)} bytes) across RAM [${vmaStart}, ${vmaEnd})`,
        c11: "for (uint32_t *dst = &_sbss; dst < &_ebss; ) { *dst++ = 0u; }",
        rust: "unsafe { r0::zero_bss(&mut _sbss, &_ebss); }",
      });
      void branchAddr;
    }
  };

  let off = entryOffset;
  if (isArm) {
    while (off + 2 <= scanEnd) {
      const hw1 = readUint16At(fileBytes, off, true);
      const insnAddr = (baseAddress + off) >>> 0;
      const isThumb2 = (hw1 & 0xf800) >= 0xe800;

      if (!isThumb2) {
        // Infinite self-branch B . (0xe7fe) ends Reset_Handler
        if (hw1 === 0xe7fe || hw1 === 0x4770 || (hw1 & 0xff00) === 0xbd00) {
          off += 2;
          break;
        }
        // CPSID / CPSIE
        if ((hw1 & 0xffe8) === 0xb660) {
          const disable = ((hw1 >>> 4) & 1) === 1;
          pushStage({
            kind: "interrupt_state_change",
            confidence: "observed",
            file_offset: off,
            address: formatHex32(insnAddr),
            summary: disable
              ? "Disable maskable interrupts during early startup (CPSID)"
              : "Enable maskable interrupts (CPSIE)",
            c11: disable ? "__disable_irq();" : "__enable_irq();",
            rust: disable
              ? "cortex_m::interrupt::disable();"
              : "unsafe { cortex_m::interrupt::enable(); }",
          });
          off += 2;
          continue;
        }
        // Thumb-1 literal load: LDR Rt, [PC, #imm8*4]
        if ((hw1 & 0xf800) === 0x4800) {
          const rt = (hw1 >>> 8) & 7;
          const poolAddr = (((insnAddr + 4) & ~3) + (hw1 & 0xff) * 4) >>> 0;
          const poolOff = poolAddr - baseAddress;
          if (poolOff >= 0 && poolOff + 4 <= fileBytes.length) {
            const val = readUint32At(fileBytes, poolOff, true);
            regs.set(rt, { kind: "const", value: val });
          } else {
            regs.delete(rt);
          }
          off += 2;
          continue;
        }
        // MOVS Rd, #imm8
        if ((hw1 & 0xf800) === 0x2000) {
          regs.set((hw1 >>> 8) & 7, { kind: "const", value: hw1 & 0xff });
          off += 2;
          continue;
        }
        // LSLS Rd, Rm, #imm5
        if ((hw1 & 0xf800) === 0x0000) {
          const imm5 = (hw1 >>> 6) & 0x1f;
          const rm = (hw1 >>> 3) & 7;
          const rd = hw1 & 7;
          const src = regs.get(rm);
          if (src?.kind === "const") {
            regs.set(rd, { kind: "const", value: (src.value << imm5) >>> 0 });
          } else if (imm5 === 0 && src !== undefined) {
            regs.set(rd, src);
          } else {
            regs.delete(rd);
          }
          off += 2;
          continue;
        }
        // ADDS Rd, Rn, Rm (0x1800) or ADDS Rd, Rn, #imm3 (0x1c00) or ADDS Rdn, #imm8 (0x3000)
        if ((hw1 & 0xfc00) === 0x1800) {
          const isImm = ((hw1 >>> 10) & 1) === 1;
          const rmOrImm = (hw1 >>> 6) & 7;
          const rn = (hw1 >>> 3) & 7;
          const rd = hw1 & 7;
          const nOrig = regs.get(rn);
          if (isImm) {
            if (nOrig !== undefined) {
              regs.set(rd, {
                kind: "ptr",
                base: baseOf(nOrig)!,
              });
            }
          } else {
            const mOrig = regs.get(rmOrImm);
            if (
              nOrig !== undefined &&
              (mOrig === undefined ||
                (mOrig.kind === "const" && mOrig.value < 0x10000))
            ) {
              regs.set(rd, { kind: "ptr", base: baseOf(nOrig)! });
            } else if (
              mOrig !== undefined &&
              nOrig?.kind === "const" &&
              nOrig.value < 0x10000
            ) {
              regs.set(rd, { kind: "ptr", base: baseOf(mOrig)! });
            }
          }
          off += 2;
          continue;
        }
        if ((hw1 & 0xf800) === 0x3000) {
          const rdn = (hw1 >>> 8) & 7;
          const cur = regs.get(rdn);
          if (cur !== undefined) {
            regs.set(rdn, { kind: "ptr", base: baseOf(cur)! });
          }
          off += 2;
          continue;
        }
        // ORRS Rdn, Rm (0x4300)
        if ((hw1 & 0xfc00) === 0x4000 && ((hw1 >>> 6) & 0x0f) === 0x0c) {
          const rm = (hw1 >>> 3) & 7;
          const rdn = hw1 & 7;
          const a = regs.get(rdn);
          const b = regs.get(rm);
          if (a?.kind === "const" && b?.kind === "const") {
            regs.set(rdn, { kind: "const", value: (a.value | b.value) >>> 0 });
          }
          off += 2;
          continue;
        }
        // CMP Rn, Rm (010000 1010 Rm Rn = 0x4280) or high-reg CMP (010001 01 N1 N2 Rm Rn = 0x4500)
        if ((hw1 & 0xfc00) === 0x4000 && ((hw1 >>> 6) & 0x0f) === 0x0a) {
          const rm = (hw1 >>> 3) & 7;
          const rn = hw1 & 7;
          const a = baseOf(regs.get(rn));
          const b = baseOf(regs.get(rm));
          lastCmpPair = a !== null && b !== null ? { a, b } : null;
          off += 2;
          continue;
        }
        if ((hw1 & 0xff00) === 0x4500) {
          const rn = (((hw1 >>> 7) & 1) << 3) | (hw1 & 7);
          const rm = (hw1 >>> 3) & 0x0f;
          const a = baseOf(regs.get(rn));
          const b = baseOf(regs.get(rm));
          lastCmpPair = a !== null && b !== null ? { a, b } : null;
          off += 2;
          continue;
        }
        // Thumb-1 LDR/STR immediate [Rn, #imm5*4] (0x6000..0x6fff) or reg offset [Rn, Rm] (0x5000..0x5fff)
        if ((hw1 & 0xf000) === 0x6000 || (hw1 & 0xf200) === 0x5000) {
          const isImmForm = (hw1 & 0xf000) === 0x6000;
          const isLoad = isImmForm
            ? ((hw1 >>> 11) & 1) === 1
            : ((hw1 >>> 11) & 1) === 1;
          const rn = (hw1 >>> 3) & 7;
          const rt = hw1 & 7;
          const immBytes = isImmForm ? ((hw1 >>> 6) & 0x1f) * 4 : 0;
          const basePtr = baseOf(regs.get(rn));
          if (basePtr !== null) {
            const targetAddr = (basePtr + immBytes) >>> 0;
            if (!isLoad && targetAddr === 0xe000_ed88 && !fpuEnabled) {
              fpuEnabled = true;
              pushStage({
                kind: "fpu_coprocessor_enable",
                confidence: "observed",
                file_offset: off,
                address: formatHex32(insnAddr),
                summary:
                  "Enable ARM Cortex-M FPU coprocessors CP10/CP11 via SCB->CPACR (0xe000ed88)",
                c11: "SCB->CPACR |= (0xFu << 20);",
                rust: "unsafe { (*cortex_m::peripheral::SCB::PTR).cpacr.modify(|r| r | (0b1111 << 20)); }",
              });
            } else if (
              !isLoad &&
              targetAddr === 0xe000_ed08 &&
              vtorOrMtvecConfigured === null
            ) {
              const written = baseOf(regs.get(rt));
              const vtorHex =
                written !== null ? formatHex32(written) : "dynamic_vtor";
              vtorOrMtvecConfigured = vtorHex;
              pushStage({
                kind: "vtor_or_mtvec_relocation",
                confidence: "observed",
                file_offset: off,
                address: formatHex32(insnAddr),
                summary: `Configure SCB->VTOR (0xe000ed08) vector table base (${vtorHex})`,
                c11:
                  written !== null
                    ? `SCB->VTOR = ${vtorHex}u;`
                    : "SCB->VTOR = (uint32_t)g_pfnVectors;",
                rust:
                  written !== null
                    ? `unsafe { (*cortex_m::peripheral::SCB::PTR).vtor.write(${vtorHex}); }`
                    : "/* SCB.vtor dynamic write */",
              });
            }
            if (isLoad) {
              loopObs.push({
                offset: off,
                loadBase: basePtr,
                storeBase: null,
                storedZero: false,
              });
              regs.delete(rt);
            } else {
              const rtOrig = regs.get(rt);
              loopObs.push({
                offset: off,
                loadBase: null,
                storeBase: basePtr,
                storedZero: rtOrig?.kind === "const" && rtOrig.value === 0,
              });
            }
          } else if (isLoad) {
            regs.delete(rt);
          }
          off += 2;
          continue;
        }
        // LDMIA / STMIA Rn!, {reglist} (0xc800 = LDMIA, 0xc000 = STMIA)
        if ((hw1 & 0xf000) === 0xc000) {
          const isLoad = ((hw1 >>> 11) & 1) === 1;
          const rn = (hw1 >>> 8) & 7;
          const regList = hw1 & 0xff;
          const basePtr = baseOf(regs.get(rn));
          if (basePtr !== null) {
            if (isLoad) {
              loopObs.push({
                offset: off,
                loadBase: basePtr,
                storeBase: null,
                storedZero: false,
              });
              for (let r = 0; r < 8; r += 1) {
                if ((regList & (1 << r)) !== 0 && r !== rn) regs.delete(r);
              }
            } else {
              let anyZero = false;
              for (let r = 0; r < 8; r += 1) {
                if ((regList & (1 << r)) !== 0) {
                  const o = regs.get(r);
                  if (o?.kind === "const" && o.value === 0) anyZero = true;
                }
              }
              loopObs.push({
                offset: off,
                loadBase: null,
                storeBase: basePtr,
                storedZero: anyZero,
              });
            }
            regs.set(rn, { kind: "ptr", base: basePtr });
          }
          off += 2;
          continue;
        }
        // Conditional branch B<cond> (0xd000..0xddff)
        if ((hw1 & 0xf000) === 0xd000 && (hw1 & 0x0e00) !== 0x0e00) {
          const disp = signExtend((hw1 & 0xff) << 1, 9);
          const targetOff = off + 4 + disp;
          if (
            targetOff < off &&
            targetOff >= entryOffset &&
            lastCmpPair !== null
          ) {
            evaluateBackwardLoop(
              off,
              insnAddr,
              targetOff,
              lastCmpPair.a,
              lastCmpPair.b,
            );
          }
          lastCmpPair = null;
          off += 2;
          continue;
        }
        off += 2;
        continue;
      }

      // 32-bit Thumb-2 instruction
      if (off + 4 > scanEnd) break;
      const hw2 = readUint16At(fileBytes, off + 2, true);

      // Thumb-2 BL target: hw1 = 11110 S imm10, hw2 = 11 J1 1 J2 imm11
      if ((hw1 & 0xf800) === 0xf000 && (hw2 & 0xd000) === 0xd000) {
        const target = decodeThumbBlTarget(insnAddr, hw1, hw2);
        rawCalls.push({
          off,
          callerAddr: insnAddr,
          targetAddr: target,
          afterMemoryInit: dataSection !== null || bssSection !== null,
        });
        off += 4;
        continue;
      }
      // MSR MSP, Rn: hw1 = 0xf380..0xf38f, hw2 = 0x8808
      if ((hw1 & 0xfff0) === 0xf380 && (hw2 & 0xfffe) === 0x8808) {
        const rn = hw1 & 0x0f;
        const spVal = baseOf(regs.get(rn));
        if (spVal !== null && explicitStackPointer === null) {
          const spHex = formatHex32(spVal);
          explicitStackPointer = spHex;
          pushStage({
            kind: "stack_pointer_init",
            confidence: "observed",
            file_offset: off,
            address: formatHex32(insnAddr),
            summary: `Initialize Main Stack Pointer (MSP) to ${spHex}`,
            c11: `__set_MSP(${spHex}u);`,
            rust: `unsafe { cortex_m::register::msp::write(${spHex}); }`,
          });
        }
        off += 4;
        continue;
      }
      // Thumb-2 literal LDR.W Rt, [PC, #+-imm12]: hw1 = 0xf8df (add) or 0xf85f (sub)
      if (hw1 === 0xf8df || hw1 === 0xf85f) {
        const add = hw1 === 0xf8df;
        const rt = (hw2 >>> 12) & 0x0f;
        const imm12 = hw2 & 0xfff;
        const pcAligned = (insnAddr + 4) & ~3;
        const poolAddr = (add ? pcAligned + imm12 : pcAligned - imm12) >>> 0;
        const poolOff = poolAddr - baseAddress;
        if (poolOff >= 0 && poolOff + 4 <= fileBytes.length) {
          const val = readUint32At(fileBytes, poolOff, true);
          if (rt === 13 && explicitStackPointer === null) {
            explicitStackPointer = formatHex32(val);
            pushStage({
              kind: "stack_pointer_init",
              confidence: "observed",
              file_offset: off,
              address: formatHex32(insnAddr),
              summary: `Load SP from literal pool (${explicitStackPointer})`,
              c11: `__set_MSP(${explicitStackPointer}u);`,
              rust: `unsafe { cortex_m::register::msp::write(${explicitStackPointer}); }`,
            });
          } else if (rt < 15) {
            regs.set(rt, { kind: "const", value: val });
          }
        }
        off += 4;
        continue;
      }
      // Thumb-2 MOVW (0xf240) / MOVT (0xf2c0)
      if (
        (hw1 & 0xfbf0) === 0xf240 ||
        ((hw1 & 0xfbf0) === 0xf2c0 && (hw2 & 0x8000) === 0)
      ) {
        const isTop = (hw1 & 0x0080) !== 0;
        const rd = (hw2 >>> 8) & 0x0f;
        const imm16 =
          (((hw1 & 0x0f) << 12) |
            (((hw1 >>> 10) & 1) << 11) |
            (((hw2 >>> 12) & 7) << 8) |
            (hw2 & 0xff)) >>>
          0;
        if (rd < 15) {
          if (!isTop) regs.set(rd, { kind: "const", value: imm16 });
          else {
            const prev = baseOf(regs.get(rd)) ?? 0;
            regs.set(rd, {
              kind: "const",
              value: ((prev & 0xffff) | (imm16 << 16)) >>> 0,
            });
          }
        }
        off += 4;
        continue;
      }
      // Thumb-2 STR.W Rt, [Rn, #imm12] (hw1 = 0xf8c0 | rn) / LDR.W Rt, [Rn, #imm12] (hw1 = 0xf8d0 | rn)
      if ((hw1 & 0xffe0) === 0xf8c0) {
        const isLoad = (hw1 & 0x0010) !== 0;
        const rn = hw1 & 0x0f;
        const rt = (hw2 >>> 12) & 0x0f;
        const imm12 = hw2 & 0xfff;
        const basePtr = baseOf(regs.get(rn));
        if (basePtr !== null) {
          const targetAddr = (basePtr + imm12) >>> 0;
          if (!isLoad && targetAddr === 0xe000_ed88 && !fpuEnabled) {
            fpuEnabled = true;
            pushStage({
              kind: "fpu_coprocessor_enable",
              confidence: "observed",
              file_offset: off,
              address: formatHex32(insnAddr),
              summary:
                "Enable ARM Cortex-M FPU coprocessors CP10/CP11 via SCB->CPACR (0xe000ed88)",
              c11: "SCB->CPACR |= (0xFu << 20);",
              rust: "unsafe { (*cortex_m::peripheral::SCB::PTR).cpacr.modify(|r| r | (0b1111 << 20)); }",
            });
          } else if (
            !isLoad &&
            targetAddr === 0xe000_ed08 &&
            vtorOrMtvecConfigured === null
          ) {
            const written = baseOf(regs.get(rt));
            const vtorHex =
              written !== null ? formatHex32(written) : "dynamic_vtor";
            vtorOrMtvecConfigured = vtorHex;
            pushStage({
              kind: "vtor_or_mtvec_relocation",
              confidence: "observed",
              file_offset: off,
              address: formatHex32(insnAddr),
              summary: `Configure SCB->VTOR (0xe000ed08) vector table base (${vtorHex})`,
              c11:
                written !== null
                  ? `SCB->VTOR = ${vtorHex}u;`
                  : "SCB->VTOR = (uint32_t)g_pfnVectors;",
              rust:
                written !== null
                  ? `unsafe { (*cortex_m::peripheral::SCB::PTR).vtor.write(${vtorHex}); }`
                  : "/* SCB.vtor dynamic write */",
            });
          }
          if (isLoad) regs.delete(rt);
        }
        off += 4;
        continue;
      }
      // Post-indexed LDR/STR.W Rt, [Rn], #imm8: hw1 = 0xf850|rn (load) or 0xf840|rn (store), (hw2 & 0x0f00) === 0x0b00
      if ((hw1 & 0xffe0) === 0xf840 && (hw2 & 0x0f00) === 0x0b00) {
        const isLoad = (hw1 & 0x0010) !== 0;
        const rn = hw1 & 0x0f;
        const rt = (hw2 >>> 12) & 0x0f;
        const basePtr = baseOf(regs.get(rn));
        if (basePtr !== null) {
          if (isLoad) {
            loopObs.push({
              offset: off,
              loadBase: basePtr,
              storeBase: null,
              storedZero: false,
            });
            regs.delete(rt);
          } else {
            const rtOrig = regs.get(rt);
            loopObs.push({
              offset: off,
              loadBase: null,
              storeBase: basePtr,
              storedZero: rtOrig?.kind === "const" && rtOrig.value === 0,
            });
          }
          regs.set(rn, { kind: "ptr", base: basePtr });
        }
        off += 4;
        continue;
      }
      off += 4;
    }
  } else {
    // RISC-V RV32IC _start / trap-reset initialization lifting
    regs.set(0, { kind: "const", value: 0 });
    while (off + 2 <= scanEnd) {
      const hw = readUint16At(fileBytes, off, true);
      const insnAddr = (baseAddress + off) >>> 0;
      if ((hw & 3) !== 3) {
        // 16-bit RVC: stop on C.J . (0xa001) or C.JR ra (0x8082)
        if (hw === 0xa001 || hw === 0x8082) {
          off += 2;
          break;
        }
        off += 2;
        continue;
      }
      if (off + 4 > scanEnd) break;
      const insn = readUint32At(fileBytes, off, true);
      if (
        insn === 0x0000_006f ||
        insn === 0x3020_0073 ||
        insn === 0x0000_8067
      ) {
        off += 4;
        break;
      }
      const opcode = insn & 0x7f;
      const rd = (insn >>> 7) & 0x1f;
      const funct3 = (insn >>> 12) & 7;
      const rs1 = (insn >>> 15) & 0x1f;
      const rs2 = (insn >>> 20) & 0x1f;

      // LUI (0x37) / AUIPC (0x17)
      if (opcode === 0x37 || opcode === 0x17) {
        const upper = (insn & 0xffff_f000) >>> 0;
        const val = opcode === 0x17 ? (insnAddr + upper) >>> 0 : upper;
        if (rd !== 0) regs.set(rd, { kind: "const", value: val });
        off += 4;
        continue;
      }
      // ADDI (opcode 0x13, funct3 === 0)
      if (opcode === 0x13 && funct3 === 0) {
        const imm12 = signExtend(insn >>> 20, 12);
        const src =
          rs1 === 0 ? { kind: "const" as const, value: 0 } : regs.get(rs1);
        if (rd !== 0 && src !== undefined) {
          if (src.kind === "const") {
            const full = (src.value + imm12) >>> 0;
            regs.set(rd, { kind: "const", value: full });
            if (rd === 2 && explicitStackPointer === null) {
              explicitStackPointer = formatHex32(full);
              pushStage({
                kind: "stack_pointer_init",
                confidence: "observed",
                file_offset: off,
                address: formatHex32(insnAddr),
                summary: `Initialize RISC-V stack pointer (sp / x2) to ${explicitStackPointer}`,
                c11: `__asm__ volatile ("li sp, ${explicitStackPointer}");`,
                rust: `/* riscv-rt initializes sp = _stack_start (${explicitStackPointer}) */`,
              });
            } else if (rd === 3 && globalPointer === null) {
              globalPointer = formatHex32(full);
              pushStage({
                kind: "global_pointer_init",
                confidence: "observed",
                file_offset: off,
                address: formatHex32(insnAddr),
                summary: `Initialize RISC-V __global_pointer$ (gp / x3) to ${globalPointer}`,
                c11: `__asm__ volatile (".option push\\n.option norelax\\nla gp, __global_pointer$\\n.option pop");`,
                rust: `/* riscv-rt initializes gp = __global_pointer$ (${globalPointer}) */`,
              });
            }
          } else {
            regs.set(rd, { kind: "ptr", base: baseOf(src)! });
          }
        }
        off += 4;
        continue;
      }
      // SYSTEM CSR ops (0x73)
      if (opcode === 0x73 && funct3 >= 1 && funct3 <= 3) {
        const csr = (insn >>> 20) & 0xfff;
        const srcVal = rs1 === 0 ? 0 : baseOf(regs.get(rs1));
        if (csr === 0x305 && vtorOrMtvecConfigured === null) {
          const mtvecHex =
            srcVal !== null ? formatHex32(srcVal) : "dynamic_mtvec";
          vtorOrMtvecConfigured = mtvecHex;
          pushStage({
            kind: "vtor_or_mtvec_relocation",
            confidence: "observed",
            file_offset: off,
            address: formatHex32(insnAddr),
            summary: `Configure RISC-V mtvec trap vector base (${mtvecHex})`,
            c11:
              srcVal !== null
                ? `__asm__ volatile ("csrw mtvec, %0" :: "r"(${mtvecHex}u));`
                : `__asm__ volatile ("csrw mtvec, %0" :: "r"(_trap_vector));`,
            rust: "unsafe { riscv::register::mtvec::write(_start_trap as usize, riscv::register::mtvec::TrapMode::Direct); }",
          });
        } else if (
          csr === 0x300 &&
          srcVal !== null &&
          (srcVal & 0x6000) !== 0 &&
          !fpuEnabled
        ) {
          fpuEnabled = true;
          pushStage({
            kind: "fpu_coprocessor_enable",
            confidence: "observed",
            file_offset: off,
            address: formatHex32(insnAddr),
            summary: "Enable RISC-V floating-point unit via mstatus.FS",
            c11: `__asm__ volatile ("csrs mstatus, %0" :: "r"(0x2000u));`,
            rust: "unsafe { riscv::register::mstatus::set_fs(riscv::register::mstatus::FS::Initial); }",
          });
        }
        if (rd !== 0) regs.delete(rd);
        off += 4;
        continue;
      }
      // LW (0x03, funct3=2) / SW (0x23, funct3=2)
      if (opcode === 0x03 && funct3 === 2) {
        const basePtr = baseOf(regs.get(rs1));
        if (basePtr !== null) {
          loopObs.push({
            offset: off,
            loadBase: basePtr,
            storeBase: null,
            storedZero: false,
          });
          if (rs1 !== 0) regs.set(rs1, { kind: "ptr", base: basePtr });
        }
        if (rd !== 0) regs.delete(rd);
        off += 4;
        continue;
      }
      if (opcode === 0x23 && funct3 === 2) {
        const basePtr = baseOf(regs.get(rs1));
        if (basePtr !== null) {
          const valOrig =
            rs2 === 0 ? { kind: "const" as const, value: 0 } : regs.get(rs2);
          loopObs.push({
            offset: off,
            loadBase: null,
            storeBase: basePtr,
            storedZero:
              rs2 === 0 || (valOrig?.kind === "const" && valOrig.value === 0),
          });
          if (rs1 !== 0) regs.set(rs1, { kind: "ptr", base: basePtr });
        }
        off += 4;
        continue;
      }
      // Conditional branch (0x63): BLTU / BLT / BNE
      if (opcode === 0x63) {
        const disp = decodeRiscvBranchDisp(insn);
        const targetOff = off + disp;
        const a = baseOf(regs.get(rs1));
        const b = baseOf(regs.get(rs2));
        if (
          targetOff < off &&
          targetOff >= entryOffset &&
          a !== null &&
          b !== null
        ) {
          evaluateBackwardLoop(off, insnAddr, targetOff, a, b);
        }
        off += 4;
        continue;
      }
      // JAL ra, offset (0x6f, rd === 1)
      if (opcode === 0x6f && rd === 1) {
        const target = (insnAddr + decodeRiscvJalDisp(insn)) >>> 0;
        rawCalls.push({
          off,
          callerAddr: insnAddr,
          targetAddr: target,
          afterMemoryInit: dataSection !== null || bssSection !== null,
        });
        off += 4;
        continue;
      }
      off += 4;
    }
  }

  const bootCallees = rawCalls.map((c, idx) => {
    const targetHex = formatHex32(c.targetAddr);
    const roleHint:
      | "system_init_candidate"
      | "runtime_or_main_candidate"
      | "helper_call" = !c.afterMemoryInit
      ? "system_init_candidate"
      : idx === rawCalls.length - 1
        ? "runtime_or_main_candidate"
        : "helper_call";
    const fnLabel =
      roleHint === "system_init_candidate"
        ? `system_init_${c.targetAddr.toString(16)}`
        : roleHint === "runtime_or_main_candidate"
          ? `firmware_main_${c.targetAddr.toString(16)}`
          : `boot_helper_${c.targetAddr.toString(16)}`;
    pushStage({
      kind: "boot_subroutine_call",
      confidence: "observed",
      file_offset: c.off,
      address: formatHex32(c.callerAddr),
      summary: `Call ${roleHint} at ${targetHex}`,
      c11: `${fnLabel}(); /* @ ${targetHex} */`,
      rust: `unsafe { ${fnLabel}(); } // @ ${targetHex}`,
    });
    return {
      target_address: targetHex,
      role_hint: roleHint,
    };
  });

  return {
    examinedBytes: Math.max(0, off - entryOffset),
    stages,
    dataSection,
    bssSection,
    globalPointer,
    explicitStackPointer,
    fpuEnabled,
    vtorOrMtvecConfigured,
    bootCallees,
  };
};

export interface InspectedIsrBody {
  readonly classification:
    | "infinite_trap_stub"
    | "return_stub"
    | "active_isr"
    | "out_of_image";
  readonly fileOffset: number | null;
  readonly examinedBytes: number;
  readonly mmioOperations: readonly IsrMmioOperation[];
  readonly callees: readonly string[];
  readonly matchedPeripherals: ReadonlySet<string>;
}

/** Classify an exception/IRQ handler body and recover peripheral IRQ-acknowledge MMIO operations. */
export const inspectIsrHandlerBody = (options: {
  readonly fileBytes: Buffer;
  readonly isArm: boolean;
  readonly baseAddress: number;
  readonly targetAddress: number;
  readonly maxScanBytes: number;
  readonly svdPeripherals: readonly SvdMmioPeripheralRange[];
}): InspectedIsrBody => {
  const {
    fileBytes,
    isArm,
    baseAddress,
    targetAddress,
    maxScanBytes,
    svdPeripherals,
  } = options;
  const imageEnd = baseAddress + fileBytes.length;
  if (targetAddress < baseAddress || targetAddress >= imageEnd) {
    return {
      classification: "out_of_image",
      fileOffset: null,
      examinedBytes: 0,
      mmioOperations: [],
      callees: [],
      matchedPeripherals: new Set(),
    };
  }
  const entryOff = targetAddress - baseAddress;
  const scanEnd = Math.min(fileBytes.length, entryOff + maxScanBytes);

  if (isArm) {
    if (entryOff + 2 > scanEnd) {
      return {
        classification: "out_of_image",
        fileOffset: null,
        examinedBytes: 0,
        mmioOperations: [],
        callees: [],
        matchedPeripherals: new Set(),
      };
    }
    const firstHw = readUint16At(fileBytes, entryOff, true);
    if (firstHw === 0xe7fe) {
      return {
        classification: "infinite_trap_stub",
        fileOffset: entryOff,
        examinedBytes: 2,
        mmioOperations: [],
        callees: [],
        matchedPeripherals: new Set(),
      };
    }
    if (
      (firstHw === 0xbf30 || (firstHw & 0xffe8) === 0xb660) &&
      entryOff + 4 <= scanEnd
    ) {
      const secondHw = readUint16At(fileBytes, entryOff + 2, true);
      if (secondHw === 0xe7fe || secondHw === 0xe7fd) {
        return {
          classification: "infinite_trap_stub",
          fileOffset: entryOff,
          examinedBytes: 4,
          mmioOperations: [],
          callees: [],
          matchedPeripherals: new Set(),
        };
      }
    }
    if (firstHw === 0x4770) {
      return {
        classification: "return_stub",
        fileOffset: entryOff,
        examinedBytes: 2,
        mmioOperations: [],
        callees: [],
        matchedPeripherals: new Set(),
      };
    }
  } else {
    if (entryOff + 2 > scanEnd) {
      return {
        classification: "out_of_image",
        fileOffset: null,
        examinedBytes: 0,
        mmioOperations: [],
        callees: [],
        matchedPeripherals: new Set(),
      };
    }
    const firstHw = readUint16At(fileBytes, entryOff, true);
    if (firstHw === 0xa001) {
      return {
        classification: "infinite_trap_stub",
        fileOffset: entryOff,
        examinedBytes: 2,
        mmioOperations: [],
        callees: [],
        matchedPeripherals: new Set(),
      };
    }
    if (firstHw === 0x8082) {
      return {
        classification: "return_stub",
        fileOffset: entryOff,
        examinedBytes: 2,
        mmioOperations: [],
        callees: [],
        matchedPeripherals: new Set(),
      };
    }
    if ((firstHw & 3) === 3 && entryOff + 4 <= scanEnd) {
      const firstWord = readUint32At(fileBytes, entryOff, true);
      if (firstWord === 0x0000_006f) {
        return {
          classification: "infinite_trap_stub",
          fileOffset: entryOff,
          examinedBytes: 4,
          mmioOperations: [],
          callees: [],
          matchedPeripherals: new Set(),
        };
      }
      if (firstWord === 0x3020_0073 || firstWord === 0x0000_8067) {
        return {
          classification: "return_stub",
          fileOffset: entryOff,
          examinedBytes: 4,
          mmioOperations: [],
          callees: [],
          matchedPeripherals: new Set(),
        };
      }
    }
  }

  const consts = new Map<number, number>();
  const loadedMmio = new Map<
    number,
    { readonly addr: number; modified: boolean; mask: number }
  >();
  const mmioOps: IsrMmioOperation[] = [];
  const callees: string[] = [];
  const matchedPeripherals = new Set<string>();
  let off = entryOff;

  if (isArm) {
    while (off + 2 <= scanEnd) {
      const hw1 = readUint16At(fileBytes, off, true);
      const insnAddr = (baseAddress + off) >>> 0;
      const isThumb2 = (hw1 & 0xf800) >= 0xe800;
      if (!isThumb2) {
        if (hw1 === 0x4770 || (hw1 & 0xff00) === 0xbd00 || hw1 === 0xe7fe) {
          off += 2;
          break;
        }
        if ((hw1 & 0xf800) === 0x4800) {
          const rt = (hw1 >>> 8) & 7;
          const poolAddr = (((insnAddr + 4) & ~3) + (hw1 & 0xff) * 4) >>> 0;
          const poolOff = poolAddr - baseAddress;
          if (poolOff >= 0 && poolOff + 4 <= fileBytes.length) {
            consts.set(rt, readUint32At(fileBytes, poolOff, true));
            loadedMmio.delete(rt);
          }
          off += 2;
          continue;
        }
        if ((hw1 & 0xf800) === 0x2000) {
          const rd = (hw1 >>> 8) & 7;
          consts.set(rd, hw1 & 0xff);
          loadedMmio.delete(rd);
          off += 2;
          continue;
        }
        if ((hw1 & 0xf800) === 0x0000) {
          const imm5 = (hw1 >>> 6) & 0x1f;
          const rm = (hw1 >>> 3) & 7;
          const rd = hw1 & 7;
          const c = consts.get(rm);
          if (c !== undefined) consts.set(rd, (c << imm5) >>> 0);
          off += 2;
          continue;
        }
        if ((hw1 & 0xfc00) === 0x4000) {
          const sub = (hw1 >>> 6) & 0x0f;
          const rm = (hw1 >>> 3) & 7;
          const rdn = hw1 & 7;
          const mc = consts.get(rm);
          const lm = loadedMmio.get(rdn);
          if (
            lm !== undefined &&
            mc !== undefined &&
            (sub === 0x0c || sub === 0x0e || sub === 0x00)
          ) {
            lm.modified = true;
            lm.mask = (lm.mask | mc) >>> 0;
          }
          off += 2;
          continue;
        }
        if ((hw1 & 0xe000) === 0x6000 || (hw1 & 0xf000) === 0x8000) {
          const isHalf = (hw1 & 0xf000) === 0x8000;
          const isLoad = ((hw1 >>> 11) & 1) === 1;
          const scale = isHalf ? 2 : ((hw1 >>> 12) & 1) === 1 ? 1 : 4;
          const imm5 = (hw1 >>> 6) & 0x1f;
          const rn = (hw1 >>> 3) & 7;
          const rt = hw1 & 7;
          const b = consts.get(rn);
          if (b !== undefined) {
            const addr = (b + imm5 * scale) >>> 0;
            if (
              isLikelyMmioAddr(
                true,
                addr,
                baseAddress,
                imageEnd,
                svdPeripherals,
              )
            ) {
              const info = lookupStartupMmioAddress(svdPeripherals, true, addr);
              if (info.peripheralName !== null) {
                matchedPeripherals.add(info.peripheralName);
              }
              if (isLoad) {
                loadedMmio.set(rt, { addr, modified: false, mask: 0 });
                consts.delete(rt);
              } else {
                const prev = loadedMmio.get(rt);
                const isRmw =
                  prev !== undefined && prev.addr === addr && prev.modified;
                const valConst = consts.get(rt);
                mmioOps.push({
                  address: formatHex32(addr),
                  peripheral_name: info.peripheralName,
                  register_name: info.registerName,
                  direction: isRmw ? "rmw" : "write",
                  value_or_mask_hex: isRmw
                    ? formatHex32(prev.mask)
                    : valConst !== undefined
                      ? formatHex32(valConst)
                      : null,
                  likely_irq_ack:
                    info.likelyIrqAck || (!isRmw && valConst !== undefined),
                });
              }
            }
          }
          off += 2;
          continue;
        }
        off += 2;
        continue;
      }
      if (off + 4 > scanEnd) break;
      const hw2 = readUint16At(fileBytes, off + 2, true);
      if ((hw1 & 0xf800) === 0xf000 && (hw2 & 0xd000) === 0xd000) {
        const tgt = formatHex32(decodeThumbBlTarget(insnAddr, hw1, hw2));
        if (!callees.includes(tgt)) callees.push(tgt);
      }
      off += 4;
    }
  } else {
    consts.set(0, 0);
    while (off + 2 <= scanEnd) {
      const hw = readUint16At(fileBytes, off, true);
      const insnAddr = (baseAddress + off) >>> 0;
      if ((hw & 3) !== 3) {
        if (hw === 0x8082 || hw === 0xa001) {
          off += 2;
          break;
        }
        off += 2;
        continue;
      }
      if (off + 4 > scanEnd) break;
      const insn = readUint32At(fileBytes, off, true);
      if (
        insn === 0x3020_0073 ||
        insn === 0x0000_8067 ||
        insn === 0x0000_006f
      ) {
        off += 4;
        break;
      }
      const opcode = insn & 0x7f;
      const rd = (insn >>> 7) & 0x1f;
      const funct3 = (insn >>> 12) & 7;
      const rs1 = (insn >>> 15) & 0x1f;
      const rs2 = (insn >>> 20) & 0x1f;
      if (opcode === 0x37) {
        if (rd !== 0) consts.set(rd, (insn & 0xffff_f000) >>> 0);
      } else if (opcode === 0x13 && funct3 === 0) {
        const c = consts.get(rs1);
        if (rd !== 0 && c !== undefined) {
          consts.set(rd, (c + signExtend(insn >>> 20, 12)) >>> 0);
        }
      } else if (opcode === 0x03 && funct3 <= 2) {
        const b = consts.get(rs1);
        if (b !== undefined) {
          const addr = (b + signExtend(insn >>> 20, 12)) >>> 0;
          if (
            isLikelyMmioAddr(false, addr, baseAddress, imageEnd, svdPeripherals)
          ) {
            const info = lookupStartupMmioAddress(svdPeripherals, false, addr);
            if (info.peripheralName !== null)
              matchedPeripherals.add(info.peripheralName);
            mmioOps.push({
              address: formatHex32(addr),
              peripheral_name: info.peripheralName,
              register_name: info.registerName,
              direction: "read",
              value_or_mask_hex: null,
              likely_irq_ack: info.likelyIrqAck,
            });
          }
        }
      } else if (opcode === 0x23 && funct3 <= 2) {
        const b = consts.get(rs1);
        if (b !== undefined) {
          const immS = signExtend(
            (((insn >>> 25) & 0x7f) << 5) | ((insn >>> 7) & 0x1f),
            12,
          );
          const addr = (b + immS) >>> 0;
          if (
            isLikelyMmioAddr(false, addr, baseAddress, imageEnd, svdPeripherals)
          ) {
            const info = lookupStartupMmioAddress(svdPeripherals, false, addr);
            if (info.peripheralName !== null)
              matchedPeripherals.add(info.peripheralName);
            const vc = consts.get(rs2);
            mmioOps.push({
              address: formatHex32(addr),
              peripheral_name: info.peripheralName,
              register_name: info.registerName,
              direction: "write",
              value_or_mask_hex: vc !== undefined ? formatHex32(vc) : null,
              likely_irq_ack: info.likelyIrqAck || vc !== undefined,
            });
          }
        }
      } else if (opcode === 0x6f && rd === 1) {
        const tgt = formatHex32((insnAddr + decodeRiscvJalDisp(insn)) >>> 0);
        if (!callees.includes(tgt)) callees.push(tgt);
      }
      off += 4;
    }
  }

  return {
    classification: "active_isr",
    fileOffset: entryOff,
    examinedBytes: Math.max(0, off - entryOff),
    mmioOperations: mmioOps,
    callees,
    matchedPeripherals,
  };
};
