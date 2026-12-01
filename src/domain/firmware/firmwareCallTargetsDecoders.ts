import { readUint16At, readUint32At } from "../binaryContainer.js";
import type { FirmwareCallTargetArchitecture } from "./firmwareCallTargets.js";

export interface DecodedCallEvent {
  readonly callerFileOffset: number;
  readonly callerAddress: bigint;
  readonly mnemonic: string;
  readonly targetAddress: bigint;
  readonly targetIsaMode: "thumb" | "arm" | "standard";
}

export interface DecodedPrologueInfo {
  readonly kind: string;
  readonly mnemonic: string;
}

export const minimumCallTargetAlignment = (
  architecture: FirmwareCallTargetArchitecture,
): 2 | 4 =>
  architecture === "arm-thumb" ||
  architecture === "riscv32" ||
  architecture === "riscv64"
    ? 2
    : 4;

export const maxCallTargetArchAddress = (
  architecture: FirmwareCallTargetArchitecture,
): bigint =>
  architecture === "arm64" || architecture === "riscv64"
    ? 0xffff_ffff_ffff_ffffn
    : 0xffff_ffffn;

export const primaryTargetIsaMode = (
  architecture: FirmwareCallTargetArchitecture,
): "thumb" | "arm" | "standard" =>
  architecture === "arm-thumb"
    ? "thumb"
    : architecture === "arm-a32"
      ? "arm"
      : "standard";

const ARM_COND_SUFFIX: readonly string[] = [
  "eq",
  "ne",
  "cs",
  "cc",
  "mi",
  "pl",
  "vs",
  "vc",
  "hi",
  "ls",
  "ge",
  "lt",
  "gt",
  "le",
  "",
];

export const isThumb32Prefix = (hw1: number): boolean =>
  (hw1 & 0xe000) === 0xe000 && (hw1 & 0x1800) !== 0;

const decodeThumbPrologueAt = (
  bytes: Buffer,
  relOffset: number,
  limit: number,
): DecodedPrologueInfo | null => {
  if (relOffset < 0 || relOffset + 2 > limit || (relOffset & 1) !== 0) {
    return null;
  }
  const hw1 = readUint16At(bytes, relOffset, true);
  if ((hw1 & 0xff00) === 0xb500) {
    return {
      kind: "thumb_push_lr",
      mnemonic: (hw1 & 0x00ff) === 0 ? "push {lr}" : "push {..., lr}",
    };
  }
  if (relOffset + 4 <= limit) {
    const hw2 = readUint16At(bytes, relOffset + 2, true);
    if (
      hw1 === 0xe92d &&
      (hw2 & 0x4000) !== 0 &&
      (hw2 & 0xa000) === 0 &&
      (hw2 & 0x1fff) !== 0
    ) {
      return { kind: "thumb2_push_w_lr", mnemonic: "push.w {..., lr}" };
    }
    if (
      hw1 === 0xf84d &&
      (hw2 & 0xff00) === 0xed00 &&
      (hw2 & 0x00ff) >= 4 &&
      (hw2 & 0x0003) === 0
    ) {
      return {
        kind: "thumb2_str_w_lr_pre",
        mnemonic: "str.w lr, [sp, #-imm]!",
      };
    }
  }
  return null;
};

const decodeArmA32PrologueAt = (
  bytes: Buffer,
  relOffset: number,
  limit: number,
): DecodedPrologueInfo | null => {
  if (relOffset < 0 || relOffset + 4 > limit || (relOffset & 3) !== 0) {
    return null;
  }
  const word = readUint32At(bytes, relOffset, true);
  if (
    (word & 0xffff_4000) >>> 0 === 0xe92d_4000 &&
    (word & 0xa000) === 0 &&
    (word & 0x1fff) !== 0
  ) {
    return { kind: "arm_push_lr", mnemonic: "push {..., lr}" };
  }
  if (word === 0xe52d_e004) {
    return { kind: "arm_push_single_lr", mnemonic: "push {lr}" };
  }
  return null;
};

const isArm64StpFpLrPre = (word: number): boolean =>
  (word & 0xffc0_7fff) >>> 0 === 0xa980_7bfd && (word & 0x0020_0000) !== 0;

const isArm64SubSpImm = (word: number): boolean =>
  (word & 0xffc0_03ff) >>> 0 === 0xd100_03ff && ((word >>> 10) & 0xfff) !== 0;

const isArm64StpFpLrOffset = (word: number): boolean =>
  (word & 0xffc0_7fff) >>> 0 === 0xa900_7bfd;

const decodeArm64PrologueAt = (
  bytes: Buffer,
  relOffset: number,
  limit: number,
): DecodedPrologueInfo | null => {
  if (relOffset < 0 || relOffset + 4 > limit || (relOffset & 3) !== 0) {
    return null;
  }
  const w0 = readUint32At(bytes, relOffset, true);
  if (isArm64StpFpLrPre(w0)) {
    return {
      kind: "arm64_stp_fp_lr_pre",
      mnemonic: "stp x29, x30, [sp, #-imm]!",
    };
  }
  if (relOffset + 8 <= limit) {
    const w1 = readUint32At(bytes, relOffset + 4, true);
    if (
      (w0 === 0xd503_233f ||
        w0 === 0xd503_23bf ||
        w0 === 0xd503_245f ||
        w0 === 0xd503_24df) &&
      (isArm64StpFpLrPre(w1) || isArm64SubSpImm(w1))
    ) {
      return {
        kind: "arm64_pac_bti_frame",
        mnemonic:
          w0 === 0xd503_233f || w0 === 0xd503_23bf
            ? "paciasp; stp/sub sp"
            : "bti; stp/sub sp",
      };
    }
    if (isArm64SubSpImm(w0) && isArm64StpFpLrOffset(w1)) {
      return {
        kind: "arm64_sub_sp_stp_fp_lr",
        mnemonic: "sub sp, sp, #imm; stp x29, x30, [sp, #off]",
      };
    }
  }
  return null;
};

const isRiscvRaSave = (
  bytes: Buffer,
  pos: number,
  limit: number,
  is64: boolean,
): boolean => {
  if (pos + 2 > limit) return false;
  const hw = readUint16At(bytes, pos, true);
  if ((hw & 3) !== 3) {
    return is64 ? (hw & 0xe07f) === 0xe006 : (hw & 0xe07f) === 0xc006;
  }
  if (pos + 4 > limit) return false;
  const insn = readUint32At(bytes, pos, true);
  return is64
    ? (insn & 0x01ff_f07f) >>> 0 === 0x0011_3023
    : (insn & 0x01ff_f07f) >>> 0 === 0x0011_2023;
};

const decodeRiscvPrologueAt = (
  bytes: Buffer,
  relOffset: number,
  limit: number,
  is64: boolean,
): DecodedPrologueInfo | null => {
  if (relOffset < 0 || relOffset + 2 > limit || (relOffset & 1) !== 0) {
    return null;
  }
  const hw0 = readUint16At(bytes, relOffset, true);
  let cursor = relOffset;
  let openKind: string | null = null;
  let openMnemonic: string | null = null;

  if ((hw0 & 3) === 3) {
    if (relOffset + 4 > limit) return null;
    const insn = readUint32At(bytes, relOffset, true);
    if (
      (insn & 0x000f_ffff) === 0x0001_0113 &&
      (insn & 0x8000_0000) !== 0 &&
      ((insn >>> 20) & 3) === 0
    ) {
      openKind = "riscv_addi_sp_ra_save";
      openMnemonic = is64
        ? "addi sp, sp, -imm; sd ra, off(sp)"
        : "addi sp, sp, -imm; sw ra, off(sp)";
      cursor += 4;
    }
  } else if ((hw0 & 0xff83) === 0x7101 && (hw0 & 0x007c) !== 0) {
    openKind = "riscv_c_addi16sp_ra_save";
    openMnemonic = is64
      ? "c.addi16sp sp, -imm; c.sdsp/sd ra"
      : "c.addi16sp sp, -imm; c.swsp/sw ra";
    cursor += 2;
  } else if (
    (hw0 & 0xff83) === 0x1101 &&
    (hw0 & 0x007c) !== 0 &&
    ((hw0 >>> 2) & 3) === 0
  ) {
    openKind = "riscv_c_addi_sp_ra_save";
    openMnemonic = is64
      ? "c.addi sp, -imm; c.sdsp/sd ra"
      : "c.addi sp, -imm; c.swsp/sw ra";
    cursor += 2;
  }

  if (openKind === null || openMnemonic === null) return null;

  for (let step = 0; step < 3 && cursor + 2 <= limit; step += 1) {
    if (isRiscvRaSave(bytes, cursor, limit, is64)) {
      return { kind: openKind, mnemonic: openMnemonic };
    }
    const nextHw = readUint16At(bytes, cursor, true);
    if (nextHw === 0) break;
    cursor += (nextHw & 3) === 3 ? 4 : 2;
  }
  return null;
};

const decodeMipsPrologueAt = (
  bytes: Buffer,
  relOffset: number,
  limit: number,
  littleEndian: boolean,
): DecodedPrologueInfo | null => {
  if (relOffset < 0 || relOffset + 8 > limit || (relOffset & 3) !== 0) {
    return null;
  }
  const w0 = readUint32At(bytes, relOffset, littleEndian);
  if ((w0 & 0xffff_8003) >>> 0 !== 0x27bd_8000) return null;
  for (
    let step = 1;
    step <= 4 && relOffset + step * 4 + 4 <= limit;
    step += 1
  ) {
    const wn = readUint32At(bytes, relOffset + step * 4, littleEndian);
    if ((wn & 0xffff_0000) >>> 0 === 0xafbf_0000) {
      return {
        kind: "mips_addiu_sp_sw_ra",
        mnemonic: "addiu $sp, $sp, -imm; sw $ra, off($sp)",
      };
    }
  }
  return null;
};

export const decodePrologueAt = (
  bytes: Buffer,
  relOffset: number,
  limit: number,
  architecture: FirmwareCallTargetArchitecture,
): DecodedPrologueInfo | null => {
  switch (architecture) {
    case "arm-thumb":
      return decodeThumbPrologueAt(bytes, relOffset, limit);
    case "arm-a32":
      return decodeArmA32PrologueAt(bytes, relOffset, limit);
    case "arm64":
      return decodeArm64PrologueAt(bytes, relOffset, limit);
    case "riscv32":
      return decodeRiscvPrologueAt(bytes, relOffset, limit, false);
    case "riscv64":
      return decodeRiscvPrologueAt(bytes, relOffset, limit, true);
    case "mips32le":
      return decodeMipsPrologueAt(bytes, relOffset, limit, true);
    case "mips32be":
      return decodeMipsPrologueAt(bytes, relOffset, limit, false);
  }
};

const isMipsBranchOrJump = (word: number): boolean => {
  const op = (word >>> 26) & 0x3f;
  if (
    op === 0x02 ||
    op === 0x03 ||
    op === 0x04 ||
    op === 0x05 ||
    op === 0x06 ||
    op === 0x07
  ) {
    return true;
  }
  if (op === 0x01) {
    const rt = (word >>> 16) & 0x1f;
    return rt === 0x00 || rt === 0x01 || rt === 0x10 || rt === 0x11;
  }
  if (op === 0x00) {
    const funct = word & 0x3f;
    return funct === 0x08 || funct === 0x09;
  }
  return false;
};

export interface StreamDecodeSummary {
  readonly consumedBytes: number;
  readonly decodedInstructions: number;
  readonly stoppedByAddressEnd: boolean;
  readonly picPcMaterializationsSkipped: number;
}

export function* disassembleCallTargetStreamSteps(options: {
  readonly architecture: FirmwareCallTargetArchitecture;
  readonly bytes: Buffer;
  readonly scanOffset: number;
  readonly scanStartAddress: bigint;
  readonly onCall: (call: DecodedCallEvent) => void;
  readonly onPrologue: (
    relOffset: number,
    address: bigint,
    prologue: DecodedPrologueInfo,
  ) => void;
}): Generator<"step", StreamDecodeSummary, void> {
  const {
    architecture,
    bytes,
    scanOffset,
    scanStartAddress,
    onCall,
    onPrologue,
  } = options;
  const maxAddr = maxCallTargetArchAddress(architecture);
  const minAlign = minimumCallTargetAlignment(architecture);
  const usableLength = Math.floor(bytes.length / minAlign) * minAlign;

  let pos = 0;
  let decodedInstructions = 0;
  let stoppedByAddressEnd = false;
  let picPcMaterializationsSkipped = 0;
  let inMipsDelaySlot = false;

  while (pos + minAlign <= usableLength) {
    if (decodedInstructions > 0 && decodedInstructions % 65_536 === 0) {
      yield "step";
    }
    const insnAddr = scanStartAddress + BigInt(pos);
    if (insnAddr + BigInt(minAlign - 1) > maxAddr) {
      stoppedByAddressEnd = true;
      break;
    }

    if (architecture === "arm-thumb") {
      const hw1 = readUint16At(bytes, pos, true);
      if (isThumb32Prefix(hw1)) {
        if (pos + 4 > usableLength) break;
        if (insnAddr + 3n > maxAddr) {
          stoppedByAddressEnd = true;
          break;
        }
        const pro = decodeThumbPrologueAt(bytes, pos, usableLength);
        if (pro !== null) onPrologue(pos, insnAddr, pro);

        const hw2 = readUint16At(bytes, pos + 2, true);
        if ((hw1 & 0xf800) === 0xf000 && (hw2 & 0xd000) === 0xd000) {
          const s = (hw1 >>> 10) & 1;
          const imm10 = hw1 & 0x03ff;
          const j1 = (hw2 >>> 13) & 1;
          const j2 = (hw2 >>> 11) & 1;
          const imm11 = hw2 & 0x07ff;
          const i1 = ~(j1 ^ s) & 1;
          const i2 = ~(j2 ^ s) & 1;
          const raw25 =
            (s << 24) | (i1 << 23) | (i2 << 22) | (imm10 << 12) | (imm11 << 1);
          const disp = s === 1 ? raw25 - 0x0200_0000 : raw25;
          const target = (Number(insnAddr) + 4 + disp) >>> 0;
          onCall({
            callerFileOffset: scanOffset + pos,
            callerAddress: insnAddr,
            mnemonic: "bl",
            targetAddress: BigInt(target),
            targetIsaMode: "thumb",
          });
        } else if ((hw1 & 0xf800) === 0xf000 && (hw2 & 0xd001) === 0xc000) {
          const s = (hw1 >>> 10) & 1;
          const imm10 = hw1 & 0x03ff;
          const j1 = (hw2 >>> 13) & 1;
          const j2 = (hw2 >>> 11) & 1;
          const imm10H = (hw2 >>> 1) & 0x03ff;
          const i1 = ~(j1 ^ s) & 1;
          const i2 = ~(j2 ^ s) & 1;
          const raw25 =
            (s << 24) | (i1 << 23) | (i2 << 22) | (imm10 << 12) | (imm10H << 2);
          const disp = s === 1 ? raw25 - 0x0200_0000 : raw25;
          const pcAligned4 = ((Number(insnAddr) + 4) & ~3) >>> 0;
          const target = (pcAligned4 + disp) >>> 0;
          onCall({
            callerFileOffset: scanOffset + pos,
            callerAddress: insnAddr,
            mnemonic: "blx",
            targetAddress: BigInt(target),
            targetIsaMode: "arm",
          });
        }
        decodedInstructions += 1;
        pos += 4;
      } else {
        const pro = decodeThumbPrologueAt(bytes, pos, usableLength);
        if (pro !== null) onPrologue(pos, insnAddr, pro);
        decodedInstructions += 1;
        pos += 2;
      }
      continue;
    }

    if (architecture === "riscv32" || architecture === "riscv64") {
      const is64 = architecture === "riscv64";
      const hw = readUint16At(bytes, pos, true);
      if ((hw & 3) === 3) {
        if (pos + 4 > usableLength) break;
        if (insnAddr + 3n > maxAddr) {
          stoppedByAddressEnd = true;
          break;
        }
        const pro = decodeRiscvPrologueAt(bytes, pos, usableLength, is64);
        if (pro !== null) onPrologue(pos, insnAddr, pro);

        const insn = readUint32At(bytes, pos, true);
        if ((insn & 0x7f) === 0x6f) {
          const rd = (insn >>> 7) & 0x1f;
          if (rd === 1 || rd === 5) {
            const bit20 = (insn >>> 31) & 1;
            const bits10_1 = (insn >>> 21) & 0x3ff;
            const bit11 = (insn >>> 20) & 1;
            const bits19_12 = (insn >>> 12) & 0xff;
            const raw21 =
              (bit20 << 20) |
              (bits19_12 << 12) |
              (bit11 << 11) |
              (bits10_1 << 1);
            const disp = BigInt(bit20 === 1 ? raw21 - 0x0020_0000 : raw21);
            const target = (insnAddr + disp) & maxAddr;
            onCall({
              callerFileOffset: scanOffset + pos,
              callerAddress: insnAddr,
              mnemonic: rd === 1 ? "jal ra" : "jal t0",
              targetAddress: target,
              targetIsaMode: "standard",
            });
          }
        }
        decodedInstructions += 1;
        pos += 4;
      } else {
        const pro = decodeRiscvPrologueAt(bytes, pos, usableLength, is64);
        if (pro !== null) onPrologue(pos, insnAddr, pro);

        if (!is64 && (hw & 0xe003) === 0x2001) {
          const b11 = (hw >>> 12) & 1;
          const b4 = (hw >>> 11) & 1;
          const b9_8 = (hw >>> 9) & 0x3;
          const b10 = (hw >>> 8) & 1;
          const b6 = (hw >>> 7) & 1;
          const b7 = (hw >>> 6) & 1;
          const b3_1 = (hw >>> 3) & 0x7;
          const b5 = (hw >>> 2) & 1;
          const raw12 =
            (b11 << 11) |
            (b10 << 10) |
            (b9_8 << 8) |
            (b7 << 7) |
            (b6 << 6) |
            (b5 << 5) |
            (b4 << 4) |
            (b3_1 << 1);
          const disp = BigInt(b11 === 1 ? raw12 - 0x1000 : raw12);
          const target = (insnAddr + disp) & maxAddr;
          onCall({
            callerFileOffset: scanOffset + pos,
            callerAddress: insnAddr,
            mnemonic: "c.jal",
            targetAddress: target,
            targetIsaMode: "standard",
          });
        }
        decodedInstructions += 1;
        pos += 2;
      }
      continue;
    }

    if (architecture === "arm-a32") {
      const pro = decodeArmA32PrologueAt(bytes, pos, usableLength);
      if (pro !== null) onPrologue(pos, insnAddr, pro);

      const word = readUint32At(bytes, pos, true);
      const cond = (word >>> 28) & 0xf;
      if (cond !== 0xf && (word & 0x0f00_0000) === 0x0b00_0000) {
        const imm24 = word & 0x00ff_ffff;
        const disp = (imm24 << 8) >> 6;
        const target = (Number(insnAddr) + 8 + disp) >>> 0;
        const suffix = ARM_COND_SUFFIX[cond] ?? "";
        onCall({
          callerFileOffset: scanOffset + pos,
          callerAddress: insnAddr,
          mnemonic: suffix === "" ? "bl" : `bl.${suffix}`,
          targetAddress: BigInt(target),
          targetIsaMode: "arm",
        });
      } else if ((word & 0xfe00_0000) >>> 0 === 0xfa00_0000) {
        const h = (word >>> 24) & 1;
        const imm24 = word & 0x00ff_ffff;
        const disp = ((imm24 << 8) >> 6) | (h << 1);
        const target = (Number(insnAddr) + 8 + disp) >>> 0;
        onCall({
          callerFileOffset: scanOffset + pos,
          callerAddress: insnAddr,
          mnemonic: "blx",
          targetAddress: BigInt(target),
          targetIsaMode: "thumb",
        });
      }
      decodedInstructions += 1;
      pos += 4;
      continue;
    }

    if (architecture === "arm64") {
      const pro = decodeArm64PrologueAt(bytes, pos, usableLength);
      if (pro !== null) onPrologue(pos, insnAddr, pro);

      const word = readUint32At(bytes, pos, true);
      if ((word & 0xfc00_0000) >>> 0 === 0x9400_0000) {
        const imm26 = word & 0x03ff_ffff;
        const disp = BigInt((imm26 << 6) >> 4);
        const target = (insnAddr + disp) & maxAddr;
        onCall({
          callerFileOffset: scanOffset + pos,
          callerAddress: insnAddr,
          mnemonic: "bl",
          targetAddress: target,
          targetIsaMode: "standard",
        });
      }
      decodedInstructions += 1;
      pos += 4;
      continue;
    }

    // mips32le / mips32be
    const littleEndian = architecture === "mips32le";
    const word = readUint32At(bytes, pos, littleEndian);
    if (!inMipsDelaySlot) {
      const pro = decodeMipsPrologueAt(bytes, pos, usableLength, littleEndian);
      if (pro !== null) onPrologue(pos, insnAddr, pro);

      const op = (word >>> 26) & 0x3f;
      if (op === 0x03) {
        const instrIndex = word & 0x03ff_ffff;
        const delaySlotPc = (Number(insnAddr) + 4) >>> 0;
        const target = ((delaySlotPc & 0xf000_0000) | (instrIndex << 2)) >>> 0;
        onCall({
          callerFileOffset: scanOffset + pos,
          callerAddress: insnAddr,
          mnemonic: "jal",
          targetAddress: BigInt(target),
          targetIsaMode: "standard",
        });
      } else if (op === 0x01) {
        const rt = (word >>> 16) & 0x1f;
        if (rt === 0x10 || rt === 0x11) {
          const rs = (word >>> 21) & 0x1f;
          const signedImm16 = ((word & 0xffff) << 16) >> 16;
          if (rt === 0x11 && rs === 0 && signedImm16 === 1) {
            picPcMaterializationsSkipped += 1;
          } else {
            const target = (Number(insnAddr) + 4 + (signedImm16 << 2)) >>> 0;
            onCall({
              callerFileOffset: scanOffset + pos,
              callerAddress: insnAddr,
              mnemonic: rt === 0x11 ? (rs === 0 ? "bal" : "bgezal") : "bltzal",
              targetAddress: BigInt(target),
              targetIsaMode: "standard",
            });
          }
        }
      }
      inMipsDelaySlot = isMipsBranchOrJump(word);
    } else {
      inMipsDelaySlot = false;
    }
    decodedInstructions += 1;
    pos += 4;
  }

  return {
    consumedBytes: pos,
    decodedInstructions,
    stoppedByAddressEnd,
    picPcMaterializationsSkipped,
  };
}
