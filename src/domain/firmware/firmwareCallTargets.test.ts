import { describe, expect, it } from "vitest";
import { parseGhidraSeeds } from "../native/ghidraSeedFile.js";
import {
  callTargetsCountsMatch,
  firmwareCallTargetsSchema,
} from "./firmwareCallTargets.js";
import { parseFirmwareCallTargets } from "./firmwareCallTargetsParser.js";

const ARTIFACT_HASH = "a".repeat(64);

const encodeThumbBl = (
  callerAddr: number,
  targetAddr: number,
): [number, number] => {
  const disp = (targetAddr - (callerAddr + 4)) | 0;
  const s = disp < 0 ? 1 : 0;
  const raw25 = disp & 0x01ff_fffe;
  const i1 = (raw25 >>> 23) & 1;
  const i2 = (raw25 >>> 22) & 1;
  const j1 = ~(i1 ^ s) & 1;
  const j2 = ~(i2 ^ s) & 1;
  const imm10 = (raw25 >>> 12) & 0x03ff;
  const imm11 = (raw25 >>> 1) & 0x07ff;
  const hw1 = 0xf000 | (s << 10) | imm10;
  const hw2 = 0xd000 | (j1 << 13) | (j2 << 11) | imm11;
  return [hw1, hw2];
};

const encodeThumbBlx = (
  callerAddr: number,
  targetAddr: number,
): [number, number] => {
  const pc4 = (callerAddr + 4) & ~3;
  const disp = (targetAddr - pc4) | 0;
  const s = disp < 0 ? 1 : 0;
  const raw25 = disp & 0x01ff_fffc;
  const i1 = (raw25 >>> 23) & 1;
  const i2 = (raw25 >>> 22) & 1;
  const j1 = ~(i1 ^ s) & 1;
  const j2 = ~(i2 ^ s) & 1;
  const imm10 = (raw25 >>> 12) & 0x03ff;
  const imm10H = (raw25 >>> 2) & 0x03ff;
  const hw1 = 0xf000 | (s << 10) | imm10;
  const hw2 = 0xc000 | (j1 << 13) | (j2 << 11) | (imm10H << 1);
  return [hw1, hw2];
};

const encodeRiscvJal = (rd: number, disp: number): number => {
  const u21 = disp & 0x001f_fffe;
  const b20 = (u21 >>> 20) & 1;
  const b19_12 = (u21 >>> 12) & 0xff;
  const b11 = (u21 >>> 11) & 1;
  const b10_1 = (u21 >>> 1) & 0x3ff;
  return (
    ((b20 << 31) |
      (b10_1 << 21) |
      (b11 << 20) |
      (b19_12 << 12) |
      ((rd & 0x1f) << 7) |
      0x6f) >>>
    0
  );
};

const encodeRiscvCJal = (disp: number): number => {
  const u12 = disp & 0x0ffe;
  const b11 = (u12 >>> 11) & 1;
  const b10 = (u12 >>> 10) & 1;
  const b9_8 = (u12 >>> 8) & 0x3;
  const b7 = (u12 >>> 7) & 1;
  const b6 = (u12 >>> 6) & 1;
  const b5 = (u12 >>> 5) & 1;
  const b4 = (u12 >>> 4) & 1;
  const b3_1 = (u12 >>> 1) & 0x7;
  return (
    0x2001 |
    (b11 << 12) |
    (b4 << 11) |
    (b9_8 << 9) |
    (b10 << 8) |
    (b6 << 7) |
    (b7 << 6) |
    (b3_1 << 3) |
    (b5 << 2)
  );
};

describe("parseFirmwareCallTargets", () => {
  it("disassembles ARM Thumb BL/BLX calls, confirms prologues across inline pool words, and formats REA_GHIDRA_SEED_FILE lines", () => {
    const base = 0x0800_0000;
    const buf = Buffer.alloc(128, 0x00);
    for (let p = 0; p < buf.length; p += 2) buf.writeUInt16LE(0xbf00, p);

    // Offset 0x20: helper_a with 16-bit `push {r4, lr}` (0xb510); `bx lr` (0x4770)
    buf.writeUInt16LE(0xb510, 0x20);
    buf.writeUInt16LE(0x4770, 0x22);

    // Offset 0x2e: fake 32-bit Thumb prefix data word right before offset 0x30!
    // Linear walk from 0x2e consumes 0x2e..0x31, yet post-pass target prologue check still confirms 0x30!
    buf.writeUInt16LE(0xf000, 0x2e);
    // Offset 0x30: helper_b with 32-bit `push.w {r4, r5, lr}` (0xe92d 0x4030)
    buf.writeUInt16LE(0xe92d, 0x30);
    buf.writeUInt16LE(0x4030, 0x32);
    buf.writeUInt16LE(0x4770, 0x34);

    // Offset 0x40: ARM interworking target `push {r4, lr}` (0xe92d4010)
    buf.writeUInt32LE(0xe92d_4010, 0x40);
    buf.writeUInt32LE(0xe12f_ff1e, 0x44);

    // Offset 0x60: uncalled standalone prologue `push {lr}` (0xb500)
    buf.writeUInt16LE(0xb500, 0x60);
    buf.writeUInt16LE(0xbd00, 0x62);

    // Callers:
    // 0x00: BL 0x08000020 (forward)
    const [bl1a, bl1b] = encodeThumbBl(base + 0x00, base + 0x20);
    buf.writeUInt16LE(bl1a, 0x00);
    buf.writeUInt16LE(bl1b, 0x02);
    // 0x04: BL 0x08000030 (forward)
    const [bl2a, bl2b] = encodeThumbBl(base + 0x04, base + 0x30);
    buf.writeUInt16LE(bl2a, 0x04);
    buf.writeUInt16LE(bl2b, 0x06);
    // 0x50: BL 0x08000020 (backward S=1!)
    const [bl3a, bl3b] = encodeThumbBl(base + 0x50, base + 0x20);
    buf.writeUInt16LE(bl3a, 0x50);
    buf.writeUInt16LE(bl3b, 0x52);
    // 0x54: BLX 0x08000040 (Thumb -> ARM interworking!)
    const [blxa, blxb] = encodeThumbBlx(base + 0x54, base + 0x40);
    buf.writeUInt16LE(blxa, 0x54);
    buf.writeUInt16LE(blxb, 0x56);

    const parsed = parseFirmwareCallTargets({
      artifact: {
        path: "/tmp/thumb.bin",
        sha256: ARTIFACT_HASH,
        bytes: buf.length,
      },
      architecture: "arm-thumb",
      baseAddressHex: "0x08000000",
      scanOffset: 0,
      scanBytes: buf,
    });
    expect(parsed.ok).toBe(true);
    if (!parsed.ok) return;

    expect(firmwareCallTargetsSchema.safeParse(parsed.value).success).toBe(
      true,
    );
    expect(callTargetsCountsMatch(parsed.value)).toBe(true);
    expect(parsed.value.counts).toMatchObject({
      total_call_instructions: 4,
      in_image_call_instructions: 4,
      out_of_image_call_instructions: 0,
      distinct_called_targets: 3,
      prologue_confirmed_called_targets: 3,
      uncalled_prologue_sites: 1,
    });

    // Rank 1: 0x8000020 (2 callers, prologue confirmed)
    expect(parsed.value.targets[0]).toMatchObject({
      rank: 1,
      target_address: "0x8000020",
      target_file_offset: 0x20,
      target_isa_mode: "thumb",
      incoming_call_count: 2,
      has_prologue: true,
      prologue_kind: "thumb_push_lr",
      ghidra_seed_line: "0x8000020\tfunction",
    });

    // Helper B at 0x8000030 confirmed despite 0xf000 word at 0x2e
    const helperB = parsed.value.targets.find(
      (t) => t.target_address === "0x8000030",
    );
    expect(helperB).toMatchObject({
      has_prologue: true,
      prologue_kind: "thumb2_push_w_lr",
      ghidra_seed_line: "0x8000030\tfunction",
    });

    // Cross-mode BLX target omits ghidra_seed_line while confirming ARM prologue
    const armTarget = parsed.value.targets.find(
      (t) => t.target_address === "0x8000040",
    );
    expect(armTarget).toMatchObject({
      target_isa_mode: "arm",
      has_prologue: true,
      prologue_kind: "arm_push_lr",
      ghidra_seed_line: null,
    });

    // Seed lines parse cleanly through canonical parseGhidraSeeds
    const seedText = parsed.value.targets
      .flatMap((t) => (t.ghidra_seed_line === null ? [] : [t.ghidra_seed_line]))
      .join("\n");
    const parsedSeeds = parseGhidraSeeds(`${seedText}\n`);
    expect(parsedSeeds.ok).toBe(true);

    // With includeUncalledPrologues: true, 0x8000060 is included at the tail
    const withUncalled = parseFirmwareCallTargets({
      artifact: {
        path: "/tmp/thumb.bin",
        sha256: ARTIFACT_HASH,
        bytes: buf.length,
      },
      architecture: "arm-thumb",
      baseAddressHex: "0x08000000",
      scanOffset: 0,
      includeUncalledPrologues: true,
      scanBytes: buf,
    });
    expect(withUncalled.ok).toBe(true);
    if (!withUncalled.ok) return;
    expect(withUncalled.value.targets).toHaveLength(4);
    expect(withUncalled.value.targets[3]).toMatchObject({
      target_address: "0x8000060",
      incoming_call_count: 0,
      has_prologue: true,
      prologue_mnemonic: "push {lr}",
    });
  });

  it("distinguishes RISC-V RV32 C.JAL from RV64 C.ADDIW and ignores J (rd = x0) jumps", () => {
    const buf = Buffer.alloc(64, 0x00);
    for (let p = 0; p < buf.length; p += 2) buf.writeUInt16LE(0x0001, p); // c.nop

    // 0x00: C.JAL +0x20 -> targets 0x20 on RV32, but is C.ADDIW on RV64!
    buf.writeUInt16LE(encodeRiscvCJal(0x20), 0x00);
    // 0x04: J +0x20 (JAL x0, +0x20) -> unconditional jump, NOT a call!
    buf.writeUInt32LE(encodeRiscvJal(0, 0x1c), 0x04);
    // 0x08: JAL ra, +0x28 -> targets 0x30 on both RV32 and RV64
    buf.writeUInt32LE(encodeRiscvJal(1, 0x28), 0x08);

    // 0x20: RV32 prologue `c.addi16sp sp, -16` (0x7179) + `c.swsp ra, 12(sp)` (0xc606)
    buf.writeUInt16LE(0x7179, 0x20);
    buf.writeUInt16LE(0xc606, 0x22);

    // 0x30: `addi sp, sp, -16` (0xff010113) + `sd ra, 8(sp)` (0x00113423) + `sw ra, 12(sp)` (0x00112623)
    buf.writeUInt32LE(0xff01_0113, 0x30);
    buf.writeUInt32LE(0x0011_3423, 0x34);
    buf.writeUInt32LE(0x0011_2623, 0x38);

    const rv32 = parseFirmwareCallTargets({
      artifact: {
        path: "/tmp/rv.bin",
        sha256: ARTIFACT_HASH,
        bytes: buf.length,
      },
      architecture: "riscv32",
      baseAddressHex: "0x80000000",
      scanOffset: 0,
      scanBytes: buf,
    });
    expect(rv32.ok).toBe(true);
    if (!rv32.ok) return;
    expect(rv32.value.counts.total_call_instructions).toBe(2);
    expect(rv32.value.targets.map((t) => t.target_address)).toEqual([
      "0x80000020",
      "0x80000030",
    ]);
    expect(rv32.value.targets.every((t) => t.has_prologue)).toBe(true);

    const rv64 = parseFirmwareCallTargets({
      artifact: {
        path: "/tmp/rv.bin",
        sha256: ARTIFACT_HASH,
        bytes: buf.length,
      },
      architecture: "riscv64",
      baseAddressHex: "0xffffffff80000000",
      scanOffset: 0,
      scanBytes: buf,
    });
    expect(rv64.ok).toBe(true);
    if (!rv64.ok) return;
    expect(rv64.value.counts.total_call_instructions).toBe(1);
    expect(rv64.value.targets).toHaveLength(1);
    expect(rv64.value.targets[0]).toMatchObject({
      target_address: "0xffffffff80000030",
      has_prologue: true,
      prologue_kind: "riscv_addi_sp_ra_save",
    });
  });

  it("disassembles ARM A32, ARM64, and MIPS32 (skipping 'bal .+8' PIC idioms and branch delay slots)", () => {
    // 1. ARM A32: BL.eq +0x18 at 0x0 (PC=8 -> 0x20), target 0x20 has `push {r4, lr}` (0xe92d4010)
    const a32 = Buffer.alloc(48, 0x00);
    a32.writeUInt32LE(0x0b00_0006, 0x00); // bleq +24 -> 0x20
    a32.writeUInt32LE(0xe92d_4010, 0x20); // push {r4, lr}
    const a32Res = parseFirmwareCallTargets({
      artifact: {
        path: "/tmp/a32.bin",
        sha256: ARTIFACT_HASH,
        bytes: a32.length,
      },
      architecture: "arm-a32",
      baseAddressHex: "0x00000000",
      scanOffset: 0,
      scanBytes: a32,
    });
    expect(a32Res.ok).toBe(true);
    if (a32Res.ok) {
      expect(a32Res.value.call_sites[0]?.mnemonic).toBe("bl.eq");
      expect(a32Res.value.targets[0]).toMatchObject({
        target_address: "0x20",
        has_prologue: true,
      });
    }

    // 2. ARM64: BL +0x20 at 0x0 (0x94000008), target 0x20 has `paciasp; stp x29, x30, [sp, #-16]!`
    const arm64 = Buffer.alloc(48, 0x00);
    arm64.writeUInt32LE(0x9400_0008, 0x00);
    arm64.writeUInt32LE(0xd503_233f, 0x20); // paciasp
    arm64.writeUInt32LE(0xa9bf_7bfd, 0x24); // stp x29, x30, [sp, #-16]!
    const arm64Res = parseFirmwareCallTargets({
      artifact: {
        path: "/tmp/arm64.bin",
        sha256: ARTIFACT_HASH,
        bytes: arm64.length,
      },
      architecture: "arm64",
      baseAddressHex: "0xffff000080000000",
      scanOffset: 0,
      scanBytes: arm64,
    });
    expect(arm64Res.ok).toBe(true);
    if (arm64Res.ok) {
      expect(arm64Res.value.targets[0]).toMatchObject({
        target_address: "0xffff000080000020",
        has_prologue: true,
        prologue_kind: "arm64_pac_bti_frame",
      });
    }

    // 3. MIPS32 big-endian:
    // 0x00: `bal .+8` (0x04110001) PIC idiom -> skipped!
    // 0x08: `jal 0xbfc00020` (0x0ff00008) with delay-slot nop at 0x0c
    // 0x20: `addiu $sp, $sp, -32` (0x27bdffe0); `sw $ra, 28($sp)` (0xafbf001c)
    const mips = Buffer.alloc(48, 0x00);
    mips.writeUInt32BE(0x0411_0001, 0x00);
    mips.writeUInt32BE(0x0ff0_0008, 0x08);
    mips.writeUInt32BE(0x27bd_ffe0, 0x20);
    mips.writeUInt32BE(0xafbf_001c, 0x24);
    const mipsRes = parseFirmwareCallTargets({
      artifact: {
        path: "/tmp/mips.bin",
        sha256: ARTIFACT_HASH,
        bytes: mips.length,
      },
      architecture: "mips32be",
      baseAddressHex: "0xbfc00000",
      scanOffset: 0,
      scanBytes: mips,
    });
    expect(mipsRes.ok).toBe(true);
    if (mipsRes.ok) {
      expect(mipsRes.value.counts).toMatchObject({
        total_call_instructions: 1,
        pic_pc_materializations_skipped: 1,
      });
      expect(mipsRes.value.targets[0]).toMatchObject({
        target_address: "0xbfc00020",
        has_prologue: true,
        prologue_kind: "mips_addiu_sp_sw_ra",
      });
    }
  });

  it("enforces max_distinct_targets, max_targets truncation, in_image_only filtering, and address-end bounds", () => {
    const buf = Buffer.alloc(64, 0x00);
    // 4 ARM64 BL calls to 4 distinct targets (2 in image, 2 outside image)
    buf.writeUInt32LE(0x9400_0008, 0x00); // -> +0x20 (in image)
    buf.writeUInt32LE(0x9400_0009, 0x04); // -> +0x28 (in image)
    buf.writeUInt32LE(0x9400_0100, 0x08); // -> +0x408 (out of image)
    buf.writeUInt32LE(0x9400_0200, 0x0c); // -> +0x80c (out of image)

    const limited = parseFirmwareCallTargets({
      artifact: {
        path: "/tmp/cap.bin",
        sha256: ARTIFACT_HASH,
        bytes: buf.length,
      },
      architecture: "arm64",
      baseAddressHex: "0x40000000",
      scanOffset: 0,
      maxDistinctTargets: 3,
      scanBytes: buf,
    });
    expect(limited.ok).toBe(false);
    if (!limited.ok && limited.error.failure.kind === "limit") {
      expect(limited.error.failure.limit).toMatchObject({
        name: "max_distinct_targets",
        maximum: 3,
        required: 4,
      });
    }

    const filtered = parseFirmwareCallTargets({
      artifact: {
        path: "/tmp/cap.bin",
        sha256: ARTIFACT_HASH,
        bytes: buf.length,
      },
      architecture: "arm64",
      baseAddressHex: "0x40000000",
      scanOffset: 0,
      inImageOnly: true,
      maxTargets: 1,
      scanBytes: buf,
    });
    expect(filtered.ok).toBe(true);
    if (filtered.ok) {
      expect(filtered.value.counts).toMatchObject({
        total_call_instructions: 4,
        in_image_call_instructions: 2,
        out_of_image_call_instructions: 2,
        eligible_targets: 2,
        omitted_targets: 1,
      });
      expect(filtered.value.targets).toHaveLength(1);
      expect(filtered.value.coverage.status).toBe("partial");
    }

    // Address-space boundary stop at 0xfffffffc on 32-bit arm-a32
    const endSlice = Buffer.alloc(16, 0x00);
    endSlice.writeUInt32LE(0xebff_fffe, 0); // bl 0
    const nearEnd = parseFirmwareCallTargets({
      artifact: { path: "/tmp/end.bin", sha256: ARTIFACT_HASH, bytes: 16 },
      architecture: "arm-a32",
      baseAddressHex: "0xfffffff8",
      scanOffset: 0,
      scanBytes: endSlice,
    });
    expect(nearEnd.ok).toBe(true);
    if (nearEnd.ok) {
      expect(nearEnd.value.decoded_instructions).toBe(2);
      expect(nearEnd.value.coverage.status).toBe("partial");
    }
  });
});
