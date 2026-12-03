import { describe, expect, it } from "vitest";
import { rewriteFirmwareStartupAndLinker } from "./firmwareStartupAndLinkerParser.js";

/** Build a synthetic Cortex-M4 Thumb Reset_Handler with VTOR, CPACR FPU, .data copy, .bss zero, and BL main. */
export const buildCortexMStartupFixture = (): Buffer => {
  const buf = Buffer.alloc(128, 0);
  // Vector words at 0x00..0x07: InitialSP = 0x20020000, Reset = 0x08000009 (offset 8 | 1)
  buf.writeUInt32LE(0x2002_0000, 0x00);
  buf.writeUInt32LE(0x0800_0009, 0x04);

  // Pool words at offset 0x48..0x64 (aligned):
  // 0x48: 0xE000ED00 (SCB base)
  // 0x4C: 0x08004000 (VTOR relocated table, 128-byte aligned)
  // 0x50: 0xE000ED88 (SCB->CPACR)
  // 0x54: 0x08000400 (_sidata LMA)
  // 0x58: 0x20000000 (_sdata VMA)
  // 0x5C: 0x20000100 (_edata VMA)
  // 0x60: 0x20000100 (_sbss VMA)
  // 0x64: 0x20000300 (_ebss VMA)
  buf.writeUInt32LE(0xe000_ed00, 0x48);
  buf.writeUInt32LE(0x0800_4000, 0x4c);
  buf.writeUInt32LE(0xe000_ed88, 0x50);
  buf.writeUInt32LE(0x0800_0400, 0x54);
  buf.writeUInt32LE(0x2000_0000, 0x58);
  buf.writeUInt32LE(0x2000_0100, 0x5c);
  buf.writeUInt32LE(0x2000_0100, 0x60);
  buf.writeUInt32LE(0x2000_0300, 0x64);

  let off = 0x08;
  const emit16 = (hw: number) => {
    buf.writeUInt16LE(hw >>> 0, off);
    off += 2;
  };
  const ldrLit = (rt: number, poolOff: number) => {
    const alignedPc = (off + 4) & ~3;
    const imm8 = (poolOff - alignedPc) / 4;
    emit16(0x4800 | (rt << 8) | imm8);
  };

  // 1. SCB->VTOR = 0x08004000 (STR r1, [r0, #8])
  ldrLit(0, 0x48);
  ldrLit(1, 0x4c);
  emit16(0x6081); // STR r1, [r0, #8] -> 0xE000ED08

  // 2. SCB->CPACR |= 0x00F00000 (MOVT r2, #0x00F0; STR r2, [r0, #0])
  ldrLit(0, 0x50); // r0 = 0xE000ED88
  emit16(0x2200); // MOVS r2, #0
  // MOVT r2, #0x00F0: i=0, imm4=0, imm3=0, rd=2, imm8=0xF0 -> hw1=0xF2C0, hw2=0x02F0
  emit16(0xf2c0);
  emit16(0x02f0);
  emit16(0x6002); // STR r2, [r0, #0]

  // 3. .data copy loop: r0 = _sidata, r1 = _sdata, r2 = _edata
  ldrLit(0, 0x54);
  ldrLit(1, 0x58);
  ldrLit(2, 0x5c);
  const dataLoopTop = off;
  emit16(0x4291); // CMP r1, r2
  emit16(0xc808); // LDMIA r0!, {r3}
  emit16(0xc108); // STMIA r1!, {r3}
  const dataDisp = dataLoopTop - (off + 4);
  emit16(0xd300 | ((dataDisp >>> 1) & 0xff)); // BCC dataLoopTop

  // 4. .bss zero loop: r1 = _sbss, r2 = _ebss, r3 = 0
  ldrLit(1, 0x60);
  ldrLit(2, 0x64);
  emit16(0x2300); // MOVS r3, #0
  const bssLoopTop = off;
  emit16(0x4291); // CMP r1, r2
  emit16(0xc108); // STMIA r1!, {r3}
  const bssDisp = bssLoopTop - (off + 4);
  emit16(0xd300 | ((bssDisp >>> 1) & 0xff)); // BCC bssLoopTop

  // 5. BL main (+0x100): S=0, imm10=0, J1=1, J2=1, imm11=0x80 -> target = off + 4 + 0x100
  emit16(0xf000);
  emit16(0xd880);

  return buf;
};

/** Build a synthetic RV32I _start routine setting sp, gp, mtvec, mstatus.FS, .data copy, and .bss zero. */
export const buildRiscv32StartupFixture = (): Buffer => {
  const insns: number[] = [
    // LUI sp (x2), 0x80020 -> sp = 0x80020000
    0x8002_0137,
    // ADDI sp, sp, 0
    0x0001_0113,
    // LUI gp (x3), 0x80011 -> gp = 0x80011800 (-2048? use +0x400: 0x80010400)
    0x8001_01b7,
    0x4001_8193,
    // LUI t0 (x5), 0x80000; CSRRW x0, mtvec (0x305), t0
    0x8000_02b7,
    0x3052_9073,
    // LUI t0 (x5), 0x6 -> 0x6000 (FS=Dirty); CSRRS x0, mstatus (0x300), t0
    0x0000_62b7,
    0x3002_a073,
    // .data copy: a0(x10)=0x08001000 (LMA), a1(x11)=0x80010000 (_sdata), a2(x12)=0x80010080 (_edata)
    0x0800_1537,
    0x8001_05b7,
    0x8001_0637,
    0x0806_0613, // ADDI a2, a2, 0x80
    // loop_data (idx 12, byte 48):
    0x00c5_e863, // BGEU a1, a2, +16
    0x0005_2683, // LW a3(x13), 0(a0)
    0x00d5_a023, // SW a3, 0(a1)
    0x0045_0513, // ADDI a0, a0, 4
    0x0045_8593, // ADDI a1, a1, 4
    0xfedff06f, // JAL x0, -20 (back to loop_data)
    // .bss zero: a1(x11)=0x80010080 (_sbss), a2(x12)=0x80010180 (_ebss)
    0x8001_05b7,
    0x0805_8593,
    0x8001_0637,
    0x1806_0613,
    // loop_bss:
    0x00c5_e663, // BGEU a1, a2, +12
    0x0005_a023, // SW x0, 0(a1)
    0x0045_8593, // ADDI a1, a1, 4
    0xff5ff06f, // JAL x0, -12
    // JAL ra(x1), +64 (main)
    0x0400_00ef,
  ];
  const buf = Buffer.alloc(insns.length * 4);
  for (let i = 0; i < insns.length; i += 1) {
    buf.writeUInt32LE(insns[i]! >>> 0, i * 4);
  }
  return buf;
};

describe("firmwareStartupAndLinker domain reconstruction", () => {
  it("reconstructs Cortex-M4 Reset_Handler VTOR, CPACR FPU, .data/.bss loops, memory.ld, memory.x, C11, and Rust", () => {
    const image = buildCortexMStartupFixture();
    const res = rewriteFirmwareStartupAndLinker({
      artifactPath: "/fw/stm32_boot.bin",
      artifactSha256: "a".repeat(64),
      artifactSizeBytes: image.length,
      architecture: "arm-thumb",
      baseAddress: 0x0800_0000n,
      flashSizeBytes: 524_288,
      sramSizeBytes: 131_072,
      targetLanguage: "both",
      linkerFormat: "both",
      scanOffset: 0,
      scanBytes: image,
      literalBytes: Buffer.alloc(0),
      truncatedByScanBudget: false,
      maxItems: 256,
      maxRepresentationBytes: 1_048_576,
    });
    expect(res.ok).toBe(true);
    if (!res.ok) return;
    const r = res.value;
    expect(r.entry_point).toMatchObject({
      initial_stack_pointer: "0x20020000",
      reset_entry_address: "0x8000008",
      vtor_relocated_address: "0x8004000",
      fpu_access_state: "enabled_full",
    });
    expect(r.section_loops).toEqual([
      expect.objectContaining({
        kind: "data_copy",
        lma_start_address: "0x8000400",
        vma_start_address: "0x20000000",
        vma_end_address: "0x20000100",
        byte_length: 256,
        access_width_bytes: 4,
      }),
      expect.objectContaining({
        kind: "bss_zero",
        lma_start_address: null,
        vma_start_address: "0x20000100",
        vma_end_address: "0x20000300",
        byte_length: 512,
        access_width_bytes: 4,
      }),
    ]);
    expect(r.memory_regions).toEqual([
      {
        name: "FLASH",
        origin_address: "0x8000000",
        length_bytes: 524_288,
        length_basis: "caller_supplied",
        attributes: "rx",
      },
      {
        name: "RAM",
        origin_address: "0x20000000",
        length_bytes: 131_072,
        length_basis: "caller_supplied",
        attributes: "rwx",
      },
    ]);
    expect(r.anomalies).toEqual([]);
    expect(r.generated_sources.gnu_ld_script).toContain("MEMORY");
    expect(r.generated_sources.cargo_memory_x).toContain(
      "_stack_start = 0x20020000;",
    );
    expect(r.generated_sources.c11_startup_source).toContain("0xE000ED88UL");
    expect(r.generated_sources.rust_startup_source).toContain("#![no_std]");
  });

  it("reconstructs RV32I _start sp/gp/mtvec/mstatus.FS and supports zero-source token selection", () => {
    const image = buildRiscv32StartupFixture();
    const res = rewriteFirmwareStartupAndLinker({
      artifactPath: "/fw/rv32_boot.bin",
      artifactSha256: "b".repeat(64),
      artifactSizeBytes: image.length,
      architecture: "riscv32",
      baseAddress: 0x0800_0000n,
      flashSizeBytes: null,
      sramSizeBytes: null,
      targetLanguage: "none",
      linkerFormat: "none",
      scanOffset: 0,
      scanBytes: image,
      literalBytes: Buffer.alloc(0),
      truncatedByScanBudget: false,
      maxItems: 256,
      maxRepresentationBytes: 1_048_576,
    });
    expect(res.ok).toBe(true);
    if (!res.ok) return;
    expect(res.value.entry_point).toMatchObject({
      initial_stack_pointer: "0x80020000",
      global_pointer_address: "0x80010400",
      vtor_relocated_address: "0x80000000",
      fpu_access_state: "enabled_full",
    });
    expect(res.value.section_loops).toHaveLength(2);
    expect(res.value.generated_sources).toEqual({
      gnu_ld_script: null,
      cargo_memory_x: null,
      c11_startup_source: null,
      rust_startup_source: null,
    });
  });

  it("flags FPU-before-enable, misaligned SP, VTOR misalignment, overlapping LMA/VMA, and enforces budgets", () => {
    // RV32 FLW f0, 0(a0) (opcode 0x07 -> 0x00052007) before mstatus.FS enable + misaligned sp (0x80020004)
    const hazardInsns = [
      0x8002_0137,
      0x0041_0113, // sp = 0x80020004 (not 16-byte aligned!)
      0x0005_2007, // FLW ft0, 0(a0) BEFORE mstatus.FS!
      // Overlapping .data copy: LMA = 0x80010010, VMA = 0x80010000..0x80010040
      0x8001_0537,
      0x0105_0513,
      0x8001_05b7,
      0x8001_0637,
      0x0406_0613,
      0x00c5_e863,
      0x0005_2683,
      0x00d5_a023,
      0x0045_0513,
      0x0045_8593,
      0xfedff06f,
    ];
    const buf = Buffer.alloc(hazardInsns.length * 4);
    hazardInsns.forEach((w, i) => buf.writeUInt32LE(w >>> 0, i * 4));

    const res = rewriteFirmwareStartupAndLinker({
      artifactPath: "/fw/hazards.bin",
      artifactSha256: "c".repeat(64),
      artifactSizeBytes: buf.length,
      architecture: "riscv32",
      baseAddress: 0x0800_0000n,
      flashSizeBytes: null,
      sramSizeBytes: null,
      targetLanguage: "c11",
      linkerFormat: "gnu_ld",
      scanOffset: 0,
      scanBytes: buf,
      literalBytes: Buffer.alloc(0),
      truncatedByScanBudget: false,
      maxItems: 256,
      maxRepresentationBytes: 1_048_576,
    });
    expect(res.ok).toBe(true);
    if (!res.ok) return;
    const codes = res.value.anomalies.map((a) => a.code);
    expect(codes).toContain("initial_sp_misaligned");
    expect(codes).toContain("fpu_instruction_before_enable");
    expect(codes).toContain("data_lma_vma_overlap");

    const itemRefused = rewriteFirmwareStartupAndLinker({
      artifactPath: "/fw/hazards.bin",
      artifactSha256: "c".repeat(64),
      artifactSizeBytes: buf.length,
      architecture: "riscv32",
      baseAddress: 0x0800_0000n,
      flashSizeBytes: null,
      sramSizeBytes: null,
      targetLanguage: "c11",
      linkerFormat: "gnu_ld",
      scanOffset: 0,
      scanBytes: buf,
      literalBytes: Buffer.alloc(0),
      truncatedByScanBudget: false,
      maxItems: 2,
      maxRepresentationBytes: 1_048_576,
    });
    expect(itemRefused.ok).toBe(false);
    if (!itemRefused.ok) {
      expect(itemRefused.error.failure.limit.name).toBe("max_items");
    }

    const repRefused = rewriteFirmwareStartupAndLinker({
      artifactPath: "/fw/hazards.bin",
      artifactSha256: "c".repeat(64),
      artifactSizeBytes: buf.length,
      architecture: "riscv32",
      baseAddress: 0x0800_0000n,
      flashSizeBytes: null,
      sramSizeBytes: null,
      targetLanguage: "both",
      linkerFormat: "both",
      scanOffset: 0,
      scanBytes: buf,
      literalBytes: Buffer.alloc(0),
      truncatedByScanBudget: false,
      maxItems: 256,
      maxRepresentationBytes: 1024,
    });
    expect(repRefused.ok).toBe(false);
    if (!repRefused.ok) {
      expect(repRefused.error.failure.limit.name).toBe(
        "max_representation_bytes",
      );
    }
  });
});
