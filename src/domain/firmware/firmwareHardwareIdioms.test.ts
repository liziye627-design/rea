import { describe, expect, it } from "vitest";
import {
  firmwareHardwareIdiomsCountsMatch,
  firmwareHardwareIdiomsReportSchema,
  sanitizeCIdentifier,
  sanitizeRustSnakeIdentifier,
  sanitizeRustTypeIdentifier,
} from "./firmwareHardwareIdioms.js";
import { parseFirmwareHardwareIdioms } from "./firmwareHardwareIdiomsParser.js";
import { parseSvdHardwareMap } from "./firmwareHardwareIdiomsSvd.js";

const DUMMY_SHA256 = "a".repeat(64);

const STM32_TEST_SVD = `<?xml version="1.0" encoding="utf-8"?>
<device schemaVersion="1.1">
  <name>STM32F4_TEST</name>
  <size>32</size>
  <access>read-write</access>
  <peripherals>
    <peripheral>
      <name>GPIOA</name>
      <baseAddress>0x40020000</baseAddress>
      <addressBlock>
        <offset>0x0</offset>
        <size>0x400</size>
        <usage>registers</usage>
      </addressBlock>
      <registers>
        <register>
          <name>MODER</name>
          <addressOffset>0x00</addressOffset>
          <fields>
            <field>
              <name>MODER5</name>
              <bitOffset>10</bitOffset>
              <bitWidth>2</bitWidth>
            </field>
          </fields>
        </register>
        <register>
          <name>ODR</name>
          <addressOffset>0x14</addressOffset>
          <fields>
            <field>
              <name>OD5</name>
              <lsb>5</lsb>
              <msb>5</msb>
            </field>
          </fields>
        </register>
      </registers>
    </peripheral>
    <peripheral>
      <name>USART1</name>
      <baseAddress>0x40011000</baseAddress>
      <registers>
        <register>
          <name>SR</name>
          <addressOffset>0x00</addressOffset>
          <access>read-only</access>
          <fields>
            <field>
              <name>TXE</name>
              <bitRange>[7:7]</bitRange>
            </field>
          </fields>
        </register>
        <register>
          <name>DR</name>
          <addressOffset>0x04</addressOffset>
        </register>
      </registers>
    </peripheral>
  </peripherals>
</device>`;

const writeU16LE = (arr: number[], val: number): void => {
  arr.push(val & 0xff, (val >>> 8) & 0xff);
};

const writeU32LE = (arr: number[], val: number): void => {
  arr.push(
    val & 0xff,
    (val >>> 8) & 0xff,
    (val >>> 16) & 0xff,
    (val >>> 24) & 0xff,
  );
};

describe("firmwareHardwareIdioms domain", () => {
  it("lifts ARM Cortex-M Thumb MMIO RMW, bit-band alias write, status polling loop, and CPU barriers into C11, Rust, and Ghidra C structs", () => {
    const svd = parseSvdHardwareMap(STM32_TEST_SVD);
    expect(svd.ok).toBe(true);
    if (!svd.ok) return;

    const bytes: number[] = [];
    // 0x00: cpsid i (0xb672)
    writeU16LE(bytes, 0xb672);
    // 0x02: dsb sy (0xf3bf 0x8f4f)
    writeU16LE(bytes, 0xf3bf);
    writeU16LE(bytes, 0x8f4f);
    // 0x06: ldr r0, [pc, #28] -> ((0x06 + 4) & ~3) + 28 = 0x08 + 28 = 0x24 (GPIOA 0x40020000)
    writeU16LE(bytes, 0x4807);
    // 0x08: ldr r1, [r0, #0] -> GPIOA->MODER
    writeU16LE(bytes, 0x6801);
    // 0x0a: bic.w r1, r1, #0x0c00 (MODER5 clear: imm12 = i:0 imm3:5 a..g:0x40 -> 0xf021 0x5140)
    // Wait: let's use Thumb-1 lsls + bics + orrs for crystal-clear exactness:
    // Replace 0x0a.. with:
    // 0x0a: movs r2, #3 -> 0x2203
    writeU16LE(bytes, 0x2203);
    // 0x0c: lsls r2, r2, #10 -> (10 << 6) | (2 << 3) | 2 = 0x0292 -> r2 = 0x0c00 (MODER5_Msk)
    writeU16LE(bytes, 0x0292);
    // 0x0e: bics r1, r2 -> 0x4391
    writeU16LE(bytes, 0x4391);
    // 0x10: movs r3, #1 -> 0x2301
    writeU16LE(bytes, 0x2301);
    // 0x12: lsls r3, r3, #10 -> (10 << 6) | (3 << 3) | 3 = 0x029b -> r3 = 0x0400
    writeU16LE(bytes, 0x029b);
    // 0x14: orrs r1, r3 -> 0x4319
    writeU16LE(bytes, 0x4319);
    // 0x16: str r1, [r0, #0] -> 0x6001 (completes GPIOA->MODER RMW!)
    writeU16LE(bytes, 0x6001);

    // Bit-band alias write to GPIOA->ODR bit 5 (0x40020014 bit 5 -> alias 0x42400294):
    // 0x18: ldr r4, [pc, #20] -> ((0x18 + 4) & ~3) + 20 = 0x1c + 20 = 0x30 (0x42400294)
    writeU16LE(bytes, 0x4c05);
    // 0x1a: movs r5, #1 -> 0x2501
    writeU16LE(bytes, 0x2501);
    // 0x1c: str r5, [r4, #0] -> 0x6025
    writeU16LE(bytes, 0x6025);

    // Polling loop on USART1->SR TXE (0x40011000 bit 7 = 0x80):
    // 0x1e: ldr r6, [pc, #16] -> ((0x1e + 4) & ~3) + 16 = 0x20 + 16 = 0x30? Wait: let's place pool after Return!
    // Let's put pool at 0x2c, 0x30, 0x34:
    // At 0x06: ((6+4)&~3)=8; target 0x2c -> imm = 0x24 -> imm8 = 9 -> 0x4809!
    bytes[6] = 0x09;
    bytes[7] = 0x48;
    // At 0x18: ((0x18+4)&~3)=0x1c; target 0x30 -> imm = 0x14 -> imm8 = 5 -> 0x4c05 (already 5!)
    // At 0x1e: ((0x1e+4)&~3)=0x20; target 0x34 -> imm = 0x14 -> imm8 = 5 -> 0x4e05 (r6 = 0x40011000)
    writeU16LE(bytes, 0x4e05);
    // 0x20: movs r7, #0x80 -> 0x2780
    writeU16LE(bytes, 0x2780);
    // 0x22 (loop): ldr r1, [r6, #0] -> 0x6831 (USART1->SR)
    writeU16LE(bytes, 0x6831);
    // 0x24: tst r1, r7 -> 0x4239
    writeU16LE(bytes, 0x4239);
    // 0x26: beq 0x22 -> disp = 0x22 - (0x26 + 4) = -8 -> imm8 = 0xfc -> 0xd0fc
    writeU16LE(bytes, 0xd0fc);
    // 0x28: bx lr -> 0x4770
    writeU16LE(bytes, 0x4770);
    // 0x2a: nop padding -> 0xbf00
    writeU16LE(bytes, 0xbf00);
    // Literal pool at 0x2c..0x38 (outside scan window maxScanBytes = 0x2c so literal words aren't decoded as code!)
    writeU32LE(bytes, 0x4002_0000); // 0x2c: GPIOA
    writeU32LE(bytes, 0x4240_0294); // 0x30: GPIOA->ODR bit 5 bit-band alias
    writeU32LE(bytes, 0x4001_1000); // 0x34: USART1

    const buf = Buffer.from(bytes);
    const res = parseFirmwareHardwareIdioms({
      artifact: {
        path: "/tmp/stm32.bin",
        sha256: DUMMY_SHA256,
        bytes: buf.length,
      },
      architecture: "arm-thumb",
      baseAddressHex: "0x08000000",
      targetLanguage: "both",
      scanOffset: 0,
      maxScanBytes: 0x2a,
      maxIdioms: 128,
      maxRepresentationBytes: 1024 * 1024,
      fileBytes: buf,
      svdSupplied: true,
      svdPeripherals: svd.value.peripherals,
      svdSkipped: svd.value.skipped,
    });

    expect(res.ok).toBe(true);
    if (!res.ok) return;
    const report = res.value;
    expect(firmwareHardwareIdiomsReportSchema.safeParse(report).success).toBe(
      true,
    );
    expect(firmwareHardwareIdiomsCountsMatch(report)).toBe(true);
    expect(report.counts.rmw_idioms).toBe(1);
    expect(report.counts.bitband_idioms).toBe(1);
    expect(report.counts.poll_loop_idioms).toBe(1);
    expect(report.counts.cpu_intrinsic_idioms).toBe(2);
    expect(report.svd_profile.matched_peripheral_count).toBe(2);
    expect(report.svd_profile.matched_bitfield_count).toBeGreaterThanOrEqual(3);

    const rmw = report.idioms.find((i) => i.kind === "mmio_read_modify_write");
    expect(rmw?.target_peripheral).toBe("GPIOA");
    expect(rmw?.target_register).toBe("MODER");
    expect(rmw?.matched_bitfields).toContain("MODER5");
    expect(rmw?.c11_statement).toContain("REA_MODIFY_REG(GPIOA->MODER");

    const bitband = report.idioms.find(
      (i) => i.kind === "cortex_m_bitband_write",
    );
    expect(bitband?.target_peripheral).toBe("GPIOA");
    expect(bitband?.target_register).toBe("ODR");
    expect(bitband?.matched_bitfields).toContain("OD5");
    expect(bitband?.c11_statement).toContain(
      "GPIOA->ODR |= GPIOA_ODR_OD5_Msk;",
    );
    expect(bitband?.rust_statement).toContain("write_odr");

    const poll = report.idioms.find((i) => i.kind === "mmio_status_poll_loop");
    expect(poll?.target_peripheral).toBe("USART1");
    expect(poll?.target_register).toBe("SR");
    expect(poll?.matched_bitfields).toContain("TXE");
    expect(poll?.c11_statement).toContain(
      "while ((USART1->SR & USART1_SR_TXE_Msk) == 0u)",
    );
    expect(poll?.rust_statement).toContain("core::hint::spin_loop()");

    expect(report.counts.mmio_access_idioms).toBe(0);
    expect(report.generated_sources.c11_header).toContain(
      "_Static_assert(offsetof(GPIOA_TypeDef, ODR) == 0x14",
    );
    expect(report.generated_sources.c11_header).toContain(
      "rea_lifted_hardware_sequence",
    );
    expect(report.generated_sources.rust_module).toContain("#![no_std]");
    expect(report.generated_sources.rust_module).toContain(
      "core::mem::offset_of!(GpioaBlock, odr) == 0x14",
    );
    expect(report.generated_sources.ghidra_c_types).not.toContain("#define");
    expect(report.generated_sources.ghidra_c_types).not.toContain(
      "_Static_assert",
    );
    expect(report.generated_sources.ghidra_c_types).toContain(
      "typedef struct GPIOA_TypeDef",
    );
  });

  it("synthesizes a C11 union when 8-bit and 32-bit accesses target the same peripheral register offset", () => {
    const bytes: number[] = [];
    // 0x00: ldr r0, [pc, #8] -> ((0+4)&~3)+8 = 12 (0x0c -> 0x40011000)
    writeU16LE(bytes, 0x4802);
    // 0x02: movs r1, #0x41 ('A') -> 0x2141
    writeU16LE(bytes, 0x2141);
    // 0x04: strb r1, [r0, #4] -> 0111 0 00100 000 001 = 0x7101 (8-bit write to offset 0x04)
    writeU16LE(bytes, 0x7101);
    // 0x06: ldr r2, [r0, #4] -> 0110 1 00001 000 010 = 0x6842 (32-bit read at offset 0x04)
    writeU16LE(bytes, 0x6842);
    // 0x08: bx lr -> 0x4770
    writeU16LE(bytes, 0x4770);
    // 0x0a: nop -> 0xbf00
    writeU16LE(bytes, 0xbf00);
    // 0x0c: 0x40011000
    writeU32LE(bytes, 0x4001_1000);

    const buf = Buffer.from(bytes);
    const res = parseFirmwareHardwareIdioms({
      artifact: {
        path: "/tmp/union.bin",
        sha256: DUMMY_SHA256,
        bytes: buf.length,
      },
      architecture: "arm-thumb",
      baseAddressHex: "0x08000000",
      targetLanguage: "both",
      scanOffset: 0,
      maxScanBytes: 0x0a,
      maxIdioms: 32,
      maxRepresentationBytes: 512 * 1024,
      fileBytes: buf,
      svdSupplied: false,
      svdPeripherals: [],
      svdSkipped: [],
    });

    expect(res.ok).toBe(true);
    if (!res.ok) return;
    expect(res.value.peripherals[0]?.registers[0]?.access_widths_bytes).toEqual(
      [1, 4],
    );
    expect(res.value.generated_sources.c11_header).toContain("union {");
    expect(res.value.generated_sources.c11_header).toContain(
      "volatile uint8_t w8;",
    );
    expect(res.value.generated_sources.c11_header).toContain(
      "volatile uint32_t w32;",
    );
  });

  it("lifts RISC-V (riscv32) LUI+ADDI MMIO RMW, status-bit polling, CSRRS mstatus, and FENCE", () => {
    const bytes: number[] = [];
    // 0x00: fence iorw, iorw -> 0x0ff0000f
    writeU32LE(bytes, 0x0ff0_000f);
    // 0x04: csrrsi zero, mstatus(0x300), 8 -> (0x300<<20) | (8<<15) | (6<<12) | (0<<7) | 0x73 = 0x30046073
    writeU32LE(bytes, 0x3004_6073);
    // 0x08: lui x10(a0), 0x10013 -> (0x10013 << 12) | (10 << 7) | 0x37 = 0x10013537 (UART0 @ 0x10013000)
    writeU32LE(bytes, 0x1001_3537);
    // 0x0c: lw x11(a1), 8(x10) -> (8 << 20) | (10 << 15) | (2 << 12) | (11 << 7) | 0x03 = 0x00852583 (txctrl @ +8)
    writeU32LE(bytes, 0x0085_2583);
    // 0x10: ori x11, x11, 1 -> (1 << 20) | (11 << 15) | (6 << 12) | (11 << 7) | 0x13 = 0x0015e593
    writeU32LE(bytes, 0x0015_e593);
    // 0x14: sw x11, 8(x10) -> (0 << 25) | (11 << 20) | (10 << 15) | (2 << 12) | (8 << 7) | 0x23 = 0x00b52423
    writeU32LE(bytes, 0x00b5_2423);
    // 0x18 (poll loop): lw x12(a2), 0(x10) -> (0 << 20) | (10 << 15) | (2 << 12) | (12 << 7) | 0x03 = 0x00052603
    writeU32LE(bytes, 0x0005_2603);
    // 0x1c: andi x12, x12, 2 -> (2 << 20) | (12 << 15) | (7 << 12) | (12 << 7) | 0x13 = 0x00267613
    writeU32LE(bytes, 0x0026_7613);
    // 0x20: beq x12, x0, -8 (target 0x18): imm = -8 = 0x1ff8 -> bit12=1, bit11=1, bits10:5=0x3f, bits4:1=0x0c
    // B-type: (1<<31) | (0x3f<<25) | (0<<20) | (12<<15) | (0<<12) | (0x0c<<8) | (1<<7) | 0x63 = 0xfe060ce3
    writeU32LE(bytes, 0xfe06_0ce3);

    const buf = Buffer.from(bytes);
    const res = parseFirmwareHardwareIdioms({
      artifact: {
        path: "/tmp/rv32.bin",
        sha256: DUMMY_SHA256,
        bytes: buf.length,
      },
      architecture: "riscv32",
      baseAddressHex: "0x80000000",
      targetLanguage: "both",
      scanOffset: 0,
      maxScanBytes: buf.length,
      maxIdioms: 64,
      maxRepresentationBytes: 512 * 1024,
      fileBytes: buf,
      svdSupplied: false,
      svdPeripherals: [],
      svdSkipped: [],
    });

    expect(res.ok).toBe(true);
    if (!res.ok) return;
    expect(firmwareHardwareIdiomsCountsMatch(res.value)).toBe(true);
    expect(res.value.counts.rmw_idioms).toBe(1);
    expect(res.value.counts.poll_loop_idioms).toBe(1);
    expect(res.value.counts.cpu_intrinsic_idioms).toBe(2);
    expect(res.value.generated_sources.rust_module).toContain(
      "core::sync::atomic::fence(core::sync::atomic::Ordering::SeqCst);",
    );
    expect(res.value.generated_sources.rust_module).toContain(
      "csr_set_mstatus(0x8)",
    );
  });

  it("lifts ARM64 ADRP+ADD MMIO RMW, TBZ status polling, MSR DAIFSet, and DSB SY", () => {
    const bytes: number[] = [];
    // Base address 0x40000000, ADRP x0 to 0x09000000 (PL011 UART):
    // pc_page = 0x40000000, target_page = 0x09000000 -> delta_pages = (0x09000000 - 0x40000000) >> 12 = -0x37000 = 0x1c9000 (21-bit signed)
    // Simpler positive delta: base_address = 0x08000000, target_page = 0x09000000 -> delta_pages = +0x1000!
    // imm21 = 0x1000: immlo = 0, immhi = 0x400 -> (1<<31) | (0<<29) | (0x10<<24) | (0x400<<5) | 0 = 0x90008000!
    writeU32LE(bytes, 0x9000_8000); // 0x00: adrp x0, 0x09000000
    // 0x04: ldr w1, [x0, #0x30] -> size=10(2), 111001, opc=01(1), imm12=(0x30/4=12), rn=0, rt=1 -> 0xb9403001
    writeU32LE(bytes, 0xb940_3001);
    // 0x08: orr w1, w1, #1 (sf=0, opc=01, N=0, immr=0, imms=0 -> 0x32000021)
    writeU32LE(bytes, 0x3200_0021);
    // 0x0c: str w1, [x0, #0x30] -> 0xb9003001
    writeU32LE(bytes, 0xb900_3001);
    // 0x10 (poll): ldr w2, [x0, #0x18] (FR @ 0x18 -> imm12=6 -> 0xb9401802)
    writeU32LE(bytes, 0xb940_1802);
    // 0x14: tbnz w2, #5, -4 (wait until TXFF bit 5 clears! op=1, b5=0, b40=5, imm14 = -1 = 0x3fff, rt=2)
    // (0<<31) | (0x1b<<25) | (1<<24) | (5<<19) | (0x3fff<<5) | 2 = 0x372fffee? Let's compute exact bits:
    const tbnz =
      ((0x1b << 25) | (1 << 24) | (5 << 19) | (0x3fff << 5) | 2) >>> 0;
    writeU32LE(bytes, tbnz);
    // 0x18: msr daifset, #2 -> 0xd50342df
    writeU32LE(bytes, 0xd503_42df);
    // 0x1c: dsb sy -> 0xd5033f9f
    writeU32LE(bytes, 0xd503_3f9f);

    const buf = Buffer.from(bytes);
    const res = parseFirmwareHardwareIdioms({
      artifact: {
        path: "/tmp/arm64.bin",
        sha256: DUMMY_SHA256,
        bytes: buf.length,
      },
      architecture: "arm64",
      baseAddressHex: "0x08000000",
      targetLanguage: "both",
      scanOffset: 0,
      maxScanBytes: buf.length,
      maxIdioms: 64,
      maxRepresentationBytes: 512 * 1024,
      fileBytes: buf,
      svdSupplied: false,
      svdPeripherals: [],
      svdSkipped: [],
    });

    expect(res.ok).toBe(true);
    if (!res.ok) return;
    expect(res.value.counts.rmw_idioms).toBe(1);
    expect(res.value.counts.poll_loop_idioms).toBe(1);
    expect(res.value.counts.cpu_intrinsic_idioms).toBe(2);
    const poll = res.value.idioms.find(
      (i) => i.kind === "mmio_status_poll_loop",
    );
    expect(poll?.c11_statement).toContain("!= 0u");
  });

  it("lifts ARM A32 MOVW+MOVT MMIO RMW, TST+BEQ status polling, and DMB barrier", () => {
    const bytes: number[] = [];
    // 0x00: movw r0, #0x1000 -> cond=0xe(0xe3000000) | (1<<16) | (0<<12) | 0 = 0xe3010000
    writeU32LE(bytes, 0xe301_0000);
    // 0x04: movt r0, #0x4001 -> cond=0xe(0xe3400000) | (4<<16) | (0<<12) | 1 = 0xe3440001 (r0 = 0x40011000)
    writeU32LE(bytes, 0xe344_0001);
    // 0x08: ldr r1, [r0, #0x04] -> 0xe5901004
    writeU32LE(bytes, 0xe590_1004);
    // 0x0c: bic r1, r1, #0x0f -> 0xe3c1100f
    writeU32LE(bytes, 0xe3c1_100f);
    // 0x10: orr r1, r1, #0x05 -> 0xe3811005
    writeU32LE(bytes, 0xe381_1005);
    // 0x14: str r1, [r0, #0x04] -> 0xe5801004
    writeU32LE(bytes, 0xe580_1004);
    // 0x18 (poll): ldr r2, [r0, #0] -> 0xe5902000
    writeU32LE(bytes, 0xe590_2000);
    // 0x1c: tst r2, #0x80 -> 0xe3120080
    writeU32LE(bytes, 0xe312_0080);
    // 0x20: beq 0x18 -> target = 0x18, pc = 0x28 -> disp = -16 -> imm24 = (-16 >> 2) & 0xffffff = 0xfffffc -> 0x0afffffc
    writeU32LE(bytes, 0x0aff_fffc);
    // 0x24: dmb sy -> 0xf57ff05f
    writeU32LE(bytes, 0xf57f_f05f);

    const buf = Buffer.from(bytes);
    const res = parseFirmwareHardwareIdioms({
      artifact: {
        path: "/tmp/a32.bin",
        sha256: DUMMY_SHA256,
        bytes: buf.length,
      },
      architecture: "arm-a32",
      baseAddressHex: "0x08000000",
      targetLanguage: "both",
      scanOffset: 0,
      maxScanBytes: buf.length,
      maxIdioms: 64,
      maxRepresentationBytes: 512 * 1024,
      fileBytes: buf,
      svdSupplied: false,
      svdPeripherals: [],
      svdSkipped: [],
    });

    expect(res.ok).toBe(true);
    if (!res.ok) return;
    expect(res.value.counts.rmw_idioms).toBe(1);
    expect(res.value.counts.poll_loop_idioms).toBe(1);
    expect(res.value.counts.cpu_intrinsic_idioms).toBe(1);
    expect(res.value.counts.mmio_access_idioms).toBe(0);
  });

  it("sanitizes untrusted/keyword SVD identifiers, preserves rejected <addressBlock> as empty, and enforces max_idioms & max_representation_bytes", () => {
    expect(sanitizeCIdentifier("register", "reg")).toBe("register_reg");
    expect(sanitizeCIdentifier("123-bad*/comment", "reg")).toBe(
      "n_123_bad_comment",
    );
    expect(sanitizeRustSnakeIdentifier("match", "reg")).toBe("match_reg");
    expect(sanitizeRustTypeIdentifier("Self", "Periph")).toBe("SelfBlock");

    const trickySvd = `<device><name>T</name><peripherals>
      <peripheral>
        <name>BAD_BLOCK</name>
        <baseAddress>0x50000000</baseAddress>
        <addressBlock><offset>0x0</offset><size>0x0</size></addressBlock>
        <registers><register><name>match</name><addressOffset>0x0</addressOffset></register></registers>
      </peripheral>
      <peripheral derivedFrom="BAD_BLOCK">
        <name>GOOD_DERIVED</name>
        <baseAddress>0x50001000</baseAddress>
        <addressBlock><offset>0x0</offset><size>0x100</size></addressBlock>
      </peripheral>
    </peripherals></device>`;
    const svdRes = parseSvdHardwareMap(trickySvd);
    expect(svdRes.ok).toBe(true);
    if (!svdRes.ok) return;
    expect(svdRes.value.peripherals[0]?.addressBlocks).toEqual([]);
    expect(svdRes.value.peripherals[1]?.addressBlocks).toEqual([
      { offset: 0n, size: 0x100n },
    ]);

    const code: number[] = [];
    writeU16LE(code, 0xb672); // cpsid i
    writeU16LE(code, 0xbf30); // wfi
    writeU16LE(code, 0xbf20); // wfe
    const buf = Buffer.from(code);

    const maxIdiomsRes = parseFirmwareHardwareIdioms({
      artifact: {
        path: "/tmp/lim.bin",
        sha256: DUMMY_SHA256,
        bytes: buf.length,
      },
      architecture: "arm-thumb",
      baseAddressHex: "0x08000000",
      targetLanguage: "both",
      scanOffset: 0,
      maxScanBytes: buf.length,
      maxIdioms: 2,
      maxRepresentationBytes: 65536,
      fileBytes: buf,
      svdSupplied: false,
      svdPeripherals: [],
      svdSkipped: [],
    });
    expect(maxIdiomsRes.ok).toBe(false);
    if (!maxIdiomsRes.ok && maxIdiomsRes.error.kind === "limit") {
      expect(maxIdiomsRes.error.failure.limit.name).toBe("max_idioms");
      expect(maxIdiomsRes.error.failure.limit.required).toBe(3);
    }

    const repLimRes = parseFirmwareHardwareIdioms({
      artifact: {
        path: "/tmp/lim.bin",
        sha256: DUMMY_SHA256,
        bytes: buf.length,
      },
      architecture: "arm-thumb",
      baseAddressHex: "0x08000000",
      targetLanguage: "both",
      scanOffset: 0,
      maxScanBytes: buf.length,
      maxIdioms: 16,
      maxRepresentationBytes: 64,
      fileBytes: buf,
      svdSupplied: false,
      svdPeripherals: [],
      svdSkipped: [],
    });
    expect(repLimRes.ok).toBe(false);
    if (!repLimRes.ok && repLimRes.error.kind === "limit") {
      expect(repLimRes.error.failure.limit.name).toBe(
        "max_representation_bytes",
      );
    }
  });
});
