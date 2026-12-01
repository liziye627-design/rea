import { describe, expect, it } from "vitest";
import { rewriteFirmwareMemoryProtectionSteps } from "./firmwareMemoryProtectionParser.js";

const runToCompletion = <T>(gen: Generator<undefined, T, void>): T => {
  let step = gen.next();
  while (!step.done) step = gen.next();
  return step.value;
};

const encodeThumbMovw = (rd: number, imm16: number): number[] => {
  const imm4 = (imm16 >>> 12) & 0xf;
  const i = (imm16 >>> 11) & 1;
  const imm3 = (imm16 >>> 8) & 0x7;
  const imm8 = imm16 & 0xff;
  const hw1 = 0xf240 | (i << 10) | imm4;
  const hw2 = (imm3 << 12) | ((rd & 0xf) << 8) | imm8;
  return [hw1 & 0xff, (hw1 >>> 8) & 0xff, hw2 & 0xff, (hw2 >>> 8) & 0xff];
};

const encodeThumbMovt = (rd: number, imm16: number): number[] => {
  const imm4 = (imm16 >>> 12) & 0xf;
  const i = (imm16 >>> 11) & 1;
  const imm3 = (imm16 >>> 8) & 0x7;
  const imm8 = imm16 & 0xff;
  const hw1 = 0xf2c0 | (i << 10) | imm4;
  const hw2 = (imm3 << 12) | ((rd & 0xf) << 8) | imm8;
  return [hw1 & 0xff, (hw1 >>> 8) & 0xff, hw2 & 0xff, (hw2 >>> 8) & 0xff];
};

const encodeThumbMov32 = (rd: number, val32: number): number[] => [
  ...encodeThumbMovw(rd, val32 & 0xffff),
  ...encodeThumbMovt(rd, (val32 >>> 16) & 0xffff),
];

const encodeThumbStrImm = (
  rt: number,
  rn: number,
  byteOffset: number,
): number[] => {
  const hw =
    0x6000 |
    (((byteOffset >>> 2) & 0x1f) << 6) |
    ((rn & 0x7) << 3) |
    (rt & 0x7);
  return [hw & 0xff, (hw >>> 8) & 0xff];
};

const encodeThumbStrW = (
  rt: number,
  rn: number,
  byteOffset: number,
): number[] => {
  const hw1 = 0xf8c0 | (rn & 0xf);
  const hw2 = ((rt & 0xf) << 12) | (byteOffset & 0xfff);
  return [hw1 & 0xff, (hw1 >>> 8) & 0xff, hw2 & 0xff, (hw2 >>> 8) & 0xff];
};

const encodeThumbDsb = (): number[] => [0xbf, 0xf3, 0x4f, 0x8f];
const encodeThumbIsb = (): number[] => [0xbf, 0xf3, 0x6f, 0x8f];

const u32Le = (word: number): number[] => [
  word & 0xff,
  (word >>> 8) & 0xff,
  (word >>> 16) & 0xff,
  (word >>> 24) & 0xff,
];

const encodeRvLui = (rd: number, upper20: number): number[] =>
  u32Le(((upper20 & 0xfffff) << 12) | ((rd & 0x1f) << 7) | 0x37);

const encodeRvOri = (rd: number, rs1: number, imm12: number): number[] =>
  u32Le(
    ((imm12 & 0xfff) << 20) |
      ((rs1 & 0x1f) << 15) |
      (0x6 << 12) |
      ((rd & 0x1f) << 7) |
      0x13,
  );

const encodeRvCsrw = (csr: number, rs1: number): number[] =>
  u32Le(((csr & 0xfff) << 20) | ((rs1 & 0x1f) << 15) | (0x1 << 12) | 0x73);

const encodeRvFenceI = (): number[] => u32Le(0x0000_100f);

describe("firmwareMemoryProtection domain solver and synthesizer", () => {
  it("decodes ARMv7-M PMSAv7 MPU regions, detects W^X violations, matches SVD peripherals, and synthesizes C11 + Rust", () => {
    // Region 0: Flash 0x08000000, 512 KiB (SIZE=18 => 2^19), AP=0b110 (RO/RO), XN=0 => RX
    // RBAR = 0x08000010 (VALID=1, REGION=0)
    // RASR = (0 << 28) | (0b110 << 24) | (0 << 19) | (1 << 17) | (18 << 1) | 1 = 0x06020025
    // Region 1: SRAM 0x20000000, 128 KiB (SIZE=16 => 2^17), AP=0b011 (RW/RW), XN=0 => RWX (W^X violation!)
    // RBAR = 0x20000011 (VALID=1, REGION=1)
    // RASR = (0 << 28) | (0b011 << 24) | (1 << 17) | (1 << 16) | (16 << 1) | 1 = 0x03030021
    // Region 2: USART1 MMIO 0x40011000, 4 KiB (SIZE=11 => 2^12), AP=0b001 (priv RW / unpriv none), XN=1 => RW
    // RBAR = 0x40011012 (VALID=1, REGION=2)
    // RASR = (1 << 28) | (0b001 << 24) | (1 << 16) | (11 << 1) | 1 = 0x11010017
    const code = new Uint8Array([
      ...encodeThumbMov32(0, 0xe000_ed90),
      ...encodeThumbMov32(1, 0x0800_0010),
      ...encodeThumbStrImm(1, 0, 0x0c),
      ...encodeThumbMov32(2, 0x0602_0025),
      ...encodeThumbStrImm(2, 0, 0x10),
      ...encodeThumbMov32(1, 0x2000_0011),
      ...encodeThumbStrImm(1, 0, 0x0c),
      ...encodeThumbMov32(2, 0x0303_0021),
      ...encodeThumbStrImm(2, 0, 0x10),
      ...encodeThumbMov32(1, 0x4001_1012),
      ...encodeThumbStrImm(1, 0, 0x0c),
      ...encodeThumbMov32(2, 0x1101_0017),
      ...encodeThumbStrImm(2, 0, 0x10),
      // MPU_CTRL = ENABLE | PRIVDEFENA (0x5)
      ...encodeThumbMovw(3, 0x0005),
      ...encodeThumbStrImm(3, 0, 0x04),
      ...encodeThumbDsb(),
      ...encodeThumbIsb(),
    ]);

    const svdXml = `<device>
      <name>STM32F407</name>
      <peripherals>
        <peripheral>
          <name>USART1</name>
          <baseAddress>0x40011000</baseAddress>
          <addressBlock><offset>0x0</offset><size>0x400</size></addressBlock>
        </peripheral>
      </peripherals>
    </device>`;

    const result = runToCompletion(
      rewriteFirmwareMemoryProtectionSteps({
        artifact: {
          path: "/fw/stm32_mpu.bin",
          sha256: "a".repeat(64),
          size_bytes: code.byteLength,
        },
        architecture: "arm-thumb",
        baseAddressText: "0x08000000",
        baseAddress: 0x0800_0000n,
        mpuVariant: "auto",
        targetLanguage: "both",
        windowBytes: code,
        windowFileStart: 0,
        scanStart: 0,
        scanEnd: code.byteLength,
        truncatedByMaxScanBytes: false,
        maxItems: 256,
        maxRepresentationBytes: 1024 * 1024,
        svdXml,
        maxSvdXmlNodes: 10_000,
        maxSvdExpandedChars: 100_000,
      }),
    );

    expect(result.ok).toBe(true);
    if (!result.ok) return;
    const report = result.value;
    expect(report.resolved_mechanism).toBe("armv7m_mpu");
    expect(report.controller_state).toMatchObject({
      observed: true,
      mpu_enabled: true,
      privileged_background_map_enabled: true,
      barriers_observed: { dsb: true, isb: true },
    });
    expect(report.counts).toEqual({
      region_count: 3,
      enabled_region_count: 3,
      wx_violation_count: 1,
      anomaly_count: 1,
    });
    expect(report.regions[0]).toMatchObject({
      region_index: 0,
      base_address: "0x08000000",
      end_address_inclusive: "0x0807ffff",
      size_bytes: "524288",
      privileged_permissions: "rx",
      unprivileged_permissions: "rx",
      memory_attribute: "normal_write_through",
    });
    expect(report.regions[1]).toMatchObject({
      region_index: 1,
      base_address: "0x20000000",
      privileged_permissions: "rwx",
      writable: true,
      executable: true,
    });
    expect(report.regions[2]).toMatchObject({
      region_index: 2,
      base_address: "0x40011000",
      end_address_inclusive: "0x40011fff",
      privileged_permissions: "rw",
      unprivileged_permissions: "none",
      covered_peripherals: ["USART1"],
    });
    expect(report.anomalies[0]?.kind).toBe("writable_and_executable_region");
    expect(report.generated_sources.c11_mpu_pmp_source).toContain(
      "void firmware_configure_memory_protection(void)",
    );
    expect(report.generated_sources.rust_mpu_pmp_source).toContain(
      "pub const PROTECTION_REGIONS",
    );
  });

  it("auto-detects ARMv8-M PMSAv8 MAIR0/RLAR regions and flags MemManage overlap anomalies", () => {
    // Write MAIR0 (0x30) = 0x000044ff (Attr0 = 0xFF WB RW-alloc, Attr1 = 0x44 Normal Non-Cacheable)
    // Region 0: RBAR=0x20000003 (base 0x20000000, AP=01 RW/RW, XN=1), RLAR=0x20001fe1 (limit 0x20001fff, AttrIndx=0, EN=1)
    // Region 1: overlapping RBAR=0x20001003, RLAR=0x20002fe3 (limit 0x20002fff, AttrIndx=1, EN=1)
    const code = new Uint8Array([
      ...encodeThumbMov32(0, 0xe000_ed90),
      ...encodeThumbMov32(1, 0x0000_44ff),
      ...encodeThumbStrW(1, 0, 0x30),
      ...encodeThumbMovw(2, 0),
      ...encodeThumbStrImm(2, 0, 0x08),
      ...encodeThumbMov32(1, 0x2000_0003),
      ...encodeThumbStrImm(1, 0, 0x0c),
      ...encodeThumbMov32(1, 0x2000_1fe1),
      ...encodeThumbStrImm(1, 0, 0x10),
      ...encodeThumbMovw(2, 1),
      ...encodeThumbStrImm(2, 0, 0x08),
      ...encodeThumbMov32(1, 0x2000_1003),
      ...encodeThumbStrImm(1, 0, 0x0c),
      ...encodeThumbMov32(1, 0x2000_2fe3),
      ...encodeThumbStrImm(1, 0, 0x10),
      ...encodeThumbMovw(3, 1),
      ...encodeThumbStrImm(3, 0, 0x04),
      ...encodeThumbDsb(),
      ...encodeThumbIsb(),
    ]);

    const result = runToCompletion(
      rewriteFirmwareMemoryProtectionSteps({
        artifact: {
          path: "/fw/armv8m_mpu.bin",
          sha256: "b".repeat(64),
          size_bytes: code.byteLength,
        },
        architecture: "arm-thumb",
        baseAddressText: "0x10000000",
        baseAddress: 0x1000_0000n,
        mpuVariant: "auto",
        targetLanguage: "c11",
        windowBytes: code,
        windowFileStart: 0,
        scanStart: 0,
        scanEnd: code.byteLength,
        truncatedByMaxScanBytes: false,
        maxItems: 256,
        maxRepresentationBytes: 1024 * 1024,
        maxSvdXmlNodes: 10_000,
        maxSvdExpandedChars: 100_000,
      }),
    );

    expect(result.ok).toBe(true);
    if (!result.ok) return;
    expect(result.value.resolved_mechanism).toBe("armv8m_mpu");
    expect(result.value.regions[0]).toMatchObject({
      base_address: "0x20000000",
      end_address_inclusive: "0x20001fff",
      size_bytes: "8192",
      memory_attribute: "normal_write_back_rw_alloc",
    });
    expect(result.value.regions[1]).toMatchObject({
      memory_attribute: "normal_non_cacheable",
    });
    expect(
      result.value.anomalies.some(
        (a) =>
          a.kind === "overlapping_protection_regions" && a.severity === "high",
      ),
    ).toBe(true);
    expect(result.value.generated_sources.c11_mpu_pmp_source).toContain(
      "MPU_MAIR0",
    );
    expect(result.value.generated_sources.rust_mpu_pmp_source).toBeNull();
  });

  it("decodes RISC-V PMP TOR, NA4, and NAPOT entries with lock bit semantics and enforces representation limits", () => {
    // Entry 0: TOR [0x00000000, 0x80000000) => pmpaddr0 = 0x20000000, cfg0 = L=1 | TOR(1<<3) | R | X = 0x8D
    // Entry 1: NAPOT 4 KiB at 0x10000000 (UART0) => (0x10000000 >> 2) | 0x1ff = 0x040001ff, cfg1 = L=1 | NAPOT(3<<3) | R | W = 0x9B
    // Entry 2: NA4 at 0x02000000 (CLINT) => pmpaddr2 = 0x00800000, cfg2 = NA4(2<<3) | R = 0x11
    // pmpcfg0 = 0x0011_9b8d => LUI t0, 0x0011a; ADDI/ORI... use positive upper: 0x00119000 | 0x0b8d => 0x0b8d has sign bit 1 in 12-bit!
    // For 0x00119b8d: upper 0x0011a000 + (-0x473 = 0xb8d): LUI + ADDI or LUI 0x00119 + ORI 0x380... let's use exact positive immediates:
    // cfg0=0x8D, cfg1=0x9B (0x0000_9b8d -> LUI 0x0000a + ADDI? Wait: ORI sign-extends bit 11!).
    // With cfg0=0x8D, cfg1=0x1B (unlocked NAPOT RW), cfg2=0x11 (NA4 RO): pmpcfg0 = 0x0011_1b8d? 0x38d has bit 11 = 0!
    // 0x0011_138d: cfg0 = 0x8d (L=1, TOR, RX), cfg1 = 0x13? Wait: NAPOT is (3<<3)=0x18, plus RW=0x03 => 0x1b. 0x1b8d has bit 11 = 1!
    // Put NAPOT in entry 0 (cfg0 = 0x9b: L=1, NAPOT, RW => byte 0 = 0x9b), NA4 in entry 1 (cfg1 = 0x91: L=1, NA4, RO => byte 1 = 0x91? 0x919b has bit 15=1, bit 11=0 -> 0x00009000 + 0x19b! Bit 11 of 0x19b is 0!).
    // Entry 2: TOR up to 0x80010000: pmpaddr1 = 0x20000000 (wait, entry 1 is NA4 at 0x02000000 => pmpaddr1 = 0x00800000, so entry 2 TOR covers [0x02000000, 0x80000000) with pmpaddr2 = 0x20000000, cfg2 = 0x8d => 0x008d_919b: upper20 = 0x008d9, low12 = 0x19b!).
    const code = new Uint8Array([
      // pmpaddr0 = 0x040001ff (NAPOT 4 KiB at 0x10000000)
      ...encodeRvLui(5, 0x04000),
      ...encodeRvOri(5, 5, 0x1ff),
      ...encodeRvCsrw(0x3b0, 5),
      // pmpaddr1 = 0x00800000 (NA4 at 0x02000000)
      ...encodeRvLui(6, 0x00800),
      ...encodeRvCsrw(0x3b1, 6),
      // pmpaddr2 = 0x20000000 (TOR [0x02000000, 0x80000000))
      ...encodeRvLui(7, 0x20000),
      ...encodeRvCsrw(0x3b2, 7),
      // pmpcfg0 = 0x008d919b (entry0=0x9b NAPOT RW L, entry1=0x91 NA4 RO L, entry2=0x8d TOR RX L)
      ...encodeRvLui(8, 0x008d9),
      ...encodeRvOri(8, 8, 0x19b),
      ...encodeRvCsrw(0x3a0, 8),
      ...encodeRvFenceI(),
    ]);

    const okResult = runToCompletion(
      rewriteFirmwareMemoryProtectionSteps({
        artifact: {
          path: "/fw/rv32_pmp.bin",
          sha256: "c".repeat(64),
          size_bytes: code.byteLength,
        },
        architecture: "riscv32",
        baseAddressText: "0x80000000",
        baseAddress: 0x8000_0000n,
        mpuVariant: "auto",
        targetLanguage: "both",
        windowBytes: code,
        windowFileStart: 0,
        scanStart: 0,
        scanEnd: code.byteLength,
        truncatedByMaxScanBytes: false,
        maxItems: 256,
        maxRepresentationBytes: 1024 * 1024,
        maxSvdXmlNodes: 10_000,
        maxSvdExpandedChars: 100_000,
      }),
    );

    expect(okResult.ok).toBe(true);
    if (!okResult.ok) return;
    expect(okResult.value.resolved_mechanism).toBe("riscv_pmp");
    expect(okResult.value.regions).toHaveLength(3);
    expect(okResult.value.regions[0]).toMatchObject({
      region_index: 0,
      addressing_mode: "NAPOT",
      base_address: "0x10000000",
      end_address_inclusive: "0x10000fff",
      size_bytes: "4096",
      locked: true,
      privileged_permissions: "rw",
      covered_peripherals: ["UART0_NS16550_SiFive"],
    });
    expect(okResult.value.regions[1]).toMatchObject({
      region_index: 1,
      addressing_mode: "NA4",
      base_address: "0x02000000",
      end_address_inclusive: "0x02000003",
      size_bytes: "4",
      privileged_permissions: "ro",
    });
    expect(okResult.value.regions[2]).toMatchObject({
      region_index: 2,
      addressing_mode: "TOR",
      base_address: "0x02000000",
      end_address_inclusive: "0x7fffffff",
      privileged_permissions: "rx",
    });
    expect(okResult.value.generated_sources.c11_mpu_pmp_source).toContain(
      "csrw pmpaddr0",
    );
    expect(okResult.value.generated_sources.rust_mpu_pmp_source).toContain(
      "csrw pmpaddr0",
    );

    const repLimited = runToCompletion(
      rewriteFirmwareMemoryProtectionSteps({
        artifact: {
          path: "/fw/rv32_pmp.bin",
          sha256: "c".repeat(64),
          size_bytes: code.byteLength,
        },
        architecture: "riscv32",
        baseAddressText: "0x80000000",
        baseAddress: 0x8000_0000n,
        mpuVariant: "auto",
        targetLanguage: "both",
        windowBytes: code,
        windowFileStart: 0,
        scanStart: 0,
        scanEnd: code.byteLength,
        truncatedByMaxScanBytes: false,
        maxItems: 256,
        maxRepresentationBytes: 128,
        maxSvdXmlNodes: 10_000,
        maxSvdExpandedChars: 100_000,
      }),
    );
    expect(repLimited.ok).toBe(false);
    if (!repLimited.ok && repLimited.error.kind === "limit") {
      expect(repLimited.error.failure.limit.name).toBe(
        "max_representation_bytes",
      );
    }
  });
});
