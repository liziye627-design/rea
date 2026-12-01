import { describe, expect, it } from "vitest";
import { firmwareClockPinmuxReportSchema } from "./firmwareClockPinmux.js";
import { rewriteFirmwareClockAndPinmux } from "./firmwareClockPinmuxParser.js";

const thumbMovw = (rd: number, imm16: number): Buffer => {
  const i = (imm16 >>> 11) & 1;
  const imm4 = (imm16 >>> 12) & 0xf;
  const imm3 = (imm16 >>> 8) & 7;
  const imm8 = imm16 & 0xff;
  const hw1 = 0xf240 | (i << 10) | imm4;
  const hw2 = (imm3 << 12) | ((rd & 0xf) << 8) | imm8;
  const b = Buffer.alloc(4);
  b.writeUInt16LE(hw1, 0);
  b.writeUInt16LE(hw2, 2);
  return b;
};

const thumbMovt = (rd: number, imm16: number): Buffer => {
  const i = (imm16 >>> 11) & 1;
  const imm4 = (imm16 >>> 12) & 0xf;
  const imm3 = (imm16 >>> 8) & 7;
  const imm8 = imm16 & 0xff;
  const hw1 = 0xf2c0 | (i << 10) | imm4;
  const hw2 = (imm3 << 12) | ((rd & 0xf) << 8) | imm8;
  const b = Buffer.alloc(4);
  b.writeUInt16LE(hw1, 0);
  b.writeUInt16LE(hw2, 2);
  return b;
};

const thumbConst32 = (rd: number, val: number): Buffer =>
  Buffer.concat([thumbMovw(rd, val & 0xffff), thumbMovt(rd, val >>> 16)]);

const thumbStrImm = (rt: number, rn: number, immByteOff: number): Buffer => {
  const hw1 = 0xf8c0 | (rn & 0xf);
  const hw2 = ((rt & 0xf) << 12) | (immByteOff & 0xfff);
  const b = Buffer.alloc(4);
  b.writeUInt16LE(hw1, 0);
  b.writeUInt16LE(hw2, 2);
  return b;
};

const thumbLdrImm = (rt: number, rn: number, immByteOff: number): Buffer => {
  const hw1 = 0xf8d0 | (rn & 0xf);
  const hw2 = ((rt & 0xf) << 12) | (immByteOff & 0xfff);
  const b = Buffer.alloc(4);
  b.writeUInt16LE(hw1, 0);
  b.writeUInt16LE(hw2, 2);
  return b;
};

const thumbOrrReg16 = (rdn: number, rm: number): Buffer => {
  const b = Buffer.alloc(2);
  b.writeUInt16LE(0x4300 | ((rm & 7) << 3) | (rdn & 7), 0);
  return b;
};

const thumbBicReg16 = (rdn: number, rm: number): Buffer => {
  const b = Buffer.alloc(2);
  b.writeUInt16LE(0x4380 | ((rm & 7) << 3) | (rdn & 7), 0);
  return b;
};

const rvLui = (rd: number, upper20: number): Buffer => {
  const b = Buffer.alloc(4);
  b.writeUInt32LE(((upper20 & 0xfffff) << 12) | ((rd & 0x1f) << 7) | 0x37, 0);
  return b;
};

const rvAddi = (rd: number, rs1: number, imm12: number): Buffer => {
  const b = Buffer.alloc(4);
  b.writeUInt32LE(
    (((imm12 & 0xfff) << 20) |
      ((rs1 & 0x1f) << 15) |
      ((rd & 0x1f) << 7) |
      0x13) >>>
      0,
    0,
  );
  return b;
};

const rvSw = (rs2: number, rs1: number, imm12: number): Buffer => {
  const hi = (imm12 >>> 5) & 0x7f;
  const lo = imm12 & 0x1f;
  const b = Buffer.alloc(4);
  b.writeUInt32LE(
    ((hi << 25) |
      ((rs2 & 0x1f) << 20) |
      ((rs1 & 0x1f) << 15) |
      (2 << 12) |
      (lo << 7) |
      0x23) >>>
      0,
    0,
  );
  return b;
};

describe("rewriteFirmwareClockAndPinmux", () => {
  it("solves STM32F4 168 MHz HSI PLL domains, RMW PA9/PA10 USART1 AF7 pinmux, and missing GPIOB clock anomaly", () => {
    // PLLM=16, PLLN=336, PLLP=2 (code 0), PLLSRC=HSI(0), PLLQ=7 -> VCO=336 MHz, SYSCLK=168 MHz, PLL48CLK=48 MHz
    const pllcfgr = 16 | (336 << 6) | (0 << 16) | (0 << 22) | (7 << 24);
    // SW=PLL(2), HPRE=/1(0), PPRE1=/4(5), PPRE2=/2(4) -> HCLK=168 MHz, PCLK1=42 MHz, PCLK2=84 MHz
    const cfgr = 2 | (0 << 4) | (5 << 10) | (4 << 13);

    const image = Buffer.concat([
      // FLASH->ACR = 5 wait states
      thumbConst32(0, 0x4002_3c00),
      thumbConst32(1, 5),
      thumbStrImm(1, 0, 0x00),
      // RCC (0x40023800): PLLCFGR, CFGR, AHB1ENR = GPIOAEN (bit 0 only; GPIOB omitted!)
      thumbConst32(0, 0x4002_3800),
      thumbConst32(1, pllcfgr >>> 0),
      thumbStrImm(1, 0, 0x04),
      thumbConst32(1, cfgr >>> 0),
      thumbStrImm(1, 0, 0x08),
      thumbConst32(1, 0x0000_0001),
      thumbStrImm(1, 0, 0x30),
      // GPIOA (0x40020000) via RMW: PA9=AF7, PA10=AF7, PA0 explicitly cleared to input
      thumbConst32(0, 0x4002_0000),
      thumbLdrImm(1, 0, 0x00),
      thumbConst32(2, (3 << 0) | (0xf << 18)),
      thumbBicReg16(1, 2),
      thumbConst32(2, (2 << 18) | (2 << 20)),
      thumbOrrReg16(1, 2),
      thumbStrImm(1, 0, 0x00),
      // GPIOA->AFRH: PA9 (nibble 1) = 7, PA10 (nibble 2) = 7
      thumbConst32(1, (7 << 4) | (7 << 8)),
      thumbStrImm(1, 0, 0x24),
      // GPIOB (0x40020400): PB0 = output without GPIOBEN in AHB1ENR!
      thumbConst32(0, 0x4002_0400),
      thumbConst32(1, 1),
      thumbStrImm(1, 0, 0x00),
    ]);

    const res = rewriteFirmwareClockAndPinmux({
      artifact: {
        path: "/artifacts/stm32f4_boot.bin",
        sha256: "a".repeat(64),
        size_bytes: image.length,
      },
      fileBytes: image,
      architecture: "arm-thumb",
      baseAddress: 0x0800_0000n,
      targetLanguage: "both",
      scanOffset: 0,
      maxScanBytes: 65_536,
      maxItems: 256,
      maxRepresentationBytes: 524_288,
      maxSvdXmlNodes: 50_000,
      maxSvdExpandedChars: 2_000_000,
    });
    expect(res.ok).toBe(true);
    if (!res.ok) return;

    const parsed = firmwareClockPinmuxReportSchema.parse(res.value);
    expect(parsed.pll).toMatchObject({
      input_source: "HSI",
      pll_m: 16,
      pll_n: 336,
      pll_p: 2,
      pll_q: 7,
      vco_hz: 336_000_000,
      flash_wait_states: 5,
    });
    expect(
      parsed.clock_domains.map((d) => [d.domain_name, d.frequency_hz]),
    ).toEqual([
      ["SYSCLK", 168_000_000],
      ["HCLK", 168_000_000],
      ["PCLK1", 42_000_000],
      ["PCLK2", 84_000_000],
      ["PLL48CLK", 48_000_000],
    ]);

    expect(
      parsed.pin_configs.map((p) => ({
        pin: p.pin_name,
        mode: p.mode,
        af: p.alternate_function,
        sig: p.inferred_peripheral_signal,
        clk: p.port_clock_enabled,
      })),
    ).toEqual([
      {
        pin: "PA0",
        mode: "input",
        af: null,
        sig: null,
        clk: true,
      },
      {
        pin: "PA9",
        mode: "alternate_function",
        af: 7,
        sig: "USART1_TX",
        clk: true,
      },
      {
        pin: "PA10",
        mode: "alternate_function",
        af: 7,
        sig: "USART1_RX",
        clk: true,
      },
      {
        pin: "PB0",
        mode: "output",
        af: null,
        sig: null,
        clk: false,
      },
    ]);
    expect(parsed.anomalies).toContainEqual(
      expect.objectContaining({
        kind: "pin_configured_without_port_clock",
      }),
    );
    expect(parsed.generated_sources.c11_clock_pinmux_source).toContain(
      "SYSCLK = 168000000 Hz",
    );
    expect(parsed.generated_sources.rust_clock_pinmux_source).toContain(
      "PinMode::Alternate(7)",
    );
  });

  it("keeps HSE-derived frequencies null without external_crystal_hz and resolves RISC-V PRCI + IOF0 UART0 when supplied", () => {
    // SiFive PRCI (0x10008000): PLLCFG (0x08) with PLLR=1 (0), PLLF=32 (15), PLLQ=2 (1), PLLREFSEL=1 (bit 17 -> HFXOSC)
    const pllcfg = 0 | (15 << 4) | (1 << 10) | (1 << 17);
    const rvImage = Buffer.concat([
      rvLui(5, 0x10008), // t0 = 0x10008000 (PRCI)
      rvLui(6, (pllcfg >>> 12) & 0xfffff),
      rvAddi(6, 6, pllcfg & 0xfff),
      rvSw(6, 5, 0x08),
      rvLui(5, 0x10012), // t0 = 0x10012000 (GPIO0)
      rvLui(6, 0x30), // bits 16 & 17 (0x30000) -> GPIO16 & GPIO17
      rvSw(6, 5, 0x38), // IOF_EN
    ]);

    const unknownCrystal = rewriteFirmwareClockAndPinmux({
      artifact: {
        path: "/artifacts/fe310_boot.bin",
        sha256: "b".repeat(64),
        size_bytes: rvImage.length,
      },
      fileBytes: rvImage,
      architecture: "riscv32",
      baseAddress: 0x2001_0000n,
      targetLanguage: "rust",
      scanOffset: 0,
      maxScanBytes: 65_536,
      maxItems: 256,
      maxRepresentationBytes: 524_288,
      maxSvdXmlNodes: 50_000,
      maxSvdExpandedChars: 2_000_000,
    });
    expect(unknownCrystal.ok).toBe(true);
    if (!unknownCrystal.ok) return;
    expect(unknownCrystal.value.clock_domains[0]).toMatchObject({
      domain_name: "CORECLK",
      frequency_hz: null,
      frequency_basis: "unknown_external_crystal",
    });
    expect(unknownCrystal.value.anomalies).toContainEqual(
      expect.objectContaining({ kind: "external_crystal_frequency_unknown" }),
    );

    const knownCrystal = rewriteFirmwareClockAndPinmux({
      artifact: {
        path: "/artifacts/fe310_boot.bin",
        sha256: "b".repeat(64),
        size_bytes: rvImage.length,
      },
      fileBytes: rvImage,
      architecture: "riscv32",
      baseAddress: 0x2001_0000n,
      targetLanguage: "rust",
      scanOffset: 0,
      externalCrystalHz: 16_000_000,
      maxScanBytes: 65_536,
      maxItems: 256,
      maxRepresentationBytes: 524_288,
      maxSvdXmlNodes: 50_000,
      maxSvdExpandedChars: 2_000_000,
    });
    expect(knownCrystal.ok).toBe(true);
    if (!knownCrystal.ok) return;
    // 16 MHz / 1 * 32 / 2 = 256 MHz
    expect(knownCrystal.value.clock_domains[0]).toMatchObject({
      domain_name: "CORECLK",
      frequency_hz: 256_000_000,
      frequency_basis: "caller_supplied_crystal",
    });
    expect(
      knownCrystal.value.pin_configs.map((p) => [
        p.pin_name,
        p.inferred_peripheral_signal,
      ]),
    ).toEqual([
      ["GPIO16", "UART0_RX"],
      ["GPIO17", "UART0_TX"],
    ]);
  });
});
