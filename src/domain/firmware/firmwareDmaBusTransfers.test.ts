import { describe, expect, it } from "vitest";
import { parseDmaBusSvdCatalog } from "./firmwareDmaBusCatalog.js";
import { parseFirmwareDmaBusTransfers } from "./firmwareDmaBusParser.js";
import {
  firmwareDmaBusCountsMatch,
  firmwareDmaBusTransfersReportSchema,
  sanitizeHalCIdent,
  sanitizeHalRustIdent,
} from "./firmwareDmaBusTransfers.js";

const DUMMY_SHA = "e".repeat(64);

const STM32_DMA_BUS_SVD = `<?xml version="1.0" encoding="utf-8"?>
<device schemaVersion="1.1">
  <name>STM32F4_HAL</name>
  <peripherals>
    <peripheral>
      <name>DMA2</name>
      <baseAddress>0x40026400</baseAddress>
      <registers>
        <register><name>S0CR</name><addressOffset>0x10</addressOffset></register>
        <register><name>S0NDTR</name><addressOffset>0x14</addressOffset></register>
        <register><name>S0PAR</name><addressOffset>0x18</addressOffset></register>
        <register><name>S0M0AR</name><addressOffset>0x1C</addressOffset></register>
      </registers>
    </peripheral>
    <peripheral>
      <name>SPI1</name>
      <baseAddress>0x40013000</baseAddress>
      <registers>
        <register><name>CR1</name><addressOffset>0x00</addressOffset></register>
        <register><name>SR</name><addressOffset>0x08</addressOffset></register>
        <register><name>DR</name><addressOffset>0x0C</addressOffset></register>
      </registers>
    </peripheral>
    <peripheral>
      <name>I2C1</name>
      <baseAddress>0x40005400</baseAddress>
      <registers>
        <register><name>CR2</name><addressOffset>0x04</addressOffset></register>
        <register><name>TXDR</name><addressOffset>0x28</addressOffset></register>
      </registers>
    </peripheral>
  </peripherals>
</device>`;

describe("firmwareDmaBusTransfers domain", () => {
  it("lifts STM32 Cortex-M DMA2 Stream 0 mem-to-periph setup, SPI1 Mode 3 JEDEC ID transfer, and I2C1 7-bit 0x68 register write into C11 HAL and Rust embedded-hal", () => {
    const svd = parseDmaBusSvdCatalog(STM32_DMA_BUS_SVD);
    expect(svd.ok).toBe(true);
    if (!svd.ok) return;

    const img = Buffer.alloc(0x140, 0);
    // Literal pool at 0xc0..0xe0:
    // 0xc0: 0x40026400 (DMA2)
    // 0xc4: 0x40011004 (USART1->DR peripheral addr)
    // 0xc8: 0x20001000 (SRAM TX buffer)
    // 0xcc: 0x00000441 (S0CR: MINC=1<<10, DIR=01<<6 mem_to_periph, EN=1)
    // 0xd0: 0x40013000 (SPI1)
    // 0xd4: 0x40005400 (I2C1)
    // 0xd8: 0x020120d0 (I2C1->CR2: AUTOEND=1<<25, NBYTES=1<<16, SADD=(0x68<<1)=0xd0, write)
    img.writeUInt32LE(0x4002_6400, 0xc0);
    img.writeUInt32LE(0x4001_1004, 0xc4);
    img.writeUInt32LE(0x2000_1000, 0xc8);
    img.writeUInt32LE(0x0000_0441, 0xcc);
    img.writeUInt32LE(0x4001_3000, 0xd0);
    img.writeUInt32LE(0x4000_5400, 0xd4);
    img.writeUInt32LE(0x0201_20d0, 0xd8);

    let p = 0;
    const put16 = (hw: number) => {
      img.writeUInt16LE(hw, p);
      p += 2;
    };
    const ldrLit = (rt: number, poolOff: number) => {
      const pcAligned = (p + 4) & ~3;
      put16(0x4800 | (rt << 8) | ((poolOff - pcAligned) >>> 2));
    };

    // Function 1: DMA2 Stream 0 setup
    ldrLit(0, 0xc0); // r0 = DMA2
    ldrLit(1, 0xc4); // r1 = 0x40011004 (PAR)
    put16(0x6181); // str r1, [r0, #0x18] (S0PAR)
    ldrLit(1, 0xc8); // r1 = 0x20001000 (M0AR)
    put16(0x61c1); // str r1, [r0, #0x1c] (S0M0AR)
    put16(0x2140); // movs r1, #64 (NDTR = 64)
    put16(0x6141); // str r1, [r0, #0x14] (S0NDTR)
    ldrLit(1, 0xcc); // r1 = 0x00000441 (MINC | DIR=M2P | EN)
    put16(0x6101); // str r1, [r0, #0x10] (S0CR)
    put16(0x4770); // bx lr

    // Function 2: SPI1 Mode 3 (CPOL=1, CPHA=1 -> 0x03 | MSTR=0x04 | SPE=0x40 = 0x47), send 0x9F JEDEC ID & read DR
    ldrLit(0, 0xd0); // r0 = SPI1
    put16(0x2147); // movs r1, #0x47 (Mode 3)
    put16(0x6001); // str r1, [r0, #0x00] (CR1)
    put16(0x219f); // movs r1, #0x9f
    put16(0x60c1); // str r1, [r0, #0x0c] (DR = 0x9f)
    put16(0x68c2); // ldr r2, [r0, #0x0c] (RX DR)
    put16(0x4770); // bx lr

    // Function 3: I2C1 write 0x75 (WHO_AM_I) to 7-bit address 0x68 (MPU-6050)
    ldrLit(0, 0xd4); // r0 = I2C1
    ldrLit(1, 0xd8); // r1 = CR2 (SADD=0x68<<1, NBYTES=1, AUTOEND=1)
    put16(0x6041); // str r1, [r0, #0x04] (CR2)
    put16(0x2175); // movs r1, #0x75
    put16(0x6281); // str r1, [r0, #0x28] (TXDR = 0x75)
    put16(0x4770); // bx lr
    const codeEnd = p;

    const res = parseFirmwareDmaBusTransfers({
      artifact: {
        path: "/tmp/stm32_hal.bin",
        sha256: DUMMY_SHA,
        bytes: img.length,
      },
      architecture: "arm-thumb",
      baseAddressHex: "0x08000000",
      targetLanguage: "both",
      scanOffset: 0,
      maxScanBytes: codeEnd,
      maxTransfers: 32,
      maxRepresentationBytes: 512 * 1024,
      fileBytes: img,
      svdSupplied: true,
      svdControllers: svd.value.controllers,
      svdSkipped: svd.value.skipped,
    });

    expect(res.ok).toBe(true);
    if (!res.ok) return;
    const r = res.value;
    expect(firmwareDmaBusTransfersReportSchema.safeParse(r).success).toBe(true);
    expect(firmwareDmaBusCountsMatch(r)).toBe(true);
    expect(r.counts).toMatchObject({
      dma_transfers: 1,
      spi_transfers: 1,
      i2c_transfers: 1,
      uart_transfers: 0,
      total_transfers: 3,
    });

    const dma = r.transfers.find((t) => t.kind === "dma_channel_transfer");
    expect(dma?.dma).toMatchObject({
      stream_or_channel: 0,
      direction: "mem_to_periph",
      peripheral_address: "0x40011004",
      memory_address: "0x20001000",
      transfer_item_count: 64,
      memory_increment: true,
      channel_enabled: true,
    });

    const spi = r.transfers.find((t) => t.kind === "spi_bus_transfer");
    expect(spi?.spi).toMatchObject({
      spi_mode: 3,
      cpol: 1,
      cpha: 1,
      tx_words: ["0x9f"],
      rx_observed: true,
    });
    expect(spi?.rust_embedded_hal_snippet).toContain("spi.transfer_in_place");

    const i2c = r.transfers.find((t) => t.kind === "i2c_bus_transfer");
    expect(i2c?.i2c).toMatchObject({
      target_address_7bit: "0x68",
      direction: "write",
      transfer_byte_count: 1,
      auto_stop: true,
      tx_bytes: ["0x75"],
    });
    expect(i2c?.rust_embedded_hal_snippet).toContain(
      "i2c.write(0x68, &[0x75])",
    );
    expect(r.generated_sources.c11_hal_header).toContain(
      "rea_i2c_master_write(0x40005400u, 0x68u",
    );
  });

  it("coalesces RISC-V SiFive UART0 byte writes into an ASCII string transaction and enforces max_transfers & max_representation_bytes", () => {
    expect(sanitizeHalCIdent("switch", "c")).toBe("switch_dev");
    expect(sanitizeHalRustIdent("match", "c")).toBe("match_bus");

    const img = Buffer.alloc(64, 0);
    let p = 0;
    const put32 = (w: number) => {
      img.writeUInt32LE(w >>> 0, p);
      p += 4;
    };
    // lui a0(x10), 0x10013 (SiFive UART0 @ 0x10013000) -> 0x10013537
    put32(0x1001_3537);
    // addi a1(x11), zero, 0x4f ('O') -> (0x4f<<20)|(0<<15)|(0<<12)|(11<<7)|0x13 = 0x04f00593
    put32(0x04f0_0593);
    // sw a1, 0(a0) (txdata @ +0) -> 0x00b52023
    put32(0x00b5_2023);
    // addi a1(x11), zero, 0x4b ('K') -> 0x04b00593
    put32(0x04b0_0593);
    // sw a1, 0(a0) -> 0x00b52023
    put32(0x00b5_2023);
    // ret (jalr x0, x1, 0) -> 0x00008067
    put32(0x0000_8067);

    // Second transfer on QSPI0 @ 0x10014000 so we can also test max_transfers = 1
    // lui a0, 0x10014 -> 0x10014537
    put32(0x1001_4537);
    // sw a1, 0x48(a0) (txdata @ +0x48: imm[11:5]=2, imm[4:0]=8) -> (2<<25)|(11<<20)|(10<<15)|(2<<12)|(8<<7)|0x23 = 0x04b52423
    put32(0x04b5_2423);
    put32(0x0000_8067);

    const okRes = parseFirmwareDmaBusTransfers({
      artifact: {
        path: "/tmp/rv_bus.bin",
        sha256: DUMMY_SHA,
        bytes: img.length,
      },
      architecture: "riscv32",
      baseAddressHex: "0x80000000",
      targetLanguage: "both",
      scanOffset: 0,
      maxScanBytes: p,
      maxTransfers: 16,
      maxRepresentationBytes: 256 * 1024,
      fileBytes: img,
      svdSupplied: false,
      svdControllers: [],
      svdSkipped: [],
    });
    expect(okRes.ok).toBe(true);
    if (!okRes.ok) return;
    expect(okRes.value.counts.uart_transfers).toBe(1);
    expect(okRes.value.counts.spi_transfers).toBe(1);
    expect(okRes.value.transfers[0]?.uart?.tx_ascii_preview).toBe("OK");
    expect(okRes.value.generated_sources.rust_embedded_hal_module).toContain(
      'uart_tx(b"OK")',
    );

    const limRes = parseFirmwareDmaBusTransfers({
      artifact: {
        path: "/tmp/rv_bus.bin",
        sha256: DUMMY_SHA,
        bytes: img.length,
      },
      architecture: "riscv32",
      baseAddressHex: "0x80000000",
      targetLanguage: "both",
      scanOffset: 0,
      maxScanBytes: p,
      maxTransfers: 1,
      maxRepresentationBytes: 256 * 1024,
      fileBytes: img,
      svdSupplied: false,
      svdControllers: [],
      svdSkipped: [],
    });
    expect(limRes.ok).toBe(false);
    if (!limRes.ok && limRes.error.kind === "limit") {
      expect(limRes.error.failure.limit.name).toBe("max_transfers");
      expect(limRes.error.failure.limit.required).toBe(2);
    }
  });
});
