import { describe, expect, it } from "vitest";
import {
  firmwareStartupIsrsCountsMatch,
  firmwareStartupIsrsReportSchema,
  sanitizeStartupCSymbol,
  sanitizeStartupRustSymbol,
} from "./firmwareStartupIsrs.js";
import { parseFirmwareStartupIsrs } from "./firmwareStartupIsrsParser.js";
import { parseStartupSvdProfile } from "./firmwareStartupIsrsSvdMmio.js";

const DUMMY_SHA = "c".repeat(64);

const STM32_STARTUP_SVD = `<?xml version="1.0" encoding="utf-8"?>
<device schemaVersion="1.1">
  <name>STM32F4</name>
  <peripherals>
    <peripheral>
      <name>TIM2</name>
      <baseAddress>0x40000000</baseAddress>
      <addressBlock><offset>0x0</offset><size>0x400</size></addressBlock>
      <interrupt><name>TIM2</name><value>0</value></interrupt>
      <registers>
        <register><name>CR1</name><addressOffset>0x00</addressOffset></register>
        <register><name>SR</name><addressOffset>0x10</addressOffset></register>
      </registers>
    </peripheral>
  </peripherals>
</device>`;

const encodeThumbBl = (
  pcAddr: number,
  targetAddr: number,
): [number, number] => {
  const disp = (targetAddr - (pcAddr + 4)) | 0;
  const s = disp < 0 ? 1 : 0;
  const i1 = (disp >>> 23) & 1;
  const i2 = (disp >>> 22) & 1;
  const j1 = (~i1 ^ s) & 1;
  const j2 = (~i2 ^ s) & 1;
  const imm10 = (disp >>> 12) & 0x3ff;
  const imm11 = (disp >>> 1) & 0x7ff;
  const hw1 = 0xf000 | (s << 10) | imm10;
  const hw2 = 0xd000 | (j1 << 13) | (j2 << 11) | imm11;
  return [hw1, hw2];
};

const encodeRiscvJal = (rd: number, disp: number): number => {
  const u = disp >>> 0;
  const imm20 = (u >>> 20) & 1;
  const imm10_1 = (u >>> 1) & 0x3ff;
  const imm11 = (u >>> 11) & 1;
  const imm19_12 = (u >>> 12) & 0xff;
  return (
    ((imm20 << 31) |
      (imm10_1 << 21) |
      (imm11 << 20) |
      (imm19_12 << 12) |
      (rd << 7) |
      0x6f) >>>
    0
  );
};

describe("firmwareStartupIsrs domain", () => {
  it("reconstructs an STM32 ARMv7E-M linker.ld, memory.x, C11 startup_reconstructed.c, and cortex-m-rt Rust skeleton with .data, .bss, FPU, and TIM2->SR IRQ ack", () => {
    const svd = parseStartupSvdProfile(STM32_STARTUP_SVD);
    expect(svd.ok).toBe(true);
    if (!svd.ok) return;

    const base = 0x0800_0000;
    const img = Buffer.alloc(0x200, 0);

    // Vector table (17 entries = 68 bytes, 0x00..0x44):
    // 0: InitialSP = 0x20020000 (128 KiB SRAM)
    img.writeUInt32LE(0x2002_0000, 0);
    // 1: Reset_Handler @ 0x08000080 (Thumb +1 -> 0x08000081)
    img.writeUInt32LE(0x0800_0081, 4);
    // 2: NMI & 3: HardFault -> shared DefaultHandler @ 0x08000140 (+1)
    img.writeUInt32LE(0x0800_0141, 8);
    img.writeUInt32LE(0x0800_0141, 12);
    // 15: SysTick -> return stub @ 0x08000144 (+1)
    img.writeUInt32LE(0x0800_0145, 15 * 4);
    // 16: External IRQ 0 (TIM2) -> active ISR @ 0x08000150 (+1)
    img.writeUInt32LE(0x0800_0151, 16 * 4);

    // Reset_Handler @ offset 0x80:
    let p = 0x80;
    const put16 = (hw: number) => {
      img.writeUInt16LE(hw, p);
      p += 2;
    };
    // Literal pool will be placed at 0xc0:
    // 0xc0: 0xe000ed88 (SCB->CPACR)
    // 0xc4: 0x08001800 (_sidata)
    // 0xc8: 0x20000000 (_sdata)
    // 0xcc: 0x20000040 (_edata / _sbss)
    // 0xd0: 0x20000140 (_ebss)
    img.writeUInt32LE(0xe000_ed88, 0xc0);
    img.writeUInt32LE(0x0800_1800, 0xc4);
    img.writeUInt32LE(0x2000_0000, 0xc8);
    img.writeUInt32LE(0x2000_0040, 0xcc);
    img.writeUInt32LE(0x2000_0140, 0xd0);

    const ldrLit = (rt: number, poolOff: number) => {
      const pcAligned = (p + 4) & ~3;
      const imm8 = (poolOff - pcAligned) >>> 2;
      put16(0x4800 | (rt << 8) | imm8);
    };

    // 1. Enable FPU: r0 = 0xe000ed88; movs r1, #0x0f; lsls r1, r1, #20; str r1, [r0, #0]
    ldrLit(0, 0xc0);
    put16(0x210f);
    put16((20 << 6) | (1 << 3) | 1);
    put16(0x6001);

    // 2. BL SystemInit (0x08000180)
    {
      const [h1, h2] = encodeThumbBl(base + p, 0x0800_0180);
      put16(h1);
      put16(h2);
    }

    // 3. .data copy loop: r2 = _sidata, r0 = _sdata, r1 = _edata
    ldrLit(2, 0xc4);
    ldrLit(0, 0xc8);
    ldrLit(1, 0xcc);
    const dataLoopOff = p;
    put16(0x6813); // ldr r3, [r2, #0]
    put16(0x6003); // str r3, [r0, #0]
    put16(0x3204); // adds r2, #4
    put16(0x3004); // adds r0, #4
    put16(0x4288); // cmp r0, r1
    {
      const disp = dataLoopOff - (p + 4);
      put16(0xd300 | ((disp >> 1) & 0xff)); // bcc dataLoopOff
    }

    // 4. .bss zero loop: r0 = _sbss (0xcc), r1 = _ebss (0xd0), r2 = 0
    ldrLit(0, 0xcc);
    ldrLit(1, 0xd0);
    put16(0x2200); // movs r2, #0
    const bssLoopOff = p;
    put16(0x6002); // str r2, [r0, #0]
    put16(0x3004); // adds r0, #4
    put16(0x4288); // cmp r0, r1
    {
      const disp = bssLoopOff - (p + 4);
      put16(0xd300 | ((disp >> 1) & 0xff)); // bcc bssLoopOff
    }

    // 5. BL main (0x080001a0) + B .
    {
      const [h1, h2] = encodeThumbBl(base + p, 0x0800_01a0);
      put16(h1);
      put16(h2);
    }
    put16(0xe7fe); // b .

    // DefaultHandler @ 0x140: b .
    img.writeUInt16LE(0xe7fe, 0x140);
    // SysTick @ 0x144: bx lr
    img.writeUInt16LE(0x4770, 0x144);

    // TIM2_IRQHandler @ 0x150: clear TIM2->SR (0x40000010 = 0), call helper @ 0x080001c0, bx lr
    img.writeUInt32LE(0x4000_0000, 0x168);
    p = 0x150;
    ldrLit(0, 0x168); // r0 = 0x40000000 (TIM2)
    put16(0x2100); // movs r1, #0
    put16(0x6101); // str r1, [r0, #0x10] (TIM2->SR = 0!)
    {
      const [h1, h2] = encodeThumbBl(base + p, 0x0800_01c0);
      put16(h1);
      put16(h2);
    }
    put16(0x4770); // bx lr

    const res = parseFirmwareStartupIsrs({
      artifact: {
        path: "/tmp/stm32_boot.bin",
        sha256: DUMMY_SHA,
        bytes: img.length,
      },
      architecture: "armv7e-m",
      baseAddressHex: "0x08000000",
      vectorTableOffset: 0,
      targetLanguage: "both",
      maxVectorEntries: 17,
      maxBootScanBytes: 4096,
      maxIsrHandlers: 64,
      maxIsrScanBytes: 256,
      maxRepresentationBytes: 1024 * 1024,
      fileBytes: img,
      svdSupplied: true,
      svdByIrq: svd.value.byIrq,
      svdPeripherals: svd.value.peripherals,
      svdSkipped: svd.value.skipped,
    });

    expect(res.ok).toBe(true);
    if (!res.ok) return;
    const r = res.value;
    expect(firmwareStartupIsrsReportSchema.safeParse(r).success).toBe(true);
    expect(firmwareStartupIsrsCountsMatch(r)).toBe(true);

    expect(r.memory_layout).toMatchObject({
      flash_origin: "0x8000000",
      initial_stack_pointer: "0x20020000",
      inferred_ram_origin: "0x20000000",
      inferred_ram_min_bytes: 131072,
      ram_basis: "explicit_sections_and_sp",
      data_section: {
        lma_flash_address: "0x8001800",
        vma_ram_start: "0x20000000",
        vma_ram_end: "0x20000040",
        size_bytes: 64,
      },
      bss_section: {
        vma_ram_start: "0x20000040",
        vma_ram_end: "0x20000140",
        size_bytes: 256,
      },
    });
    expect(r.startup_analysis.fpu_enabled).toBe(true);
    expect(r.startup_analysis.boot_callees).toEqual([
      { target_address: "0x8000180", role_hint: "system_init_candidate" },
      { target_address: "0x80001a0", role_hint: "runtime_or_main_candidate" },
    ]);

    const tim2 = r.isr_handlers.find(
      (h) => h.handler_name === "TIM2_IRQHandler",
    );
    expect(tim2?.classification).toBe("active_isr");
    expect(tim2?.mmio_operations[0]).toMatchObject({
      address: "0x40000010",
      peripheral_name: "TIM2",
      register_name: "SR",
      direction: "write",
      likely_irq_ack: true,
    });
    expect(tim2?.callees).toEqual(["0x80001c0"]);

    expect(r.generated_project.gnu_linker_script).toContain(
      "ORIGIN = 0x20000000, LENGTH = 131072",
    );
    expect(r.generated_project.gnu_linker_script).toContain(">RAM AT> FLASH");
    expect(r.generated_project.rust_memory_x).toContain(
      "_stack_start = 0x20020000;",
    );
    expect(r.generated_project.c11_startup_source).toContain(
      "g_pfnVectors[17]",
    );
    expect(r.generated_project.c11_startup_source).toContain(
      "SCB->CPACR |= (0xFu << 20);",
    );
    expect(r.generated_project.rust_rt_source).toContain(
      "use cortex_m_rt::{entry, exception};",
    );
    expect(r.generated_project.rust_rt_source).toContain(
      "unsafe fn DefaultHandler(_irqn: i16)",
    );
  });

  it("reconstructs a RISC-V mtvec trap table and _start sp/gp/mtvec/.bss initialization into linker.ld and riscv-rt Rust", () => {
    const base = 0x8000_0000;
    const img = Buffer.alloc(0x180, 0);

    // mtvec trap table at offset 0x00 (8 slots = 32 bytes):
    // Slot 0: JAL x0, 0x100 (sync/default trap stub)
    img.writeUInt32LE(encodeRiscvJal(0, 0x100), 0);
    // Slot 7 (MachineTimerInterrupt): JAL x0, 0x110 - 0x1c = 0xf4 (timer ISR @ 0x110)
    img.writeUInt32LE(encodeRiscvJal(0, 0x110 - 7 * 4), 7 * 4);

    // _start at boot_entry_offset = 0x40:
    let p = 0x40;
    const put32 = (w: number) => {
      img.writeUInt32LE(w >>> 0, p);
      p += 4;
    };
    // lui sp(x2), 0x80020 -> 0x80020137; addi sp, sp, 0 -> 0x00010113
    put32(0x8002_0137);
    put32(0x0001_0113);
    // lui gp(x3), 0x80011 -> 0x800111b7; addi gp, gp, -0x800 -> 0x80018193 (gp = 0x80010800)
    put32(0x8001_11b7);
    put32(0x8001_8193);
    // lui t0(x5), 0x80000 -> 0x800002b7; addi t0, t0, 1 -> 0x00128293 (vectored mtvec = 0x80000001)
    put32(0x8000_02b7);
    put32(0x0012_8293);
    // csrrw zero, mtvec(0x305), t0(x5) -> (0x305<<20)|(5<<15)|(1<<12)|0x73 = 0x30529073
    put32(0x3052_9073);
    // .bss zero loop: a0(x10) = 0x80010000, a1(x11) = 0x80010200
    put32(0x8001_0537); // lui a0, 0x80010
    put32(0x8001_05b7); // lui a1, 0x80010
    put32(0x2005_8593); // addi a1, a1, 0x200
    const rvBssLoop = p;
    put32(0x0005_2023); // sw zero, 0(a0)
    put32(0x0045_0513); // addi a0, a0, 4
    // bltu a0(10), a1(11), -8 (0x1ff8 -> bit12=1, bit11=1, b10_5=0x3f, b4_1=0x0c, funct3=6)
    put32(
      ((1 << 31) |
        (0x3f << 25) |
        (11 << 20) |
        (10 << 15) |
        (6 << 12) |
        (0x0c << 8) |
        (1 << 7) |
        0x63) >>>
        0,
    );
    void rvBssLoop;
    // jal ra(x1), 0x140 - (0x40 + ...)
    put32(encodeRiscvJal(1, 0x140 - p));
    put32(0x0000_006f); // j .

    // Slot 0 trap stub @ 0x100: j .
    img.writeUInt32LE(0x0000_006f, 0x100);
    // MachineTimerInterrupt @ 0x110: lui t0(x5), 0x02004 (CLINT MTIMECMP @ 0x02004000); sw zero, 0(t0); mret
    img.writeUInt32LE(0x0200_42b7, 0x110);
    img.writeUInt32LE(0x0002_a023, 0x114);
    img.writeUInt32LE(0x3020_0073, 0x118);

    const res = parseFirmwareStartupIsrs({
      artifact: {
        path: "/tmp/rv32_boot.bin",
        sha256: DUMMY_SHA,
        bytes: img.length,
      },
      architecture: "riscv",
      baseAddressHex: "0x80000000",
      vectorTableOffset: 0,
      bootEntryOffset: 0x40,
      targetLanguage: "both",
      maxVectorEntries: 8,
      maxBootScanBytes: 4096,
      maxIsrHandlers: 32,
      maxIsrScanBytes: 128,
      maxRepresentationBytes: 1024 * 1024,
      fileBytes: img,
      svdSupplied: false,
      svdByIrq: new Map(),
      svdPeripherals: [],
      svdSkipped: [],
    });

    expect(res.ok).toBe(true);
    if (!res.ok) return;
    const r = res.value;
    expect(firmwareStartupIsrsReportSchema.safeParse(r).success).toBe(true);
    expect(firmwareStartupIsrsCountsMatch(r)).toBe(true);
    expect(r.memory_layout.initial_stack_pointer).toBe("0x80020000");
    expect(r.memory_layout.global_pointer).toBe("0x80010800");
    expect(r.memory_layout.bss_section).toMatchObject({
      vma_ram_start: "0x80010000",
      vma_ram_end: "0x80010200",
      size_bytes: 512,
    });
    expect(r.startup_analysis.vtor_or_mtvec_configured).toBe("0x80000001");
    expect(r.generated_project.gnu_linker_script).toContain(
      "PROVIDE(__global_pointer$ = 0x80010800);",
    );
    expect(r.generated_project.rust_rt_source).toContain(
      "use riscv_rt::entry;",
    );

    const timerIsr = r.isr_handlers.find((h) =>
      h.handler_name.includes("MachineTimerInterrupt"),
    );
    expect(timerIsr?.mmio_operations[0]).toMatchObject({
      peripheral_name: "CLINT",
      register_name: "MTIMECMP",
      likely_irq_ack: true,
    });
  });

  it("enforces max_isr_handlers with exact required count, max_representation_bytes, and sanitizes C/Rust keywords", () => {
    expect(sanitizeStartupCSymbol("switch", "isr")).toBe("switch_fn");
    expect(sanitizeStartupRustSymbol("match", "isr")).toBe("match_isr");

    const img = Buffer.alloc(64, 0);
    img.writeUInt32LE(0x2001_0000, 0);
    img.writeUInt32LE(0x0800_0021, 4);
    img.writeUInt32LE(0x0800_0025, 8);
    img.writeUInt32LE(0x0800_0029, 12);
    img.writeUInt16LE(0xe7fe, 0x20);
    img.writeUInt16LE(0xe7fe, 0x24);
    img.writeUInt16LE(0x4770, 0x28);

    const tooMany = parseFirmwareStartupIsrs({
      artifact: { path: "/tmp/lim.bin", sha256: DUMMY_SHA, bytes: img.length },
      architecture: "armv7-m",
      baseAddressHex: "0x08000000",
      vectorTableOffset: 0,
      targetLanguage: "both",
      maxVectorEntries: 8,
      maxBootScanBytes: 64,
      maxIsrHandlers: 2,
      maxIsrScanBytes: 32,
      maxRepresentationBytes: 65536,
      fileBytes: img,
      svdSupplied: false,
      svdByIrq: new Map(),
      svdPeripherals: [],
      svdSkipped: [],
    });
    expect(tooMany.ok).toBe(false);
    if (!tooMany.ok && tooMany.error.kind === "limit") {
      expect(tooMany.error.failure.limit.name).toBe("max_isr_handlers");
      expect(tooMany.error.failure.limit.required).toBe(3);
    }

    const repLim = parseFirmwareStartupIsrs({
      artifact: { path: "/tmp/lim.bin", sha256: DUMMY_SHA, bytes: img.length },
      architecture: "armv7-m",
      baseAddressHex: "0x08000000",
      vectorTableOffset: 0,
      targetLanguage: "both",
      maxVectorEntries: 8,
      maxBootScanBytes: 64,
      maxIsrHandlers: 16,
      maxIsrScanBytes: 32,
      maxRepresentationBytes: 128,
      fileBytes: img,
      svdSupplied: false,
      svdByIrq: new Map(),
      svdPeripherals: [],
      svdSkipped: [],
    });
    expect(repLim.ok).toBe(false);
    if (!repLim.ok && repLim.error.kind === "limit") {
      expect(repLim.error.failure.limit.name).toBe("max_representation_bytes");
    }
  });
});
