import { describe, expect, it } from "vitest";
import {
  firmwareTimersAndWatchdogsViewRequestSchema,
  projectFirmwareTimersAndWatchdogsView,
} from "../analysisView/firmwareTimersAndWatchdogsView.js";
import { ANALYSIS_EVIDENCE_PREDICATE } from "../evidence.js";
import { parseSvdTimerWatchdogSpecs } from "./firmwareTimersAndWatchdogsCatalog.js";
import { rewriteFirmwareTimersAndWatchdogsSteps } from "./firmwareTimersAndWatchdogsParser.js";

const runStepsSync = (
  ...args: Parameters<typeof rewriteFirmwareTimersAndWatchdogsSteps>
) => {
  const gen = rewriteFirmwareTimersAndWatchdogsSteps(...args);
  while (true) {
    const next = gen.next();
    if (next.done) return next.value;
  }
};

const buildThumbSysTickNvicIwdgFixture = (): {
  readonly code: Uint8Array;
  readonly literals: Uint8Array;
} => {
  const buf = Buffer.alloc(0xc0, 0);
  // Literal pool at 0x60..0x88
  buf.writeUInt32LE(0xe000_e010, 0x60); // SYSTICK base
  buf.writeUInt32LE(71_999, 0x64); // 1 kHz reload @ 72 MHz
  buf.writeUInt32LE(0xe000_ed0c, 0x68); // SCB->AIRCR
  buf.writeUInt32LE(0x05fa_0300, 0x6c); // VECTKEY=0x05FA, PRIGROUP=3
  buf.writeUInt32LE(0xe000_e104, 0x70); // NVIC_ISER[1] (IRQs 32..63)
  buf.writeUInt32LE(1 << 5, 0x74); // IRQ 37 (USART1)
  buf.writeUInt32LE(0xe000_e425, 0x78); // NVIC_IPR[37]
  buf.writeUInt32LE(0x4000_3000, 0x7c); // IWDG base
  buf.writeUInt32LE(0x0000_5555, 0x80); // IWDG unlock
  buf.writeUInt32LE(0x0000_03e7, 0x84); // reload 999 (1000 ticks)
  buf.writeUInt32LE(0x0000_cccc, 0x88); // IWDG start
  buf.writeUInt32LE(0x0000_aaaa, 0x8c); // IWDG kick

  let p = 0;
  const put16 = (hw: number) => {
    buf.writeUInt16LE(hw, p);
    p += 2;
  };
  const ldrLit = (rt: number, poolOff: number) => {
    const pcAligned = (p + 4) & ~3;
    put16(0x4800 | (rt << 8) | ((poolOff - pcAligned) >>> 2));
  };

  // SysTick: RVR = 71999, CVR = 0, CSR = 7 (ENABLE|TICKINT|CLKSOURCE)
  ldrLit(0, 0x60);
  ldrLit(1, 0x64);
  put16(0x6041); // str r1, [r0, #4] (RVR)
  put16(0x2100); // movs r1, #0
  put16(0x6081); // str r1, [r0, #8] (CVR)
  put16(0x2107); // movs r1, #7
  put16(0x6001); // str r1, [r0, #0] (CSR)

  // SCB->AIRCR = 0x05FA0300
  ldrLit(0, 0x68);
  ldrLit(1, 0x6c);
  put16(0x6001); // str r1, [r0, #0]

  // NVIC IPR[37] = 0x40, NVIC ISER[1] = (1 << 5)
  ldrLit(0, 0x78);
  put16(0x2140); // movs r1, #0x40
  put16(0x7001); // strb r1, [r0, #0]
  ldrLit(0, 0x70);
  ldrLit(1, 0x74);
  put16(0x6001); // str r1, [r0, #0]

  // IWDG: KR=0x5555, PR=3 (div 32), RLR=999, KR=0xCCCC, KR=0xAAAA
  ldrLit(0, 0x7c);
  ldrLit(1, 0x80);
  put16(0x6001); // str r1, [r0, #0] (KR=0x5555)
  put16(0x2103); // movs r1, #3 (div 32)
  put16(0x6041); // str r1, [r0, #4] (PR)
  ldrLit(1, 0x84);
  put16(0x6081); // str r1, [r0, #8] (RLR=999)
  ldrLit(1, 0x88);
  put16(0x6001); // str r1, [r0, #0] (KR=0xCCCC)
  ldrLit(1, 0x8c);
  put16(0x6001); // str r1, [r0, #0] (KR=0xAAAA)
  put16(0x4770); // bx lr

  return {
    code: buf.subarray(0, p),
    literals: buf.subarray(p),
  };
};

describe("firmwareTimersAndWatchdogs domain reconstruction", () => {
  it("reconstructs ARM Cortex-M SysTick, NVIC/AIRCR with SVD names, and IWDG into C11 and Rust", () => {
    const svd = parseSvdTimerWatchdogSpecs({
      svdXml: `<device><name>STM32F103</name><peripherals>
        <peripheral><name>USART1</name><baseAddress>0x40013800</baseAddress>
          <interrupt><name>USART1</name><value>37</value></interrupt>
        </peripheral>
        <peripheral><name>IWDG</name><baseAddress>0x40003000</baseAddress></peripheral>
      </peripherals></device>`,
      maxXmlNodes: 10_000,
      maxExpandedChars: 65_536,
    });
    expect(svd.ok).toBe(true);
    if (!svd.ok) return;

    const { code, literals } = buildThumbSysTickNvicIwdgFixture();
    const res = runStepsSync({
      artifactPath: "/fw/stm32.bin",
      artifactSha256: "a".repeat(64),
      artifactSizeBytes: code.length + literals.length,
      architecture: "arm-thumb",
      baseAddress: 0x0800_0000n,
      clintBase: 0x0200_0000n,
      plicBase: 0x0c00_0000n,
      targetLanguage: "both",
      coreClockHz: 72_000_000,
      watchdogClockHz: 32_000,
      scanOffset: 0,
      scanBytes: code,
      literalBytes: literals,
      truncatedByScanBudget: false,
      svdCatalog: svd.value,
      maxItems: 256,
      maxRepresentationBytes: 1_048_576,
    });
    expect(res.ok).toBe(true);
    if (!res.ok) return;
    const r = res.value;

    expect(r.anomalies).toEqual([]);
    expect(r.timers).toMatchObject([
      {
        timer_id: "SYSTICK",
        kind: "arm_systick",
        enabled: true,
        interrupt_enabled: true,
        clock_source: "processor_clk",
        reload_or_compare_value: "0x1193f",
        effective_ticks: "72000",
        counter_cleared_before_enable: true,
        derived_tick_hz: 1000,
        derived_period_us: 1000,
      },
    ]);
    expect(r.interrupt_channels).toMatchObject([
      {
        controller: "arm_scb_aircr",
        symbol_name: "SCB_AIRCR_PRIGROUP",
        priority_group_bits: 3,
      },
      {
        controller: "arm_nvic",
        irq_number: 37,
        symbol_name: "USART1",
        enabled: true,
        priority_raw: 0x40,
        priority_group_bits: 3,
      },
    ]);
    expect(r.watchdogs).toMatchObject([
      {
        peripheral_name: "IWDG",
        kind: "svd_peripheral_watchdog",
        unlocked_before_config: true,
        started: true,
        kick_count: 1,
        prescaler_divider: 32,
        reload_value: 999,
        derived_timeout_ms: 1000,
      },
    ]);
    expect(r.generated_sources.c11_timers_and_watchdogs_source).toContain(
      "MMIO32(0xE000E014U) = 0x1193fU;",
    );
    expect(r.generated_sources.c11_timers_and_watchdogs_source).toContain(
      "watchdog_iwdg_kick",
    );
    expect(r.generated_sources.rust_timers_and_watchdogs_source).toContain(
      "#![no_std]",
    );
    expect(r.generated_sources.rust_timers_and_watchdogs_source).toContain(
      "pub mod watchdog_iwdg",
    );

    // Verify analysis view projections across summary and all 4 collections
    const parent = {
      evidenceId: `ev_${"1".repeat(64)}`,
      predicateType: ANALYSIS_EVIDENCE_PREDICATE,
      operation: "rewrite_firmware_timers_and_watchdogs",
      normalizedResult: r,
      limitations: r.limitations,
    };
    const summaryView = projectFirmwareTimersAndWatchdogsView(parent, {
      kind: "summary",
    });
    expect(summaryView.ok).toBe(true);
    if (summaryView.ok) {
      expect(summaryView.value).toMatchObject({
        kind: "summary",
        parent_operation: "rewrite_firmware_timers_and_watchdogs",
      });
    }
    for (const collection of [
      "timers",
      "interrupt_channels",
      "watchdogs",
      "anomalies",
    ] as const) {
      const page = projectFirmwareTimersAndWatchdogsView(
        parent,
        firmwareTimersAndWatchdogsViewRequestSchema.parse({
          kind: "firmware-timers-and-watchdogs",
          collection,
          offset: 0,
          limit: 16,
        }),
      );
      expect(page.ok).toBe(true);
    }
  });

  it("audits RV32 non-atomic mtimecmp split writes and zero-priority enabled PLIC sources", () => {
    const buf = Buffer.alloc(40, 0);
    // lui t0 (x5), 0x02004 => 0x02004000 (CLINT mtimecmp)
    buf.writeUInt32LE(0x0200_42b7, 0);
    // addi t1 (x6), x0, 1000 => 0x3e800313
    buf.writeUInt32LE(0x3e80_0313, 4);
    // sw t1, 0(t0) (writes mtimecmp_lo BEFORE masking mtimecmp_hi to 0xffffffff!) => 0x0062a023
    buf.writeUInt32LE(0x0062_a023, 8);
    // sw x0, 4(t0) (writes mtimecmp_hi = 0) => 0x0002a223
    buf.writeUInt32LE(0x0002_a223, 12);
    // PLIC priority[1] = 0 at 0x0c000004, enable[0] = (1 << 1) at 0x0c002000
    buf.writeUInt32LE(0x0c00_02b7, 16); // lui t0, 0x0c000
    buf.writeUInt32LE(0x0002_a223, 20); // sw x0, 4(t0) -> priority[1] = 0
    buf.writeUInt32LE(0x0c00_22b7, 24); // lui t0, 0x0c002
    buf.writeUInt32LE(0x0020_0313, 28); // addi t1, x0, 2 (IRQ 1)
    buf.writeUInt32LE(0x0062_a023, 32); // sw t1, 0(t0) -> enable IRQ 1
    // csrrs x0, mie (0x304), t2 where t2 = 0x880 (MEIE|MTIE)
    buf.writeUInt32LE(0x0800_0393, 36); // addi t2 (x7), x0, 0x80 (MTIE)

    const bufWithCsr = Buffer.concat([
      buf,
      Buffer.from([0x73, 0xa0, 0x43, 0x30]), // csrrs x0, mie, x7 (0x3043a073)
    ]);

    const res = runStepsSync({
      artifactPath: "/fw/rv32.bin",
      artifactSha256: "b".repeat(64),
      artifactSizeBytes: bufWithCsr.length,
      architecture: "riscv32",
      baseAddress: 0x8000_0000n,
      clintBase: 0x0200_0000n,
      plicBase: 0x0c00_0000n,
      targetLanguage: "both",
      coreClockHz: 1_000_000,
      watchdogClockHz: undefined,
      scanOffset: 0,
      scanBytes: bufWithCsr,
      literalBytes: new Uint8Array(0),
      truncatedByScanBudget: false,
      svdCatalog: null,
      maxItems: 256,
      maxRepresentationBytes: 1_048_576,
    });
    expect(res.ok).toBe(true);
    if (!res.ok) return;
    const r = res.value;

    expect(r.timers[0]).toMatchObject({
      kind: "riscv_clint_mtimer",
      rv32_safe_high_low_sequence: false,
      derived_period_us: 1000,
    });
    expect(r.anomalies.map((a) => a.kind)).toEqual([
      "rv32_mtimecmp_non_atomic_race",
      "plic_enabled_with_zero_priority",
    ]);
    // Generated C11 & Rust lift RV32 mtimecmp using the race-free 3-step 0xFFFFFFFF sequence!
    expect(r.generated_sources.c11_timers_and_watchdogs_source).toContain(
      "0xFFFFFFFFU",
    );
    expect(r.generated_sources.rust_timers_and_watchdogs_source).toContain(
      "0xFFFF_FFFF",
    );
  });

  it("audits invalid AIRCR VECTKEY, un-unlocked watchdog writes, and enforces max_items", () => {
    const buf = Buffer.alloc(0x60, 0);
    buf.writeUInt32LE(0xe000_ed0c, 0x30); // SCB->AIRCR
    buf.writeUInt32LE(0xdead_0300, 0x34); // invalid VECTKEY 0xDEAD != 0x05FA
    buf.writeUInt32LE(0x4000_3000, 0x38); // IWDG
    let p = 0;
    const put16 = (hw: number) => {
      buf.writeUInt16LE(hw, p);
      p += 2;
    };
    const ldrLit = (rt: number, poolOff: number) => {
      const pcAligned = (p + 4) & ~3;
      put16(0x4800 | (rt << 8) | ((poolOff - pcAligned) >>> 2));
    };
    ldrLit(0, 0x30);
    ldrLit(1, 0x34);
    put16(0x6001); // str r1, [r0, #0] -> invalid AIRCR
    ldrLit(0, 0x38);
    put16(0x2104); // movs r1, #4
    put16(0x6041); // str r1, [r0, #4] -> IWDG_PR without 0x5555 unlock!

    const okRes = runStepsSync({
      artifactPath: "/fw/bad.bin",
      artifactSha256: "c".repeat(64),
      artifactSizeBytes: buf.length,
      architecture: "arm-thumb",
      baseAddress: 0x0800_0000n,
      clintBase: 0x0200_0000n,
      plicBase: 0x0c00_0000n,
      targetLanguage: "c11",
      coreClockHz: undefined,
      watchdogClockHz: undefined,
      scanOffset: 0,
      scanBytes: buf.subarray(0, p),
      literalBytes: buf.subarray(p),
      truncatedByScanBudget: false,
      svdCatalog: null,
      maxItems: 10,
      maxRepresentationBytes: 65_536,
    });
    expect(okRes.ok).toBe(true);
    if (okRes.ok) {
      expect(okRes.value.anomalies.map((a) => a.kind)).toEqual([
        "aircr_invalid_vectkey",
        "watchdog_config_without_unlock",
      ]);
      expect(
        okRes.value.generated_sources.rust_timers_and_watchdogs_source,
      ).toBeNull();
    }

    const limited = runStepsSync({
      artifactPath: "/fw/bad.bin",
      artifactSha256: "c".repeat(64),
      artifactSizeBytes: buf.length,
      architecture: "arm-thumb",
      baseAddress: 0x0800_0000n,
      clintBase: 0x0200_0000n,
      plicBase: 0x0c00_0000n,
      targetLanguage: "c11",
      coreClockHz: undefined,
      watchdogClockHz: undefined,
      scanOffset: 0,
      scanBytes: buf.subarray(0, p),
      literalBytes: buf.subarray(p),
      truncatedByScanBudget: false,
      svdCatalog: null,
      maxItems: 1,
      maxRepresentationBytes: 65_536,
    });
    expect(limited.ok).toBe(false);
    if (!limited.ok) {
      expect(limited.error.failure.limit.name).toBe("max_items");
    }
  });
});
