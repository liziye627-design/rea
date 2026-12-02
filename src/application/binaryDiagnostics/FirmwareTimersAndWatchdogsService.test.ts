import { describe, expect, it } from "vitest";
import { AnalysisCancelledError } from "../../domain/analysisErrorCore.js";
import { parseEvidence } from "../../domain/evidence.js";
import type { FirmwareTimersAndWatchdogsReport } from "../../domain/firmware/firmwareTimersAndWatchdogs.js";
import { FIRMWARE_TIMERS_AND_WATCHDOGS_PROVIDER } from "../../domain/investigationProviders.js";
import { err, ok } from "../../domain/result.js";
import type { FirmwareTimersAndWatchdogsPort } from "../../ports/binaryDiagnostics/FirmwareTimersAndWatchdogsPort.js";
import { FirmwareTimersAndWatchdogsService } from "./FirmwareTimersAndWatchdogsService.js";

const sampleReport = (path: string): FirmwareTimersAndWatchdogsReport => ({
  artifact: {
    path,
    sha256: "e".repeat(64),
    size_bytes: 256,
  },
  architecture: "arm-thumb",
  base_address: "0x08000000",
  clint_base_address: "0x02000000",
  plic_base_address: "0x0c000000",
  target_language: "both",
  reference_clocks: {
    core_clock_hz: 72_000_000,
    watchdog_clock_hz: 32_000,
  },
  scan_range: { start: 0, end: 64 },
  coverage: {
    status: "complete",
    examined_bytes: 64,
    decoded_instructions: 24,
    truncated_by_scan_budget: false,
  },
  svd_profile: null,
  timers: [
    {
      timer_id: "SYSTICK",
      kind: "arm_systick",
      mmio_base_address: "0xe000e010",
      enabled: true,
      interrupt_enabled: true,
      clock_source: "processor_clk",
      reload_or_compare_value: "0x1193f",
      effective_ticks: "72000",
      counter_cleared_before_enable: true,
      rv32_safe_high_low_sequence: null,
      derived_tick_hz: 1000,
      derived_period_us: 1000,
      instruction_addresses: ["0x08000004"],
    },
  ],
  interrupt_channels: [],
  watchdogs: [],
  anomalies: [],
  counts: {
    timer_count: 1,
    interrupt_channel_count: 0,
    watchdog_count: 0,
    anomaly_count: 0,
  },
  generated_sources: {
    c11_timers_and_watchdogs_source:
      "void firmware_timers_and_irqs_init(void) {}\n",
    rust_timers_and_watchdogs_source: "#![no_std]\n",
  },
  limitations: ["Static instruction-window forward constant propagation."],
});

describe("FirmwareTimersAndWatchdogsService", () => {
  it("refuses a provider report whose counts disagree with its timers array", async () => {
    const bad = {
      ...sampleReport("/fw/timers.bin"),
      counts: {
        timer_count: 99,
        interrupt_channel_count: 0,
        watchdog_count: 0,
        anomaly_count: 0,
      },
    };
    const port: FirmwareTimersAndWatchdogsPort = {
      identity: FIRMWARE_TIMERS_AND_WATCHDOGS_PROVIDER,
      inspect: async () => ok(bad),
    };
    const service = new FirmwareTimersAndWatchdogsService(port);
    const res = await service.inspect({
      path: "/fw/timers.bin",
      architecture: "arm-thumb",
      base_address: "0x08000000",
    });
    expect(res.ok).toBe(false);
    if (!res.ok) {
      expect(res.error._tag).toBe("AnalysisOutputError");
    }
  });

  it("retains completed Evidence and caller selections on late cancellation", async () => {
    const controller = new AbortController();
    const report = sampleReport("/fw/timers.bin");
    const port: FirmwareTimersAndWatchdogsPort = {
      identity: FIRMWARE_TIMERS_AND_WATCHDOGS_PROVIDER,
      inspect: async () => {
        controller.abort("late-stop");
        const failure = new AnalysisCancelledError(
          "rewrite_firmware_timers_and_watchdogs",
        );
        failure.retainPartialObservation(report);
        return err(failure);
      },
    };
    const service = new FirmwareTimersAndWatchdogsService(port);
    const res = await service.inspect(
      {
        path: "/fw/timers.bin",
        architecture: "arm-thumb",
        base_address: "0x08000000",
        core_clock_hz: 72_000_000,
        svd_xml: "<device><name>STM32</name></device>",
      },
      { signal: controller.signal },
    );
    expect(res.ok).toBe(false);
    if (!res.ok) {
      expect(res.error).toBeInstanceOf(AnalysisCancelledError);
      const retained = parseEvidence(res.error.partialObservation);
      expect(retained.operation).toBe("rewrite_firmware_timers_and_watchdogs");
      expect(retained.parameters).not.toHaveProperty("svd_xml");
      expect(retained.parameters).toHaveProperty("svd_xml_sha256");
      expect(retained.parameters).toMatchObject({
        path: "/fw/timers.bin",
        architecture: "arm-thumb",
        base_address: "0x08000000",
        core_clock_hz: 72_000_000,
      });
    }
  });
});
