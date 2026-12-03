import { describe, expect, it } from "vitest";
import { FirmwareStartupAndLinkerService } from "./FirmwareStartupAndLinkerService.js";
import { FIRMWARE_STARTUP_AND_LINKER_PROVIDER } from "../../domain/investigationProviders.js";
import type { FirmwareStartupAndLinkerReport } from "../../domain/firmware/firmwareStartupAndLinker.js";
import { ok } from "../../domain/result.js";

const sampleReport = (path: string): FirmwareStartupAndLinkerReport => ({
  artifact: {
    path,
    sha256: "d".repeat(64),
    size_bytes: 128,
  },
  architecture: "arm-thumb",
  base_address: "0x8000000",
  target_language: "both",
  linker_format: "both",
  scan_range: { start: 0, end: 128 },
  coverage: {
    status: "complete",
    examined_bytes: 128,
    available_from_offset_bytes: 128,
  },
  entry_point: {
    initial_stack_pointer: "0x20020000",
    reset_entry_address: "0x8000008",
    global_pointer_address: null,
    vtor_relocated_address: null,
    fpu_access_state: "not_observed",
    main_call_target: "0x8000100",
  },
  section_loops: [],
  memory_regions: [
    {
      name: "FLASH",
      origin_address: "0x8000000",
      length_bytes: 1024,
      length_basis: "derived_minimum",
      attributes: "rx",
    },
  ],
  early_hardware_writes: [],
  anomalies: [],
  counts: {
    section_loop_count: 0,
    memory_region_count: 1,
    early_write_count: 0,
    anomaly_count: 0,
  },
  generated_sources: {
    gnu_ld_script: "MEMORY {}",
    cargo_memory_x: "MEMORY {}",
    c11_startup_source: "void Reset_Handler(void) {}",
    rust_startup_source: "#![no_std]",
  },
  limitations: [],
});

describe("FirmwareStartupAndLinkerService", () => {
  it("retains completed Evidence and caller selections on late cancellation", async () => {
    const controller = new AbortController();
    const service = new FirmwareStartupAndLinkerService({
      identity: FIRMWARE_STARTUP_AND_LINKER_PROVIDER,
      inspect: async (input) => {
        controller.abort(new Error("late cancel"));
        return ok(sampleReport(input.path));
      },
    });
    const res = await service.inspect(
      {
        path: "/tmp/fw.bin",
        architecture: "arm-thumb",
        base_address: "0x08000000",
      },
      { signal: controller.signal },
    );
    expect(res.ok).toBe(false);
    if (res.ok) return;
    expect(res.error._tag).toBe("AnalysisCancelledError");
    expect(res.error.partialObservation).toMatchObject({
      operation: "rewrite_firmware_startup_and_linker",
      parameters: {
        path: "/tmp/fw.bin",
        architecture: "arm-thumb",
        base_address: "0x08000000",
      },
    });
    await service.close();
  });

  it("rejects mismatched provider output invariants", async () => {
    const service = new FirmwareStartupAndLinkerService({
      identity: FIRMWARE_STARTUP_AND_LINKER_PROVIDER,
      inspect: async (input) => {
        const bad = sampleReport(input.path);
        return ok({
          ...bad,
          counts: { ...bad.counts, memory_region_count: 99 },
        });
      },
    });
    const res = await service.inspect({
      path: "/tmp/fw.bin",
      architecture: "arm-thumb",
      base_address: "0x08000000",
    });
    expect(res.ok).toBe(false);
    if (!res.ok) {
      expect(res.error._tag).toBe("AnalysisOutputError");
    }
  });
});
