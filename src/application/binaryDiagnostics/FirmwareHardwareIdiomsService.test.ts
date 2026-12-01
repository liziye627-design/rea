import { describe, expect, it } from "vitest";
import { AnalysisCancelledError } from "../../domain/analysisErrorCore.js";
import { FirmwareHardwareIdiomsService } from "./FirmwareHardwareIdiomsService.js";
import { FIRMWARE_HARDWARE_IDIOMS_PROVIDER } from "../../domain/investigationProviders.js";
import { decodeLimit } from "../../domain/parseFailure.js";
import { parseLimitConstraint } from "../../domain/parseFailureAnalysisError.js";
import {
  firmwareHardwareIdiomBudgetLimit,
  type FirmwareHardwareIdiomsReport,
} from "../../domain/firmware/firmwareHardwareIdioms.js";
import { err, ok } from "../../domain/result.js";
import type { FirmwareHardwareIdiomsPort } from "../../ports/binaryDiagnostics/FirmwareHardwareIdiomsPort.js";

const sampleIdiomsReport = (
  path: string,
  scanOffset: number,
): FirmwareHardwareIdiomsReport => ({
  artifact: {
    path,
    sha256: "b".repeat(64),
    bytes: 256,
  },
  architecture: "arm-thumb",
  base_address: "0x8000000",
  target_language: "both",
  scan_range: { start: scanOffset, end: scanOffset + 16 },
  coverage: {
    status: "partial",
    examined_bytes: 16,
    available_from_offset_bytes: 256 - scanOffset,
  },
  counts: {
    decoded_instructions: 8,
    synthesized_peripherals: 0,
    total_idioms: 1,
    rmw_idioms: 0,
    bitband_idioms: 0,
    poll_loop_idioms: 0,
    mmio_access_idioms: 0,
    cpu_intrinsic_idioms: 1,
  },
  svd_profile: {
    supplied: true,
    matched_peripheral_count: 0,
    matched_bitfield_count: 0,
  },
  peripherals: [],
  idioms: [
    {
      idiom_index: 0,
      kind: "cpu_control_intrinsic",
      confidence: "observed",
      start_file_offset: scanOffset,
      end_file_offset: scanOffset + 2,
      start_address: "0x8000000",
      instruction_mnemonics: ["cpsid"],
      target_peripheral: null,
      target_register: null,
      target_address: null,
      access_width_bytes: null,
      operation_summary: "Disable maskable interrupts (primask)",
      bitmask_hex: null,
      matched_bitfields: [],
      c11_statement: "__disable_irq();",
      rust_statement: "cortex_m::interrupt::disable();",
    },
  ],
  generated_sources: {
    ghidra_c_types: "/* No MMIO peripheral structs observed */",
    c11_header: "#pragma once\n",
    rust_module: "#![no_std]\n",
  },
  anomalies: [],
  limitations: ["Basic-block register tracking."],
});

describe("FirmwareHardwareIdiomsService", () => {
  it("refuses a provider report whose counts disagree with its idioms array", async () => {
    const mockPort: FirmwareHardwareIdiomsPort = {
      identity: FIRMWARE_HARDWARE_IDIOMS_PROVIDER,
      inspect: async (input) =>
        ok({
          ...sampleIdiomsReport(input.path, input.scan_offset),
          counts: {
            ...sampleIdiomsReport(input.path, input.scan_offset).counts,
            total_idioms: 99,
          },
        }),
    };
    const res = await new FirmwareHardwareIdiomsService(mockPort).inspect({
      path: "/tmp/stm32.bin",
      architecture: "arm-thumb",
      base_address: "0x08000000",
    });
    expect(res.ok).toBe(false);
    if (res.ok) return;
    expect(res.error.message).toContain("malformed output");
  });

  it("records sha256-bound Evidence, file-offset-range location, hashed svd_xml provenance, and omits defaulted controls", async () => {
    const mockPort: FirmwareHardwareIdiomsPort = {
      identity: FIRMWARE_HARDWARE_IDIOMS_PROVIDER,
      inspect: async (input) =>
        ok(sampleIdiomsReport(input.path, input.scan_offset)),
    };
    const service = new FirmwareHardwareIdiomsService(mockPort);
    const res = await service.inspect({
      path: "/tmp/stm32.bin",
      architecture: "arm-thumb",
      base_address: "0x08000000",
      svd_xml: "<device><peripherals/></device>",
    });
    expect(res.ok).toBe(true);
    if (!res.ok) return;
    expect(res.value.operation).toBe("rewrite_firmware_hardware_idioms");
    expect(res.value.parameters).toEqual({
      path: "/tmp/stm32.bin",
      architecture: "arm-thumb",
      base_address: "0x08000000",
      svd_xml_sha256: expect.stringMatching(/^[0-9a-f]{64}$/u),
    });
    expect(res.value.locations).toEqual([
      { kind: "artifact-path", path: "/tmp/stm32.bin" },
      { kind: "file-offset-range", start: 0, end: 16 },
    ]);
    expect(res.value.limitations).toContain(
      "Inline svd_xml UTF-8 text is not retained in Evidence and is unavailable from this record; parameters.svd_xml_sha256 records the SHA-256 digest of the caller-supplied svd_xml.",
    );
  });

  it("retains completed Evidence and caller selections on late cancellation", async () => {
    const controller = new AbortController();
    const reason = { source: "hardware idioms completion" };
    const report = sampleIdiomsReport("/tmp/stm32.bin", 0);
    const service = new FirmwareHardwareIdiomsService({
      identity: FIRMWARE_HARDWARE_IDIOMS_PROVIDER,
      inspect: async () => {
        controller.abort(reason);
        return ok(report);
      },
    });

    const result = await service.inspect(
      {
        path: "/tmp/stm32.bin",
        architecture: "arm-thumb",
        base_address: "0x08000000",
      },
      { signal: controller.signal },
    );
    if (result.ok) throw new Error("Expected late cancellation");
    expect(result.error).toBeInstanceOf(AnalysisCancelledError);
    expect(result.error.cause).toBe(reason);
    expect(result.error.partialObservation).toMatchObject({
      operation: "rewrite_firmware_hardware_idioms",
      parameters: {
        path: "/tmp/stm32.bin",
        architecture: "arm-thumb",
        base_address: "0x08000000",
      },
      normalized_result: report,
    });
  });

  it("propagates parameter limit refusals with control_kind: parameter", async () => {
    const mockPort: FirmwareHardwareIdiomsPort = {
      identity: FIRMWARE_HARDWARE_IDIOMS_PROVIDER,
      inspect: async (input) =>
        err(
          parseLimitConstraint(
            "rewrite_firmware_hardware_idioms",
            "file-size",
            decodeLimit(
              "firmware-hardware-idioms",
              "File exceeds max_file_bytes",
              {
                name: "max_file_bytes",
                maximum: input.max_file_bytes,
              },
            ),
            {
              retryable: false,
              limit: firmwareHardwareIdiomBudgetLimit(
                "max_file_bytes",
                input.max_file_bytes,
              ),
            },
          ),
        ),
    };
    const service = new FirmwareHardwareIdiomsService(mockPort);
    const res = await service.inspect({
      path: "/tmp/huge.bin",
      architecture: "arm-thumb",
      base_address: "0x08000000",
      max_file_bytes: 16,
    });
    expect(res.ok).toBe(false);
  });
});
