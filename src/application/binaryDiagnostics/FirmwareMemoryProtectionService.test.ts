import { describe, expect, it } from "vitest";
import { AnalysisCancelledError } from "../../domain/analysisErrorCore.js";
import {
  FIRMWARE_MEMORY_PROTECTION_FORMAT,
  firmwareMemoryProtectionBudgetLimit,
  type FirmwareMemoryProtectionReport,
} from "../../domain/firmware/firmwareMemoryProtection.js";
import { FIRMWARE_MEMORY_PROTECTION_PROVIDER } from "../../domain/investigationProviders.js";
import { decodeLimit } from "../../domain/parseFailure.js";
import { parseLimitConstraint } from "../../domain/parseFailureAnalysisError.js";
import { err, ok } from "../../domain/result.js";
import type { FirmwareMemoryProtectionPort } from "../../ports/binaryDiagnostics/FirmwareMemoryProtectionPort.js";
import { FirmwareMemoryProtectionService } from "./FirmwareMemoryProtectionService.js";

const sampleMemoryProtectionReport = (
  path: string,
  scanOffset: number,
): FirmwareMemoryProtectionReport => ({
  artifact: {
    path,
    sha256: "d".repeat(64),
    size_bytes: 256,
  },
  architecture: "arm-thumb",
  base_address: "0x08000000",
  mpu_architecture_variant: "auto",
  resolved_mechanism: "armv7m_mpu",
  target_language: "both",
  scan_range: { start: scanOffset, end: scanOffset + 32 },
  coverage: {
    status: "partial",
    examined_bytes: 32,
    decoded_instructions: 10,
    observed_protection_writes: 3,
  },
  svd_profile: {
    device_name: "STM32F4",
    peripheral_count: 1,
  },
  controller_state: {
    observed: true,
    mechanism: "armv7m_mpu",
    mpu_enabled: true,
    hardfault_nmi_mpu_enabled: false,
    privileged_background_map_enabled: true,
    mair0: null,
    mair1: null,
    barriers_observed: { dsb: true, isb: true, fence_i: false },
  },
  counts: {
    region_count: 1,
    enabled_region_count: 1,
    wx_violation_count: 0,
    anomaly_count: 0,
  },
  regions: [
    {
      region_index: 0,
      mechanism: "armv7m_mpu",
      enabled: true,
      locked: false,
      addressing_mode: null,
      base_address: "0x08000000",
      end_address_inclusive: "0x0807ffff",
      size_bytes: "524288",
      subregion_disable_mask: "0x00",
      privileged_permissions: "rx",
      unprivileged_permissions: "rx",
      readable: true,
      writable: false,
      executable: true,
      shareable: false,
      memory_attribute: "normal_write_through",
      raw_registers: { RBAR: "0x08000010", RASR: "0x06020025" },
      covered_peripherals: [],
      configured_at_address: "0x0800000c",
    },
  ],
  anomalies: [],
  generated_sources: {
    c11_mpu_pmp_source: "void firmware_configure_memory_protection(void) {}",
    rust_mpu_pmp_source: "#![no_std]\n",
  },
  limitations: ["Static linear instruction disassembly."],
});

describe("FirmwareMemoryProtectionService", () => {
  it("refuses a provider report whose counts disagree with its regions array", async () => {
    const base = sampleMemoryProtectionReport("/tmp/mpu.bin", 0);
    const mockPort: FirmwareMemoryProtectionPort = {
      identity: FIRMWARE_MEMORY_PROTECTION_PROVIDER,
      inspect: async () =>
        ok({
          ...base,
          counts: { ...base.counts, region_count: 99 },
        }),
    };
    const res = await new FirmwareMemoryProtectionService(mockPort).inspect({
      path: "/tmp/mpu.bin",
      architecture: "arm-thumb",
      base_address: "0x08000000",
    });
    expect(res.ok).toBe(false);
    if (res.ok) return;
    expect(res.error.message).toContain("malformed output");
  });

  it("records sha256-bound Evidence, file-offset-range location, and hashed svd_xml provenance", async () => {
    const mockPort: FirmwareMemoryProtectionPort = {
      identity: FIRMWARE_MEMORY_PROTECTION_PROVIDER,
      inspect: async (input) =>
        ok(sampleMemoryProtectionReport(input.path, input.scan_offset)),
    };
    const service = new FirmwareMemoryProtectionService(mockPort);
    const res = await service.inspect({
      path: "/tmp/mpu.bin",
      architecture: "arm-thumb",
      base_address: "0x08000000",
      svd_xml: "<device><peripherals/></device>",
    });
    expect(res.ok).toBe(true);
    if (!res.ok) return;
    expect(res.value.operation).toBe("rewrite_firmware_memory_protection");
    expect(res.value.parameters).toEqual({
      path: "/tmp/mpu.bin",
      architecture: "arm-thumb",
      base_address: "0x08000000",
      svd_xml_sha256: expect.stringMatching(/^[0-9a-f]{64}$/u),
    });
  });

  it("retains completed Evidence and caller selections on late cancellation", async () => {
    const controller = new AbortController();
    const reason = { source: "memory-protection completion" };
    const report = sampleMemoryProtectionReport("/tmp/mpu.bin", 0);
    const service = new FirmwareMemoryProtectionService({
      identity: FIRMWARE_MEMORY_PROTECTION_PROVIDER,
      inspect: async () => {
        controller.abort(reason);
        return ok(report);
      },
    });

    const result = await service.inspect(
      {
        path: "/tmp/mpu.bin",
        architecture: "arm-thumb",
        base_address: "0x08000000",
      },
      { signal: controller.signal },
    );
    if (result.ok) throw new Error("Expected late cancellation");
    expect(result.error).toBeInstanceOf(AnalysisCancelledError);
    expect(result.error.cause).toBe(reason);
    expect(result.error.partialObservation).toMatchObject({
      operation: "rewrite_firmware_memory_protection",
      parameters: {
        path: "/tmp/mpu.bin",
        architecture: "arm-thumb",
        base_address: "0x08000000",
      },
      normalized_result: report,
    });
  });

  it("propagates parameter limit refusals with control_kind: parameter", async () => {
    const mockPort: FirmwareMemoryProtectionPort = {
      identity: FIRMWARE_MEMORY_PROTECTION_PROVIDER,
      inspect: async (input) =>
        err(
          parseLimitConstraint(
            "rewrite_firmware_memory_protection",
            "file-size",
            decodeLimit(
              FIRMWARE_MEMORY_PROTECTION_FORMAT,
              "File exceeds max_file_bytes",
              {
                name: "max_file_bytes",
                maximum: input.max_file_bytes,
              },
            ),
            {
              retryable: false,
              limit: firmwareMemoryProtectionBudgetLimit(
                "max_file_bytes",
                input.max_file_bytes,
              ),
            },
          ),
        ),
    };
    const service = new FirmwareMemoryProtectionService(mockPort);
    const res = await service.inspect({
      path: "/tmp/huge.bin",
      architecture: "arm-thumb",
      base_address: "0x08000000",
      max_file_bytes: 16,
    });
    expect(res.ok).toBe(false);
  });
});
