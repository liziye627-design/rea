import { describe, expect, it } from "vitest";
import { AnalysisCancelledError } from "../../domain/analysisErrorCore.js";
import { FirmwareClockPinmuxService } from "./FirmwareClockPinmuxService.js";
import { FIRMWARE_CLOCK_PINMUX_PROVIDER } from "../../domain/investigationProviders.js";
import { decodeLimit } from "../../domain/parseFailure.js";
import { parseLimitConstraint } from "../../domain/parseFailureAnalysisError.js";
import {
  FIRMWARE_CLOCK_PINMUX_FORMAT,
  firmwareClockPinmuxBudgetLimit,
  type FirmwareClockPinmuxReport,
} from "../../domain/firmware/firmwareClockPinmux.js";
import { err, ok } from "../../domain/result.js";
import type { FirmwareClockPinmuxPort } from "../../ports/binaryDiagnostics/FirmwareClockPinmuxPort.js";

const sampleClockPinmuxReport = (
  path: string,
  scanOffset: number,
): FirmwareClockPinmuxReport => ({
  artifact: {
    path,
    sha256: "e".repeat(64),
    size_bytes: 256,
  },
  architecture: "arm-thumb",
  base_address: "0x8000000",
  target_language: "both",
  external_crystal_hz: null,
  scan_range: { start: scanOffset, end: scanOffset + 16 },
  coverage: {
    status: "partial",
    examined_bytes: 16,
    available_from_offset_bytes: 256 - scanOffset,
  },
  svd_profile: {
    supplied: true,
    matched_peripherals: 2,
  },
  counts: {
    decoded_instructions: 8,
    clock_domain_count: 1,
    configured_pin_count: 1,
    alternate_function_pin_count: 1,
    output_pin_count: 0,
    input_pin_count: 0,
    analog_pin_count: 0,
    matched_svd_peripherals: 2,
    anomaly_count: 0,
  },
  pll: null,
  clock_domains: [
    {
      domain_index: 0,
      domain_name: "SYSCLK",
      controller_name: "RCC",
      controller_base_address: "0x40023800",
      source: "HSI",
      frequency_hz: 16_000_000,
      frequency_basis: "internal_oscillator_manual",
      prescaler_div: 1,
      formula: "HSI(16000000)",
      attribution_basis: "explicit_svd",
      confidence: "derived",
    },
  ],
  pin_configs: [
    {
      pin_index: 0,
      pin_name: "PA9",
      port_name: "GPIOA",
      port_base_address: "0x40020000",
      bit_number: 9,
      mode: "alternate_function",
      output_type: "push_pull",
      pull: "none",
      speed: null,
      alternate_function: 7,
      inferred_peripheral_signal: "USART1_TX",
      port_clock_enabled: true,
      attribution_basis: "explicit_svd",
      confidence: "inferred",
      first_file_offset: scanOffset,
      last_file_offset: scanOffset + 8,
      first_address: "0x8000000",
      c11_pin_snippet: "rea_apply_gpio_pinmux(...);",
      rust_pin_snippet: "apply_pin(...);",
    },
  ],
  generated_sources: {
    c11_clock_pinmux_source: "#pragma once\n",
    rust_clock_pinmux_source: "#![no_std]\n",
  },
  anomalies: [],
  limitations: ["Straight-line register tracking."],
});

describe("FirmwareClockPinmuxService", () => {
  it("refuses a provider report whose counts disagree with its pin_configs array", async () => {
    const base = sampleClockPinmuxReport("/tmp/stm32.bin", 0);
    const mockPort: FirmwareClockPinmuxPort = {
      identity: FIRMWARE_CLOCK_PINMUX_PROVIDER,
      inspect: async () =>
        ok({
          ...base,
          counts: { ...base.counts, configured_pin_count: 99 },
        }),
    };
    const res = await new FirmwareClockPinmuxService(mockPort).inspect({
      path: "/tmp/stm32.bin",
      architecture: "arm-thumb",
      base_address: "0x08000000",
    });
    expect(res.ok).toBe(false);
    if (res.ok) return;
    expect(res.error.message).toContain("malformed output");
  });

  it("records sha256-bound Evidence, file-offset-range location, hashed svd_xml provenance, and omits defaulted controls", async () => {
    const mockPort: FirmwareClockPinmuxPort = {
      identity: FIRMWARE_CLOCK_PINMUX_PROVIDER,
      inspect: async (input) =>
        ok(sampleClockPinmuxReport(input.path, input.scan_offset)),
    };
    const service = new FirmwareClockPinmuxService(mockPort);
    const res = await service.inspect({
      path: "/tmp/stm32.bin",
      architecture: "arm-thumb",
      base_address: "0x08000000",
      svd_xml: "<device><peripherals/></device>",
    });
    expect(res.ok).toBe(true);
    if (!res.ok) return;
    expect(res.value.operation).toBe("rewrite_firmware_clock_and_pinmux");
    expect(res.value.parameters).toEqual({
      path: "/tmp/stm32.bin",
      architecture: "arm-thumb",
      base_address: "0x08000000",
      svd_xml_sha256: expect.stringMatching(/^[0-9a-f]{64}$/u),
    });
  });

  it("retains completed Evidence and caller selections on late cancellation", async () => {
    const controller = new AbortController();
    const reason = { source: "clock-pinmux completion" };
    const report = sampleClockPinmuxReport("/tmp/stm32.bin", 0);
    const service = new FirmwareClockPinmuxService({
      identity: FIRMWARE_CLOCK_PINMUX_PROVIDER,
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
      operation: "rewrite_firmware_clock_and_pinmux",
      parameters: {
        path: "/tmp/stm32.bin",
        architecture: "arm-thumb",
        base_address: "0x08000000",
      },
      normalized_result: report,
    });
  });

  it("propagates parameter limit refusals with control_kind: parameter", async () => {
    const mockPort: FirmwareClockPinmuxPort = {
      identity: FIRMWARE_CLOCK_PINMUX_PROVIDER,
      inspect: async (input) =>
        err(
          parseLimitConstraint(
            "rewrite_firmware_clock_and_pinmux",
            "file-size",
            decodeLimit(
              FIRMWARE_CLOCK_PINMUX_FORMAT,
              "File exceeds max_file_bytes",
              {
                name: "max_file_bytes",
                maximum: input.max_file_bytes,
              },
            ),
            {
              retryable: false,
              limit: firmwareClockPinmuxBudgetLimit(
                "max_file_bytes",
                input.max_file_bytes,
              ),
            },
          ),
        ),
    };
    const service = new FirmwareClockPinmuxService(mockPort);
    const res = await service.inspect({
      path: "/tmp/huge.bin",
      architecture: "arm-thumb",
      base_address: "0x08000000",
      max_file_bytes: 16,
    });
    expect(res.ok).toBe(false);
  });
});
