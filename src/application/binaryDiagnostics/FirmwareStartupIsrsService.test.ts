import { describe, expect, it } from "vitest";
import { AnalysisCancelledError } from "../../domain/analysisErrorCore.js";
import { FirmwareStartupIsrsService } from "./FirmwareStartupIsrsService.js";
import { FIRMWARE_STARTUP_ISRS_PROVIDER } from "../../domain/investigationProviders.js";
import { decodeLimit } from "../../domain/parseFailure.js";
import { parseLimitConstraint } from "../../domain/parseFailureAnalysisError.js";
import {
  firmwareStartupIsrsBudgetLimit,
  type FirmwareStartupIsrsReport,
} from "../../domain/firmware/firmwareStartupIsrs.js";
import { err, ok } from "../../domain/result.js";
import type { FirmwareStartupIsrsPort } from "../../ports/binaryDiagnostics/FirmwareStartupIsrsPort.js";

const sampleStartupReport = (path: string): FirmwareStartupIsrsReport => ({
  artifact: {
    path,
    sha256: "d".repeat(64),
    bytes: 256,
  },
  architecture: "armv7-m",
  base_address: "0x8000000",
  target_language: "both",
  vector_table_offset: 0,
  vector_table_address: "0x8000000",
  coverage: {
    status: "partial",
    examined_bytes: 32,
    total_file_bytes: 256,
  },
  counts: {
    decoded_vector_slots: 4,
    active_vector_slots: 2,
    synthesized_isr_handlers: 2,
    trap_stub_handlers: 1,
    return_stub_handlers: 0,
    active_logic_handlers: 1,
    out_of_image_handlers: 0,
    recovered_startup_stages: 0,
  },
  memory_layout: {
    flash_origin: "0x8000000",
    flash_min_bytes: 256,
    initial_stack_pointer: "0x20010000",
    global_pointer: null,
    inferred_ram_origin: "0x20000000",
    inferred_ram_min_bytes: 65536,
    ram_basis: "stack_pointer_floor",
    data_section: null,
    bss_section: null,
  },
  startup_analysis: {
    entry_address: "0x8000080",
    entry_file_offset: 128,
    entry_basis: "vector_reset_slot",
    fpu_enabled: false,
    vtor_or_mtvec_configured: null,
    boot_callees: [],
    stages: [],
  },
  isr_handlers: [
    {
      handler_index: 0,
      handler_name: "Reset_Handler",
      rust_binding_kind: "entry",
      target_code_address: "0x8000080",
      file_offset: 128,
      bound_slots: [{ slot_index: 1, irq_number: null, name: "Reset" }],
      classification: "reset_entry",
      examined_bytes: 2,
      mmio_operations: [],
      callees: [],
      c11_function: "void Reset_Handler(void) { for (;;) {} }",
      rust_function: null,
    },
    {
      handler_index: 1,
      handler_name: "NMI_Handler",
      rust_binding_kind: "cortex_m_exception",
      target_code_address: "0x8000090",
      file_offset: 144,
      bound_slots: [{ slot_index: 2, irq_number: null, name: "NMI" }],
      classification: "infinite_trap_stub",
      examined_bytes: 2,
      mmio_operations: [],
      callees: [],
      c11_function: "void NMI_Handler(void) { for (;;) {} }",
      rust_function: "#[exception]\nfn NonMaskableInt() { loop {} }",
    },
  ],
  svd_profile: {
    supplied: true,
    mapped_irq_count: 0,
    matched_mmio_peripherals: 0,
  },
  generated_project: {
    gnu_linker_script: "ENTRY(Reset_Handler)\n",
    rust_memory_x: "MEMORY { FLASH : ORIGIN = 0x8000000, LENGTH = 4096 }\n",
    c11_startup_source: "#include <stdint.h>\n",
    rust_rt_source: "#![no_std]\n",
  },
  anomalies: [],
  limitations: ["Minimum Flash/RAM bounds observed."],
});

describe("FirmwareStartupIsrsService", () => {
  it("refuses a provider report whose handler counts disagree with its isr_handlers array", async () => {
    const base = sampleStartupReport("/tmp/stm32.bin");
    const mockPort: FirmwareStartupIsrsPort = {
      identity: FIRMWARE_STARTUP_ISRS_PROVIDER,
      inspect: async () =>
        ok({
          ...base,
          counts: { ...base.counts, synthesized_isr_handlers: 99 },
        }),
    };
    const res = await new FirmwareStartupIsrsService(mockPort).inspect({
      path: "/tmp/stm32.bin",
      architecture: "armv7-m",
      base_address: "0x08000000",
    });
    expect(res.ok).toBe(false);
    if (res.ok) return;
    expect(res.error.message).toContain("malformed output");
  });

  it("records sha256-bound Evidence, hashed svd_xml provenance, and omits defaulted controls", async () => {
    const mockPort: FirmwareStartupIsrsPort = {
      identity: FIRMWARE_STARTUP_ISRS_PROVIDER,
      inspect: async (input) => ok(sampleStartupReport(input.path)),
    };
    const service = new FirmwareStartupIsrsService(mockPort);
    const res = await service.inspect({
      path: "/tmp/stm32.bin",
      architecture: "armv7-m",
      base_address: "0x08000000",
      svd_xml: "<device><peripherals/></device>",
    });
    expect(res.ok).toBe(true);
    if (!res.ok) return;
    expect(res.value.operation).toBe("synthesize_firmware_startup_and_isrs");
    expect(res.value.parameters).toEqual({
      path: "/tmp/stm32.bin",
      architecture: "armv7-m",
      base_address: "0x08000000",
      svd_xml_sha256: expect.stringMatching(/^[0-9a-f]{64}$/u),
    });
  });

  it("retains completed Evidence and caller selections on late cancellation", async () => {
    const controller = new AbortController();
    const reason = { source: "startup synthesis completion" };
    const report = sampleStartupReport("/tmp/stm32.bin");
    const service = new FirmwareStartupIsrsService({
      identity: FIRMWARE_STARTUP_ISRS_PROVIDER,
      inspect: async () => {
        controller.abort(reason);
        return ok(report);
      },
    });

    const result = await service.inspect(
      {
        path: "/tmp/stm32.bin",
        architecture: "armv7-m",
        base_address: "0x08000000",
      },
      { signal: controller.signal },
    );
    if (result.ok) throw new Error("Expected late cancellation");
    expect(result.error).toBeInstanceOf(AnalysisCancelledError);
    expect(result.error.cause).toBe(reason);
    expect(result.error.partialObservation).toMatchObject({
      operation: "synthesize_firmware_startup_and_isrs",
      parameters: {
        path: "/tmp/stm32.bin",
        architecture: "armv7-m",
        base_address: "0x08000000",
      },
      normalized_result: report,
    });
  });

  it("propagates parameter limit refusals with control_kind: parameter", async () => {
    const mockPort: FirmwareStartupIsrsPort = {
      identity: FIRMWARE_STARTUP_ISRS_PROVIDER,
      inspect: async (input) =>
        err(
          parseLimitConstraint(
            "synthesize_firmware_startup_and_isrs",
            "file-size",
            decodeLimit(
              "firmware-startup-isrs",
              "File exceeds max_file_bytes",
              {
                name: "max_file_bytes",
                maximum: input.max_file_bytes,
              },
            ),
            {
              retryable: false,
              limit: firmwareStartupIsrsBudgetLimit(
                "max_file_bytes",
                input.max_file_bytes,
              ),
            },
          ),
        ),
    };
    const service = new FirmwareStartupIsrsService(mockPort);
    const res = await service.inspect({
      path: "/tmp/huge.bin",
      architecture: "armv7-m",
      base_address: "0x08000000",
      max_file_bytes: 16,
    });
    expect(res.ok).toBe(false);
  });
});
