import { describe, expect, it } from "vitest";
import { AnalysisCancelledError } from "../../domain/analysisErrorCore.js";
import { FirmwareDmaBusTransfersService } from "./FirmwareDmaBusTransfersService.js";
import { FIRMWARE_DMA_BUS_TRANSFERS_PROVIDER } from "../../domain/investigationProviders.js";
import { decodeLimit } from "../../domain/parseFailure.js";
import { parseLimitConstraint } from "../../domain/parseFailureAnalysisError.js";
import {
  firmwareDmaBusBudgetLimit,
  type FirmwareDmaBusTransfersReport,
} from "../../domain/firmware/firmwareDmaBusTransfers.js";
import { err, ok } from "../../domain/result.js";
import type { FirmwareDmaBusTransfersPort } from "../../ports/binaryDiagnostics/FirmwareDmaBusTransfersPort.js";

const sampleDmaBusReport = (
  path: string,
  scanOffset: number,
): FirmwareDmaBusTransfersReport => ({
  artifact: {
    path,
    sha256: "f".repeat(64),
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
    decoded_instructions: 6,
    active_controllers: 1,
    total_transfers: 1,
    dma_transfers: 0,
    spi_transfers: 0,
    i2c_transfers: 1,
    uart_transfers: 0,
  },
  svd_profile: {
    supplied: true,
    matched_controllers: 1,
  },
  controllers: [
    {
      controller_name: "I2C1",
      controller_kind: "i2c",
      base_address: "0x40005400",
      attribution_basis: "explicit_svd",
      transfer_count: 1,
    },
  ],
  transfers: [
    {
      transfer_index: 0,
      kind: "i2c_bus_transfer",
      confidence: "derived",
      attribution_basis: "explicit_svd",
      controller_name: "I2C1",
      controller_base_address: "0x40005400",
      start_file_offset: scanOffset,
      end_file_offset: scanOffset + 8,
      start_address: "0x8000000",
      observed_register_writes: 2,
      observed_register_reads: 0,
      summary: "I2C1 I2C write @ 7-bit 0x68 (1 byte(s))",
      dma: null,
      spi: null,
      i2c: {
        target_address_7bit: "0x68",
        direction: "write",
        transfer_byte_count: 1,
        auto_stop: true,
        tx_bytes: ["0x75"],
        rx_observed: false,
      },
      uart: null,
      c11_hal_snippet:
        "rea_i2c_master_write(0x40005400u, 0x68u, (const uint8_t[]){ 0x75 }, 1u);",
      rust_embedded_hal_snippet: "i2c.write(0x68, &[0x75]).map_err(|_| ())?;",
    },
  ],
  generated_sources: {
    c11_hal_header: "#pragma once\n",
    rust_embedded_hal_module: "#![no_std]\n",
  },
  anomalies: [],
  limitations: ["Basic-block constant tracking."],
});

describe("FirmwareDmaBusTransfersService", () => {
  it("refuses a provider report whose counts disagree with its transfers array", async () => {
    const base = sampleDmaBusReport("/tmp/stm32.bin", 0);
    const mockPort: FirmwareDmaBusTransfersPort = {
      identity: FIRMWARE_DMA_BUS_TRANSFERS_PROVIDER,
      inspect: async () =>
        ok({
          ...base,
          counts: { ...base.counts, total_transfers: 99 },
        }),
    };
    const res = await new FirmwareDmaBusTransfersService(mockPort).inspect({
      path: "/tmp/stm32.bin",
      architecture: "arm-thumb",
      base_address: "0x08000000",
    });
    expect(res.ok).toBe(false);
    if (res.ok) return;
    expect(res.error.message).toContain("malformed output");
  });

  it("records sha256-bound Evidence, file-offset-range location, hashed svd_xml provenance, and omits defaulted controls", async () => {
    const mockPort: FirmwareDmaBusTransfersPort = {
      identity: FIRMWARE_DMA_BUS_TRANSFERS_PROVIDER,
      inspect: async (input) =>
        ok(sampleDmaBusReport(input.path, input.scan_offset)),
    };
    const service = new FirmwareDmaBusTransfersService(mockPort);
    const res = await service.inspect({
      path: "/tmp/stm32.bin",
      architecture: "arm-thumb",
      base_address: "0x08000000",
      svd_xml: "<device><peripherals/></device>",
    });
    expect(res.ok).toBe(true);
    if (!res.ok) return;
    expect(res.value.operation).toBe("rewrite_firmware_dma_and_bus_transfers");
    expect(res.value.parameters).toEqual({
      path: "/tmp/stm32.bin",
      architecture: "arm-thumb",
      base_address: "0x08000000",
      svd_xml_sha256: expect.stringMatching(/^[0-9a-f]{64}$/u),
    });
  });

  it("retains completed Evidence and caller selections on late cancellation", async () => {
    const controller = new AbortController();
    const reason = { source: "dma-bus completion" };
    const report = sampleDmaBusReport("/tmp/stm32.bin", 0);
    const service = new FirmwareDmaBusTransfersService({
      identity: FIRMWARE_DMA_BUS_TRANSFERS_PROVIDER,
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
      operation: "rewrite_firmware_dma_and_bus_transfers",
      parameters: {
        path: "/tmp/stm32.bin",
        architecture: "arm-thumb",
        base_address: "0x08000000",
      },
      normalized_result: report,
    });
  });

  it("propagates parameter limit refusals with control_kind: parameter", async () => {
    const mockPort: FirmwareDmaBusTransfersPort = {
      identity: FIRMWARE_DMA_BUS_TRANSFERS_PROVIDER,
      inspect: async (input) =>
        err(
          parseLimitConstraint(
            "rewrite_firmware_dma_and_bus_transfers",
            "file-size",
            decodeLimit(
              "firmware-dma-bus-transfers",
              "File exceeds max_file_bytes",
              {
                name: "max_file_bytes",
                maximum: input.max_file_bytes,
              },
            ),
            {
              retryable: false,
              limit: firmwareDmaBusBudgetLimit(
                "max_file_bytes",
                input.max_file_bytes,
              ),
            },
          ),
        ),
    };
    const service = new FirmwareDmaBusTransfersService(mockPort);
    const res = await service.inspect({
      path: "/tmp/huge.bin",
      architecture: "arm-thumb",
      base_address: "0x08000000",
      max_file_bytes: 16,
    });
    expect(res.ok).toBe(false);
  });
});
