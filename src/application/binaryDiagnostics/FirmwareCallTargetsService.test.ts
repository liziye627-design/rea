import { describe, expect, it } from "vitest";
import { AnalysisCancelledError } from "../../domain/analysisErrorCore.js";
import {
  firmwareCallTargetsBudgetLimit,
  type FirmwareCallTargets,
} from "../../domain/firmware/firmwareCallTargets.js";
import { FIRMWARE_CALL_TARGETS_PROVIDER } from "../../domain/investigationProviders.js";
import { decodeLimit } from "../../domain/parseFailure.js";
import { parseLimitConstraint } from "../../domain/parseFailureAnalysisError.js";
import { err, ok } from "../../domain/result.js";
import type { FirmwareCallTargetsPort } from "../../ports/binaryDiagnostics/FirmwareCallTargetsPort.js";
import { FirmwareCallTargetsService } from "./FirmwareCallTargetsService.js";

const sampleReport = (
  path: string,
  scanOffset: number,
): FirmwareCallTargets => ({
  artifact: {
    path,
    sha256: "f".repeat(64),
    bytes: 256,
  },
  architecture: "arm-thumb",
  base_address: "0x8000000",
  scan_offset: scanOffset,
  scan_start_address: `0x${(0x08000000 + scanOffset).toString(16)}`,
  include_uncalled_prologues: false,
  in_image_only: false,
  decoded_instructions: 8,
  scan_file_range: { start: scanOffset, end: scanOffset + 16 },
  coverage: {
    status: "partial",
    examined_bytes: 16,
    available_from_offset_bytes: 256 - scanOffset,
  },
  counts: {
    total_call_instructions: 0,
    in_image_call_instructions: 0,
    out_of_image_call_instructions: 0,
    distinct_called_targets: 0,
    prologue_confirmed_called_targets: 0,
    uncalled_prologue_sites: 0,
    pic_pc_materializations_skipped: 0,
    eligible_targets: 0,
    omitted_targets: 0,
    omitted_call_sites: 0,
  },
  targets: [],
  call_sites: [],
  anomalies: [],
  limitations: ["Scanned 16 bytes up to max_scan_bytes."],
});

describe("FirmwareCallTargetsService", () => {
  it("refuses a provider report whose stored counts disagree with targets", async () => {
    const mockPort: FirmwareCallTargetsPort = {
      identity: FIRMWARE_CALL_TARGETS_PROVIDER,
      inspect: async (input) => {
        const base = sampleReport(input.path, input.scan_offset);
        return ok({
          ...base,
          counts: { ...base.counts, eligible_targets: 2 },
        });
      },
    };
    const res = await new FirmwareCallTargetsService(mockPort).inspect({
      path: "/tmp/thumb.bin",
      architecture: "arm-thumb",
      base_address: "0x08000000",
    });
    expect(res.ok).toBe(false);
    if (res.ok) return;
    expect(res.error.message).toContain("malformed output");
  });

  it("retains completed Evidence and caller selections on late cancellation", async () => {
    const controller = new AbortController();
    const reason = { source: "call targets completion" };
    const report = sampleReport("/tmp/thumb.bin", 0);
    const service = new FirmwareCallTargetsService({
      identity: FIRMWARE_CALL_TARGETS_PROVIDER,
      inspect: async () => {
        controller.abort(reason);
        return ok(report);
      },
    });
    const result = await service.inspect(
      {
        path: "/tmp/thumb.bin",
        architecture: "arm-thumb",
        base_address: "0x08000000",
      },
      { signal: controller.signal },
    );
    if (result.ok) throw new Error("Expected late cancellation");
    expect(result.error).toBeInstanceOf(AnalysisCancelledError);
    expect(result.error.cause).toBe(reason);
    expect(result.error.partialObservation).toMatchObject({
      operation: "inspect_firmware_call_targets",
      normalized_result: report,
    });
  });

  it("propagates parameter limit refusals with control_kind: parameter", async () => {
    const mockPort: FirmwareCallTargetsPort = {
      identity: FIRMWARE_CALL_TARGETS_PROVIDER,
      inspect: async (input) =>
        err(
          parseLimitConstraint(
            "inspect_firmware_call_targets",
            "file-size",
            decodeLimit(
              "firmware-call-targets",
              "File exceeds max_file_bytes",
              {
                name: "max_file_bytes",
                maximum: input.max_file_bytes,
              },
            ),
            {
              retryable: false,
              limit: firmwareCallTargetsBudgetLimit(
                "max_file_bytes",
                input.max_file_bytes,
              ),
            },
          ),
        ),
    };
    const res = await new FirmwareCallTargetsService(mockPort).inspect({
      path: "/tmp/huge.bin",
      architecture: "arm-thumb",
      base_address: "0x08000000",
      max_file_bytes: 16,
    });
    expect(res.ok).toBe(false);
    if (res.ok) return;
    expect(res.error.limit).toMatchObject({
      control_kind: "parameter",
      parameter: "max_file_bytes",
      effective_value: 16,
    });
  });
});
