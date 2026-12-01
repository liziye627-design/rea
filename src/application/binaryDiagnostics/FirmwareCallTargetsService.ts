import type { AnalysisError } from "../../domain/analysisErrorBase.js";
import { createEvidence, type Evidence } from "../../domain/evidence.js";
import {
  callTargetsCountsMatch,
  firmwareCallTargetsSchema,
  inspectFirmwareCallTargetsInputSchema,
  type FirmwareCallTargets,
  type InspectFirmwareCallTargetsInput,
} from "../../domain/firmware/firmwareCallTargets.js";
import type { Result } from "../../domain/result.js";
import type { ExecutionOptions } from "../../ports/AnalysisProvider.js";
import type { FirmwareCallTargetsPort } from "../../ports/binaryDiagnostics/FirmwareCallTargetsPort.js";
import { callerAnalysisParameters } from "../AnalysisInput.js";
import { executeArtifactInspection } from "../ArtifactInspectionExecution.js";

const OPERATION = "inspect_firmware_call_targets";

const validCallTargetsReport = (
  report: FirmwareCallTargets,
  input: InspectFirmwareCallTargetsInput,
): boolean => {
  if (report.artifact.path !== input.path) return false;
  if (report.artifact.bytes > input.max_file_bytes) return false;
  if (report.architecture !== input.architecture) return false;
  if (report.scan_offset !== input.scan_offset) return false;
  if (report.include_uncalled_prologues !== input.include_uncalled_prologues) {
    return false;
  }
  if (report.in_image_only !== input.in_image_only) return false;
  if (report.targets.length > input.max_targets) return false;
  if (report.call_sites.length > input.max_call_sites) return false;
  if (
    report.scan_file_range.end - report.scan_file_range.start >
    input.max_scan_bytes
  ) {
    return false;
  }
  if (report.scan_file_range.end > report.artifact.bytes) return false;
  return callTargetsCountsMatch(report);
};

/** Shared caller validation, output parsing, and Evidence provenance for CLI/MCP. */
export class FirmwareCallTargetsService {
  constructor(readonly provider: FirmwareCallTargetsPort) {}

  close(): Promise<void> {
    return this.provider.close?.() ?? Promise.resolve();
  }

  inspect(
    rawInput: unknown,
    options?: ExecutionOptions,
  ): Promise<Result<Evidence, AnalysisError>> {
    return executeArtifactInspection(
      {
        operation: OPERATION,
        inputSchema: inspectFirmwareCallTargetsInputSchema,
        outputSchema: firmwareCallTargetsSchema,
        provider: this.provider,
        retainCompletedReport: true,
        invalidOutputMessage:
          "Firmware call-targets provider returned malformed output or mismatched artifact identity.",
        toParameters: (input) => input,
        validateReport: validCallTargetsReport,
        buildEvidence: (value, identity, parameters) =>
          createEvidence(
            {
              path: value.artifact.path,
              format: "file",
              sha256: value.artifact.sha256,
            },
            identity,
            {
              operation: OPERATION,
              parameters: callerAnalysisParameters(rawInput)(parameters),
              result: value,
              confidence: "derived",
              limitations: value.limitations,
              locations: [
                { kind: "artifact-path", path: value.artifact.path },
                {
                  kind: "file-offset-range",
                  start: value.scan_file_range.start,
                  end: value.scan_file_range.end,
                },
              ],
            },
          ),
      },
      rawInput,
      options,
    );
  }
}
