import type { AnalysisError } from "../../domain/analysisErrorBase.js";
import { createEvidence, type Evidence } from "../../domain/evidence.js";
import {
  firmwareStartupAndLinkerReportSchema,
  rewriteFirmwareStartupAndLinkerInputSchema,
  type FirmwareStartupAndLinkerReport,
  type RewriteFirmwareStartupAndLinkerInput,
} from "../../domain/firmware/firmwareStartupAndLinker.js";
import type { Result } from "../../domain/result.js";
import type { ExecutionOptions } from "../../ports/AnalysisProvider.js";
import type { FirmwareStartupAndLinkerPort } from "../../ports/binaryDiagnostics/FirmwareStartupAndLinkerPort.js";
import { callerAnalysisParameters } from "../AnalysisInput.js";
import { executeArtifactInspection } from "../ArtifactInspectionExecution.js";

const OPERATION = "rewrite_firmware_startup_and_linker";

const validStartupAndLinkerReport = (
  report: FirmwareStartupAndLinkerReport,
  input: RewriteFirmwareStartupAndLinkerInput,
): boolean => {
  if (report.artifact.path !== input.path) return false;
  if (report.artifact.size_bytes > input.max_file_bytes) return false;
  if (report.architecture !== input.architecture) return false;
  if (report.target_language !== input.target_language) return false;
  if (report.linker_format !== input.linker_format) return false;
  if (report.scan_range.start !== input.scan_offset) return false;
  if (report.scan_range.end > report.artifact.size_bytes) return false;
  if (report.coverage.examined_bytes > input.max_scan_bytes) return false;
  const totalRecords =
    report.section_loops.length +
    report.memory_regions.length +
    report.early_hardware_writes.length +
    report.anomalies.length;
  if (totalRecords > input.max_items) return false;

  const emitLd =
    input.linker_format === "gnu_ld" || input.linker_format === "both";
  const emitMemX =
    input.linker_format === "cargo_memory_x" || input.linker_format === "both";
  const emitC11 =
    input.target_language === "c11" || input.target_language === "both";
  const emitRust =
    input.target_language === "rust" || input.target_language === "both";

  if (emitLd !== (report.generated_sources.gnu_ld_script !== null)) {
    return false;
  }
  if (emitMemX !== (report.generated_sources.cargo_memory_x !== null)) {
    return false;
  }
  if (emitC11 !== (report.generated_sources.c11_startup_source !== null)) {
    return false;
  }
  if (emitRust !== (report.generated_sources.rust_startup_source !== null)) {
    return false;
  }
  return (
    report.counts.section_loop_count === report.section_loops.length &&
    report.counts.memory_region_count === report.memory_regions.length &&
    report.counts.early_write_count === report.early_hardware_writes.length &&
    report.counts.anomaly_count === report.anomalies.length
  );
};

/** Shared caller validation, output verification, and Evidence provenance for CLI/MCP. */
export class FirmwareStartupAndLinkerService {
  constructor(readonly provider: FirmwareStartupAndLinkerPort) {}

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
        inputSchema: rewriteFirmwareStartupAndLinkerInputSchema,
        outputSchema: firmwareStartupAndLinkerReportSchema,
        provider: this.provider,
        retainCompletedReport: true,
        invalidOutputMessage:
          "Firmware startup and linker provider returned malformed output or mismatched artifact identity.",
        toParameters: (input) => input,
        validateReport: validStartupAndLinkerReport,
        buildEvidence: (value, identity, parameters) => {
          const selected = callerAnalysisParameters(rawInput)(parameters);
          return createEvidence(
            {
              path: value.artifact.path,
              format: "file",
              sha256: value.artifact.sha256,
            },
            identity,
            {
              operation: OPERATION,
              parameters: selected,
              result: value,
              confidence: "derived",
              limitations: value.limitations,
              locations: [
                { kind: "artifact-path", path: value.artifact.path },
                {
                  kind: "file-offset-range",
                  start: value.scan_range.start,
                  end: value.scan_range.end,
                },
              ],
            },
          );
        },
      },
      rawInput,
      options,
    );
  }
}
