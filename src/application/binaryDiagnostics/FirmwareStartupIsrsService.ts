import { sha256Hex } from "../../kernel/sha256Hex.js";
import type { ExecutionOptions } from "../../ports/AnalysisProvider.js";
import type { FirmwareStartupIsrsPort } from "../../ports/binaryDiagnostics/FirmwareStartupIsrsPort.js";
import type { AnalysisError } from "../../domain/analysisErrorBase.js";
import { createEvidence, type Evidence } from "../../domain/evidence.js";
import {
  firmwareStartupIsrsCountsMatch,
  firmwareStartupIsrsReportSchema,
  synthesizeFirmwareStartupAndIsrsInputSchema,
  type FirmwareStartupIsrsReport,
  type SynthesizeFirmwareStartupAndIsrsInput,
} from "../../domain/firmware/firmwareStartupIsrs.js";
import type { Result } from "../../domain/result.js";
import { callerAnalysisParameters } from "../AnalysisInput.js";
import { executeArtifactInspection } from "../ArtifactInspectionExecution.js";

const OPERATION = "synthesize_firmware_startup_and_isrs";

const validStartupIsrsReport = (
  report: FirmwareStartupIsrsReport,
  input: SynthesizeFirmwareStartupAndIsrsInput,
): boolean => {
  if (report.artifact.path !== input.path) return false;
  if (report.artifact.bytes > input.max_file_bytes) return false;
  if (report.architecture !== input.architecture) return false;
  if (report.target_language !== input.target_language) return false;
  if (report.vector_table_offset !== input.vector_table_offset) return false;
  if (report.counts.decoded_vector_slots > input.max_vector_entries)
    return false;
  if (report.isr_handlers.length > input.max_isr_handlers) return false;
  if (report.coverage.examined_bytes > report.artifact.bytes) return false;
  const emitC11 =
    input.target_language === "c11" || input.target_language === "both";
  const emitRust =
    input.target_language === "rust" || input.target_language === "both";
  if (emitC11 !== (report.generated_project.c11_startup_source !== null))
    return false;
  if (emitRust !== (report.generated_project.rust_rt_source !== null))
    return false;
  return firmwareStartupIsrsCountsMatch(report);
};

/** Shared caller validation, output verification, and Evidence provenance for CLI/MCP. */
export class FirmwareStartupIsrsService {
  constructor(readonly provider: FirmwareStartupIsrsPort) {}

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
        inputSchema: synthesizeFirmwareStartupAndIsrsInputSchema,
        outputSchema: firmwareStartupIsrsReportSchema,
        provider: this.provider,
        retainCompletedReport: true,
        invalidOutputMessage:
          "Firmware startup and ISRs provider returned malformed output or mismatched artifact identity.",
        toParameters: (input) => input,
        validateReport: validStartupIsrsReport,
        buildEvidence: (value, identity, parameters) => {
          const selected = callerAnalysisParameters(rawInput)(parameters);
          const { svd_xml, ...restParams } = selected;
          const evidenceParams =
            svd_xml === undefined
              ? restParams
              : {
                  ...restParams,
                  svd_xml_sha256: sha256Hex(svd_xml),
                };
          const limitations =
            svd_xml === undefined
              ? value.limitations
              : [
                  ...value.limitations,
                  "Inline svd_xml UTF-8 text is not retained in Evidence and is unavailable from this record; parameters.svd_xml_sha256 records the SHA-256 digest of the caller-supplied svd_xml.",
                ];
          return createEvidence(
            {
              path: value.artifact.path,
              format: "file",
              sha256: value.artifact.sha256,
            },
            identity,
            {
              operation: OPERATION,
              parameters: evidenceParams,
              result: value,
              confidence: "derived",
              limitations,
              locations: [{ kind: "artifact-path", path: value.artifact.path }],
            },
          );
        },
      },
      rawInput,
      options,
    );
  }
}
