import { sha256Hex } from "../../kernel/sha256Hex.js";
import type { ExecutionOptions } from "../../ports/AnalysisProvider.js";
import type { FirmwareDmaBusTransfersPort } from "../../ports/binaryDiagnostics/FirmwareDmaBusTransfersPort.js";
import type { AnalysisError } from "../../domain/analysisErrorBase.js";
import { createEvidence, type Evidence } from "../../domain/evidence.js";
import {
  firmwareDmaBusCountsMatch,
  firmwareDmaBusTransfersReportSchema,
  rewriteFirmwareDmaAndBusTransfersInputSchema,
  type FirmwareDmaBusTransfersReport,
  type RewriteFirmwareDmaAndBusTransfersInput,
} from "../../domain/firmware/firmwareDmaBusTransfers.js";
import type { Result } from "../../domain/result.js";
import { callerAnalysisParameters } from "../AnalysisInput.js";
import { executeArtifactInspection } from "../ArtifactInspectionExecution.js";

const OPERATION = "rewrite_firmware_dma_and_bus_transfers";

const validDmaBusReport = (
  report: FirmwareDmaBusTransfersReport,
  input: RewriteFirmwareDmaAndBusTransfersInput,
): boolean => {
  if (report.artifact.path !== input.path) return false;
  if (report.artifact.bytes > input.max_file_bytes) return false;
  if (report.architecture !== input.architecture) return false;
  if (report.target_language !== input.target_language) return false;
  if (report.scan_range.start !== input.scan_offset) return false;
  if (report.scan_range.end > report.artifact.bytes) return false;
  if (report.coverage.examined_bytes > input.max_scan_bytes) return false;
  if (report.transfers.length > input.max_transfers) return false;
  const emitC11 =
    input.target_language === "c11" || input.target_language === "both";
  const emitRust =
    input.target_language === "rust" || input.target_language === "both";
  if (emitC11 !== (report.generated_sources.c11_hal_header !== null))
    return false;
  if (emitRust !== (report.generated_sources.rust_embedded_hal_module !== null))
    return false;
  return firmwareDmaBusCountsMatch(report);
};

/** Shared caller validation, output verification, and Evidence provenance for CLI/MCP. */
export class FirmwareDmaBusTransfersService {
  constructor(readonly provider: FirmwareDmaBusTransfersPort) {}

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
        inputSchema: rewriteFirmwareDmaAndBusTransfersInputSchema,
        outputSchema: firmwareDmaBusTransfersReportSchema,
        provider: this.provider,
        retainCompletedReport: true,
        invalidOutputMessage:
          "Firmware DMA and bus transfers provider returned malformed output or mismatched artifact identity.",
        toParameters: (input) => input,
        validateReport: validDmaBusReport,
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
