import type { AnalysisError } from "../../domain/analysisErrorBase.js";
import type {
  FirmwareStartupAndLinkerReport,
  RewriteFirmwareStartupAndLinkerInput,
} from "../../domain/firmware/firmwareStartupAndLinker.js";
import type { Result } from "../../domain/result.js";
import type {
  ExecutionOptions,
  ProviderIdentity,
} from "../AnalysisProvider.js";

export interface FirmwareStartupAndLinkerPort {
  readonly identity: ProviderIdentity;
  inspect(
    input: RewriteFirmwareStartupAndLinkerInput,
    options?: ExecutionOptions,
  ): Promise<Result<FirmwareStartupAndLinkerReport, AnalysisError>>;
  close?(): Promise<void>;
}
