import type { AnalysisError } from "../../domain/analysisErrorBase.js";
import type {
  FirmwareMemoryProtectionReport,
  RewriteFirmwareMemoryProtectionInput,
} from "../../domain/firmware/firmwareMemoryProtection.js";
import type { Result } from "../../domain/result.js";
import type {
  ExecutionOptions,
  ProviderIdentity,
} from "../AnalysisProvider.js";

export interface FirmwareMemoryProtectionPort {
  readonly identity: ProviderIdentity;
  inspect(
    input: RewriteFirmwareMemoryProtectionInput,
    options?: ExecutionOptions,
  ): Promise<Result<FirmwareMemoryProtectionReport, AnalysisError>>;
  close?(): Promise<void>;
}
