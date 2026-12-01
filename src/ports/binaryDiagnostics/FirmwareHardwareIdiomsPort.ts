import type {
  ExecutionOptions,
  ProviderIdentity,
} from "../AnalysisProvider.js";
import type { AnalysisError } from "../../domain/analysisErrorBase.js";
import type {
  FirmwareHardwareIdiomsReport,
  RewriteFirmwareHardwareIdiomsInput,
} from "../../domain/firmware/firmwareHardwareIdioms.js";
import type { Result } from "../../domain/result.js";

/** Port for read-only static firmware hardware idiom lifting and C11/Rust code synthesis. */
export interface FirmwareHardwareIdiomsPort {
  readonly identity: ProviderIdentity;
  close?(): Promise<void>;
  inspect(
    input: RewriteFirmwareHardwareIdiomsInput,
    options?: ExecutionOptions,
  ): Promise<Result<FirmwareHardwareIdiomsReport, AnalysisError>>;
}
