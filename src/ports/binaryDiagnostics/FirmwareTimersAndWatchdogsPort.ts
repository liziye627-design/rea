import type { AnalysisError } from "../../domain/analysisErrorBase.js";
import type {
  FirmwareTimersAndWatchdogsReport,
  RewriteFirmwareTimersAndWatchdogsInput,
} from "../../domain/firmware/firmwareTimersAndWatchdogs.js";
import type { Result } from "../../domain/result.js";
import type {
  ExecutionOptions,
  ProviderIdentity,
} from "../AnalysisProvider.js";

export interface FirmwareTimersAndWatchdogsPort {
  readonly identity: ProviderIdentity;
  inspect(
    input: RewriteFirmwareTimersAndWatchdogsInput,
    options?: ExecutionOptions,
  ): Promise<Result<FirmwareTimersAndWatchdogsReport, AnalysisError>>;
  close?(): Promise<void>;
}
