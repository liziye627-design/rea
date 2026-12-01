import type { AnalysisError } from "../../domain/analysisErrorBase.js";
import type {
  FirmwareClockPinmuxReport,
  RewriteFirmwareClockAndPinmuxInput,
} from "../../domain/firmware/firmwareClockPinmux.js";
import type { Result } from "../../domain/result.js";
import type {
  ExecutionOptions,
  ProviderIdentity,
} from "../AnalysisProvider.js";

export interface FirmwareClockPinmuxPort {
  readonly identity: ProviderIdentity;
  inspect(
    input: RewriteFirmwareClockAndPinmuxInput,
    options?: ExecutionOptions,
  ): Promise<Result<FirmwareClockPinmuxReport, AnalysisError>>;
  close?(): Promise<void>;
}
