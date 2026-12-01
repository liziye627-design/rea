import type {
  ExecutionOptions,
  ProviderIdentity,
} from "../AnalysisProvider.js";
import type { AnalysisError } from "../../domain/analysisErrorBase.js";
import type {
  FirmwareCallTargets,
  InspectFirmwareCallTargetsInput,
} from "../../domain/firmware/firmwareCallTargets.js";
import type { Result } from "../../domain/result.js";

export interface FirmwareCallTargetsPort {
  readonly identity: ProviderIdentity;
  inspect(
    input: InspectFirmwareCallTargetsInput,
    options?: ExecutionOptions,
  ): Promise<Result<FirmwareCallTargets, AnalysisError>>;
  close?(): Promise<void>;
}
