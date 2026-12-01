import type {
  ExecutionOptions,
  ProviderIdentity,
} from "../AnalysisProvider.js";
import type { AnalysisError } from "../../domain/analysisErrorBase.js";
import type {
  FirmwareStartupIsrsReport,
  SynthesizeFirmwareStartupAndIsrsInput,
} from "../../domain/firmware/firmwareStartupIsrs.js";
import type { Result } from "../../domain/result.js";

/** Port for read-only static firmware startup, linker layout, and ISR synthesis. */
export interface FirmwareStartupIsrsPort {
  readonly identity: ProviderIdentity;
  close?(): Promise<void>;
  inspect(
    input: SynthesizeFirmwareStartupAndIsrsInput,
    options?: ExecutionOptions,
  ): Promise<Result<FirmwareStartupIsrsReport, AnalysisError>>;
}
