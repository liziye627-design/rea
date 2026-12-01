import type {
  ExecutionOptions,
  ProviderIdentity,
} from "../AnalysisProvider.js";
import type { AnalysisError } from "../../domain/analysisErrorBase.js";
import type {
  FirmwareDmaBusTransfersReport,
  RewriteFirmwareDmaAndBusTransfersInput,
} from "../../domain/firmware/firmwareDmaBusTransfers.js";
import type { Result } from "../../domain/result.js";

/** Port for read-only static firmware DMA descriptor and SPI/I2C/UART bus HAL rewriting. */
export interface FirmwareDmaBusTransfersPort {
  readonly identity: ProviderIdentity;
  close?(): Promise<void>;
  inspect(
    input: RewriteFirmwareDmaAndBusTransfersInput,
    options?: ExecutionOptions,
  ): Promise<Result<FirmwareDmaBusTransfersReport, AnalysisError>>;
}
