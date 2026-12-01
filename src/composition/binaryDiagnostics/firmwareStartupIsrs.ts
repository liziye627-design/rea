import { FirmwareStartupIsrsService } from "../../application/binaryDiagnostics/FirmwareStartupIsrsService.js";
import { FirmwareStartupIsrsProvider } from "../../firmware/startupIsrs/FirmwareStartupIsrsProvider.js";

/** Create the portable bare-metal startup runtime, linker layout, and ISR synthesis service. */
export const createFirmwareStartupIsrsService =
  (): FirmwareStartupIsrsService =>
    new FirmwareStartupIsrsService(new FirmwareStartupIsrsProvider());
