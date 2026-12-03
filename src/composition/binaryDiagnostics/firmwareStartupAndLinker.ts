import { FirmwareStartupAndLinkerService } from "../../application/binaryDiagnostics/FirmwareStartupAndLinkerService.js";
import { FirmwareStartupAndLinkerProvider } from "../../firmware/startupAndLinker/FirmwareStartupAndLinkerProvider.js";

/** Default composition of the static bare-metal startup and linker script rewriter. */
export const createFirmwareStartupAndLinkerService =
  (): FirmwareStartupAndLinkerService =>
    new FirmwareStartupAndLinkerService(new FirmwareStartupAndLinkerProvider());
