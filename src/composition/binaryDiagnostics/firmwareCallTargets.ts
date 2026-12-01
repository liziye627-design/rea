import { FirmwareCallTargetsService } from "../../application/binaryDiagnostics/FirmwareCallTargetsService.js";
import { FirmwareCallTargetsProvider } from "../../firmware/callTargets/FirmwareCallTargetsProvider.js";

export const createFirmwareCallTargetsService =
  (): FirmwareCallTargetsService =>
    new FirmwareCallTargetsService(new FirmwareCallTargetsProvider());
