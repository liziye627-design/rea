import { FirmwareHardwareIdiomsService } from "../../application/binaryDiagnostics/FirmwareHardwareIdiomsService.js";
import { FirmwareHardwareIdiomsProvider } from "../../firmware/hardwareIdioms/FirmwareHardwareIdiomsProvider.js";

/** Create the portable bare-metal hardware idiom lifting and C11/Rust code synthesis service. */
export const createFirmwareHardwareIdiomsService =
  (): FirmwareHardwareIdiomsService =>
    new FirmwareHardwareIdiomsService(new FirmwareHardwareIdiomsProvider());
