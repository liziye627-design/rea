import { FirmwareTimersAndWatchdogsService } from "../../application/binaryDiagnostics/FirmwareTimersAndWatchdogsService.js";
import { FirmwareTimersAndWatchdogsProvider } from "../../firmware/timersAndWatchdogs/FirmwareTimersAndWatchdogsProvider.js";

export const createFirmwareTimersAndWatchdogsService =
  (): FirmwareTimersAndWatchdogsService =>
    new FirmwareTimersAndWatchdogsService(
      new FirmwareTimersAndWatchdogsProvider(),
    );
