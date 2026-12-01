import { FirmwareClockPinmuxService } from "../../application/binaryDiagnostics/FirmwareClockPinmuxService.js";
import { FirmwareClockPinmuxProvider } from "../../firmware/clockPinmux/FirmwareClockPinmuxProvider.js";

export const createFirmwareClockPinmuxService =
  (): FirmwareClockPinmuxService =>
    new FirmwareClockPinmuxService(new FirmwareClockPinmuxProvider());
