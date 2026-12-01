import { FirmwareMemoryProtectionService } from "../../application/binaryDiagnostics/FirmwareMemoryProtectionService.js";
import { FirmwareMemoryProtectionProvider } from "../../firmware/memoryProtection/FirmwareMemoryProtectionProvider.js";

export const createFirmwareMemoryProtectionService =
  (): FirmwareMemoryProtectionService =>
    new FirmwareMemoryProtectionService(new FirmwareMemoryProtectionProvider());
