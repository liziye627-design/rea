import { FirmwareDmaBusTransfersService } from "../../application/binaryDiagnostics/FirmwareDmaBusTransfersService.js";
import { FirmwareDmaBusTransfersProvider } from "../../firmware/dmaBusTransfers/FirmwareDmaBusTransfersProvider.js";

/** Create the portable bare-metal DMA descriptor and SPI/I2C/UART HAL rewriting service. */
export const createFirmwareDmaBusTransfersService =
  (): FirmwareDmaBusTransfersService =>
    new FirmwareDmaBusTransfersService(new FirmwareDmaBusTransfersProvider());
