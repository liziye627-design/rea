import { z } from "zod";
import { summaryViewResultBase } from "../analysisViewBase.js";
import { firmwareDmaBusTransfersSummarySchema } from "../firmwareDmaBusTransfersView.js";

export const firmwareDmaBusTransfersSummaryViewResultSchema = z.strictObject({
  ...summaryViewResultBase,
  parent_operation: z.literal("rewrite_firmware_dma_and_bus_transfers"),
  summary: firmwareDmaBusTransfersSummarySchema,
});
