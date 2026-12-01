import { z } from "zod";
import { summaryViewResultBase } from "../analysisViewBase.js";
import { firmwareStartupIsrsSummarySchema } from "../firmwareStartupIsrsView.js";

export const firmwareStartupIsrsSummaryViewResultSchema = z.strictObject({
  ...summaryViewResultBase,
  parent_operation: z.literal("synthesize_firmware_startup_and_isrs"),
  summary: firmwareStartupIsrsSummarySchema,
});
