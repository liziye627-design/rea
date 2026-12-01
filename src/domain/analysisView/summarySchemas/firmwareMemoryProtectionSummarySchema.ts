import { z } from "zod";
import { summaryViewResultBase } from "../analysisViewBase.js";
import { firmwareMemoryProtectionSummarySchema } from "../firmwareMemoryProtectionView.js";

export const firmwareMemoryProtectionSummaryViewResultSchema = z.strictObject({
  ...summaryViewResultBase,
  parent_operation: z.literal("rewrite_firmware_memory_protection"),
  summary: firmwareMemoryProtectionSummarySchema,
});
