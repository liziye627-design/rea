import { z } from "zod";
import { summaryViewResultBase } from "../analysisViewBase.js";
import { firmwareStartupAndLinkerSummarySchema } from "../firmwareStartupAndLinkerView.js";

export const firmwareStartupAndLinkerSummaryViewResultSchema = z.strictObject({
  ...summaryViewResultBase,
  parent_operation: z.literal("rewrite_firmware_startup_and_linker"),
  summary: firmwareStartupAndLinkerSummarySchema,
});
