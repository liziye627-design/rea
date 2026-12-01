import { z } from "zod";
import { summaryViewResultBase } from "../analysisViewBase.js";
import { firmwareHardwareIdiomsSummarySchema } from "../firmwareHardwareIdiomsView.js";

export const firmwareHardwareIdiomsSummaryViewResultSchema = z.strictObject({
  ...summaryViewResultBase,
  parent_operation: z.literal("rewrite_firmware_hardware_idioms"),
  summary: firmwareHardwareIdiomsSummarySchema,
});
