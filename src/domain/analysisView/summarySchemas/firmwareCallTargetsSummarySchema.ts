import { z } from "zod";
import { summaryViewResultBase } from "../analysisViewBase.js";
import { firmwareCallTargetsSummarySchema } from "../firmwareCallTargetsView.js";

export const firmwareCallTargetsSummaryViewResultSchema = z.strictObject({
  ...summaryViewResultBase,
  parent_operation: z.literal("inspect_firmware_call_targets"),
  summary: firmwareCallTargetsSummarySchema,
});
