import { z } from "zod";
import { summaryViewResultBase } from "../analysisViewBase.js";
import { firmwareClockPinmuxSummarySchema } from "../firmwareClockPinmuxView.js";

export const firmwareClockPinmuxSummaryViewResultSchema = z.strictObject({
  ...summaryViewResultBase,
  parent_operation: z.literal("rewrite_firmware_clock_and_pinmux"),
  summary: firmwareClockPinmuxSummarySchema,
});
