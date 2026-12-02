import { z } from "zod";
import { summaryViewResultBase } from "../analysisViewBase.js";
import { firmwareTimersAndWatchdogsSummarySchema } from "../firmwareTimersAndWatchdogsView.js";

export const firmwareTimersAndWatchdogsSummaryViewResultSchema = z.strictObject(
  {
    ...summaryViewResultBase,
    parent_operation: z.literal("rewrite_firmware_timers_and_watchdogs"),
    summary: firmwareTimersAndWatchdogsSummarySchema,
  },
);
