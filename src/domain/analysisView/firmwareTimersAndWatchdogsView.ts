import { z } from "zod";
import { firmwareTimersAndWatchdogsReportSchema } from "../firmware/firmwareTimersAndWatchdogs.js";
import { ok } from "../result.js";
import {
  boundedViewLimitations,
  completeWithinViewCoverage,
  selectedViewPage,
} from "./analysisViewCoverage.js";
import { invalidAnalysisView } from "./analysisViewErrors.js";
import {
  createAnalysisViewResultReader,
  type AnalysisViewParent,
} from "./analysisViewParent.js";
import {
  ownedView,
  type AdmittedView,
  type SummaryAnalysisView,
} from "./analysisViewShape.js";
import { indexedRow, selectViewRows } from "./selectViewRows.js";
import { viewParentIdentity } from "./viewParentIdentity.js";

export const firmwareTimersAndWatchdogsViewRequestSchema = z.strictObject({
  kind: z.literal("firmware-timers-and-watchdogs"),
  collection: z.enum([
    "timers",
    "interrupt_channels",
    "watchdogs",
    "anomalies",
  ]),
  offset: z.int().nonnegative().default(0),
  limit: z.int().positive().max(1024).default(64),
});

const sourceIndex = { source_index: z.int().nonnegative() };

export const firmwareTimersAndWatchdogsViewItemsSchema = z.union([
  z.array(
    firmwareTimersAndWatchdogsReportSchema.shape.timers.element.extend(
      sourceIndex,
    ),
  ),
  z.array(
    firmwareTimersAndWatchdogsReportSchema.shape.interrupt_channels.element.extend(
      sourceIndex,
    ),
  ),
  z.array(
    firmwareTimersAndWatchdogsReportSchema.shape.watchdogs.element.extend(
      sourceIndex,
    ),
  ),
  z.array(
    firmwareTimersAndWatchdogsReportSchema.shape.anomalies.element.extend(
      sourceIndex,
    ),
  ),
]);

const {
  artifact,
  architecture,
  base_address,
  clint_base_address,
  plic_base_address,
  target_language,
  reference_clocks,
  scan_range,
  coverage,
  svd_profile,
  counts,
} = firmwareTimersAndWatchdogsReportSchema.shape;

export const firmwareTimersAndWatchdogsSummarySchema = z.strictObject({
  artifact,
  architecture,
  base_address,
  clint_base_address,
  plic_base_address,
  target_language,
  reference_clocks,
  scan_range,
  coverage,
  svd_profile,
  counts,
  generated_c11_available: z.boolean(),
  generated_rust_available: z.boolean(),
});

const readReport = createAnalysisViewResultReader(
  firmwareTimersAndWatchdogsReportSchema,
);

export const projectFirmwareTimersAndWatchdogsView = (
  parent: AnalysisViewParent,
  admitted: AdmittedView,
) => {
  const view = ownedView<
    | SummaryAnalysisView
    | z.output<typeof firmwareTimersAndWatchdogsViewRequestSchema>
  >(admitted, "summary", "firmware-timers-and-watchdogs");
  if (view === undefined) {
    return invalidAnalysisView(
      "Firmware timers and watchdogs Evidence supports summary and firmware-timers-and-watchdogs views.",
    );
  }

  const parsed = readReport(parent);
  if (!parsed.ok) return parsed;
  const r = parsed.value;

  const context = {
    artifact: r.artifact,
    architecture: r.architecture,
    base_address: r.base_address,
    clint_base_address: r.clint_base_address,
    plic_base_address: r.plic_base_address,
    target_language: r.target_language,
    reference_clocks: r.reference_clocks,
    scan_range: r.scan_range,
    coverage: r.coverage,
    svd_profile: r.svd_profile,
    counts: r.counts,
    generated_c11_available:
      r.generated_sources.c11_timers_and_watchdogs_source !== null,
    generated_rust_available:
      r.generated_sources.rust_timers_and_watchdogs_source !== null,
  };

  const shared = {
    ...viewParentIdentity(parent, "rewrite_firmware_timers_and_watchdogs"),
    artifact: { path: r.artifact.path, sha256: r.artifact.sha256 },
    limitations: boundedViewLimitations(parent, r.limitations),
    unknowns: [
      "Runtime RTOS tickless period adjustments, dynamic PLL/LSI clock drift, and indirect interrupt-controller mask changes after boot are not established from static image bytes alone.",
    ],
  };

  if (view.kind === "summary") {
    return ok({
      ...shared,
      kind: "summary" as const,
      view,
      summary: context,
      coverage: completeWithinViewCoverage(
        r.timers.length +
          r.interrupt_channels.length +
          r.watchdogs.length +
          r.anomalies.length,
      ),
    });
  }

  const selected =
    view.collection === "timers"
      ? selectViewRows(r.timers, view, undefined, indexedRow)
      : view.collection === "interrupt_channels"
        ? selectViewRows(r.interrupt_channels, view, undefined, indexedRow)
        : view.collection === "watchdogs"
          ? selectViewRows(r.watchdogs, view, undefined, indexedRow)
          : selectViewRows(r.anomalies, view, undefined, indexedRow);

  return ok({
    ...shared,
    kind: "firmware-timers-and-watchdogs" as const,
    view,
    timers_and_watchdogs: context,
    ...selectedViewPage(view.offset, selected),
  });
};
