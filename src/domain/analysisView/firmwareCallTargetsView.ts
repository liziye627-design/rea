import { z } from "zod";
import { firmwareCallTargetsSchema } from "../firmware/firmwareCallTargets.js";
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
  assertOwnedView,
  type AdmittedView,
  type SummaryAnalysisView,
} from "./analysisViewShape.js";
import { selectViewRows } from "./selectViewRows.js";

export const firmwareCallTargetsViewRequestSchema = z.strictObject({
  kind: z.literal("firmware-call-targets"),
  collection: z.enum(["targets", "call_sites", "anomalies"]),
  offset: z.int().nonnegative().default(0),
  limit: z.int().positive().max(1024).default(64),
});

const sourceIndex = { source_index: z.int().nonnegative() };

export const firmwareCallTargetsViewItemsSchema = z.union([
  z.array(firmwareCallTargetsSchema.shape.targets.element.extend(sourceIndex)),
  z.array(
    firmwareCallTargetsSchema.shape.call_sites.element.extend(sourceIndex),
  ),
  z.array(
    z.strictObject({
      anomaly: z.string(),
      ...sourceIndex,
    }),
  ),
]);

const {
  artifact,
  architecture,
  base_address,
  scan_offset,
  scan_start_address,
  include_uncalled_prologues,
  in_image_only,
  decoded_instructions,
  scan_file_range,
  coverage,
  counts,
} = firmwareCallTargetsSchema.shape;

export const firmwareCallTargetsSummarySchema = z.strictObject({
  artifact,
  architecture,
  base_address,
  scan_offset,
  scan_start_address,
  include_uncalled_prologues,
  in_image_only,
  decoded_instructions,
  scan_file_range,
  coverage,
  counts,
  retained_target_count: z.int().nonnegative(),
  retained_call_site_count: z.int().nonnegative(),
  anomaly_count: z.int().nonnegative(),
});

const readReport = createAnalysisViewResultReader(firmwareCallTargetsSchema);

export const projectFirmwareCallTargetsView = (
  parent: AnalysisViewParent,
  view: AdmittedView,
) => {
  if (view.kind !== "summary" && view.kind !== "firmware-call-targets") {
    return invalidAnalysisView(
      "Firmware call-targets Evidence supports summary and firmware-call-targets views.",
    );
  }
  assertOwnedView<
    SummaryAnalysisView | z.output<typeof firmwareCallTargetsViewRequestSchema>
  >(view, "summary", "firmware-call-targets");
  const parsed = readReport(parent);
  if (!parsed.ok) return parsed;
  const r = parsed.value;
  const context = {
    artifact: r.artifact,
    architecture: r.architecture,
    base_address: r.base_address,
    scan_offset: r.scan_offset,
    scan_start_address: r.scan_start_address,
    include_uncalled_prologues: r.include_uncalled_prologues,
    in_image_only: r.in_image_only,
    decoded_instructions: r.decoded_instructions,
    scan_file_range: r.scan_file_range,
    coverage: r.coverage,
    counts: r.counts,
    retained_target_count: r.targets.length,
    retained_call_site_count: r.call_sites.length,
    anomaly_count: r.anomalies.length,
  };
  const shared = {
    parent_evidence_id: parent.evidenceId,
    parent_operation: "inspect_firmware_call_targets" as const,
    parent_digest: parent.evidenceId.slice(3),
    artifact: { path: r.artifact.path, sha256: r.artifact.sha256 },
    limitations: boundedViewLimitations(parent, r.limitations),
    unknowns: [
      "Indirect register calls, jump-table dispatch targets, and tail-call branches are not established from linear direct-call and prologue disassembly alone.",
    ],
  };
  if (view.kind === "summary") {
    return ok({
      ...shared,
      kind: "summary" as const,
      view,
      summary: context,
      coverage: completeWithinViewCoverage(r.targets.length),
    });
  }

  const selected =
    view.collection === "targets"
      ? selectViewRows(r.targets, view, undefined, (row, source_index) => ({
          ...row,
          source_index,
        }))
      : view.collection === "call_sites"
        ? selectViewRows(
            r.call_sites,
            view,
            undefined,
            (row, source_index) => ({
              ...row,
              source_index,
            }),
          )
        : selectViewRows(
            r.anomalies,
            view,
            undefined,
            (anomaly, source_index) => ({ anomaly, source_index }),
          );

  return ok({
    ...shared,
    kind: "firmware-call-targets" as const,
    view,
    call_targets: context,
    ...selectedViewPage(view.offset, selected),
  });
};
