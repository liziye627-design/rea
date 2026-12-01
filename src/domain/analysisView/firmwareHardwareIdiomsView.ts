import { z } from "zod";
import { firmwareHardwareIdiomsReportSchema } from "../firmware/firmwareHardwareIdioms.js";
import { ok } from "../result.js";
import type { AnalysisViewParent } from "./analysisViewParent.js";
import { createAnalysisViewResultReader } from "./analysisViewParent.js";
import {
  assertOwnedView,
  type AdmittedView,
  type SummaryAnalysisView,
} from "./analysisViewShape.js";
import { invalidAnalysisView } from "./analysisViewErrors.js";
import {
  boundedViewLimitations,
  completeWithinViewCoverage,
  selectedViewPage,
} from "./analysisViewCoverage.js";
import { selectViewRows } from "./selectViewRows.js";

export const firmwareHardwareIdiomsViewRequestSchema = z.strictObject({
  kind: z.literal("firmware-hardware-idioms"),
  collection: z.enum(["peripherals", "idioms", "anomalies"]),
  offset: z.int().nonnegative().default(0),
  limit: z.int().positive().max(1024).default(64),
});

const sourceIndex = { source_index: z.int().nonnegative() };

export const firmwareHardwareIdiomsViewItemsSchema = z.union([
  z.array(
    firmwareHardwareIdiomsReportSchema.shape.peripherals.element.extend(
      sourceIndex,
    ),
  ),
  z.array(
    firmwareHardwareIdiomsReportSchema.shape.idioms.element.extend(sourceIndex),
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
  target_language,
  scan_range,
  coverage,
  counts,
  svd_profile,
} = firmwareHardwareIdiomsReportSchema.shape;

export const firmwareHardwareIdiomsSummarySchema = z.strictObject({
  artifact,
  architecture,
  base_address,
  target_language,
  scan_range,
  coverage,
  counts,
  svd_profile,
  generated_source_bytes: z.strictObject({
    ghidra_c_types_bytes: z.int().nonnegative(),
    c11_header_bytes: z.int().nonnegative().nullable(),
    rust_module_bytes: z.int().nonnegative().nullable(),
  }),
  anomaly_count: z.int().nonnegative(),
});

const readReport = createAnalysisViewResultReader(
  firmwareHardwareIdiomsReportSchema,
);

export const projectFirmwareHardwareIdiomsView = (
  parent: AnalysisViewParent,
  view: AdmittedView,
) => {
  if (view.kind !== "summary" && view.kind !== "firmware-hardware-idioms")
    return invalidAnalysisView(
      "Firmware hardware idioms Evidence supports summary and firmware-hardware-idioms views.",
    );
  assertOwnedView<
    | SummaryAnalysisView
    | z.output<typeof firmwareHardwareIdiomsViewRequestSchema>
  >(view, "summary", "firmware-hardware-idioms");
  const parsed = readReport(parent);
  if (!parsed.ok) return parsed;
  const r = parsed.value;
  const context = {
    artifact: r.artifact,
    architecture: r.architecture,
    base_address: r.base_address,
    target_language: r.target_language,
    scan_range: r.scan_range,
    coverage: r.coverage,
    counts: r.counts,
    svd_profile: r.svd_profile,
    generated_source_bytes: {
      ghidra_c_types_bytes: Buffer.byteLength(
        r.generated_sources.ghidra_c_types,
        "utf8",
      ),
      c11_header_bytes:
        r.generated_sources.c11_header === null
          ? null
          : Buffer.byteLength(r.generated_sources.c11_header, "utf8"),
      rust_module_bytes:
        r.generated_sources.rust_module === null
          ? null
          : Buffer.byteLength(r.generated_sources.rust_module, "utf8"),
    },
    anomaly_count: r.anomalies.length,
  };
  const shared = {
    parent_evidence_id: parent.evidenceId,
    parent_operation: "rewrite_firmware_hardware_idioms" as const,
    parent_digest: parent.evidenceId.slice(3),
    artifact: { path: r.artifact.path, sha256: r.artifact.sha256 },
    limitations: boundedViewLimitations(parent, r.limitations),
    unknowns: [
      "Cross-procedural register aliases, stack-spilled MMIO pointers, DMA descriptor rings, and runtime clock/power gating state are not established from basic-block static instruction lifting alone.",
    ],
  };
  if (view.kind === "summary")
    return ok({
      ...shared,
      kind: "summary" as const,
      view,
      summary: context,
      coverage: completeWithinViewCoverage(r.idioms.length),
    });

  const selected =
    view.collection === "peripherals"
      ? selectViewRows(r.peripherals, view, undefined, (row, source_index) => ({
          ...row,
          source_index,
        }))
      : view.collection === "idioms"
        ? selectViewRows(r.idioms, view, undefined, (row, source_index) => ({
            ...row,
            source_index,
          }))
        : selectViewRows(
            r.anomalies,
            view,
            undefined,
            (anomaly, source_index) => ({ anomaly, source_index }),
          );

  return ok({
    ...shared,
    kind: "firmware-hardware-idioms" as const,
    view,
    hardware_idioms: context,
    ...selectedViewPage(view.offset, selected),
  });
};
