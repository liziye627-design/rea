import { z } from "zod";
import { firmwareMemoryProtectionReportSchema } from "../firmware/firmwareMemoryProtection.js";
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
import { viewParentIdentity } from "./viewParentIdentity.js";

export const firmwareMemoryProtectionViewRequestSchema = z.strictObject({
  kind: z.literal("firmware-memory-protection"),
  collection: z.enum(["regions", "anomalies"]),
  offset: z.int().nonnegative().default(0),
  limit: z.int().positive().max(1024).default(64),
});

const sourceIndex = { source_index: z.int().nonnegative() };

export const firmwareMemoryProtectionViewItemsSchema = z.union([
  z.array(
    firmwareMemoryProtectionReportSchema.shape.regions.element.extend(
      sourceIndex,
    ),
  ),
  z.array(
    firmwareMemoryProtectionReportSchema.shape.anomalies.element.extend(
      sourceIndex,
    ),
  ),
]);

const {
  artifact,
  architecture,
  base_address,
  mpu_architecture_variant,
  resolved_mechanism,
  target_language,
  scan_range,
  coverage,
  svd_profile,
  controller_state,
  counts,
} = firmwareMemoryProtectionReportSchema.shape;

export const firmwareMemoryProtectionSummarySchema = z.strictObject({
  artifact,
  architecture,
  base_address,
  mpu_architecture_variant,
  resolved_mechanism,
  target_language,
  scan_range,
  coverage,
  svd_profile,
  controller_state,
  counts,
  generated_c11_available: z.boolean(),
  generated_rust_available: z.boolean(),
});

const readReport = createAnalysisViewResultReader(
  firmwareMemoryProtectionReportSchema,
);

export const projectFirmwareMemoryProtectionView = (
  parent: AnalysisViewParent,
  view: AdmittedView,
) => {
  if (view.kind !== "summary" && view.kind !== "firmware-memory-protection") {
    return invalidAnalysisView(
      "Firmware memory protection Evidence supports summary and firmware-memory-protection views.",
    );
  }
  assertOwnedView<
    | SummaryAnalysisView
    | z.output<typeof firmwareMemoryProtectionViewRequestSchema>
  >(view, "summary", "firmware-memory-protection");

  const parsed = readReport(parent);
  if (!parsed.ok) return parsed;
  const r = parsed.value;

  const context = {
    artifact: r.artifact,
    architecture: r.architecture,
    base_address: r.base_address,
    mpu_architecture_variant: r.mpu_architecture_variant,
    resolved_mechanism: r.resolved_mechanism,
    target_language: r.target_language,
    scan_range: r.scan_range,
    coverage: r.coverage,
    svd_profile: r.svd_profile,
    controller_state: r.controller_state,
    counts: r.counts,
    generated_c11_available: r.generated_sources.c11_mpu_pmp_source !== null,
    generated_rust_available: r.generated_sources.rust_mpu_pmp_source !== null,
  };

  const shared = {
    ...viewParentIdentity(parent, "rewrite_firmware_memory_protection"),
    artifact: { path: r.artifact.path, sha256: r.artifact.sha256 },
    limitations: boundedViewLimitations(parent, r.limitations),
    unknowns: [
      "Runtime RTOS task-switch MPU table swaps, S-mode page tables (satp), and dynamic hardware lock state changes after boot are not established from static image bytes alone.",
    ],
  };

  if (view.kind === "summary") {
    return ok({
      ...shared,
      kind: "summary" as const,
      view,
      summary: context,
      coverage: completeWithinViewCoverage(
        r.regions.length + r.anomalies.length,
      ),
    });
  }

  const selected =
    view.collection === "regions"
      ? selectViewRows(r.regions, view, undefined, (row, source_index) => ({
          ...row,
          source_index,
        }))
      : selectViewRows(r.anomalies, view, undefined, (row, source_index) => ({
          ...row,
          source_index,
        }));

  return ok({
    ...shared,
    kind: "firmware-memory-protection" as const,
    view,
    memory_protection: context,
    ...selectedViewPage(view.offset, selected),
  });
};
