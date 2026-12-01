import { z } from "zod";
import { firmwareStartupIsrsReportSchema } from "../firmware/firmwareStartupIsrs.js";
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

export const firmwareStartupIsrsViewRequestSchema = z.strictObject({
  kind: z.literal("firmware-startup-isrs"),
  collection: z.enum(["startup_stages", "isr_handlers", "anomalies"]),
  offset: z.int().nonnegative().default(0),
  limit: z.int().positive().max(1024).default(64),
});

const sourceIndex = { source_index: z.int().nonnegative() };

export const firmwareStartupIsrsViewItemsSchema = z.union([
  z.array(
    firmwareStartupIsrsReportSchema.shape.startup_analysis.shape.stages.element.extend(
      sourceIndex,
    ),
  ),
  z.array(
    firmwareStartupIsrsReportSchema.shape.isr_handlers.element.extend(
      sourceIndex,
    ),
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
  vector_table_offset,
  vector_table_address,
  coverage,
  counts,
  memory_layout,
  svd_profile,
} = firmwareStartupIsrsReportSchema.shape;

export const firmwareStartupIsrsSummarySchema = z.strictObject({
  artifact,
  architecture,
  base_address,
  target_language,
  vector_table_offset,
  vector_table_address,
  coverage,
  counts,
  memory_layout,
  startup_entry: z.strictObject({
    entry_address: z.string().nullable(),
    entry_file_offset: z.int().nonnegative().nullable(),
    entry_basis:
      firmwareStartupIsrsReportSchema.shape.startup_analysis.shape.entry_basis,
    fpu_enabled: z.boolean(),
    vtor_or_mtvec_configured: z.string().nullable(),
    boot_callee_count: z.int().nonnegative(),
  }),
  svd_profile,
  generated_project_bytes: z.strictObject({
    gnu_linker_script_bytes: z.int().nonnegative(),
    rust_memory_x_bytes: z.int().nonnegative(),
    c11_startup_source_bytes: z.int().nonnegative().nullable(),
    rust_rt_source_bytes: z.int().nonnegative().nullable(),
  }),
  anomaly_count: z.int().nonnegative(),
});

const readReport = createAnalysisViewResultReader(
  firmwareStartupIsrsReportSchema,
);

export const projectFirmwareStartupIsrsView = (
  parent: AnalysisViewParent,
  view: AdmittedView,
) => {
  if (view.kind !== "summary" && view.kind !== "firmware-startup-isrs")
    return invalidAnalysisView(
      "Firmware startup and ISRs Evidence supports summary and firmware-startup-isrs views.",
    );
  assertOwnedView<
    SummaryAnalysisView | z.output<typeof firmwareStartupIsrsViewRequestSchema>
  >(view, "summary", "firmware-startup-isrs");
  const parsed = readReport(parent);
  if (!parsed.ok) return parsed;
  const r = parsed.value;
  const context = {
    artifact: r.artifact,
    architecture: r.architecture,
    base_address: r.base_address,
    target_language: r.target_language,
    vector_table_offset: r.vector_table_offset,
    vector_table_address: r.vector_table_address,
    coverage: r.coverage,
    counts: r.counts,
    memory_layout: r.memory_layout,
    startup_entry: {
      entry_address: r.startup_analysis.entry_address,
      entry_file_offset: r.startup_analysis.entry_file_offset,
      entry_basis: r.startup_analysis.entry_basis,
      fpu_enabled: r.startup_analysis.fpu_enabled,
      vtor_or_mtvec_configured: r.startup_analysis.vtor_or_mtvec_configured,
      boot_callee_count: r.startup_analysis.boot_callees.length,
    },
    svd_profile: r.svd_profile,
    generated_project_bytes: {
      gnu_linker_script_bytes: Buffer.byteLength(
        r.generated_project.gnu_linker_script,
        "utf8",
      ),
      rust_memory_x_bytes: Buffer.byteLength(
        r.generated_project.rust_memory_x,
        "utf8",
      ),
      c11_startup_source_bytes:
        r.generated_project.c11_startup_source === null
          ? null
          : Buffer.byteLength(r.generated_project.c11_startup_source, "utf8"),
      rust_rt_source_bytes:
        r.generated_project.rust_rt_source === null
          ? null
          : Buffer.byteLength(r.generated_project.rust_rt_source, "utf8"),
    },
    anomaly_count: r.anomalies.length,
  };
  const shared = {
    parent_evidence_id: parent.evidenceId,
    parent_operation: "synthesize_firmware_startup_and_isrs" as const,
    parent_digest: parent.evidenceId.slice(3),
    artifact: { path: r.artifact.path, sha256: r.artifact.sha256 },
    limitations: boundedViewLimitations(parent, r.limitations),
    unknowns: [
      "Total physical Flash and SRAM bank capacities beyond observed image/stack/.data/.bss bounds, runtime VTOR/mtvec remapping after boot, and interrupt priorities configured in application code are not established from startup/vector bytes alone.",
    ],
  };
  if (view.kind === "summary")
    return ok({
      ...shared,
      kind: "summary" as const,
      view,
      summary: context,
      coverage: completeWithinViewCoverage(r.isr_handlers.length),
    });

  const selected =
    view.collection === "startup_stages"
      ? selectViewRows(
          r.startup_analysis.stages,
          view,
          undefined,
          (row, source_index) => ({ ...row, source_index }),
        )
      : view.collection === "isr_handlers"
        ? selectViewRows(
            r.isr_handlers,
            view,
            undefined,
            (row, source_index) => ({ ...row, source_index }),
          )
        : selectViewRows(
            r.anomalies,
            view,
            undefined,
            (anomaly, source_index) => ({ anomaly, source_index }),
          );

  return ok({
    ...shared,
    kind: "firmware-startup-isrs" as const,
    view,
    startup_and_isrs: context,
    ...selectedViewPage(view.offset, selected),
  });
};
