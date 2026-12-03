import { z } from "zod";
import { firmwareStartupAndLinkerReportSchema } from "../firmware/firmwareStartupAndLinker.js";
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

export const firmwareStartupAndLinkerViewRequestSchema = z.strictObject({
  kind: z.literal("firmware-startup-and-linker"),
  collection: z.enum([
    "section_loops",
    "memory_regions",
    "early_hardware_writes",
    "anomalies",
  ]),
  offset: z.int().nonnegative().default(0),
  limit: z.int().positive().max(1024).default(64),
});

const sourceIndex = { source_index: z.int().nonnegative() };

export const firmwareStartupAndLinkerViewItemsSchema = z.union([
  z.array(
    firmwareStartupAndLinkerReportSchema.shape.section_loops.element.extend(
      sourceIndex,
    ),
  ),
  z.array(
    firmwareStartupAndLinkerReportSchema.shape.memory_regions.element.extend(
      sourceIndex,
    ),
  ),
  z.array(
    firmwareStartupAndLinkerReportSchema.shape.early_hardware_writes.element.extend(
      sourceIndex,
    ),
  ),
  z.array(
    firmwareStartupAndLinkerReportSchema.shape.anomalies.element.extend(
      sourceIndex,
    ),
  ),
]);

export const firmwareStartupAndLinkerSummarySchema =
  firmwareStartupAndLinkerReportSchema
    .pick({
      artifact: true,
      architecture: true,
      base_address: true,
      target_language: true,
      linker_format: true,
      scan_range: true,
      coverage: true,
      entry_point: true,
      counts: true,
    })
    .extend({
      generated_artifacts: z.strictObject({
        has_gnu_ld_script: z.boolean(),
        has_cargo_memory_x: z.boolean(),
        has_c11_startup_source: z.boolean(),
        has_rust_startup_source: z.boolean(),
      }),
    });

const readReport = createAnalysisViewResultReader(
  firmwareStartupAndLinkerReportSchema,
);

export const projectFirmwareStartupAndLinkerView = (
  parent: AnalysisViewParent,
  admitted: AdmittedView,
) => {
  const view = ownedView<
    | SummaryAnalysisView
    | z.output<typeof firmwareStartupAndLinkerViewRequestSchema>
  >(admitted, "summary", "firmware-startup-and-linker");
  if (view === undefined) {
    return invalidAnalysisView(
      "Firmware startup and linker Evidence supports summary and firmware-startup-and-linker views.",
    );
  }
  const parsed = readReport(parent);
  if (!parsed.ok) return parsed;
  const r = parsed.value;
  const context = {
    artifact: r.artifact,
    architecture: r.architecture,
    base_address: r.base_address,
    target_language: r.target_language,
    linker_format: r.linker_format,
    scan_range: r.scan_range,
    coverage: r.coverage,
    entry_point: r.entry_point,
    counts: r.counts,
    generated_artifacts: {
      has_gnu_ld_script: r.generated_sources.gnu_ld_script !== null,
      has_cargo_memory_x: r.generated_sources.cargo_memory_x !== null,
      has_c11_startup_source: r.generated_sources.c11_startup_source !== null,
      has_rust_startup_source: r.generated_sources.rust_startup_source !== null,
    },
  };
  const shared = {
    ...viewParentIdentity(parent, "rewrite_firmware_startup_and_linker"),
    artifact: { path: r.artifact.path, sha256: r.artifact.sha256 },
    limitations: boundedViewLimitations(parent, r.limitations),
    unknowns: [
      "Full physical Flash/SRAM die capacities beyond observed section/stack extents and compressed vendor scatter-loader decompression tables are not established from static crt0 disassembly alone.",
    ],
  };
  if (view.kind === "summary") {
    return ok({
      ...shared,
      kind: "summary" as const,
      view,
      summary: context,
      coverage: completeWithinViewCoverage(
        r.section_loops.length +
          r.memory_regions.length +
          r.early_hardware_writes.length +
          r.anomalies.length,
      ),
    });
  }

  const selected =
    view.collection === "section_loops"
      ? selectViewRows(r.section_loops, view, undefined, indexedRow)
      : view.collection === "memory_regions"
        ? selectViewRows(r.memory_regions, view, undefined, indexedRow)
        : view.collection === "early_hardware_writes"
          ? selectViewRows(r.early_hardware_writes, view, undefined, indexedRow)
          : selectViewRows(r.anomalies, view, undefined, indexedRow);

  return ok({
    ...shared,
    kind: "firmware-startup-and-linker" as const,
    view,
    startup_and_linker: context,
    ...selectedViewPage(view.offset, selected),
  });
};
