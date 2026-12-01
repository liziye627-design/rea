import { z } from "zod";
import { firmwareDmaBusTransfersReportSchema } from "../firmware/firmwareDmaBusTransfers.js";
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

export const firmwareDmaBusTransfersViewRequestSchema = z.strictObject({
  kind: z.literal("firmware-dma-bus-transfers"),
  collection: z.enum(["controllers", "transfers", "anomalies"]),
  offset: z.int().nonnegative().default(0),
  limit: z.int().positive().max(1024).default(64),
});

const sourceIndex = { source_index: z.int().nonnegative() };

export const firmwareDmaBusTransfersViewItemsSchema = z.union([
  z.array(
    firmwareDmaBusTransfersReportSchema.shape.controllers.element.extend(
      sourceIndex,
    ),
  ),
  z.array(
    firmwareDmaBusTransfersReportSchema.shape.transfers.element.extend(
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
  scan_range,
  coverage,
  counts,
  svd_profile,
} = firmwareDmaBusTransfersReportSchema.shape;

export const firmwareDmaBusTransfersSummarySchema = z.strictObject({
  artifact,
  architecture,
  base_address,
  target_language,
  scan_range,
  coverage,
  counts,
  svd_profile,
  generated_source_bytes: z.strictObject({
    c11_hal_header_bytes: z.int().nonnegative().nullable(),
    rust_embedded_hal_module_bytes: z.int().nonnegative().nullable(),
  }),
  anomaly_count: z.int().nonnegative(),
});

const readReport = createAnalysisViewResultReader(
  firmwareDmaBusTransfersReportSchema,
);

export const projectFirmwareDmaBusTransfersView = (
  parent: AnalysisViewParent,
  view: AdmittedView,
) => {
  if (view.kind !== "summary" && view.kind !== "firmware-dma-bus-transfers")
    return invalidAnalysisView(
      "Firmware DMA and bus transfers Evidence supports summary and firmware-dma-bus-transfers views.",
    );
  assertOwnedView<
    | SummaryAnalysisView
    | z.output<typeof firmwareDmaBusTransfersViewRequestSchema>
  >(view, "summary", "firmware-dma-bus-transfers");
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
      c11_hal_header_bytes:
        r.generated_sources.c11_hal_header === null
          ? null
          : Buffer.byteLength(r.generated_sources.c11_hal_header, "utf8"),
      rust_embedded_hal_module_bytes:
        r.generated_sources.rust_embedded_hal_module === null
          ? null
          : Buffer.byteLength(
              r.generated_sources.rust_embedded_hal_module,
              "utf8",
            ),
    },
    anomaly_count: r.anomalies.length,
  };
  const shared = {
    parent_evidence_id: parent.evidenceId,
    parent_operation: "rewrite_firmware_dma_and_bus_transfers" as const,
    parent_digest: parent.evidenceId.slice(3),
    artifact: { path: r.artifact.path, sha256: r.artifact.sha256 },
    limitations: boundedViewLimitations(parent, r.limitations),
    unknowns: [
      "Runtime SRAM buffer payloads referenced by DMA memory pointers, external GPIO chip-select toggling on SPI buses, and bus clock-tree frequencies driving prescalers are not established from static controller register writes alone.",
    ],
  };
  if (view.kind === "summary")
    return ok({
      ...shared,
      kind: "summary" as const,
      view,
      summary: context,
      coverage: completeWithinViewCoverage(r.transfers.length),
    });

  const selected =
    view.collection === "controllers"
      ? selectViewRows(r.controllers, view, undefined, (row, source_index) => ({
          ...row,
          source_index,
        }))
      : view.collection === "transfers"
        ? selectViewRows(r.transfers, view, undefined, (row, source_index) => ({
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
    kind: "firmware-dma-bus-transfers" as const,
    view,
    dma_and_bus: context,
    ...selectedViewPage(view.offset, selected),
  });
};
