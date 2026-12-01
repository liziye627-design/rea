import { z } from "zod";
import { firmwareClockPinmuxReportSchema } from "../firmware/firmwareClockPinmux.js";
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

export const firmwareClockPinmuxViewRequestSchema = z.strictObject({
  kind: z.literal("firmware-clock-pinmux"),
  collection: z.enum(["clock_domains", "pin_configs", "anomalies"]),
  offset: z.int().nonnegative().default(0),
  limit: z.int().positive().max(1024).default(64),
});

const sourceIndex = { source_index: z.int().nonnegative() };

export const firmwareClockPinmuxViewItemsSchema = z.union([
  z.array(
    firmwareClockPinmuxReportSchema.shape.clock_domains.element.extend(
      sourceIndex,
    ),
  ),
  z.array(
    firmwareClockPinmuxReportSchema.shape.pin_configs.element.extend(
      sourceIndex,
    ),
  ),
  z.array(
    firmwareClockPinmuxReportSchema.shape.anomalies.element.extend(sourceIndex),
  ),
]);

const {
  artifact,
  architecture,
  base_address,
  target_language,
  external_crystal_hz,
  scan_range,
  coverage,
  svd_profile,
  counts,
  pll,
} = firmwareClockPinmuxReportSchema.shape;

export const firmwareClockPinmuxSummarySchema = z.strictObject({
  artifact,
  architecture,
  base_address,
  target_language,
  external_crystal_hz,
  scan_range,
  coverage,
  svd_profile,
  counts,
  pll,
  generated_source_bytes: z.strictObject({
    c11_clock_pinmux_source_bytes: z.int().nonnegative().nullable(),
    rust_clock_pinmux_source_bytes: z.int().nonnegative().nullable(),
  }),
});

const readReport = createAnalysisViewResultReader(
  firmwareClockPinmuxReportSchema,
);

export const projectFirmwareClockPinmuxView = (
  parent: AnalysisViewParent,
  view: AdmittedView,
) => {
  if (view.kind !== "summary" && view.kind !== "firmware-clock-pinmux")
    return invalidAnalysisView(
      "Firmware clock and pinmux Evidence supports summary and firmware-clock-pinmux views.",
    );
  assertOwnedView<
    SummaryAnalysisView | z.output<typeof firmwareClockPinmuxViewRequestSchema>
  >(view, "summary", "firmware-clock-pinmux");
  const parsed = readReport(parent);
  if (!parsed.ok) return parsed;
  const r = parsed.value;
  const context = {
    artifact: r.artifact,
    architecture: r.architecture,
    base_address: r.base_address,
    target_language: r.target_language,
    external_crystal_hz: r.external_crystal_hz,
    scan_range: r.scan_range,
    coverage: r.coverage,
    svd_profile: r.svd_profile,
    counts: r.counts,
    pll: r.pll,
    generated_source_bytes: {
      c11_clock_pinmux_source_bytes:
        r.generated_sources.c11_clock_pinmux_source === null
          ? null
          : Buffer.byteLength(
              r.generated_sources.c11_clock_pinmux_source,
              "utf8",
            ),
      rust_clock_pinmux_source_bytes:
        r.generated_sources.rust_clock_pinmux_source === null
          ? null
          : Buffer.byteLength(
              r.generated_sources.rust_clock_pinmux_source,
              "utf8",
            ),
    },
  };
  const shared = {
    parent_evidence_id: parent.evidenceId,
    parent_operation: "rewrite_firmware_clock_and_pinmux" as const,
    parent_digest: parent.evidenceId.slice(3),
    artifact: { path: r.artifact.path, sha256: r.artifact.sha256 },
    limitations: boundedViewLimitations(parent, r.limitations),
    unknowns: [
      "External crystal oscillator frequencies (unless supplied via external_crystal_hz), bootloader pre-configured clock state, and runtime dynamic frequency scaling remain unobserved from static register writes.",
    ],
  };
  if (view.kind === "summary")
    return ok({
      ...shared,
      kind: "summary" as const,
      view,
      summary: context,
      coverage: completeWithinViewCoverage(
        r.clock_domains.length + r.pin_configs.length,
      ),
    });

  const selected =
    view.collection === "clock_domains"
      ? selectViewRows(
          r.clock_domains,
          view,
          undefined,
          (row, source_index) => ({
            ...row,
            source_index,
          }),
        )
      : view.collection === "pin_configs"
        ? selectViewRows(
            r.pin_configs,
            view,
            undefined,
            (row, source_index) => ({
              ...row,
              source_index,
            }),
          )
        : selectViewRows(r.anomalies, view, undefined, (row, source_index) => ({
            ...row,
            source_index,
          }));

  return ok({
    ...shared,
    kind: "firmware-clock-pinmux" as const,
    view,
    clock_and_pinmux: context,
    ...selectedViewPage(view.offset, selected),
  });
};
