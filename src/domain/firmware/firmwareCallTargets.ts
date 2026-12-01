import { z } from "zod";
import type { AnalysisParameterLimit } from "../analysisSettings.js";
import { coverageStatusSchema } from "../coverage.js";
import { digestSchema } from "../digests.js";
import { absoluteLocalPathStringSchema } from "../localPath.js";

const uint = z.number().int().min(0).max(0xffff_ffff);
const hexAddress = z.string().regex(/^0x[0-9a-f]{1,16}$/u);

export const FIRMWARE_CALL_TARGET_ARCHITECTURES = [
  "arm-thumb",
  "arm-a32",
  "arm64",
  "riscv32",
  "riscv64",
  "mips32le",
  "mips32be",
] as const;

export type FirmwareCallTargetArchitecture =
  (typeof FIRMWARE_CALL_TARGET_ARCHITECTURES)[number];

export const DEFAULT_CALL_TARGETS_MAX_SCAN_BYTES = 1024 * 1024;
export const MAX_CALL_TARGETS_SCAN_BYTES = 16 * 1024 * 1024;
export const DEFAULT_CALL_TARGETS_MAX_TARGETS = 1024;
export const MAX_CALL_TARGETS_LIMIT = 16_384;
export const DEFAULT_CALL_TARGETS_MAX_CALL_SITES = 1024;
export const MAX_CALL_TARGETS_CALL_SITES_LIMIT = 16_384;
export const DEFAULT_CALL_TARGETS_MAX_DISTINCT_TARGETS = 65_536;
export const MAX_CALL_TARGETS_DISTINCT_TARGETS = 262_144;
export const DEFAULT_CALL_TARGETS_MAX_FILE_BYTES = 64 * 1024 * 1024;
export const MAX_CALL_TARGETS_FILE_BYTES = 256 * 1024 * 1024;
export const CALL_TARGET_SAMPLE_CALLERS_LIMIT = 8;

export const FIRMWARE_CALL_TARGETS_BUDGETS = {
  max_distinct_targets: {
    minimum: 16,
    maximum: MAX_CALL_TARGETS_DISTINCT_TARGETS,
    default_value: DEFAULT_CALL_TARGETS_MAX_DISTINCT_TARGETS,
    unit: "count",
  },
  max_file_bytes: {
    minimum: 4,
    maximum: MAX_CALL_TARGETS_FILE_BYTES,
    default_value: DEFAULT_CALL_TARGETS_MAX_FILE_BYTES,
    unit: "bytes",
  },
} as const;

export const firmwareCallTargetsBudgetLimit = (
  parameter: keyof typeof FIRMWARE_CALL_TARGETS_BUDGETS,
  effectiveValue: number,
): AnalysisParameterLimit => {
  const spec = FIRMWARE_CALL_TARGETS_BUDGETS[parameter];
  return {
    control_kind: "parameter",
    parameter,
    effective_value: effectiveValue,
    unit: spec.unit,
    minimum: spec.minimum,
    maximum: spec.maximum,
    default_value: spec.default_value,
    applies_at: "next_call",
  };
};

export const formatCallTargetHex = (value: bigint): string =>
  `0x${value.toString(16)}`;

export const inspectFirmwareCallTargetsInputSchema = z.strictObject({
  path: absoluteLocalPathStringSchema,
  architecture: z.enum(FIRMWARE_CALL_TARGET_ARCHITECTURES),
  base_address: z
    .string()
    .regex(/^0x[0-9A-Fa-f]{1,16}$/u)
    .default("0x0"),
  scan_offset: z.number().int().min(0).default(0),
  max_scan_bytes: z
    .number()
    .int()
    .min(4)
    .max(MAX_CALL_TARGETS_SCAN_BYTES)
    .default(DEFAULT_CALL_TARGETS_MAX_SCAN_BYTES),
  max_targets: z
    .number()
    .int()
    .min(1)
    .max(MAX_CALL_TARGETS_LIMIT)
    .default(DEFAULT_CALL_TARGETS_MAX_TARGETS),
  max_call_sites: z
    .number()
    .int()
    .min(1)
    .max(MAX_CALL_TARGETS_CALL_SITES_LIMIT)
    .default(DEFAULT_CALL_TARGETS_MAX_CALL_SITES),
  include_uncalled_prologues: z.boolean().default(false),
  in_image_only: z.boolean().default(false),
  max_distinct_targets: z
    .number()
    .int()
    .min(FIRMWARE_CALL_TARGETS_BUDGETS.max_distinct_targets.minimum)
    .max(FIRMWARE_CALL_TARGETS_BUDGETS.max_distinct_targets.maximum)
    .default(FIRMWARE_CALL_TARGETS_BUDGETS.max_distinct_targets.default_value),
  max_file_bytes: z
    .number()
    .int()
    .min(FIRMWARE_CALL_TARGETS_BUDGETS.max_file_bytes.minimum)
    .max(FIRMWARE_CALL_TARGETS_BUDGETS.max_file_bytes.maximum)
    .default(FIRMWARE_CALL_TARGETS_BUDGETS.max_file_bytes.default_value),
});

export type InspectFirmwareCallTargetsInput = z.infer<
  typeof inspectFirmwareCallTargetsInputSchema
>;

export const firmwareCallTargetIsaModeSchema = z.enum([
  "thumb",
  "arm",
  "standard",
  "mixed",
]);
export type FirmwareCallTargetIsaMode = z.infer<
  typeof firmwareCallTargetIsaModeSchema
>;

export const firmwareCallSiteSampleSchema = z.strictObject({
  caller_file_offset: uint,
  caller_address: hexAddress,
  mnemonic: z.string().min(1),
  target_address: hexAddress,
  target_file_offset: uint.nullable(),
  target_isa_mode: z.enum(["thumb", "arm", "standard"]),
  in_image: z.boolean(),
});
export type FirmwareCallSiteSample = z.infer<
  typeof firmwareCallSiteSampleSchema
>;

export const firmwareSubroutineTargetSchema = z.strictObject({
  rank: z.number().int().min(1),
  target_address: hexAddress,
  target_file_offset: uint.nullable(),
  in_image: z.boolean(),
  in_scanned_window: z.boolean(),
  target_isa_mode: firmwareCallTargetIsaModeSchema,
  incoming_call_count: z.number().int().min(0),
  has_prologue: z.boolean(),
  prologue_kind: z.string().min(1).nullable(),
  prologue_mnemonic: z.string().min(1).nullable(),
  sample_caller_addresses: z.array(hexAddress),
  omitted_caller_addresses: z.number().int().min(0),
  ghidra_seed_line: z.string().min(1).nullable(),
});
export type FirmwareSubroutineTarget = z.infer<
  typeof firmwareSubroutineTargetSchema
>;

export const firmwareCallTargetsSchema = z.strictObject({
  artifact: z.strictObject({
    path: z.string().min(1),
    sha256: digestSchema,
    bytes: uint,
  }),
  architecture: z.enum(FIRMWARE_CALL_TARGET_ARCHITECTURES),
  base_address: hexAddress,
  scan_offset: uint,
  scan_start_address: hexAddress,
  include_uncalled_prologues: z.boolean(),
  in_image_only: z.boolean(),
  decoded_instructions: z.number().int().min(0),
  scan_file_range: z.strictObject({
    start: uint,
    end: uint,
  }),
  coverage: z.strictObject({
    status: coverageStatusSchema,
    examined_bytes: uint,
    available_from_offset_bytes: uint,
  }),
  counts: z.strictObject({
    total_call_instructions: z.number().int().min(0),
    in_image_call_instructions: z.number().int().min(0),
    out_of_image_call_instructions: z.number().int().min(0),
    distinct_called_targets: z.number().int().min(0),
    prologue_confirmed_called_targets: z.number().int().min(0),
    uncalled_prologue_sites: z.number().int().min(0),
    pic_pc_materializations_skipped: z.number().int().min(0),
    eligible_targets: z.number().int().min(0),
    omitted_targets: z.number().int().min(0),
    omitted_call_sites: z.number().int().min(0),
  }),
  targets: z.array(firmwareSubroutineTargetSchema),
  call_sites: z.array(firmwareCallSiteSampleSchema),
  anomalies: z.array(z.string()),
  limitations: z.array(z.string()),
});

export type FirmwareCallTargets = z.infer<typeof firmwareCallTargetsSchema>;

export const callTargetsCountsMatch = (
  report: FirmwareCallTargets,
): boolean => {
  const c = report.counts;
  if (
    c.in_image_call_instructions + c.out_of_image_call_instructions !==
    c.total_call_instructions
  ) {
    return false;
  }
  if (c.prologue_confirmed_called_targets > c.distinct_called_targets) {
    return false;
  }
  if (report.targets.length + c.omitted_targets !== c.eligible_targets) {
    return false;
  }
  if (
    report.call_sites.length + c.omitted_call_sites >
    c.total_call_instructions
  ) {
    return false;
  }
  return true;
};
