import { z } from "zod";
import type { AnalysisParameterLimit } from "../analysisSettings.js";
import { knownCoverageStatusSchema } from "../coverage.js";
import { absoluteLocalPathStringSchema } from "../localPath.js";
import {
  parameterBudgetLimitFor,
  parameterBudgetSchema,
  type ParameterBudget,
} from "../parameterBudget.js";

export const FIRMWARE_STARTUP_AND_LINKER_FORMAT =
  "firmware-startup-and-linker" as const;

export const STARTUP_ARCHITECTURES = [
  "arm-thumb",
  "arm-a32",
  "riscv32",
  "riscv64",
] as const;

export const startupArchitectureSchema = z.enum(STARTUP_ARCHITECTURES);
export type StartupArchitecture = z.infer<typeof startupArchitectureSchema>;

export const STARTUP_TARGET_LANGUAGES = [
  "c11",
  "rust",
  "both",
  "none",
] as const;
export const startupTargetLanguageSchema = z.enum(STARTUP_TARGET_LANGUAGES);
export type StartupTargetLanguage = z.infer<typeof startupTargetLanguageSchema>;

export const STARTUP_LINKER_FORMATS = [
  "gnu_ld",
  "cargo_memory_x",
  "both",
  "none",
] as const;
export const startupLinkerFormatSchema = z.enum(STARTUP_LINKER_FORMATS);
export type StartupLinkerFormat = z.infer<typeof startupLinkerFormatSchema>;

export const DEFAULT_STARTUP_MAX_FILE_BYTES = 32 * 1024 * 1024;
export const MAX_STARTUP_FILE_BYTES = 64 * 1024 * 1024;
export const DEFAULT_STARTUP_MAX_SCAN_BYTES = 256 * 1024;
export const MAX_STARTUP_SCAN_BYTES = 4 * 1024 * 1024;
export const DEFAULT_STARTUP_MAX_ITEMS = 1_024;
export const MAX_STARTUP_ITEMS = 16_384;
export const DEFAULT_STARTUP_MAX_REPRESENTATION_BYTES = 8 * 1024 * 1024;
export const MAX_STARTUP_REPRESENTATION_BYTES = 32 * 1024 * 1024;

export const FIRMWARE_STARTUP_AND_LINKER_BUDGETS = {
  max_file_bytes: {
    minimum: 4,
    maximum: MAX_STARTUP_FILE_BYTES,
    default_value: DEFAULT_STARTUP_MAX_FILE_BYTES,
    unit: "bytes",
  },
  max_scan_bytes: {
    minimum: 4,
    maximum: MAX_STARTUP_SCAN_BYTES,
    default_value: DEFAULT_STARTUP_MAX_SCAN_BYTES,
    unit: "bytes",
  },
  max_items: {
    minimum: 1,
    maximum: MAX_STARTUP_ITEMS,
    default_value: DEFAULT_STARTUP_MAX_ITEMS,
    unit: "count",
  },
  max_representation_bytes: {
    minimum: 1024,
    maximum: MAX_STARTUP_REPRESENTATION_BYTES,
    default_value: DEFAULT_STARTUP_MAX_REPRESENTATION_BYTES,
    unit: "bytes",
  },
} as const satisfies Record<string, ParameterBudget>;

export type FirmwareStartupAndLinkerBudget =
  keyof typeof FIRMWARE_STARTUP_AND_LINKER_BUDGETS;

export const firmwareStartupAndLinkerBudgetLimit: (
  parameter: FirmwareStartupAndLinkerBudget,
  effectiveValue: number,
) => AnalysisParameterLimit = parameterBudgetLimitFor(
  FIRMWARE_STARTUP_AND_LINKER_BUDGETS,
);

const hexAddressSchema = z
  .string()
  .regex(
    /^0x[0-9a-fA-F]{1,16}$/u,
    "Hex address must be prefixed with 0x and contain 1 to 16 hex digits",
  );

export const rewriteFirmwareStartupAndLinkerInputSchema = z.strictObject({
  path: absoluteLocalPathStringSchema.describe(
    "Local bare-metal firmware binary or flash dump to reconstruct crt0/Reset_Handler startup loops and linker memory regions from without executing code.",
  ),
  architecture: startupArchitectureSchema.describe(
    "Instruction set architecture: arm-thumb (Cortex-M Thumb/Thumb-2), arm-a32, riscv32, or riscv64.",
  ),
  base_address: hexAddressSchema.describe(
    "Explicit hex load base address for file offset 0 (for example 0x08000000 on STM32 or 0x80000000 on RISC-V).",
  ),
  scan_offset: z
    .int()
    .nonnegative()
    .default(0)
    .describe(
      "Instruction-aligned byte offset within path where startup decoding begins (offset 0 also inspects leading ARM M-profile vector words when architecture is arm-thumb).",
    ),
  flash_size_bytes: z
    .int()
    .positive()
    .max(0x7fff_ffff)
    .nullable()
    .default(null)
    .describe(
      "Optional total Flash aperture size in bytes for synthesized linker scripts; when null, derived_minimum uses the observed image/LMA span.",
    ),
  sram_size_bytes: z
    .int()
    .positive()
    .max(0x7fff_ffff)
    .nullable()
    .default(null)
    .describe(
      "Optional total SRAM aperture size in bytes for synthesized linker scripts; when null, derived_minimum spans observed .data/.bss/stack bounds.",
    ),
  target_language: startupTargetLanguageSchema
    .default("both")
    .describe(
      "Startup source language to synthesize: c11, rust, both, or none (omit generated startup code to save context tokens when only structured facts or linker scripts are needed).",
    ),
  linker_format: startupLinkerFormatSchema
    .default("both")
    .describe(
      "Linker script format to synthesize: gnu_ld (memory.ld), cargo_memory_x (memory.x), both, or none.",
    ),
  max_scan_bytes: parameterBudgetSchema(
    FIRMWARE_STARTUP_AND_LINKER_BUDGETS.max_scan_bytes,
  ).describe("Maximum instruction stream bytes to scan from scan_offset."),
  max_items: parameterBudgetSchema(
    FIRMWARE_STARTUP_AND_LINKER_BUDGETS.max_items,
  ).describe(
    "Maximum combined section loops, memory regions, early hardware writes, and anomalies admitted before refusing.",
  ),
  max_representation_bytes: parameterBudgetSchema(
    FIRMWARE_STARTUP_AND_LINKER_BUDGETS.max_representation_bytes,
  ).describe(
    "Maximum cumulative report and synthesized source UTF-8 representation bytes admitted before Evidence construction.",
  ),
  max_file_bytes: parameterBudgetSchema(
    FIRMWARE_STARTUP_AND_LINKER_BUDGETS.max_file_bytes,
  ).describe("Maximum firmware file size in bytes."),
});

export type RewriteFirmwareStartupAndLinkerInput = z.infer<
  typeof rewriteFirmwareStartupAndLinkerInputSchema
>;

export const startupSectionLoopSchema = z.strictObject({
  loop_id: z.string(),
  kind: z.enum(["data_copy", "bss_zero"]),
  instruction_offset: z.int().nonnegative(),
  instruction_address: z.string(),
  lma_start_address: z.string().nullable(),
  vma_start_address: z.string(),
  vma_end_address: z.string(),
  byte_length: z.int().nonnegative(),
  access_width_bytes: z.union([
    z.literal(1),
    z.literal(2),
    z.literal(4),
    z.literal(8),
  ]),
  basis: z.literal("observed_register_loop"),
});

export type StartupSectionLoop = z.infer<typeof startupSectionLoopSchema>;

export const startupMemoryRegionSchema = z.strictObject({
  name: z.enum(["FLASH", "RAM"]),
  origin_address: z.string(),
  length_bytes: z.int().positive(),
  length_basis: z.enum(["caller_supplied", "derived_minimum"]),
  attributes: z.enum(["rx", "rwx"]),
});

export type StartupMemoryRegion = z.infer<typeof startupMemoryRegionSchema>;

export const startupEarlyHardwareWriteSchema = z.strictObject({
  write_id: z.string(),
  subsystem: z.enum([
    "scb_vtor",
    "scb_cpacr_fpu",
    "scb_ccr",
    "riscv_mtvec",
    "riscv_mstatus_fs",
    "riscv_gp",
    "riscv_sp",
  ]),
  instruction_offset: z.int().nonnegative(),
  instruction_address: z.string(),
  target_register_or_address: z.string(),
  written_value: z.string(),
});

export type StartupEarlyHardwareWrite = z.infer<
  typeof startupEarlyHardwareWriteSchema
>;

export const startupAnomalyCodeSchema = z.enum([
  "initial_sp_misaligned",
  "initial_sp_outside_sram",
  "data_lma_vma_overlap",
  "unaligned_word_section_bounds",
  "fpu_instruction_before_enable",
  "vtor_misaligned",
]);

export type StartupAnomalyCode = z.infer<typeof startupAnomalyCodeSchema>;

export const startupAnomalySchema = z.strictObject({
  code: startupAnomalyCodeSchema,
  severity: z.enum(["warning", "error"]),
  instruction_address: z.string().nullable(),
  detail: z.string(),
});

export type StartupAnomaly = z.infer<typeof startupAnomalySchema>;

export const firmwareStartupAndLinkerReportSchema = z.strictObject({
  artifact: z.strictObject({
    path: z.string(),
    sha256: z.string().regex(/^[0-9a-f]{64}$/u),
    size_bytes: z.int().nonnegative(),
  }),
  architecture: startupArchitectureSchema,
  base_address: z.string(),
  target_language: startupTargetLanguageSchema,
  linker_format: startupLinkerFormatSchema,
  scan_range: z.strictObject({
    start: z.int().nonnegative(),
    end: z.int().nonnegative(),
  }),
  coverage: z.strictObject({
    status: knownCoverageStatusSchema,
    examined_bytes: z.int().nonnegative(),
    available_from_offset_bytes: z.int().nonnegative(),
  }),
  entry_point: z.strictObject({
    initial_stack_pointer: z.string().nullable(),
    reset_entry_address: z.string().nullable(),
    global_pointer_address: z.string().nullable(),
    vtor_relocated_address: z.string().nullable(),
    fpu_access_state: z.enum([
      "enabled_full",
      "enabled_privileged",
      "not_observed",
    ]),
    main_call_target: z.string().nullable(),
  }),
  section_loops: z.array(startupSectionLoopSchema),
  memory_regions: z.array(startupMemoryRegionSchema),
  early_hardware_writes: z.array(startupEarlyHardwareWriteSchema),
  anomalies: z.array(startupAnomalySchema),
  counts: z.strictObject({
    section_loop_count: z.int().nonnegative(),
    memory_region_count: z.int().nonnegative(),
    early_write_count: z.int().nonnegative(),
    anomaly_count: z.int().nonnegative(),
  }),
  generated_sources: z.strictObject({
    gnu_ld_script: z.string().nullable(),
    cargo_memory_x: z.string().nullable(),
    c11_startup_source: z.string().nullable(),
    rust_startup_source: z.string().nullable(),
  }),
  limitations: z.array(z.string()),
});

export type FirmwareStartupAndLinkerReport = z.infer<
  typeof firmwareStartupAndLinkerReportSchema
>;

export const formatStartupHex = (value: bigint): string =>
  `0x${value.toString(16)}`;
