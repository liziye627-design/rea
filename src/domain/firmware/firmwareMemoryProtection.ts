import { z } from "zod";
import type { AnalysisParameterLimit } from "../analysisSettings.js";
import { knownCoverageStatusSchema } from "../coverage.js";
import { digestSchema } from "../digests.js";
import { absoluteLocalPathStringSchema } from "../localPath.js";
import {
  parameterBudgetLimitFor,
  parameterBudgetSchema,
  type ParameterBudget,
} from "../parameterBudget.js";

export const FIRMWARE_MEMORY_PROTECTION_FORMAT = "firmware-memory-protection";

export const MEMORY_PROTECTION_ARCHITECTURES = [
  "arm-thumb",
  "arm-a32",
  "riscv32",
  "riscv64",
] as const;

export const memoryProtectionArchitectureSchema = z.enum(
  MEMORY_PROTECTION_ARCHITECTURES,
);
export type MemoryProtectionArchitecture = z.infer<
  typeof memoryProtectionArchitectureSchema
>;

export const MPU_ARCHITECTURE_VARIANTS = [
  "auto",
  "armv7m_pmsav7",
  "armv8m_pmsav8",
] as const;
export const mpuArchitectureVariantSchema = z.enum(MPU_ARCHITECTURE_VARIANTS);
export type MpuArchitectureVariant = z.infer<
  typeof mpuArchitectureVariantSchema
>;

export const MEMORY_PROTECTION_TARGET_LANGUAGES = [
  "c11",
  "rust",
  "both",
] as const;
export const memoryProtectionTargetLanguageSchema = z.enum(
  MEMORY_PROTECTION_TARGET_LANGUAGES,
);
export type MemoryProtectionTargetLanguage = z.infer<
  typeof memoryProtectionTargetLanguageSchema
>;

const HEX_ADDRESS_RE = /^0x[0-9a-fA-F]{1,16}$/u;

export const MAX_MEMORY_PROTECTION_FILE_BYTES = 64 * 1024 * 1024;
export const MAX_MEMORY_PROTECTION_SVD_XML_CHARS = 8 * 1024 * 1024;

export const FIRMWARE_MEMORY_PROTECTION_BUDGETS = {
  max_file_bytes: {
    minimum: 2,
    maximum: MAX_MEMORY_PROTECTION_FILE_BYTES,
    default_value: 32 * 1024 * 1024,
    unit: "bytes",
  },
  max_scan_bytes: {
    minimum: 2,
    maximum: 4 * 1024 * 1024,
    default_value: 256 * 1024,
    unit: "bytes",
  },
  max_items: {
    minimum: 1,
    maximum: 1024,
    default_value: 256,
    unit: "count",
  },
  max_representation_bytes: {
    minimum: 2048,
    maximum: 32 * 1024 * 1024,
    default_value: 8 * 1024 * 1024,
    unit: "bytes",
  },
  max_svd_xml_nodes: {
    minimum: 16,
    maximum: 1_000_000,
    default_value: 200_000,
    unit: "count",
  },
  max_svd_expanded_chars: {
    minimum: 64,
    maximum: 16 * 1024 * 1024,
    default_value: 2 * 1024 * 1024,
    unit: "count",
  },
} as const satisfies Record<string, ParameterBudget>;

export type FirmwareMemoryProtectionBudgetParameter =
  keyof typeof FIRMWARE_MEMORY_PROTECTION_BUDGETS;

export const firmwareMemoryProtectionBudgetLimit: (
  parameter: FirmwareMemoryProtectionBudgetParameter,
  effectiveValue: number,
) => AnalysisParameterLimit = parameterBudgetLimitFor(
  FIRMWARE_MEMORY_PROTECTION_BUDGETS,
);

const hexAddressSchema = z
  .string()
  .regex(
    HEX_ADDRESS_RE,
    "base_address must be a 32-bit or 64-bit hex address such as 0x08000000",
  );

export const rewriteFirmwareMemoryProtectionInputSchema = z.strictObject({
  path: absoluteLocalPathStringSchema.describe(
    "Local bare-metal firmware binary or boot slice from which to decode ARMv7-M/ARMv8-M MPU MMIO writes or RISC-V PMP CSR configurations and lift them into C11 and Embedded Rust without executing target code.",
  ),
  architecture: memoryProtectionArchitectureSchema.describe(
    "Explicit instruction set architecture: arm-thumb, arm-a32, riscv32, or riscv64.",
  ),
  base_address: hexAddressSchema.describe(
    "Explicit load base address corresponding to file offset 0 (for example 0x08000000 for STM32 Flash or 0x80000000 for RISC-V).",
  ),
  mpu_architecture_variant: mpuArchitectureVariantSchema
    .default("auto")
    .describe(
      "Optional ARM Cortex-M MPU layout selector: auto (infer PMSAv7 vs PMSAv8 from observed MAIR/RLAR/RBAR writes), armv7m_pmsav7 (RBAR/RASR), or armv8m_pmsav8 (RBAR/RLAR/MAIR). Ignored on riscv32/riscv64.",
    ),
  target_language: memoryProtectionTargetLanguageSchema
    .default("both")
    .describe(
      "Target language(s) to synthesize: c11 (CMSIS MPU / RISC-V PMP CSR initialization), rust (#![no_std] volatile MMIO / CSR configuration), or both.",
    ),
  scan_offset: z
    .number()
    .int()
    .min(0)
    .max(MAX_MEMORY_PROTECTION_FILE_BYTES)
    .default(0)
    .describe(
      "Byte offset within the file where instruction scanning begins (default 0).",
    ),
  max_scan_bytes: parameterBudgetSchema(
    FIRMWARE_MEMORY_PROTECTION_BUDGETS.max_scan_bytes,
  ).describe(
    "Maximum instruction bytes examined starting at scan_offset (default 256 KiB, ceiling 4 MiB).",
  ),
  max_items: parameterBudgetSchema(
    FIRMWARE_MEMORY_PROTECTION_BUDGETS.max_items,
  ).describe(
    "Admission ceiling on reconstructed MPU/PMP protection regions plus detected anomalies before refusing (default 256, ceiling 1024).",
  ),
  max_representation_bytes: parameterBudgetSchema(
    FIRMWARE_MEMORY_PROTECTION_BUDGETS.max_representation_bytes,
  ).describe(
    "Maximum combined UTF-8 byte budget for synthesized C11 and Rust source strings (default 8 MiB, ceiling 32 MiB).",
  ),
  svd_xml: z
    .string()
    .min(1)
    .max(MAX_MEMORY_PROTECTION_SVD_XML_CHARS)
    .optional()
    .describe(
      "Optional CMSIS-SVD XML document (<device> root, no DOCTYPE) used to annotate protection regions with covered <peripheral> blocks.",
    ),
  max_svd_xml_nodes: parameterBudgetSchema(
    FIRMWARE_MEMORY_PROTECTION_BUDGETS.max_svd_xml_nodes,
  ).describe("Maximum XML nodes parsed when svd_xml is supplied."),
  max_svd_expanded_chars: parameterBudgetSchema(
    FIRMWARE_MEMORY_PROTECTION_BUDGETS.max_svd_expanded_chars,
  ).describe(
    "Maximum expanded XML entity characters admitted when svd_xml is supplied.",
  ),
  max_file_bytes: parameterBudgetSchema(
    FIRMWARE_MEMORY_PROTECTION_BUDGETS.max_file_bytes,
  ).describe(
    "Maximum firmware file size in bytes accepted for reading (default 32 MiB, ceiling 64 MiB).",
  ),
});

export type RewriteFirmwareMemoryProtectionInput = z.infer<
  typeof rewriteFirmwareMemoryProtectionInputSchema
>;

export const protectionMechanismSchema = z.enum([
  "armv7m_mpu",
  "armv8m_mpu",
  "armv8m_mpu_ns",
  "riscv_pmp",
]);
export type ProtectionMechanism = z.infer<typeof protectionMechanismSchema>;

export const accessPermissionSummarySchema = z.enum([
  "none",
  "ro",
  "wo",
  "rw",
  "rx",
  "wx",
  "rwx",
  "rwx_mmode_bypass",
]);
export type AccessPermissionSummary = z.infer<
  typeof accessPermissionSummarySchema
>;

export const memoryAttributeKindSchema = z.enum([
  "strongly_ordered",
  "device_shared",
  "device_non_shared",
  "normal_write_through",
  "normal_write_back_no_alloc",
  "normal_write_back_rw_alloc",
  "normal_non_cacheable",
  "normal_cacheable",
  "pmp_physical",
  "custom",
]);
export type MemoryAttributeKind = z.infer<typeof memoryAttributeKindSchema>;

export const pmpAddressingModeSchema = z.enum(["OFF", "TOR", "NA4", "NAPOT"]);
export type PmpAddressingMode = z.infer<typeof pmpAddressingModeSchema>;

export const memoryProtectionRegionSchema = z.strictObject({
  region_index: z.number().int().nonnegative(),
  mechanism: protectionMechanismSchema,
  enabled: z.boolean(),
  locked: z.boolean(),
  addressing_mode: pmpAddressingModeSchema.nullable(),
  base_address: z.string().regex(HEX_ADDRESS_RE),
  end_address_inclusive: z.string().regex(HEX_ADDRESS_RE),
  size_bytes: z.string().regex(/^[0-9]+$/u),
  subregion_disable_mask: z
    .string()
    .regex(/^0x[0-9a-f]{2}$/u)
    .nullable(),
  privileged_permissions: accessPermissionSummarySchema,
  unprivileged_permissions: accessPermissionSummarySchema,
  readable: z.boolean(),
  writable: z.boolean(),
  executable: z.boolean(),
  shareable: z.boolean().nullable(),
  memory_attribute: memoryAttributeKindSchema,
  raw_registers: z.record(z.string(), z.string().regex(HEX_ADDRESS_RE)),
  covered_peripherals: z.array(z.string()),
  configured_at_address: z.string().regex(HEX_ADDRESS_RE),
});
export type MemoryProtectionRegion = z.infer<
  typeof memoryProtectionRegionSchema
>;

export const memoryProtectionAnomalyKindSchema = z.enum([
  "writable_and_executable_region",
  "overlapping_protection_regions",
  "unlocked_pmp_mmode_bypass",
  "reserved_pmp_rw_encoding",
  "unaligned_mpu_region_base",
  "invalid_mpu_region_size",
  "invalid_pmp_tor_bounds",
  "illegal_rv64_odd_pmpcfg_csr",
  "disabled_mpu_with_configured_regions",
  "missing_mpu_barrier_sequence",
]);
export type MemoryProtectionAnomalyKind = z.infer<
  typeof memoryProtectionAnomalyKindSchema
>;

export const memoryProtectionAnomalySchema = z.strictObject({
  kind: memoryProtectionAnomalyKindSchema,
  severity: z.enum(["high", "medium", "low"]),
  region_indices: z.array(z.number().int().nonnegative()),
  instruction_address: z.string().regex(HEX_ADDRESS_RE).nullable(),
  summary: z.string().min(1),
});
export type MemoryProtectionAnomaly = z.infer<
  typeof memoryProtectionAnomalySchema
>;

export const mpuControllerStateSchema = z.strictObject({
  observed: z.boolean(),
  mechanism: protectionMechanismSchema.nullable(),
  mpu_enabled: z.boolean().nullable(),
  hardfault_nmi_mpu_enabled: z.boolean().nullable(),
  privileged_background_map_enabled: z.boolean().nullable(),
  mair0: z.string().regex(HEX_ADDRESS_RE).nullable(),
  mair1: z.string().regex(HEX_ADDRESS_RE).nullable(),
  barriers_observed: z.strictObject({
    dsb: z.boolean(),
    isb: z.boolean(),
    fence_i: z.boolean(),
  }),
});
export type MpuControllerState = z.infer<typeof mpuControllerStateSchema>;

export const firmwareMemoryProtectionReportSchema = z.strictObject({
  artifact: z.strictObject({
    path: z.string().min(1),
    sha256: digestSchema,
    size_bytes: z.number().int().nonnegative(),
  }),
  architecture: memoryProtectionArchitectureSchema,
  base_address: z.string().regex(HEX_ADDRESS_RE),
  mpu_architecture_variant: mpuArchitectureVariantSchema,
  resolved_mechanism: protectionMechanismSchema.nullable(),
  target_language: memoryProtectionTargetLanguageSchema,
  scan_range: z.strictObject({
    start: z.number().int().nonnegative(),
    end: z.number().int().nonnegative(),
  }),
  coverage: z.strictObject({
    status: knownCoverageStatusSchema,
    examined_bytes: z.number().int().nonnegative(),
    decoded_instructions: z.number().int().nonnegative(),
    observed_protection_writes: z.number().int().nonnegative(),
  }),
  svd_profile: z
    .strictObject({
      device_name: z.string().nullable(),
      peripheral_count: z.number().int().nonnegative(),
    })
    .nullable(),
  controller_state: mpuControllerStateSchema,
  counts: z.strictObject({
    region_count: z.number().int().nonnegative(),
    enabled_region_count: z.number().int().nonnegative(),
    wx_violation_count: z.number().int().nonnegative(),
    anomaly_count: z.number().int().nonnegative(),
  }),
  regions: z.array(memoryProtectionRegionSchema),
  anomalies: z.array(memoryProtectionAnomalySchema),
  generated_sources: z.strictObject({
    c11_mpu_pmp_source: z.string().nullable(),
    rust_mpu_pmp_source: z.string().nullable(),
  }),
  limitations: z.array(z.string()),
});

export type FirmwareMemoryProtectionReport = z.infer<
  typeof firmwareMemoryProtectionReportSchema
>;
