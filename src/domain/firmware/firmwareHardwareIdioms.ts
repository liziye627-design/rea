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

export const FIRMWARE_HARDWARE_IDIOM_ARCHITECTURES = [
  "arm-thumb",
  "arm-a32",
  "arm64",
  "riscv32",
  "riscv64",
] as const;

export const firmwareHardwareIdiomArchSchema = z.enum(
  FIRMWARE_HARDWARE_IDIOM_ARCHITECTURES,
);
export type FirmwareHardwareIdiomArch = z.infer<
  typeof firmwareHardwareIdiomArchSchema
>;

export const FIRMWARE_TARGET_LANGUAGES = ["c11", "rust", "both"] as const;
export const firmwareTargetLanguageSchema = z.enum(FIRMWARE_TARGET_LANGUAGES);
export type FirmwareTargetLanguage = z.infer<
  typeof firmwareTargetLanguageSchema
>;

export const DEFAULT_HW_IDIOM_MAX_FILE_BYTES = 32 * 1024 * 1024;
export const MAX_HW_IDIOM_FILE_BYTES = 64 * 1024 * 1024;
export const DEFAULT_HW_IDIOM_MAX_SCAN_BYTES = 256 * 1024;
export const MAX_HW_IDIOM_SCAN_BYTES = 4 * 1024 * 1024;
export const DEFAULT_HW_IDIOM_MAX_IDIOMS = 4096;
export const MAX_HW_IDIOM_IDIOMS = 32_768;
export const DEFAULT_HW_IDIOM_MAX_REPRESENTATION_BYTES = 8 * 1024 * 1024;
export const MAX_HW_IDIOM_REPRESENTATION_BYTES = 32 * 1024 * 1024;
export const DEFAULT_HW_IDIOM_SVD_XML_NODES = 200_000;
export const MAX_HW_IDIOM_SVD_XML_NODES = 1_000_000;
export const DEFAULT_HW_IDIOM_SVD_EXPANDED_CHARS = 2 * 1024 * 1024;
export const MAX_HW_IDIOM_SVD_EXPANDED_CHARS = 16 * 1024 * 1024;
export const MAX_HW_IDIOM_SVD_XML_CHARS = 8 * 1024 * 1024;

export const FIRMWARE_HARDWARE_IDIOM_BUDGETS = {
  max_file_bytes: {
    minimum: 2,
    maximum: MAX_HW_IDIOM_FILE_BYTES,
    default_value: DEFAULT_HW_IDIOM_MAX_FILE_BYTES,
    unit: "bytes",
  },
  max_scan_bytes: {
    minimum: 2,
    maximum: MAX_HW_IDIOM_SCAN_BYTES,
    default_value: DEFAULT_HW_IDIOM_MAX_SCAN_BYTES,
    unit: "bytes",
  },
  max_idioms: {
    minimum: 1,
    maximum: MAX_HW_IDIOM_IDIOMS,
    default_value: DEFAULT_HW_IDIOM_MAX_IDIOMS,
    unit: "count",
  },
  max_representation_bytes: {
    minimum: 2048,
    maximum: MAX_HW_IDIOM_REPRESENTATION_BYTES,
    default_value: DEFAULT_HW_IDIOM_MAX_REPRESENTATION_BYTES,
    unit: "bytes",
  },
  max_svd_xml_nodes: {
    minimum: 16,
    maximum: MAX_HW_IDIOM_SVD_XML_NODES,
    default_value: DEFAULT_HW_IDIOM_SVD_XML_NODES,
    unit: "count",
  },
  max_svd_expanded_chars: {
    minimum: 64,
    maximum: MAX_HW_IDIOM_SVD_EXPANDED_CHARS,
    default_value: DEFAULT_HW_IDIOM_SVD_EXPANDED_CHARS,
    unit: "count",
  },
} as const satisfies Record<string, ParameterBudget>;

export type FirmwareHardwareIdiomBudgetParameter =
  keyof typeof FIRMWARE_HARDWARE_IDIOM_BUDGETS;

export const firmwareHardwareIdiomBudgetLimit: (
  parameter: FirmwareHardwareIdiomBudgetParameter,
  effectiveValue: number,
) => AnalysisParameterLimit = parameterBudgetLimitFor(
  FIRMWARE_HARDWARE_IDIOM_BUDGETS,
);

const hexAddressStringSchema = z
  .string()
  .regex(
    /^0x[0-9a-fA-F]{1,16}$/u,
    "base_address must be a 32-bit or 64-bit hex address such as 0x08000000",
  );

export const rewriteFirmwareHardwareIdiomsInputSchema = z.strictObject({
  path: absoluteLocalPathStringSchema.describe(
    "Local firmware binary or bare-metal driver slice to lift into C11 and/or Embedded Rust hardware bindings without executing it.",
  ),
  architecture: firmwareHardwareIdiomArchSchema.describe(
    "Explicit instruction set architecture: arm-thumb (Cortex-M Thumb/Thumb-2 including bit-band aliases), arm-a32, arm64, riscv32, or riscv64.",
  ),
  base_address: hexAddressStringSchema.describe(
    "Explicit load base address corresponding to file offset 0 (for example 0x08000000 or 0x80000000).",
  ),
  target_language: firmwareTargetLanguageSchema
    .default("both")
    .describe(
      "Target language(s) to synthesize: c11 (volatile structs, _Static_assert offsets, CMSIS/RMW statements), rust (#![no_std] #[repr(C)] volatile MMIO structs and intrinsic calls), or both.",
    ),
  scan_offset: z
    .number()
    .int()
    .min(0)
    .max(MAX_HW_IDIOM_FILE_BYTES)
    .default(0)
    .describe(
      "Byte offset within the file where instruction scanning begins (default 0).",
    ),
  max_scan_bytes: parameterBudgetSchema(
    FIRMWARE_HARDWARE_IDIOM_BUDGETS.max_scan_bytes,
  ).describe(
    "Maximum instruction bytes examined starting at scan_offset (default 256 KiB, ceiling 4 MiB).",
  ),
  max_idioms: parameterBudgetSchema(
    FIRMWARE_HARDWARE_IDIOM_BUDGETS.max_idioms,
  ).describe(
    "Admission ceiling on lifted hardware idioms before refusing unbounded expansion (default 4096, ceiling 32768).",
  ),
  max_representation_bytes: parameterBudgetSchema(
    FIRMWARE_HARDWARE_IDIOM_BUDGETS.max_representation_bytes,
  ).describe(
    "Admission ceiling on synthesized C11/Rust/Ghidra source text and structured idiom records in bytes (default 8 MiB, ceiling 32 MiB).",
  ),
  svd_xml: z
    .string()
    .min(1)
    .max(MAX_HW_IDIOM_SVD_XML_CHARS)
    .optional()
    .describe(
      "Optional inline CMSIS-SVD XML (<device> root, no DOCTYPE) supplying peripheral base addresses, register names, access qualifiers, and named bitfields.",
    ),
  max_svd_xml_nodes: parameterBudgetSchema(
    FIRMWARE_HARDWARE_IDIOM_BUDGETS.max_svd_xml_nodes,
  ).describe(
    "Maximum XML DOM nodes admitted when parsing svd_xml (default 200000).",
  ),
  max_svd_expanded_chars: parameterBudgetSchema(
    FIRMWARE_HARDWARE_IDIOM_BUDGETS.max_svd_expanded_chars,
  ).describe(
    "Maximum expanded CMSIS-SVD peripheral, register, and bitfield character budget (default 2 MiB).",
  ),
  max_file_bytes: parameterBudgetSchema(
    FIRMWARE_HARDWARE_IDIOM_BUDGETS.max_file_bytes,
  ).describe(
    "Whole-file admission ceiling in bytes (default 32 MiB, ceiling 64 MiB).",
  ),
});

export type RewriteFirmwareHardwareIdiomsInput = z.infer<
  typeof rewriteFirmwareHardwareIdiomsInputSchema
>;

export const HARDWARE_IDIOM_KINDS = [
  "mmio_read_modify_write",
  "cortex_m_bitband_write",
  "mmio_status_poll_loop",
  "mmio_register_access",
  "cpu_control_intrinsic",
] as const;
export type HardwareIdiomKind = (typeof HARDWARE_IDIOM_KINDS)[number];

export const synthesizedBitfieldSchema = z.strictObject({
  name: z.string().min(1),
  bit_offset: z.number().int().min(0).max(63),
  bit_width: z.number().int().min(1).max(64),
  mask_hex: z.string().min(3),
  provenance: z.enum(["explicit_svd", "observed_mask"]),
});
export type SynthesizedBitfield = z.infer<typeof synthesizedBitfieldSchema>;

export const synthesizedRegisterMemberSchema = z.strictObject({
  name: z.string().min(1),
  offset_bytes: z.number().int().min(0),
  offset_hex: z.string().min(3),
  size_bytes: z.union([z.literal(1), z.literal(2), z.literal(4), z.literal(8)]),
  access_widths_bytes: z.array(
    z.union([z.literal(1), z.literal(2), z.literal(4), z.literal(8)]),
  ),
  svd_access: z
    .enum([
      "read-only",
      "write-only",
      "read-write",
      "writeOnce",
      "read-writeOnce",
    ])
    .nullable(),
  observed_access: z.enum(["none", "read_only", "write_only", "read_write"]),
  provenance: z.enum(["explicit_svd", "observed_access"]),
  bitfields: z.array(synthesizedBitfieldSchema),
});
export type SynthesizedRegisterMember = z.infer<
  typeof synthesizedRegisterMemberSchema
>;

export const synthesizedPeripheralBindingSchema = z.strictObject({
  peripheral_name: z.string().min(1),
  c_type_name: z.string().min(1),
  rust_struct_name: z.string().min(1),
  base_address: z.string().min(3),
  span_bytes: z.number().int().min(1),
  attribution_basis: z.enum([
    "explicit_svd",
    "architecture_manual",
    "address_map_convention",
  ]),
  observed_idiom_count: z.number().int().min(1),
  registers: z.array(synthesizedRegisterMemberSchema),
  ghidra_c_struct: z.string().min(1),
  c11_binding: z.string().nullable(),
  rust_binding: z.string().nullable(),
});
export type SynthesizedPeripheralBinding = z.infer<
  typeof synthesizedPeripheralBindingSchema
>;

export const liftedHardwareIdiomSchema = z.strictObject({
  idiom_index: z.number().int().min(0),
  kind: z.enum(HARDWARE_IDIOM_KINDS),
  confidence: z.enum(["observed", "derived", "inferred"]),
  start_file_offset: z.number().int().min(0),
  end_file_offset: z.number().int().min(1),
  start_address: z.string().min(3),
  instruction_mnemonics: z.array(z.string().min(1)).min(1),
  target_peripheral: z.string().nullable(),
  target_register: z.string().nullable(),
  target_address: z.string().nullable(),
  access_width_bytes: z
    .union([z.literal(1), z.literal(2), z.literal(4), z.literal(8)])
    .nullable(),
  operation_summary: z.string().min(1),
  bitmask_hex: z.string().nullable(),
  matched_bitfields: z.array(z.string().min(1)),
  c11_statement: z.string().nullable(),
  rust_statement: z.string().nullable(),
});
export type LiftedHardwareIdiom = z.infer<typeof liftedHardwareIdiomSchema>;

export const firmwareHardwareIdiomsReportSchema = z.strictObject({
  artifact: z.strictObject({
    path: z.string().min(1),
    sha256: digestSchema,
    bytes: z.number().int().min(0),
  }),
  architecture: firmwareHardwareIdiomArchSchema,
  base_address: z.string().min(3),
  target_language: firmwareTargetLanguageSchema,
  scan_range: z.strictObject({
    start: z.number().int().min(0),
    end: z.number().int().min(0),
  }),
  coverage: z.strictObject({
    status: knownCoverageStatusSchema,
    examined_bytes: z.number().int().min(0),
    available_from_offset_bytes: z.number().int().min(0),
  }),
  counts: z.strictObject({
    decoded_instructions: z.number().int().min(0),
    synthesized_peripherals: z.number().int().min(0),
    total_idioms: z.number().int().min(0),
    rmw_idioms: z.number().int().min(0),
    bitband_idioms: z.number().int().min(0),
    poll_loop_idioms: z.number().int().min(0),
    mmio_access_idioms: z.number().int().min(0),
    cpu_intrinsic_idioms: z.number().int().min(0),
  }),
  svd_profile: z.strictObject({
    supplied: z.boolean(),
    matched_peripheral_count: z.number().int().min(0),
    matched_bitfield_count: z.number().int().min(0),
  }),
  peripherals: z.array(synthesizedPeripheralBindingSchema),
  idioms: z.array(liftedHardwareIdiomSchema),
  generated_sources: z.strictObject({
    ghidra_c_types: z.string(),
    c11_header: z.string().nullable(),
    rust_module: z.string().nullable(),
  }),
  anomalies: z.array(z.string()),
  limitations: z.array(z.string()),
});

export type FirmwareHardwareIdiomsReport = z.infer<
  typeof firmwareHardwareIdiomsReportSchema
>;

export const firmwareHardwareIdiomsCountsMatch = (
  report: FirmwareHardwareIdiomsReport,
): boolean => {
  const c = report.counts;
  if (c.synthesized_peripherals !== report.peripherals.length) return false;
  if (c.total_idioms !== report.idioms.length) return false;
  const sumKinds =
    c.rmw_idioms +
    c.bitband_idioms +
    c.poll_loop_idioms +
    c.mmio_access_idioms +
    c.cpu_intrinsic_idioms;
  if (sumKinds !== c.total_idioms) return false;
  if (
    report.target_language === "c11" &&
    (report.generated_sources.c11_header === null ||
      report.generated_sources.rust_module !== null)
  ) {
    return false;
  }
  if (
    report.target_language === "rust" &&
    (report.generated_sources.rust_module === null ||
      report.generated_sources.c11_header !== null)
  ) {
    return false;
  }
  if (
    report.target_language === "both" &&
    (report.generated_sources.c11_header === null ||
      report.generated_sources.rust_module === null)
  ) {
    return false;
  }
  return true;
};

const C_RESERVED = new Set([
  "auto",
  "break",
  "case",
  "char",
  "const",
  "continue",
  "default",
  "do",
  "double",
  "else",
  "enum",
  "extern",
  "float",
  "for",
  "goto",
  "if",
  "inline",
  "int",
  "long",
  "register",
  "restrict",
  "return",
  "short",
  "signed",
  "sizeof",
  "static",
  "struct",
  "switch",
  "typedef",
  "union",
  "unsigned",
  "void",
  "volatile",
  "while",
  "_Alignas",
  "_Alignof",
  "_Atomic",
  "_Bool",
  "_Complex",
  "_Generic",
  "_Imaginary",
  "_Noreturn",
  "_Static_assert",
  "_Thread_local",
]);

const RUST_RESERVED = new Set([
  "as",
  "async",
  "await",
  "break",
  "const",
  "continue",
  "crate",
  "dyn",
  "else",
  "enum",
  "extern",
  "false",
  "fn",
  "for",
  "if",
  "impl",
  "in",
  "let",
  "loop",
  "match",
  "mod",
  "move",
  "mut",
  "pub",
  "ref",
  "return",
  "self",
  "Self",
  "static",
  "struct",
  "super",
  "trait",
  "true",
  "type",
  "unsafe",
  "use",
  "where",
  "while",
  "abstract",
  "become",
  "box",
  "do",
  "final",
  "gen",
  "macro",
  "override",
  "priv",
  "try",
  "typeof",
  "unsized",
  "virtual",
  "yield",
]);

/** Normalize an untrusted hardware/SVD symbol into a safe C11 identifier. */
export const sanitizeCIdentifier = (raw: string, fallback: string): string => {
  const cleaned = raw.replace(/[^A-Za-z0-9_]+/gu, "_").replace(/^_+|_+$/gu, "");
  if (cleaned.length === 0) return fallback;
  const prefixed = /^[0-9]/u.test(cleaned) ? `n_${cleaned}` : cleaned;
  return C_RESERVED.has(prefixed) ? `${prefixed}_reg` : prefixed;
};

/** Normalize an untrusted hardware/SVD symbol into a safe snake_case Rust identifier. */
export const sanitizeRustSnakeIdentifier = (
  raw: string,
  fallback: string,
): string => {
  const cleaned = raw
    .replace(/([a-z0-9])([A-Z])/gu, "$1_$2")
    .replace(/[^A-Za-z0-9_]+/gu, "_")
    .replace(/_+/gu, "_")
    .replace(/^_+|_+$/gu, "")
    .toLowerCase();
  if (cleaned.length === 0) return fallback;
  const prefixed = /^[0-9]/u.test(cleaned) ? `r_${cleaned}` : cleaned;
  return RUST_RESERVED.has(prefixed) ? `${prefixed}_reg` : prefixed;
};

/** Normalize an untrusted hardware/SVD symbol into a safe UpperCamelCase Rust type name. */
export const sanitizeRustTypeIdentifier = (
  raw: string,
  fallback: string,
): string => {
  const parts = raw
    .replace(/[^A-Za-z0-9]+/gu, " ")
    .trim()
    .split(/\s+/u)
    .filter((p) => p.length > 0);
  if (parts.length === 0) return fallback;
  const joined = parts
    .map((p) => p.charAt(0).toUpperCase() + p.slice(1).toLowerCase())
    .join("");
  const prefixed = /^[0-9]/u.test(joined) ? `Periph${joined}` : joined;
  return RUST_RESERVED.has(prefixed) ? `${prefixed}Block` : prefixed;
};

export const formatHexBig = (value: bigint): string =>
  `0x${value.toString(16)}`;
