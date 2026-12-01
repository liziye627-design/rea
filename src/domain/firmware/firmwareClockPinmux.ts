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

export const FIRMWARE_CLOCK_PINMUX_FORMAT = "firmware-clock-pinmux";

export const CLOCK_PINMUX_ARCHITECTURES = [
  "arm-thumb",
  "arm-a32",
  "arm64",
  "riscv32",
  "riscv64",
] as const;

export const clockPinmuxArchitectureSchema = z.enum(CLOCK_PINMUX_ARCHITECTURES);
export type ClockPinmuxArchitecture = z.infer<
  typeof clockPinmuxArchitectureSchema
>;

export const CLOCK_PINMUX_TARGET_LANGUAGES = ["c11", "rust", "both"] as const;
export const clockPinmuxTargetLanguageSchema = z.enum(
  CLOCK_PINMUX_TARGET_LANGUAGES,
);
export type ClockPinmuxTargetLanguage = z.infer<
  typeof clockPinmuxTargetLanguageSchema
>;

const HEX_ADDRESS_RE = /^0x[0-9a-fA-F]{1,16}$/u;

export const MAX_CLOCK_PINMUX_FILE_BYTES = 64 * 1024 * 1024;
export const MAX_CLOCK_PINMUX_SVD_XML_CHARS = 8 * 1024 * 1024;

export const FIRMWARE_CLOCK_PINMUX_BUDGETS = {
  max_file_bytes: {
    minimum: 2,
    maximum: MAX_CLOCK_PINMUX_FILE_BYTES,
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
    maximum: 4096,
    default_value: 512,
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

export type FirmwareClockPinmuxBudgetParameter =
  keyof typeof FIRMWARE_CLOCK_PINMUX_BUDGETS;

export const firmwareClockPinmuxBudgetLimit: (
  parameter: FirmwareClockPinmuxBudgetParameter,
  effectiveValue: number,
) => AnalysisParameterLimit = parameterBudgetLimitFor(
  FIRMWARE_CLOCK_PINMUX_BUDGETS,
);

const hexAddressSchema = z
  .string()
  .regex(
    HEX_ADDRESS_RE,
    "base_address must be a 32-bit or 64-bit hex address such as 0x08000000",
  );

export const rewriteFirmwareClockAndPinmuxInputSchema = z.strictObject({
  path: absoluteLocalPathStringSchema.describe(
    "Local bare-metal firmware binary or boot slice from which to solve RCC/PRCI PLL clock domains and lift GPIO pinmux configurations into C11 and Embedded Rust without executing target code.",
  ),
  architecture: clockPinmuxArchitectureSchema.describe(
    "Explicit instruction set architecture: arm-thumb, arm-a32, arm64, riscv32, or riscv64.",
  ),
  base_address: hexAddressSchema.describe(
    "Explicit load base address corresponding to file offset 0 (for example 0x08000000 or 0x20010000).",
  ),
  target_language: clockPinmuxTargetLanguageSchema
    .default("both")
    .describe(
      "Target language(s) to synthesize: c11 (typed clock comments and GPIO pinmux init calls), rust (#![no_std] BoardPinConfig builder), or both.",
    ),
  scan_offset: z
    .number()
    .int()
    .min(0)
    .max(MAX_CLOCK_PINMUX_FILE_BYTES)
    .default(0)
    .describe(
      "Byte offset within the file where instruction scanning begins (default 0).",
    ),
  external_crystal_hz: z
    .number()
    .int()
    .min(1_000)
    .max(1_000_000_000)
    .optional()
    .describe(
      "Optional board external crystal frequency in Hz (HSE / HFXOSC). When omitted, PLL or clock domains driven by an external crystal report frequency_hz: null instead of guessing.",
    ),
  max_scan_bytes: parameterBudgetSchema(
    FIRMWARE_CLOCK_PINMUX_BUDGETS.max_scan_bytes,
  ).describe(
    "Maximum instruction bytes examined starting at scan_offset (default 256 KiB, ceiling 4 MiB).",
  ),
  max_items: parameterBudgetSchema(
    FIRMWARE_CLOCK_PINMUX_BUDGETS.max_items,
  ).describe(
    "Admission ceiling on reconstructed clock domains plus configured GPIO pins before refusing (default 512, ceiling 4096).",
  ),
  max_representation_bytes: parameterBudgetSchema(
    FIRMWARE_CLOCK_PINMUX_BUDGETS.max_representation_bytes,
  ).describe(
    "Admission ceiling on synthesized C11 and Rust source bytes (default 8 MiB, ceiling 32 MiB).",
  ),
  svd_xml: z
    .string()
    .min(1)
    .max(MAX_CLOCK_PINMUX_SVD_XML_CHARS)
    .optional()
    .describe(
      "Optional caller-supplied CMSIS-SVD XML text for binding clock and GPIO peripheral base addresses.",
    ),
  max_svd_xml_nodes: parameterBudgetSchema(
    FIRMWARE_CLOCK_PINMUX_BUDGETS.max_svd_xml_nodes,
  ).describe(
    "Maximum XML nodes admitted when parsing svd_xml (default 200000, ceiling 1000000).",
  ),
  max_svd_expanded_chars: parameterBudgetSchema(
    FIRMWARE_CLOCK_PINMUX_BUDGETS.max_svd_expanded_chars,
  ).describe(
    "Maximum cumulative peripheral and register characters admitted when parsing svd_xml (default 2 MiB, ceiling 16 MiB).",
  ),
  max_file_bytes: parameterBudgetSchema(
    FIRMWARE_CLOCK_PINMUX_BUDGETS.max_file_bytes,
  ).describe(
    "Maximum input file size in bytes (default 32 MiB, ceiling 64 MiB).",
  ),
});

export type RewriteFirmwareClockAndPinmuxInput = z.infer<
  typeof rewriteFirmwareClockAndPinmuxInputSchema
>;

export const frequencyBasisSchema = z.enum([
  "internal_oscillator_manual",
  "caller_supplied_crystal",
  "unknown_external_crystal",
]);
export type FrequencyBasis = z.infer<typeof frequencyBasisSchema>;

export const clockPinmuxAttributionBasisSchema = z.enum([
  "explicit_svd",
  "architecture_catalog",
]);
export type ClockPinmuxAttributionBasis = z.infer<
  typeof clockPinmuxAttributionBasisSchema
>;

export const clockPinmuxConfidenceSchema = z.enum([
  "observed",
  "derived",
  "inferred",
]);
export type ClockPinmuxConfidence = z.infer<typeof clockPinmuxConfidenceSchema>;

export const clockDomainSchema = z.strictObject({
  domain_index: z.number().int().nonnegative(),
  domain_name: z.string().min(1),
  controller_name: z.string().min(1),
  controller_base_address: z.string().regex(HEX_ADDRESS_RE),
  source: z.string().min(1),
  frequency_hz: z.number().int().nonnegative().nullable(),
  frequency_basis: frequencyBasisSchema,
  prescaler_div: z.number().int().positive(),
  formula: z.string().min(1),
  attribution_basis: clockPinmuxAttributionBasisSchema,
  confidence: clockPinmuxConfidenceSchema,
});
export type ClockDomainRow = z.infer<typeof clockDomainSchema>;

export const pllParametersSchema = z.strictObject({
  controller_name: z.string().min(1),
  input_source: z.string().min(1),
  pll_m: z.number().int().positive().nullable(),
  pll_n: z.number().int().positive().nullable(),
  pll_p: z.number().int().positive().nullable(),
  pll_q: z.number().int().positive().nullable(),
  pll_r: z.number().int().positive().nullable(),
  vco_hz: z.number().int().nonnegative().nullable(),
  flash_wait_states: z.number().int().nonnegative().nullable(),
});
export type PllParameters = z.infer<typeof pllParametersSchema>;

export const gpioPinModeSchema = z.enum([
  "input",
  "output",
  "alternate_function",
  "analog",
]);
export type GpioPinMode = z.infer<typeof gpioPinModeSchema>;

export const gpioOutputTypeSchema = z.enum(["push_pull", "open_drain"]);
export type GpioOutputType = z.infer<typeof gpioOutputTypeSchema>;

export const gpioPullSchema = z.enum([
  "none",
  "pull_up",
  "pull_down",
  "reserved",
]);
export type GpioPull = z.infer<typeof gpioPullSchema>;

export const gpioSpeedSchema = z.enum(["low", "medium", "high", "very_high"]);
export type GpioSpeed = z.infer<typeof gpioSpeedSchema>;

export const configuredPinSchema = z.strictObject({
  pin_index: z.number().int().nonnegative(),
  pin_name: z.string().min(1),
  port_name: z.string().min(1),
  port_base_address: z.string().regex(HEX_ADDRESS_RE),
  bit_number: z.number().int().min(0).max(31),
  mode: gpioPinModeSchema,
  output_type: gpioOutputTypeSchema.nullable(),
  pull: gpioPullSchema.nullable(),
  speed: gpioSpeedSchema.nullable(),
  alternate_function: z.number().int().min(0).max(31).nullable(),
  inferred_peripheral_signal: z.string().nullable(),
  port_clock_enabled: z.boolean().nullable(),
  attribution_basis: clockPinmuxAttributionBasisSchema,
  confidence: clockPinmuxConfidenceSchema,
  first_file_offset: z.number().int().nonnegative(),
  last_file_offset: z.number().int().nonnegative(),
  first_address: z.string().regex(HEX_ADDRESS_RE),
  c11_pin_snippet: z.string().nullable(),
  rust_pin_snippet: z.string().nullable(),
});
export type ConfiguredPinRow = z.infer<typeof configuredPinSchema>;

export const clockPinmuxAnomalySchema = z.strictObject({
  kind: z.enum([
    "external_crystal_frequency_unknown",
    "pin_configured_without_port_clock",
    "invalid_pll_divider",
    "svd_declaration_invalid",
  ]),
  file_offset: z.number().int().nonnegative().nullable(),
  address: z.string().regex(HEX_ADDRESS_RE).nullable(),
  detail: z.string().min(1),
});
export type ClockPinmuxAnomaly = z.infer<typeof clockPinmuxAnomalySchema>;

export const generatedClockPinmuxSourcesSchema = z.strictObject({
  c11_clock_pinmux_source: z.string().nullable(),
  rust_clock_pinmux_source: z.string().nullable(),
});

export const clockPinmuxArtifactSchema = z.strictObject({
  path: z.string().min(1),
  sha256: digestSchema,
  size_bytes: z.number().int().nonnegative(),
});

export const firmwareClockPinmuxCountsSchema = z.strictObject({
  decoded_instructions: z.number().int().nonnegative(),
  clock_domain_count: z.number().int().nonnegative(),
  configured_pin_count: z.number().int().nonnegative(),
  alternate_function_pin_count: z.number().int().nonnegative(),
  output_pin_count: z.number().int().nonnegative(),
  input_pin_count: z.number().int().nonnegative(),
  analog_pin_count: z.number().int().nonnegative(),
  matched_svd_peripherals: z.number().int().nonnegative(),
  anomaly_count: z.number().int().nonnegative(),
});

export const firmwareClockPinmuxReportSchema = z.strictObject({
  artifact: clockPinmuxArtifactSchema,
  architecture: clockPinmuxArchitectureSchema,
  base_address: z.string().regex(HEX_ADDRESS_RE),
  target_language: clockPinmuxTargetLanguageSchema,
  external_crystal_hz: z.number().int().positive().nullable(),
  scan_range: z.strictObject({
    start: z.number().int().nonnegative(),
    end: z.number().int().nonnegative(),
  }),
  coverage: z.strictObject({
    status: knownCoverageStatusSchema,
    examined_bytes: z.number().int().nonnegative(),
    available_from_offset_bytes: z.number().int().nonnegative(),
  }),
  svd_profile: z.strictObject({
    supplied: z.boolean(),
    matched_peripherals: z.number().int().nonnegative(),
  }),
  counts: firmwareClockPinmuxCountsSchema,
  pll: pllParametersSchema.nullable(),
  clock_domains: z.array(clockDomainSchema),
  pin_configs: z.array(configuredPinSchema),
  generated_sources: generatedClockPinmuxSourcesSchema,
  anomalies: z.array(clockPinmuxAnomalySchema),
  limitations: z.array(z.string()),
});

export type FirmwareClockPinmuxReport = z.infer<
  typeof firmwareClockPinmuxReportSchema
>;

export const formatClockHexBig = (value: bigint): string =>
  `0x${(value < 0n ? 0n : value).toString(16)}`;

export const sanitizeClockCIdent = (raw: string, fallback: string): string => {
  const cleaned = raw.replace(/[^A-Za-z0-9_]+/gu, "_").replace(/^_+|_+$/gu, "");
  if (cleaned.length === 0) return fallback;
  return /^[0-9]/u.test(cleaned) ? `_${cleaned}` : cleaned;
};

export const sanitizeClockRustIdent = (raw: string, fallback: string): string =>
  sanitizeClockCIdent(raw, fallback).toLowerCase();
