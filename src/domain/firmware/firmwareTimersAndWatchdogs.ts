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

export const FIRMWARE_TIMERS_AND_WATCHDOGS_FORMAT =
  "firmware-timers-and-watchdogs";

export const TIMERS_AND_WATCHDOGS_ARCHITECTURES = [
  "arm-thumb",
  "arm-a32",
  "riscv32",
  "riscv64",
] as const;

export const timersAndWatchdogsArchitectureSchema = z.enum(
  TIMERS_AND_WATCHDOGS_ARCHITECTURES,
);
export type TimersAndWatchdogsArchitecture = z.infer<
  typeof timersAndWatchdogsArchitectureSchema
>;

export const TIMERS_AND_WATCHDOGS_TARGET_LANGUAGES = [
  "c11",
  "rust",
  "both",
] as const;
export const timersAndWatchdogsTargetLanguageSchema = z.enum(
  TIMERS_AND_WATCHDOGS_TARGET_LANGUAGES,
);
export type TimersAndWatchdogsTargetLanguage = z.infer<
  typeof timersAndWatchdogsTargetLanguageSchema
>;

const HEX_ADDRESS_RE = /^0x[0-9a-fA-F]{1,16}$/u;

export const MAX_TIMERS_AND_WATCHDOGS_FILE_BYTES = 64 * 1024 * 1024;
export const MAX_TIMERS_AND_WATCHDOGS_SVD_XML_CHARS = 8 * 1024 * 1024;
export const MAX_FIRMWARE_REFERENCE_CLOCK_HZ = 10_000_000_000;

export const FIRMWARE_TIMERS_AND_WATCHDOGS_BUDGETS = {
  max_file_bytes: {
    minimum: 2,
    maximum: MAX_TIMERS_AND_WATCHDOGS_FILE_BYTES,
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

export type FirmwareTimersAndWatchdogsBudgetParameter =
  keyof typeof FIRMWARE_TIMERS_AND_WATCHDOGS_BUDGETS;

export const firmwareTimersAndWatchdogsBudgetLimit: (
  parameter: FirmwareTimersAndWatchdogsBudgetParameter,
  effectiveValue: number,
) => AnalysisParameterLimit = parameterBudgetLimitFor(
  FIRMWARE_TIMERS_AND_WATCHDOGS_BUDGETS,
);

const hexAddressSchema = z
  .string()
  .regex(
    HEX_ADDRESS_RE,
    "Address must be a 32-bit or 64-bit hex address such as 0x08000000",
  );

export const rewriteFirmwareTimersAndWatchdogsInputSchema = z.strictObject({
  path: absoluteLocalPathStringSchema.describe(
    "Local bare-metal firmware binary from which to decode ARM SysTick/NVIC/SCB-AIRCR, RISC-V CLINT mtimecmp/PLIC/mie, and hardware watchdog sequences and lift them into C11 and #![no_std] Embedded Rust without executing target code.",
  ),
  architecture: timersAndWatchdogsArchitectureSchema.describe(
    "Explicit instruction set architecture: arm-thumb, arm-a32, riscv32, or riscv64.",
  ),
  base_address: hexAddressSchema.describe(
    "Explicit load base address corresponding to file offset 0 (for example 0x08000000 for STM32 Flash or 0x80000000 for RISC-V).",
  ),
  target_language: timersAndWatchdogsTargetLanguageSchema
    .default("both")
    .describe(
      "Target language(s) to synthesize: c11 (bare-metal timer, interrupt controller, and watchdog driver), rust (#![no_std] volatile MMIO/CSR module), or both.",
    ),
  core_clock_hz: z
    .number()
    .int()
    .min(1)
    .max(MAX_FIRMWARE_REFERENCE_CLOCK_HZ)
    .optional()
    .describe(
      "Optional reference timer input frequency in Hz (CPU/HCLK for SysTick or RTC/timebase for RISC-V mtime) used to derive tick_hz and period_us; left null when omitted.",
    ),
  watchdog_clock_hz: z
    .number()
    .int()
    .min(1)
    .max(MAX_FIRMWARE_REFERENCE_CLOCK_HZ)
    .optional()
    .describe(
      "Optional watchdog oscillator frequency in Hz (for example 32000 for STM32 LSI) used to derive watchdog timeout_ms; left null when omitted.",
    ),
  clint_base_address: hexAddressSchema
    .default("0x02000000")
    .describe(
      "RISC-V CLINT/ACLINT base address for mtimecmp (+0x4000) and mtime (+0xBFF8) MMIO detection (default 0x02000000).",
    ),
  plic_base_address: hexAddressSchema
    .default("0x0c000000")
    .describe(
      "RISC-V PLIC base address for interrupt source priorities, enable bitmaps (+0x2000), and priority thresholds (+0x200000) (default 0x0c000000).",
    ),
  scan_offset: z
    .number()
    .int()
    .min(0)
    .max(MAX_TIMERS_AND_WATCHDOGS_FILE_BYTES)
    .default(0)
    .describe(
      "Byte offset within the file where instruction scanning begins (default 0).",
    ),
  max_scan_bytes: parameterBudgetSchema(
    FIRMWARE_TIMERS_AND_WATCHDOGS_BUDGETS.max_scan_bytes,
  ).describe(
    "Maximum instruction bytes examined starting at scan_offset (default 256 KiB, ceiling 4 MiB).",
  ),
  max_items: parameterBudgetSchema(
    FIRMWARE_TIMERS_AND_WATCHDOGS_BUDGETS.max_items,
  ).describe(
    "Admission ceiling on reconstructed timer, interrupt-channel, watchdog, and anomaly records before refusing (default 256, ceiling 1024).",
  ),
  max_representation_bytes: parameterBudgetSchema(
    FIRMWARE_TIMERS_AND_WATCHDOGS_BUDGETS.max_representation_bytes,
  ).describe(
    "Maximum combined UTF-8 byte budget for synthesized C11 and Rust source strings (default 8 MiB, ceiling 32 MiB).",
  ),
  svd_xml: z
    .string()
    .min(1)
    .max(MAX_TIMERS_AND_WATCHDOGS_SVD_XML_CHARS)
    .optional()
    .describe(
      "Optional CMSIS-SVD XML document (<device> root, no DOCTYPE) used to resolve IRQ names and vendor watchdog/timer peripherals.",
    ),
  max_svd_xml_nodes: parameterBudgetSchema(
    FIRMWARE_TIMERS_AND_WATCHDOGS_BUDGETS.max_svd_xml_nodes,
  ).describe("Maximum XML nodes parsed when svd_xml is supplied."),
  max_svd_expanded_chars: parameterBudgetSchema(
    FIRMWARE_TIMERS_AND_WATCHDOGS_BUDGETS.max_svd_expanded_chars,
  ).describe(
    "Maximum expanded XML entity characters admitted when svd_xml is supplied.",
  ),
  max_file_bytes: parameterBudgetSchema(
    FIRMWARE_TIMERS_AND_WATCHDOGS_BUDGETS.max_file_bytes,
  ).describe(
    "Maximum firmware file size in bytes accepted for reading (default 32 MiB, ceiling 64 MiB).",
  ),
});

export type RewriteFirmwareTimersAndWatchdogsInput = z.infer<
  typeof rewriteFirmwareTimersAndWatchdogsInputSchema
>;

export const firmwareTimerKindSchema = z.enum([
  "arm_systick",
  "riscv_clint_mtimer",
]);
export type FirmwareTimerKind = z.infer<typeof firmwareTimerKindSchema>;

export const firmwareTimerClockSourceSchema = z.enum([
  "processor_clk",
  "external_ref_clk",
  "mtime_timebase",
]);

export const firmwareTimerRecordSchema = z.strictObject({
  timer_id: z.string().min(1),
  kind: firmwareTimerKindSchema,
  mmio_base_address: z.string().min(1),
  enabled: z.boolean(),
  interrupt_enabled: z.boolean(),
  clock_source: firmwareTimerClockSourceSchema,
  reload_or_compare_value: z.string().nullable(),
  effective_ticks: z.string().nullable(),
  counter_cleared_before_enable: z.boolean(),
  rv32_safe_high_low_sequence: z.boolean().nullable(),
  derived_tick_hz: z.number().nullable(),
  derived_period_us: z.number().nullable(),
  instruction_addresses: z.array(z.string().min(1)),
});
export type FirmwareTimerRecord = z.infer<typeof firmwareTimerRecordSchema>;

export const interruptChannelControllerSchema = z.enum([
  "arm_nvic",
  "arm_scb_aircr",
  "riscv_plic",
  "riscv_mie_csr",
]);

export const firmwareInterruptChannelSchema = z.strictObject({
  controller: interruptChannelControllerSchema,
  irq_number: z.number().int().nonnegative().nullable(),
  symbol_name: z.string().min(1),
  enabled: z.boolean(),
  priority_raw: z.number().int().nonnegative().nullable(),
  priority_group_bits: z.number().int().nonnegative().nullable(),
  threshold_raw: z.number().int().nonnegative().nullable(),
  instruction_addresses: z.array(z.string().min(1)),
});
export type FirmwareInterruptChannel = z.infer<
  typeof firmwareInterruptChannelSchema
>;

export const firmwareWatchdogKindSchema = z.enum([
  "independent_keyed_watchdog",
  "svd_peripheral_watchdog",
]);

export const firmwareWatchdogRecordSchema = z.strictObject({
  peripheral_name: z.string().min(1),
  kind: firmwareWatchdogKindSchema,
  mmio_base_address: z.string().min(1),
  unlocked_before_config: z.boolean(),
  started: z.boolean(),
  kick_count: z.number().int().nonnegative(),
  prescaler_divider: z.number().int().positive().nullable(),
  reload_value: z.number().int().nonnegative().nullable(),
  window_value: z.number().int().nonnegative().nullable(),
  derived_timeout_ms: z.number().nullable(),
  instruction_addresses: z.array(z.string().min(1)),
});
export type FirmwareWatchdogRecord = z.infer<
  typeof firmwareWatchdogRecordSchema
>;

export const firmwareTimerWatchdogAnomalyKindSchema = z.enum([
  "systick_rvr_zero_disables_ticks",
  "systick_rvr_exceeds_24bit",
  "systick_enabled_without_cvr_clear",
  "aircr_invalid_vectkey",
  "rv32_mtimecmp_non_atomic_race",
  "watchdog_config_without_unlock",
  "plic_enabled_with_zero_priority",
]);
export type FirmwareTimerWatchdogAnomalyKind = z.infer<
  typeof firmwareTimerWatchdogAnomalyKindSchema
>;

export const firmwareTimerWatchdogAnomalySeveritySchema = z.enum([
  "high",
  "medium",
  "low",
]);

export const firmwareTimerWatchdogAnomalySchema = z.strictObject({
  kind: firmwareTimerWatchdogAnomalyKindSchema,
  severity: firmwareTimerWatchdogAnomalySeveritySchema,
  subject: z.string().min(1),
  instruction_address: z.string().nullable(),
  detail: z.string().min(1),
});
export type FirmwareTimerWatchdogAnomaly = z.infer<
  typeof firmwareTimerWatchdogAnomalySchema
>;

export const firmwareTimersAndWatchdogsReportSchema = z.strictObject({
  artifact: z.strictObject({
    path: z.string().min(1),
    sha256: digestSchema,
    size_bytes: z.number().int().nonnegative(),
  }),
  architecture: timersAndWatchdogsArchitectureSchema,
  base_address: z.string().min(1),
  clint_base_address: z.string().min(1),
  plic_base_address: z.string().min(1),
  target_language: timersAndWatchdogsTargetLanguageSchema,
  reference_clocks: z.strictObject({
    core_clock_hz: z.number().int().positive().nullable(),
    watchdog_clock_hz: z.number().int().positive().nullable(),
  }),
  scan_range: z.strictObject({
    start: z.number().int().nonnegative(),
    end: z.number().int().nonnegative(),
  }),
  coverage: z.strictObject({
    status: knownCoverageStatusSchema,
    examined_bytes: z.number().int().nonnegative(),
    decoded_instructions: z.number().int().nonnegative(),
    truncated_by_scan_budget: z.boolean(),
  }),
  svd_profile: z
    .strictObject({
      device_name: z.string().nullable(),
      matched_irq_count: z.number().int().nonnegative(),
      matched_watchdog_peripherals: z.array(z.string().min(1)),
    })
    .nullable(),
  timers: z.array(firmwareTimerRecordSchema),
  interrupt_channels: z.array(firmwareInterruptChannelSchema),
  watchdogs: z.array(firmwareWatchdogRecordSchema),
  anomalies: z.array(firmwareTimerWatchdogAnomalySchema),
  counts: z.strictObject({
    timer_count: z.number().int().nonnegative(),
    interrupt_channel_count: z.number().int().nonnegative(),
    watchdog_count: z.number().int().nonnegative(),
    anomaly_count: z.number().int().nonnegative(),
  }),
  generated_sources: z.strictObject({
    c11_timers_and_watchdogs_source: z.string().nullable(),
    rust_timers_and_watchdogs_source: z.string().nullable(),
  }),
  limitations: z.array(z.string().min(1)),
});

export type FirmwareTimersAndWatchdogsReport = z.infer<
  typeof firmwareTimersAndWatchdogsReportSchema
>;
