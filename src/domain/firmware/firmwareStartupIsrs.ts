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
import {
  DEFAULT_SVD_EXPANDED_CHARS,
  DEFAULT_SVD_XML_NODES,
  firmwareVectorArchitectureSchema,
  MAX_SVD_EXPANDED_CHARS,
  MAX_SVD_XML_CHARS,
  MAX_SVD_XML_NODES,
} from "./firmwareVectorTable.js";

export const STARTUP_SYNTHESIS_LANGUAGES = ["c11", "rust", "both"] as const;
export const startupSynthesisLanguageSchema = z.enum(
  STARTUP_SYNTHESIS_LANGUAGES,
);
export type StartupSynthesisLanguage = z.infer<
  typeof startupSynthesisLanguageSchema
>;

export const DEFAULT_STARTUP_MAX_FILE_BYTES = 32 * 1024 * 1024;
export const MAX_STARTUP_FILE_BYTES = 64 * 1024 * 1024;
export const DEFAULT_STARTUP_VECTOR_ENTRIES = 256;
export const MAX_STARTUP_VECTOR_ENTRIES = 1024;
export const DEFAULT_STARTUP_BOOT_SCAN_BYTES = 4096;
export const MAX_STARTUP_BOOT_SCAN_BYTES = 65_536;
export const DEFAULT_STARTUP_MAX_ISR_HANDLERS = 128;
export const MAX_STARTUP_ISR_HANDLERS = 512;
export const DEFAULT_STARTUP_ISR_SCAN_BYTES = 256;
export const MAX_STARTUP_ISR_SCAN_BYTES = 4096;
export const DEFAULT_STARTUP_MAX_REPRESENTATION_BYTES = 8 * 1024 * 1024;
export const MAX_STARTUP_REPRESENTATION_BYTES = 32 * 1024 * 1024;

export const FIRMWARE_STARTUP_ISRS_BUDGETS = {
  max_file_bytes: {
    minimum: 8,
    maximum: MAX_STARTUP_FILE_BYTES,
    default_value: DEFAULT_STARTUP_MAX_FILE_BYTES,
    unit: "bytes",
  },
  max_vector_entries: {
    minimum: 2,
    maximum: MAX_STARTUP_VECTOR_ENTRIES,
    default_value: DEFAULT_STARTUP_VECTOR_ENTRIES,
    unit: "count",
  },
  max_boot_scan_bytes: {
    minimum: 4,
    maximum: MAX_STARTUP_BOOT_SCAN_BYTES,
    default_value: DEFAULT_STARTUP_BOOT_SCAN_BYTES,
    unit: "bytes",
  },
  max_isr_handlers: {
    minimum: 1,
    maximum: MAX_STARTUP_ISR_HANDLERS,
    default_value: DEFAULT_STARTUP_MAX_ISR_HANDLERS,
    unit: "count",
  },
  max_isr_scan_bytes: {
    minimum: 4,
    maximum: MAX_STARTUP_ISR_SCAN_BYTES,
    default_value: DEFAULT_STARTUP_ISR_SCAN_BYTES,
    unit: "bytes",
  },
  max_representation_bytes: {
    minimum: 2048,
    maximum: MAX_STARTUP_REPRESENTATION_BYTES,
    default_value: DEFAULT_STARTUP_MAX_REPRESENTATION_BYTES,
    unit: "bytes",
  },
  max_svd_xml_nodes: {
    minimum: 16,
    maximum: MAX_SVD_XML_NODES,
    default_value: DEFAULT_SVD_XML_NODES,
    unit: "count",
  },
  max_svd_expanded_chars: {
    minimum: 64,
    maximum: MAX_SVD_EXPANDED_CHARS,
    default_value: DEFAULT_SVD_EXPANDED_CHARS,
    unit: "count",
  },
} as const satisfies Record<string, ParameterBudget>;

export type FirmwareStartupIsrsBudgetParameter =
  keyof typeof FIRMWARE_STARTUP_ISRS_BUDGETS;

export const firmwareStartupIsrsBudgetLimit: (
  parameter: FirmwareStartupIsrsBudgetParameter,
  effectiveValue: number,
) => AnalysisParameterLimit = parameterBudgetLimitFor(
  FIRMWARE_STARTUP_ISRS_BUDGETS,
);

const hex32InputSchema = z
  .string()
  .regex(
    /^0x[0-9a-fA-F]{1,8}$/u,
    "base_address must be a 32-bit hex address such as 0x08000000 or 0x80000000",
  );

export const synthesizeFirmwareStartupAndIsrsInputSchema = z.strictObject({
  path: absoluteLocalPathStringSchema.describe(
    "Local bare-metal firmware image to lift into a GNU LD linker script, memory.x, C11 startup/vector source, and #![no_std] Rust runtime/ISR bindings without executing code.",
  ),
  architecture: firmwareVectorArchitectureSchema.describe(
    "Target bare-metal profile: an ARM M-profile variant (armv6-m, armv7-m, armv7e-m, armv8-m.base, armv8-m.main, armv8.1-m.main) or riscv.",
  ),
  base_address: hex32InputSchema.describe(
    "Explicit 32-bit load base address corresponding to file offset 0 (for example 0x08000000 or 0x80000000).",
  ),
  vector_table_offset: z
    .number()
    .int()
    .min(0)
    .max(MAX_STARTUP_FILE_BYTES)
    .multipleOf(4)
    .default(0)
    .describe(
      "4-byte aligned byte offset of the ARM vector table or RISC-V mtvec trap table within the file (default 0).",
    ),
  boot_entry_offset: z
    .number()
    .int()
    .min(0)
    .max(MAX_STARTUP_FILE_BYTES)
    .multipleOf(2)
    .optional()
    .describe(
      "Optional 2-byte aligned file offset of the startup routine (_start / Reset_Handler) when distinct from the vector table's reset/slot-0 target.",
    ),
  target_language: startupSynthesisLanguageSchema
    .default("both")
    .describe(
      "Target runtime sources to synthesize alongside linker.ld and memory.x: c11, rust, or both.",
    ),
  max_vector_entries: parameterBudgetSchema(
    FIRMWARE_STARTUP_ISRS_BUDGETS.max_vector_entries,
  ).describe(
    "Maximum 32-bit vector/trap slots decoded from vector_table_offset (default 256, ceiling 1024).",
  ),
  max_boot_scan_bytes: parameterBudgetSchema(
    FIRMWARE_STARTUP_ISRS_BUDGETS.max_boot_scan_bytes,
  ).describe(
    "Maximum instruction bytes scanned inside Reset_Handler / _start to recover .data/.bss init loops, FPU setup, and boot calls (default 4096, ceiling 65536).",
  ),
  max_isr_handlers: parameterBudgetSchema(
    FIRMWARE_STARTUP_ISRS_BUDGETS.max_isr_handlers,
  ).describe(
    "Admission ceiling on distinct exception/IRQ handler entry points synthesized before refusing (default 128, ceiling 512).",
  ),
  max_isr_scan_bytes: parameterBudgetSchema(
    FIRMWARE_STARTUP_ISRS_BUDGETS.max_isr_scan_bytes,
  ).describe(
    "Maximum instruction bytes inspected per ISR entry point to classify stubs and recover IRQ-acknowledge MMIO writes (default 256, ceiling 4096).",
  ),
  max_representation_bytes: parameterBudgetSchema(
    FIRMWARE_STARTUP_ISRS_BUDGETS.max_representation_bytes,
  ).describe(
    "Admission ceiling on synthesized linker scripts and C11/Rust startup/ISR source text in bytes (default 8 MiB, ceiling 32 MiB).",
  ),
  svd_xml: z
    .string()
    .min(1)
    .max(MAX_SVD_XML_CHARS)
    .optional()
    .describe(
      "Optional inline CMSIS-SVD XML (<device> root, no DOCTYPE) supplying external IRQ names and peripheral/register addresses for ISR acknowledge recovery.",
    ),
  max_svd_xml_nodes: parameterBudgetSchema(
    FIRMWARE_STARTUP_ISRS_BUDGETS.max_svd_xml_nodes,
  ).describe(
    "Maximum XML DOM nodes admitted when parsing svd_xml (default 200000).",
  ),
  max_svd_expanded_chars: parameterBudgetSchema(
    FIRMWARE_STARTUP_ISRS_BUDGETS.max_svd_expanded_chars,
  ).describe(
    "Maximum expanded CMSIS-SVD interrupt and peripheral register character budget (default 2 MiB).",
  ),
  max_file_bytes: parameterBudgetSchema(
    FIRMWARE_STARTUP_ISRS_BUDGETS.max_file_bytes,
  ).describe(
    "Whole-file admission ceiling in bytes (default 32 MiB, ceiling 64 MiB).",
  ),
});

export type SynthesizeFirmwareStartupAndIsrsInput = z.infer<
  typeof synthesizeFirmwareStartupAndIsrsInputSchema
>;

export const STARTUP_STAGE_KINDS = [
  "stack_pointer_init",
  "global_pointer_init",
  "vtor_or_mtvec_relocation",
  "fpu_coprocessor_enable",
  "data_section_copy",
  "bss_section_zero",
  "interrupt_state_change",
  "boot_subroutine_call",
] as const;

export const startupInitStageSchema = z.strictObject({
  stage_index: z.number().int().min(0),
  kind: z.enum(STARTUP_STAGE_KINDS),
  confidence: z.enum(["observed", "derived", "inferred"]),
  file_offset: z.number().int().min(0),
  address: z.string().min(3),
  summary: z.string().min(1),
  c11_snippet: z.string().nullable(),
  rust_snippet: z.string().nullable(),
});
export type StartupInitStage = z.infer<typeof startupInitStageSchema>;

export const recoveredDataSectionSchema = z.strictObject({
  lma_flash_address: z.string().min(3),
  vma_ram_start: z.string().min(3),
  vma_ram_end: z.string().min(3),
  size_bytes: z.number().int().min(0),
  confidence: z.enum(["derived", "inferred"]),
});
export type RecoveredDataSection = z.infer<typeof recoveredDataSectionSchema>;

export const recoveredBssSectionSchema = z.strictObject({
  vma_ram_start: z.string().min(3),
  vma_ram_end: z.string().min(3),
  size_bytes: z.number().int().min(0),
  confidence: z.enum(["derived", "inferred"]),
});
export type RecoveredBssSection = z.infer<typeof recoveredBssSectionSchema>;

export const isrMmioOperationSchema = z.strictObject({
  address: z.string().min(3),
  peripheral_name: z.string().nullable(),
  register_name: z.string().nullable(),
  direction: z.enum(["read", "write", "rmw"]),
  value_or_mask_hex: z.string().nullable(),
  likely_irq_ack: z.boolean(),
});
export type IsrMmioOperation = z.infer<typeof isrMmioOperationSchema>;

export const synthesizedIsrHandlerSchema = z.strictObject({
  handler_index: z.number().int().min(0),
  handler_name: z.string().min(1),
  rust_binding_kind: z.enum([
    "entry",
    "cortex_m_exception",
    "cortex_m_interrupt",
    "riscv_trap_handler",
    "shared_default_handler",
  ]),
  target_code_address: z.string().min(3),
  file_offset: z.number().int().min(0).nullable(),
  bound_slots: z
    .array(
      z.strictObject({
        slot_index: z.number().int().min(0),
        irq_number: z.number().int().min(0).nullable(),
        name: z.string().nullable(),
      }),
    )
    .min(1),
  classification: z.enum([
    "reset_entry",
    "infinite_trap_stub",
    "return_stub",
    "active_isr",
    "out_of_image",
  ]),
  examined_bytes: z.number().int().min(0),
  mmio_operations: z.array(isrMmioOperationSchema),
  callees: z.array(z.string().min(3)),
  c11_function: z.string().nullable(),
  rust_function: z.string().nullable(),
});
export type SynthesizedIsrHandler = z.infer<typeof synthesizedIsrHandlerSchema>;

export const firmwareStartupIsrsReportSchema = z.strictObject({
  artifact: z.strictObject({
    path: z.string().min(1),
    sha256: digestSchema,
    bytes: z.number().int().min(0),
  }),
  architecture: firmwareVectorArchitectureSchema,
  base_address: z.string().min(3),
  target_language: startupSynthesisLanguageSchema,
  vector_table_offset: z.number().int().min(0),
  vector_table_address: z.string().min(3),
  coverage: z.strictObject({
    status: knownCoverageStatusSchema,
    examined_bytes: z.number().int().min(0),
    total_file_bytes: z.number().int().min(0),
  }),
  counts: z.strictObject({
    decoded_vector_slots: z.number().int().min(0),
    active_vector_slots: z.number().int().min(0),
    synthesized_isr_handlers: z.number().int().min(0),
    trap_stub_handlers: z.number().int().min(0),
    return_stub_handlers: z.number().int().min(0),
    active_logic_handlers: z.number().int().min(0),
    out_of_image_handlers: z.number().int().min(0),
    recovered_startup_stages: z.number().int().min(0),
  }),
  memory_layout: z.strictObject({
    flash_origin: z.string().min(3),
    flash_min_bytes: z.number().int().min(1),
    initial_stack_pointer: z.string().nullable(),
    global_pointer: z.string().nullable(),
    inferred_ram_origin: z.string().nullable(),
    inferred_ram_min_bytes: z.number().int().min(1).nullable(),
    ram_basis: z.enum([
      "explicit_sections_and_sp",
      "explicit_sections",
      "stack_pointer_floor",
      "unknown",
    ]),
    data_section: recoveredDataSectionSchema.nullable(),
    bss_section: recoveredBssSectionSchema.nullable(),
  }),
  startup_analysis: z.strictObject({
    entry_address: z.string().nullable(),
    entry_file_offset: z.number().int().min(0).nullable(),
    entry_basis: z.enum([
      "vector_reset_slot",
      "caller_boot_entry_offset",
      "riscv_slot0_target",
      "unavailable",
    ]),
    fpu_enabled: z.boolean(),
    vtor_or_mtvec_configured: z.string().nullable(),
    boot_callees: z.array(
      z.strictObject({
        target_address: z.string().min(3),
        role_hint: z.enum([
          "system_init_candidate",
          "runtime_or_main_candidate",
          "helper_call",
        ]),
      }),
    ),
    stages: z.array(startupInitStageSchema),
  }),
  isr_handlers: z.array(synthesizedIsrHandlerSchema),
  svd_profile: z.strictObject({
    supplied: z.boolean(),
    mapped_irq_count: z.number().int().min(0),
    matched_mmio_peripherals: z.number().int().min(0),
  }),
  generated_project: z.strictObject({
    gnu_linker_script: z.string().min(1),
    rust_memory_x: z.string().min(1),
    c11_startup_source: z.string().nullable(),
    rust_rt_source: z.string().nullable(),
  }),
  anomalies: z.array(z.string()),
  limitations: z.array(z.string()),
});

export type FirmwareStartupIsrsReport = z.infer<
  typeof firmwareStartupIsrsReportSchema
>;

export const firmwareStartupIsrsCountsMatch = (
  report: FirmwareStartupIsrsReport,
): boolean => {
  const c = report.counts;
  if (c.synthesized_isr_handlers !== report.isr_handlers.length) return false;
  if (c.recovered_startup_stages !== report.startup_analysis.stages.length)
    return false;
  let traps = 0;
  let returns = 0;
  let actives = 0;
  let outOfImg = 0;
  for (const h of report.isr_handlers) {
    if (h.classification === "infinite_trap_stub") traps += 1;
    else if (h.classification === "return_stub") returns += 1;
    else if (
      h.classification === "active_isr" ||
      h.classification === "reset_entry"
    )
      actives += 1;
    else if (h.classification === "out_of_image") outOfImg += 1;
  }
  return (
    traps === c.trap_stub_handlers &&
    returns === c.return_stub_handlers &&
    actives === c.active_logic_handlers &&
    outOfImg === c.out_of_image_handlers
  );
};

const C_KEYWORDS: ReadonlySet<string> = new Set([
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
]);

const RUST_KEYWORDS: ReadonlySet<string> = new Set([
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
]);

export const sanitizeStartupCSymbol = (
  raw: string,
  fallback: string,
): string => {
  const cleaned = raw.replace(/[^A-Za-z0-9_]+/gu, "_").replace(/^_+|_+$/gu, "");
  if (cleaned.length === 0) return fallback;
  const prefixed = /^[0-9]/u.test(cleaned) ? `isr_${cleaned}` : cleaned;
  return C_KEYWORDS.has(prefixed) ? `${prefixed}_fn` : prefixed;
};

export const sanitizeStartupRustSymbol = (
  raw: string,
  fallback: string,
): string => {
  const cleaned = raw.replace(/[^A-Za-z0-9_]+/gu, "_").replace(/^_+|_+$/gu, "");
  if (cleaned.length === 0) return fallback;
  const prefixed = /^[0-9]/u.test(cleaned) ? `isr_${cleaned}` : cleaned;
  return RUST_KEYWORDS.has(prefixed) ? `${prefixed}_isr` : prefixed;
};

export const formatHex32 = (val: number): string =>
  `0x${(val >>> 0).toString(16)}`;
