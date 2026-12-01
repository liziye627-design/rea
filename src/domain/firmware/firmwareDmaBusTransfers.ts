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

export const DMA_BUS_ARCHITECTURES = [
  "arm-thumb",
  "arm-a32",
  "arm64",
  "riscv32",
  "riscv64",
] as const;
export const dmaBusArchitectureSchema = z.enum(DMA_BUS_ARCHITECTURES);
export type DmaBusArchitecture = z.infer<typeof dmaBusArchitectureSchema>;

export const DMA_BUS_TARGET_LANGUAGES = ["c11", "rust", "both"] as const;
export const dmaBusTargetLanguageSchema = z.enum(DMA_BUS_TARGET_LANGUAGES);
export type DmaBusTargetLanguage = z.infer<typeof dmaBusTargetLanguageSchema>;

export const DEFAULT_DMA_BUS_MAX_FILE_BYTES = 32 * 1024 * 1024;
export const MAX_DMA_BUS_FILE_BYTES = 64 * 1024 * 1024;
export const DEFAULT_DMA_BUS_MAX_SCAN_BYTES = 256 * 1024;
export const MAX_DMA_BUS_SCAN_BYTES = 4 * 1024 * 1024;
export const DEFAULT_DMA_BUS_MAX_TRANSFERS = 2048;
export const MAX_DMA_BUS_TRANSFERS = 16_384;
export const DEFAULT_DMA_BUS_MAX_REPRESENTATION_BYTES = 8 * 1024 * 1024;
export const MAX_DMA_BUS_REPRESENTATION_BYTES = 32 * 1024 * 1024;
export const DEFAULT_DMA_BUS_SVD_XML_NODES = 200_000;
export const MAX_DMA_BUS_SVD_XML_NODES = 1_000_000;
export const DEFAULT_DMA_BUS_SVD_EXPANDED_CHARS = 2 * 1024 * 1024;
export const MAX_DMA_BUS_SVD_EXPANDED_CHARS = 16 * 1024 * 1024;
export const MAX_DMA_BUS_SVD_XML_CHARS = 8 * 1024 * 1024;

export const FIRMWARE_DMA_BUS_BUDGETS = {
  max_file_bytes: {
    minimum: 2,
    maximum: MAX_DMA_BUS_FILE_BYTES,
    default_value: DEFAULT_DMA_BUS_MAX_FILE_BYTES,
    unit: "bytes",
  },
  max_scan_bytes: {
    minimum: 2,
    maximum: MAX_DMA_BUS_SCAN_BYTES,
    default_value: DEFAULT_DMA_BUS_MAX_SCAN_BYTES,
    unit: "bytes",
  },
  max_transfers: {
    minimum: 1,
    maximum: MAX_DMA_BUS_TRANSFERS,
    default_value: DEFAULT_DMA_BUS_MAX_TRANSFERS,
    unit: "count",
  },
  max_representation_bytes: {
    minimum: 2048,
    maximum: MAX_DMA_BUS_REPRESENTATION_BYTES,
    default_value: DEFAULT_DMA_BUS_MAX_REPRESENTATION_BYTES,
    unit: "bytes",
  },
  max_svd_xml_nodes: {
    minimum: 16,
    maximum: MAX_DMA_BUS_SVD_XML_NODES,
    default_value: DEFAULT_DMA_BUS_SVD_XML_NODES,
    unit: "count",
  },
  max_svd_expanded_chars: {
    minimum: 64,
    maximum: MAX_DMA_BUS_SVD_EXPANDED_CHARS,
    default_value: DEFAULT_DMA_BUS_SVD_EXPANDED_CHARS,
    unit: "count",
  },
} as const satisfies Record<string, ParameterBudget>;

export type FirmwareDmaBusBudgetParameter =
  keyof typeof FIRMWARE_DMA_BUS_BUDGETS;

export const firmwareDmaBusBudgetLimit: (
  parameter: FirmwareDmaBusBudgetParameter,
  effectiveValue: number,
) => AnalysisParameterLimit = parameterBudgetLimitFor(FIRMWARE_DMA_BUS_BUDGETS);

const hexAddressSchema = z
  .string()
  .regex(
    /^0x[0-9a-fA-F]{1,16}$/u,
    "base_address must be a 32-bit or 64-bit hex address such as 0x08000000",
  );

export const rewriteFirmwareDmaAndBusTransfersInputSchema = z.strictObject({
  path: absoluteLocalPathStringSchema.describe(
    "Local bare-metal firmware binary or driver slice from which to lift DMA stream/channel descriptors and SPI/I2C/UART bus transactions into C11 HAL and Embedded Rust embedded-hal code without executing target code.",
  ),
  architecture: dmaBusArchitectureSchema.describe(
    "Explicit instruction set architecture: arm-thumb, arm-a32, arm64, riscv32, or riscv64.",
  ),
  base_address: hexAddressSchema.describe(
    "Explicit load base address corresponding to file offset 0 (for example 0x08000000 or 0x80000000).",
  ),
  target_language: dmaBusTargetLanguageSchema
    .default("both")
    .describe(
      "Target HAL language(s) to synthesize: c11 (typed DMA/SPI/I2C/UART HAL structs and calls), rust (#![no_std] embedded-hal 1.0 traits and DMA config structs), or both.",
    ),
  scan_offset: z
    .number()
    .int()
    .min(0)
    .max(MAX_DMA_BUS_FILE_BYTES)
    .default(0)
    .describe(
      "Byte offset within the file where instruction scanning begins (default 0).",
    ),
  max_scan_bytes: parameterBudgetSchema(
    FIRMWARE_DMA_BUS_BUDGETS.max_scan_bytes,
  ).describe(
    "Maximum instruction bytes examined starting at scan_offset (default 256 KiB, ceiling 4 MiB).",
  ),
  max_transfers: parameterBudgetSchema(
    FIRMWARE_DMA_BUS_BUDGETS.max_transfers,
  ).describe(
    "Admission ceiling on reconstructed DMA and bus transfer transactions before refusing (default 2048, ceiling 16384).",
  ),
  max_representation_bytes: parameterBudgetSchema(
    FIRMWARE_DMA_BUS_BUDGETS.max_representation_bytes,
  ).describe(
    "Admission ceiling on synthesized C11 HAL and Rust embedded-hal source text in bytes (default 8 MiB, ceiling 32 MiB).",
  ),
  svd_xml: z
    .string()
    .min(1)
    .max(MAX_DMA_BUS_SVD_XML_CHARS)
    .optional()
    .describe(
      "Optional inline CMSIS-SVD XML (<device> root, no DOCTYPE) supplying DMA, SPI, I2C, and UART/USART peripheral base addresses and register offsets.",
    ),
  max_svd_xml_nodes: parameterBudgetSchema(
    FIRMWARE_DMA_BUS_BUDGETS.max_svd_xml_nodes,
  ).describe(
    "Maximum XML DOM nodes admitted when parsing svd_xml (default 200000).",
  ),
  max_svd_expanded_chars: parameterBudgetSchema(
    FIRMWARE_DMA_BUS_BUDGETS.max_svd_expanded_chars,
  ).describe(
    "Maximum expanded CMSIS-SVD controller and register character budget (default 2 MiB).",
  ),
  max_file_bytes: parameterBudgetSchema(
    FIRMWARE_DMA_BUS_BUDGETS.max_file_bytes,
  ).describe(
    "Whole-file admission ceiling in bytes (default 32 MiB, ceiling 64 MiB).",
  ),
});

export type RewriteFirmwareDmaAndBusTransfersInput = z.infer<
  typeof rewriteFirmwareDmaAndBusTransfersInputSchema
>;

export const dmaChannelDetailsSchema = z.strictObject({
  stream_or_channel: z.number().int().min(0),
  direction: z.enum([
    "periph_to_mem",
    "mem_to_periph",
    "mem_to_mem",
    "unknown",
  ]),
  peripheral_address: z.string().nullable(),
  memory_address: z.string().nullable(),
  transfer_item_count: z.number().int().min(0).nullable(),
  data_width_bits: z
    .union([z.literal(8), z.literal(16), z.literal(32)])
    .nullable(),
  circular_mode: z.boolean().nullable(),
  peripheral_increment: z.boolean().nullable(),
  memory_increment: z.boolean().nullable(),
  channel_enabled: z.boolean(),
});
export type DmaChannelDetails = z.infer<typeof dmaChannelDetailsSchema>;

export const spiTransferDetailsSchema = z.strictObject({
  spi_mode: z
    .union([z.literal(0), z.literal(1), z.literal(2), z.literal(3)])
    .nullable(),
  cpol: z.union([z.literal(0), z.literal(1)]).nullable(),
  cpha: z.union([z.literal(0), z.literal(1)]).nullable(),
  frame_bits: z.union([z.literal(8), z.literal(16)]).nullable(),
  baud_prescaler_div: z.number().int().min(2).nullable(),
  tx_words: z.array(z.string().min(3)),
  rx_observed: z.boolean(),
});
export type SpiTransferDetails = z.infer<typeof spiTransferDetailsSchema>;

export const i2cTransferDetailsSchema = z.strictObject({
  target_address_7bit: z.string().nullable(),
  direction: z.enum(["write", "read", "write_read", "configure_only"]),
  transfer_byte_count: z.number().int().min(0).nullable(),
  auto_stop: z.boolean().nullable(),
  tx_bytes: z.array(z.string().min(3)),
  rx_observed: z.boolean(),
});
export type I2cTransferDetails = z.infer<typeof i2cTransferDetailsSchema>;

export const uartTransferDetailsSchema = z.strictObject({
  baud_divisor_raw: z.string().nullable(),
  direction: z.enum(["tx", "rx", "tx_rx", "configure_only"]),
  tx_bytes: z.array(z.string().min(3)),
  tx_ascii_preview: z.string().nullable(),
  rx_observed: z.boolean(),
});
export type UartTransferDetails = z.infer<typeof uartTransferDetailsSchema>;

export const liftedDmaOrBusTransferSchema = z.strictObject({
  transfer_index: z.number().int().min(0),
  kind: z.enum([
    "dma_channel_transfer",
    "spi_bus_transfer",
    "i2c_bus_transfer",
    "uart_serial_transfer",
  ]),
  confidence: z.enum(["observed", "derived", "inferred"]),
  attribution_basis: z.enum(["explicit_svd", "soc_address_convention"]),
  controller_name: z.string().min(1),
  controller_base_address: z.string().min(3),
  start_file_offset: z.number().int().min(0),
  end_file_offset: z.number().int().min(1),
  start_address: z.string().min(3),
  observed_register_writes: z.number().int().min(0),
  observed_register_reads: z.number().int().min(0),
  summary: z.string().min(1),
  dma: dmaChannelDetailsSchema.nullable(),
  spi: spiTransferDetailsSchema.nullable(),
  i2c: i2cTransferDetailsSchema.nullable(),
  uart: uartTransferDetailsSchema.nullable(),
  c11_hal_snippet: z.string().nullable(),
  rust_embedded_hal_snippet: z.string().nullable(),
});
export type LiftedDmaOrBusTransfer = z.infer<
  typeof liftedDmaOrBusTransferSchema
>;

export const controllerSummaryRowSchema = z.strictObject({
  controller_name: z.string().min(1),
  controller_kind: z.enum(["dma", "spi", "i2c", "uart"]),
  base_address: z.string().min(3),
  attribution_basis: z.enum(["explicit_svd", "soc_address_convention"]),
  transfer_count: z.number().int().min(1),
});
export type ControllerSummaryRow = z.infer<typeof controllerSummaryRowSchema>;

export const firmwareDmaBusTransfersReportSchema = z.strictObject({
  artifact: z.strictObject({
    path: z.string().min(1),
    sha256: digestSchema,
    bytes: z.number().int().min(0),
  }),
  architecture: dmaBusArchitectureSchema,
  base_address: z.string().min(3),
  target_language: dmaBusTargetLanguageSchema,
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
    active_controllers: z.number().int().min(0),
    total_transfers: z.number().int().min(0),
    dma_transfers: z.number().int().min(0),
    spi_transfers: z.number().int().min(0),
    i2c_transfers: z.number().int().min(0),
    uart_transfers: z.number().int().min(0),
  }),
  svd_profile: z.strictObject({
    supplied: z.boolean(),
    matched_controllers: z.number().int().min(0),
  }),
  controllers: z.array(controllerSummaryRowSchema),
  transfers: z.array(liftedDmaOrBusTransferSchema),
  generated_sources: z.strictObject({
    c11_hal_header: z.string().nullable(),
    rust_embedded_hal_module: z.string().nullable(),
  }),
  anomalies: z.array(z.string()),
  limitations: z.array(z.string()),
});

export type FirmwareDmaBusTransfersReport = z.infer<
  typeof firmwareDmaBusTransfersReportSchema
>;

export const firmwareDmaBusCountsMatch = (
  report: FirmwareDmaBusTransfersReport,
): boolean => {
  const c = report.counts;
  if (c.active_controllers !== report.controllers.length) return false;
  if (c.total_transfers !== report.transfers.length) return false;
  let dma = 0;
  let spi = 0;
  let i2c = 0;
  let uart = 0;
  for (const t of report.transfers) {
    if (t.kind === "dma_channel_transfer") {
      if (t.dma === null) return false;
      dma += 1;
    } else if (t.kind === "spi_bus_transfer") {
      if (t.spi === null) return false;
      spi += 1;
    } else if (t.kind === "i2c_bus_transfer") {
      if (t.i2c === null) return false;
      i2c += 1;
    } else {
      if (t.uart === null) return false;
      uart += 1;
    }
  }
  return (
    dma === c.dma_transfers &&
    spi === c.spi_transfers &&
    i2c === c.i2c_transfers &&
    uart === c.uart_transfers
  );
};

const C_RESERVED: ReadonlySet<string> = new Set([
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

const RUST_RESERVED: ReadonlySet<string> = new Set([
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

export const sanitizeHalCIdent = (raw: string, fallback: string): string => {
  const cleaned = raw.replace(/[^A-Za-z0-9_]+/gu, "_").replace(/^_+|_+$/gu, "");
  if (cleaned.length === 0) return fallback;
  const prefixed = /^[0-9]/u.test(cleaned) ? `c_${cleaned}` : cleaned;
  return C_RESERVED.has(prefixed) ? `${prefixed}_dev` : prefixed;
};

export const sanitizeHalRustIdent = (raw: string, fallback: string): string => {
  const cleaned = raw
    .replace(/([a-z0-9])([A-Z])/gu, "$1_$2")
    .replace(/[^A-Za-z0-9_]+/gu, "_")
    .replace(/_+/gu, "_")
    .replace(/^_+|_+$/gu, "")
    .toLowerCase();
  if (cleaned.length === 0) return fallback;
  const prefixed = /^[0-9]/u.test(cleaned) ? `dev_${cleaned}` : cleaned;
  return RUST_RESERVED.has(prefixed) ? `${prefixed}_bus` : prefixed;
};

export const formatHexBig = (value: bigint): string =>
  `0x${value.toString(16)}`;
