import { CoverageAccumulator } from "../coverageAccumulator.js";
import {
  decodeLimit,
  malformedInput,
  type ParseFailureError,
} from "../parseFailure.js";
import { err, ok, type Result } from "../result.js";
import type { BusControllerSpec } from "./firmwareDmaBusCatalog.js";
import {
  clusterControllerTransactions,
  synthesizeDmaAndBusHalSources,
} from "./firmwareDmaBusCodegen.js";
import {
  scanDmaAndBusRegisterAccessesSteps,
  type RawBusRegAccess,
} from "./firmwareDmaBusDecoders.js";
import {
  formatHexBig,
  type DmaBusArchitecture,
  type DmaBusTargetLanguage,
  type FirmwareDmaBusTransfersReport,
} from "./firmwareDmaBusTransfers.js";

const ADDRESS_SPACE_END_32 = 0x1_0000_0000n;
const ADDRESS_SPACE_END_64 = 0x1_0000_0000_0000_0000n;
const FORMAT = "firmware-dma-bus-transfers";

export const dmaBusInstructionAlignmentBytes = (
  arch: DmaBusArchitecture,
): 2 | 4 =>
  arch === "arm-thumb" || arch === "riscv32" || arch === "riscv64" ? 2 : 4;

export const isDmaBusArch32Bit = (arch: DmaBusArchitecture): boolean =>
  arch === "arm-thumb" || arch === "arm-a32" || arch === "riscv32";

export const dmaBusAddressSpaceEnd = (arch: DmaBusArchitecture): bigint =>
  isDmaBusArch32Bit(arch) ? ADDRESS_SPACE_END_32 : ADDRESS_SPACE_END_64;

export interface ParseFirmwareDmaBusTransfersOptions {
  readonly artifact: {
    readonly path: string;
    readonly sha256: string;
    readonly bytes: number;
  };
  readonly architecture: DmaBusArchitecture;
  readonly baseAddressHex: string;
  readonly targetLanguage: DmaBusTargetLanguage;
  readonly scanOffset: number;
  readonly maxScanBytes: number;
  readonly maxTransfers: number;
  readonly maxRepresentationBytes: number;
  readonly fileBytes: Buffer;
  readonly bufferFileOffset?: number | undefined;
  readonly svdSupplied: boolean;
  readonly svdControllers: readonly BusControllerSpec[];
  readonly svdSkipped: readonly string[];
}

export type FirmwareDmaBusParseError =
  | ParseFailureError<"malformed">
  | ParseFailureError<"limit">;

/** Cooperative step generator lifting bare-metal DMA stream/channel setups and SPI/I2C/UART bus transactions. */
export function* parseFirmwareDmaBusTransfersSteps(
  options: ParseFirmwareDmaBusTransfersOptions,
): Generator<
  "step",
  Result<FirmwareDmaBusTransfersReport, FirmwareDmaBusParseError>,
  void
> {
  const {
    artifact,
    architecture,
    baseAddressHex,
    targetLanguage,
    scanOffset,
    maxScanBytes,
    maxTransfers,
    maxRepresentationBytes,
    fileBytes,
    bufferFileOffset = 0,
    svdSupplied,
    svdControllers,
    svdSkipped,
  } = options;

  const align = dmaBusInstructionAlignmentBytes(architecture);
  const baseAddress = BigInt(baseAddressHex);
  const spaceEnd = dmaBusAddressSpaceEnd(architecture);

  if (baseAddress % BigInt(align) !== 0n) {
    return err(
      malformedInput(
        FORMAT,
        `base_address (${baseAddressHex}) must be ${String(align)}-byte aligned for ${architecture}.`,
      ),
    );
  }
  if (scanOffset % align !== 0) {
    return err(
      malformedInput(
        FORMAT,
        `scan_offset (${String(scanOffset)}) must be ${String(align)}-byte aligned for ${architecture}.`,
      ),
    );
  }
  if (
    baseAddress >= spaceEnd ||
    baseAddress + BigInt(artifact.bytes) > spaceEnd
  ) {
    return err(
      malformedInput(
        FORMAT,
        `base_address (${baseAddressHex}) + artifact size (${String(artifact.bytes)}) overflows the ${isDmaBusArch32Bit(architecture) ? "32-bit" : "64-bit"} address space.`,
      ),
    );
  }
  if (scanOffset >= artifact.bytes || artifact.bytes - scanOffset < align) {
    return err(
      malformedInput(
        FORMAT,
        `scan_offset (${String(scanOffset)}) leaves fewer than ${String(align)} instruction byte(s) in the ${String(artifact.bytes)}-byte file.`,
      ),
    );
  }

  const availableFromOffset = artifact.bytes - scanOffset;
  const relScanStart = scanOffset - bufferFileOffset;
  const rawScanLen = Math.min(
    availableFromOffset,
    maxScanBytes,
    fileBytes.length - relScanStart,
  );
  const alignedScanLen = Math.floor(rawScanLen / align) * align;
  if (relScanStart < 0 || alignedScanLen < align) {
    return err(
      malformedInput(
        FORMAT,
        `max_scan_bytes (${String(maxScanBytes)}) leaves fewer than ${String(align)} aligned instruction byte(s) for ${architecture}.`,
      ),
    );
  }
  const scanEnd = scanOffset + alignedScanLen;
  const relScanEnd = relScanStart + alignedScanLen;

  const segments: RawBusRegAccess[][] = [];
  let currentSeg: RawBusRegAccess[] = [];

  const decodedInstructions = yield* scanDmaAndBusRegisterAccessesSteps({
    fileBytes,
    architecture,
    baseAddress: baseAddress + BigInt(bufferFileOffset),
    scanStart: relScanStart,
    scanEnd: relScanEnd,
    svdControllers,
    onAccess: (ev) => {
      currentSeg.push(
        bufferFileOffset === 0
          ? ev
          : {
              ...ev,
              fileOffset: ev.fileOffset + bufferFileOffset,
              endFileOffset: ev.endFileOffset + bufferFileOffset,
            },
      );
    },
    onBoundary: () => {
      if (currentSeg.length > 0) {
        segments.push(currentSeg);
        currentSeg = [];
      }
    },
  });
  if (currentSeg.length > 0) segments.push(currentSeg);

  yield "step";

  const clusters = clusterControllerTransactions(segments);
  if (clusters.length > maxTransfers) {
    return err(
      decodeLimit(
        FORMAT,
        `Scan window [${String(scanOffset)}, ${String(scanEnd)}) contains ${String(clusters.length)} DMA/bus transactions, exceeding max_transfers (${String(maxTransfers)}).`,
        {
          name: "max_transfers",
          maximum: maxTransfers,
          required: clusters.length,
        },
      ),
    );
  }

  const synthRes = synthesizeDmaAndBusHalSources({
    clusters,
    targetLanguage,
    maxRepresentationBytes,
  });
  if (!synthRes.ok) return synthRes;
  const bundle = synthRes.value;

  const coverage = new CoverageAccumulator().recordComplete();
  if (scanOffset > 0) {
    coverage.recordOmission("scan_offset skipped leading file bytes");
  }
  if (alignedScanLen < availableFromOffset) {
    coverage.recordOmission("scan window stopped before the end of the file");
  }

  // not-an-allowance: summary tallies over bounded lifted transfers
  let dmaCount = 0;
  // not-an-allowance: summary tallies over bounded lifted transfers
  let spiCount = 0;
  // not-an-allowance: summary tallies over bounded lifted transfers
  let i2cCount = 0;
  // not-an-allowance: summary tallies over bounded lifted transfers
  let uartCount = 0;
  for (const t of bundle.transfers) {
    if (t.kind === "dma_channel_transfer") dmaCount += 1;
    else if (t.kind === "spi_bus_transfer") spiCount += 1;
    else if (t.kind === "i2c_bus_transfer") i2cCount += 1;
    else uartCount += 1;
  }

  const anomalies: string[] = [...svdSkipped];
  if (
    availableFromOffset > alignedScanLen &&
    availableFromOffset - alignedScanLen < align
  ) {
    anomalies.push(
      `Trailing ${String(availableFromOffset - alignedScanLen)} byte(s) at end of file were smaller than one ${String(align)}-byte ${architecture} instruction unit.`,
    );
  }

  const limitations: string[] = [
    "Register constants and controller base addresses are tracked within basic-block/spinloop windows and flushed at subroutine calls, returns, and long branches; runtime RAM buffer contents pointed to by DMA M0AR/MAR are not statically dereferenced.",
  ];
  if (!svdSupplied) {
    limitations.push(
      "No svd_xml profile was supplied; controller matching used built-in SoC address conventions (STM32 DMA/SPI/I2C/USART, ARM PL011, and RISC-V 16550/SiFive UART/QSPI).",
    );
  }

  return ok({
    artifact,
    architecture,
    base_address: formatHexBig(baseAddress),
    target_language: targetLanguage,
    scan_range: { start: scanOffset, end: scanEnd },
    coverage: {
      status: coverage.finalizeKnown(),
      examined_bytes: alignedScanLen,
      available_from_offset_bytes: availableFromOffset,
    },
    counts: {
      decoded_instructions: decodedInstructions,
      active_controllers: bundle.controllers.length,
      total_transfers: bundle.transfers.length,
      dma_transfers: dmaCount,
      spi_transfers: spiCount,
      i2c_transfers: i2cCount,
      uart_transfers: uartCount,
    },
    svd_profile: {
      supplied: svdSupplied,
      matched_controllers: bundle.matchedSvdControllers,
    },
    controllers: [...bundle.controllers],
    transfers: [...bundle.transfers],
    generated_sources: {
      c11_hal_header: bundle.c11HalHeader,
      rust_embedded_hal_module: bundle.rustEmbeddedHalModule,
    },
    anomalies,
    limitations,
  });
}

/** Synchronous wrapper over `parseFirmwareDmaBusTransfersSteps` for unit tests and in-memory callers. */
export const parseFirmwareDmaBusTransfers = (
  options: ParseFirmwareDmaBusTransfersOptions,
): Result<FirmwareDmaBusTransfersReport, FirmwareDmaBusParseError> => {
  const gen = parseFirmwareDmaBusTransfersSteps(options);
  while (true) {
    const next = gen.next();
    if (next.done) return next.value;
  }
};
