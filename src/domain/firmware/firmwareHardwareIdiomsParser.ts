import { CoverageAccumulator } from "../coverageAccumulator.js";
import {
  decodeLimit,
  malformedInput,
  type ParseFailureError,
} from "../parseFailure.js";
import { err, ok, type Result } from "../result.js";
import {
  formatHexBig,
  type FirmwareHardwareIdiomArch,
  type FirmwareHardwareIdiomsReport,
  type FirmwareTargetLanguage,
} from "./firmwareHardwareIdioms.js";
import { synthesizeHardwareLanguageBindings } from "./firmwareHardwareIdiomsCodegen.js";
import {
  decodeHardwareIdiomsStreamSteps,
  type RawIdiomEvent,
} from "./firmwareHardwareIdiomsDecoders.js";
import {
  lookupSvdHardwareAddress,
  type SvdPeripheralSpec,
} from "./firmwareHardwareIdiomsSvd.js";

const ADDRESS_SPACE_END_32 = 0x1_0000_0000n;
const ADDRESS_SPACE_END_64 = 0x1_0000_0000_0000_0000n;
const FORMAT = "firmware-hardware-idioms";

export const hardwareIdiomInstructionAlignmentBytes = (
  arch: FirmwareHardwareIdiomArch,
): 2 | 4 =>
  arch === "arm-thumb" || arch === "riscv32" || arch === "riscv64" ? 2 : 4;

export const isHardwareIdiomArch32Bit = (
  arch: FirmwareHardwareIdiomArch,
): boolean => arch === "arm-thumb" || arch === "arm-a32" || arch === "riscv32";

export const hardwareIdiomAddressSpaceEnd = (
  arch: FirmwareHardwareIdiomArch,
): bigint =>
  isHardwareIdiomArch32Bit(arch) ? ADDRESS_SPACE_END_32 : ADDRESS_SPACE_END_64;

export interface ParseFirmwareHardwareIdiomsOptions {
  readonly artifact: {
    readonly path: string;
    readonly sha256: string;
    readonly bytes: number;
  };
  readonly architecture: FirmwareHardwareIdiomArch;
  readonly baseAddressHex: string;
  readonly targetLanguage: FirmwareTargetLanguage;
  readonly scanOffset: number;
  readonly maxScanBytes: number;
  readonly maxIdioms: number;
  readonly maxRepresentationBytes: number;
  readonly fileBytes: Buffer;
  readonly bufferFileOffset?: number | undefined;
  readonly svdSupplied: boolean;
  readonly svdPeripherals: readonly SvdPeripheralSpec[];
  readonly svdSkipped: readonly string[];
}

export type FirmwareHardwareIdiomsParseError =
  | ParseFailureError<"malformed">
  | ParseFailureError<"limit">;

/** Cooperative step generator lifting bare-metal firmware machine code into C11/Rust/Ghidra hardware bindings. */
export function* parseFirmwareHardwareIdiomsSteps(
  options: ParseFirmwareHardwareIdiomsOptions,
): Generator<
  "step",
  Result<FirmwareHardwareIdiomsReport, FirmwareHardwareIdiomsParseError>,
  void
> {
  const {
    artifact,
    architecture,
    baseAddressHex,
    targetLanguage,
    scanOffset,
    maxScanBytes,
    maxIdioms,
    maxRepresentationBytes,
    fileBytes,
    bufferFileOffset = 0,
    svdSupplied,
    svdPeripherals,
    svdSkipped,
  } = options;

  const align = hardwareIdiomInstructionAlignmentBytes(architecture);
  const baseAddress = BigInt(baseAddressHex);
  const spaceEnd = hardwareIdiomAddressSpaceEnd(architecture);

  if (baseAddress % BigInt(align) !== 0n) {
    return err(
      malformedInput(
        FORMAT,
        `base_address (${baseAddressHex}) is not ${String(align)}-byte aligned for ${architecture}.`,
      ),
    );
  }
  if (scanOffset % align !== 0) {
    return err(
      malformedInput(
        FORMAT,
        `scan_offset (${String(scanOffset)}) is not ${String(align)}-byte aligned for ${architecture}.`,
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
        `base_address (${baseAddressHex}) + artifact size (${String(artifact.bytes)}) overflows the ${isHardwareIdiomArch32Bit(architecture) ? "32-bit" : "64-bit"} address space.`,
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

  const events: RawIdiomEvent[] = [];
  // not-an-allowance: exact idiom counter across bounded scan window
  let totalIdiomsObserved = 0;

  const isSvdMatch =
    svdPeripherals.length === 0
      ? (_addr: bigint) => false
      : (addr: bigint) =>
          lookupSvdHardwareAddress(svdPeripherals, addr) !== null;

  const decodedInstructions = yield* decodeHardwareIdiomsStreamSteps({
    fileBytes,
    architecture,
    baseAddress: baseAddress + BigInt(bufferFileOffset),
    scanStart: relScanStart,
    scanEnd: relScanEnd,
    imageRange: {
      start: baseAddress,
      end: baseAddress + BigInt(artifact.bytes),
    },
    isSvdMatch,
    onEvent: (ev) => {
      totalIdiomsObserved += 1;
      if (events.length < maxIdioms) {
        events.push(
          bufferFileOffset === 0
            ? ev
            : {
                ...ev,
                startOffset: ev.startOffset + bufferFileOffset,
                endOffset: ev.endOffset + bufferFileOffset,
              },
        );
      }
      return true;
    },
  });

  if (totalIdiomsObserved > maxIdioms) {
    return err(
      decodeLimit(
        FORMAT,
        `Scan window [${String(scanOffset)}, ${String(scanEnd)}) contains ${String(totalIdiomsObserved)} hardware idioms, exceeding max_idioms (${String(maxIdioms)}).`,
        {
          name: "max_idioms",
          maximum: maxIdioms,
          required: totalIdiomsObserved,
        },
      ),
    );
  }

  yield "step";

  const codegenRes = synthesizeHardwareLanguageBindings({
    architecture,
    targetLanguage,
    events,
    svdPeripherals,
    maxRepresentationBytes,
  });
  if (!codegenRes.ok) {
    return err(codegenRes.error);
  }
  const bundle = codegenRes.value;

  const coverage = new CoverageAccumulator().recordComplete();
  if (scanOffset > 0) {
    coverage.recordOmission("scan_offset skipped leading file bytes");
  }
  if (alignedScanLen < availableFromOffset) {
    coverage.recordOmission("scan window stopped before the end of the file");
  }

  // not-an-allowance: idiom category tallies over bounded lifted idioms
  let rmwCount = 0;
  // not-an-allowance: idiom category tallies over bounded lifted idioms
  let bitbandCount = 0;
  // not-an-allowance: idiom category tallies over bounded lifted idioms
  let pollCount = 0;
  // not-an-allowance: idiom category tallies over bounded lifted idioms
  let accessCount = 0;
  // not-an-allowance: idiom category tallies over bounded lifted idioms
  let intrinsicCount = 0;
  for (const id of bundle.idioms) {
    switch (id.kind) {
      case "mmio_read_modify_write":
        rmwCount += 1;
        break;
      case "cortex_m_bitband_write":
        bitbandCount += 1;
        break;
      case "mmio_status_poll_loop":
        pollCount += 1;
        break;
      case "mmio_register_access":
        accessCount += 1;
        break;
      case "cpu_control_intrinsic":
        intrinsicCount += 1;
        break;
    }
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
    "Register constant and MMIO load provenance is tracked linearly within basic blocks and cleared at branches, calls, returns, and forward branch targets; pointer aliases passed across function calls or stored on the stack require full dataflow decompilation.",
    "Synthesized ghidra_c_types omits preprocessor macros and _Static_assert declarations so it can be passed directly to define_native_data_types in Ghidra or IDA sessions.",
  ];
  if (!svdSupplied) {
    limitations.push(
      "No svd_xml profile was supplied; non-architectural MMIO registers were grouped into page-aligned blocks with offset-derived names (REG_0x...) and observed bitmasks.",
    );
  }

  return ok({
    artifact,
    architecture,
    base_address: formatHexBig(baseAddress),
    target_language: targetLanguage,
    scan_range: {
      start: scanOffset,
      end: scanEnd,
    },
    coverage: {
      status: coverage.finalizeKnown(),
      examined_bytes: alignedScanLen,
      available_from_offset_bytes: availableFromOffset,
    },
    counts: {
      decoded_instructions: decodedInstructions,
      synthesized_peripherals: bundle.peripherals.length,
      total_idioms: bundle.idioms.length,
      rmw_idioms: rmwCount,
      bitband_idioms: bitbandCount,
      poll_loop_idioms: pollCount,
      mmio_access_idioms: accessCount,
      cpu_intrinsic_idioms: intrinsicCount,
    },
    svd_profile: {
      supplied: svdSupplied,
      matched_peripheral_count: bundle.matchedSvdPeripherals,
      matched_bitfield_count: bundle.matchedSvdBitfields,
    },
    peripherals: [...bundle.peripherals],
    idioms: [...bundle.idioms],
    generated_sources: {
      ghidra_c_types: bundle.ghidraCTypes,
      c11_header: bundle.c11Header,
      rust_module: bundle.rustModule,
    },
    anomalies,
    limitations,
  });
}

/** Synchronous wrapper over `parseFirmwareHardwareIdiomsSteps` for unit tests and in-memory callers. */
export const parseFirmwareHardwareIdioms = (
  options: ParseFirmwareHardwareIdiomsOptions,
): Result<FirmwareHardwareIdiomsReport, FirmwareHardwareIdiomsParseError> => {
  const gen = parseFirmwareHardwareIdiomsSteps(options);
  while (true) {
    const next = gen.next();
    if (next.done) return next.value;
  }
};
