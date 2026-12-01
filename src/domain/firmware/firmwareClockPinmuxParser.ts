import { CoverageAccumulator } from "../coverageAccumulator.js";
import { malformedInput, type ParseFailureError } from "../parseFailure.js";
import { err, ok, type Result } from "../result.js";
import {
  parseSvdClockPinmuxSpecs,
  type ClockPinmuxPeripheralSpec,
  type ClockPinmuxSvdParseError,
} from "./firmwareClockPinmuxCatalog.js";
import {
  scanClockAndPinmuxWritesSteps,
  type ClockPinmuxRegWrite,
} from "./firmwareClockPinmuxDecoders.js";
import { solveAndSynthesizeClockPinmux } from "./firmwareClockPinmuxSolver.js";
import {
  FIRMWARE_CLOCK_PINMUX_FORMAT,
  formatClockHexBig,
  type ClockPinmuxAnomaly,
  type ClockPinmuxArchitecture,
  type ClockPinmuxTargetLanguage,
  type FirmwareClockPinmuxReport,
} from "./firmwareClockPinmux.js";

export type FirmwareClockPinmuxParseError = ClockPinmuxSvdParseError;

export interface ParseFirmwareClockPinmuxOptions {
  readonly artifact: {
    readonly path: string;
    readonly sha256: string;
    readonly size_bytes: number;
  };
  readonly fileBytes: Buffer;
  readonly bufferFileOffset?: number | undefined;
  readonly architecture: ClockPinmuxArchitecture;
  readonly baseAddress: bigint;
  readonly targetLanguage: ClockPinmuxTargetLanguage;
  readonly scanOffset: number;
  readonly externalCrystalHz?: number | undefined;
  readonly maxScanBytes: number;
  readonly maxItems: number;
  readonly maxRepresentationBytes: number;
  readonly svdXml?: string | undefined;
  readonly maxSvdXmlNodes: number;
  readonly maxSvdExpandedChars: number;
}

const insnAlignment = (arch: ClockPinmuxArchitecture): number =>
  arch === "arm-a32" || arch === "arm64" ? 4 : 2;

/** Cooperative generator lifting bare-metal clock-tree PLL settings and GPIO pinmux configurations. */
export function* rewriteFirmwareClockAndPinmuxSteps(
  options: ParseFirmwareClockPinmuxOptions,
): Generator<
  "step",
  Result<FirmwareClockPinmuxReport, FirmwareClockPinmuxParseError>,
  void
> {
  const {
    artifact,
    fileBytes,
    bufferFileOffset = 0,
    architecture,
    baseAddress,
    targetLanguage,
    scanOffset,
    externalCrystalHz,
    maxScanBytes,
    maxItems,
    maxRepresentationBytes,
    svdXml,
    maxSvdXmlNodes,
    maxSvdExpandedChars,
  } = options;

  const totalSize = artifact.size_bytes;
  if (scanOffset >= totalSize) {
    return err(
      malformedInput(
        FIRMWARE_CLOCK_PINMUX_FORMAT,
        `scan_offset (${String(scanOffset)}) is at or past the end of the ${String(totalSize)}-byte file.`,
      ),
    );
  }
  const align = insnAlignment(architecture);
  const availableFromOffset = totalSize - scanOffset;
  if (availableFromOffset < align) {
    return err(
      malformedInput(
        FIRMWARE_CLOCK_PINMUX_FORMAT,
        `Remaining ${String(availableFromOffset)} byte(s) from scan_offset (${String(scanOffset)}) cannot hold one ${String(align)}-byte ${architecture} instruction.`,
      ),
    );
  }
  const rawScanLen = Math.min(availableFromOffset, maxScanBytes);
  const alignedScanLen = rawScanLen - (rawScanLen % align);
  if (alignedScanLen < align) {
    return err(
      malformedInput(
        FIRMWARE_CLOCK_PINMUX_FORMAT,
        `max_scan_bytes (${String(maxScanBytes)}) leaves fewer than ${String(align)} aligned instruction byte(s) for ${architecture}.`,
      ),
    );
  }

  let svdPeripherals: readonly ClockPinmuxPeripheralSpec[] = [];
  const anomalies: ClockPinmuxAnomaly[] = [];
  const svdSupplied = svdXml !== undefined && svdXml.trim().length > 0;

  if (svdSupplied) {
    const svdParsed = parseSvdClockPinmuxSpecs({
      svdXml: svdXml!,
      maxXmlNodes: maxSvdXmlNodes,
      maxExpandedChars: maxSvdExpandedChars,
    });
    if (!svdParsed.ok) return svdParsed;
    svdPeripherals = svdParsed.value.peripherals;
    anomalies.push(...svdParsed.value.anomalies);
    yield "step";
  }

  const relScanStart = scanOffset - bufferFileOffset;
  const relScanEnd = relScanStart + alignedScanLen;
  const scanEnd = scanOffset + alignedScanLen;

  const writes: ClockPinmuxRegWrite[] = [];
  const decodedInstructions = yield* scanClockAndPinmuxWritesSteps({
    fileBytes,
    architecture,
    baseAddress: baseAddress + BigInt(bufferFileOffset),
    scanStart: relScanStart,
    scanEnd: relScanEnd,
    svdPeripherals,
    onWrite: (ev) =>
      writes.push(
        bufferFileOffset === 0
          ? ev
          : {
              ...ev,
              fileOffset: ev.fileOffset + bufferFileOffset,
              endFileOffset: ev.endFileOffset + bufferFileOffset,
            },
      ),
  });

  yield "step";

  const solved = solveAndSynthesizeClockPinmux({
    writes,
    targetLanguage,
    externalCrystalHz: externalCrystalHz ?? null,
    maxItems,
    maxRepresentationBytes,
  });
  if (!solved.ok) return solved;
  anomalies.push(...solved.value.anomalies);

  const coverage = new CoverageAccumulator().recordComplete();
  if (scanOffset > 0) {
    coverage.recordOmission("scan_offset skipped leading file bytes");
  }
  if (alignedScanLen < availableFromOffset) {
    coverage.recordOmission("scan window stopped before the end of the file");
  }

  const limitations: string[] = [
    "Clock domains and GPIO pinmux configurations are reconstructed from straight-line instruction register writes and read-modify-write bitmasks; runtime clock switches, bootloader pre-configuration, and indirect table-driven pin loops remain unobserved.",
  ];
  if (!svdSupplied) {
    limitations.push(
      "No svd_xml profile was supplied; peripheral base addresses and alternate-function signal names use built-in STM32, SiFive PRCI/GPIO, and RP2040 architecture profiles.",
    );
  }

  // not-an-allowance: summary tallies over bounded configured pins
  let afCount = 0;
  // not-an-allowance: summary tallies over bounded configured pins
  let outCount = 0;
  // not-an-allowance: summary tallies over bounded configured pins
  let inCount = 0;
  // not-an-allowance: summary tallies over bounded configured pins
  let analogCount = 0;
  for (const p of solved.value.pinConfigs) {
    if (p.mode === "alternate_function") afCount += 1;
    else if (p.mode === "output") outCount += 1;
    else if (p.mode === "analog") analogCount += 1;
    else inCount += 1;
  }

  return ok({
    artifact,
    architecture,
    base_address: formatClockHexBig(baseAddress),
    target_language: targetLanguage,
    external_crystal_hz: externalCrystalHz ?? null,
    scan_range: { start: scanOffset, end: scanEnd },
    coverage: {
      status: coverage.finalizeKnown(),
      examined_bytes: alignedScanLen,
      available_from_offset_bytes: availableFromOffset,
    },
    svd_profile: {
      supplied: svdSupplied,
      matched_peripherals: solved.value.matchedSvdPeripherals,
    },
    counts: {
      decoded_instructions: decodedInstructions,
      clock_domain_count: solved.value.clockDomains.length,
      configured_pin_count: solved.value.pinConfigs.length,
      alternate_function_pin_count: afCount,
      output_pin_count: outCount,
      input_pin_count: inCount,
      analog_pin_count: analogCount,
      matched_svd_peripherals: solved.value.matchedSvdPeripherals,
      anomaly_count: anomalies.length,
    },
    pll: solved.value.pll,
    clock_domains: [...solved.value.clockDomains],
    pin_configs: [...solved.value.pinConfigs],
    generated_sources: {
      c11_clock_pinmux_source: solved.value.c11Source,
      rust_clock_pinmux_source: solved.value.rustSource,
    },
    anomalies,
    limitations,
  });
}

/** Synchronous wrapper for domain tests and small in-memory slices. */
export const rewriteFirmwareClockAndPinmux = (
  options: ParseFirmwareClockPinmuxOptions,
): Result<FirmwareClockPinmuxReport, FirmwareClockPinmuxParseError> => {
  const gen = rewriteFirmwareClockAndPinmuxSteps(options);
  while (true) {
    const step = gen.next();
    if (step.done) return step.value;
  }
};
