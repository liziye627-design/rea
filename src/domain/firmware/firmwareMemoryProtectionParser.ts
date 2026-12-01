import { knownCoverage } from "../coverageAccumulator.js";
import type { ParseFailureError } from "../parseFailure.js";
import { ok, type Result } from "../result.js";
import type {
  FirmwareMemoryProtectionReport,
  MemoryProtectionArchitecture,
  MemoryProtectionTargetLanguage,
  MpuArchitectureVariant,
} from "./firmwareMemoryProtection.js";
import {
  parseSvdMemoryProtectionSpecs,
  type ParsedSvdMemoryProtectionCatalog,
  type SvdCatalogParseError,
} from "./firmwareMemoryProtectionCatalog.js";
import { decodeMemoryProtectionStream } from "./firmwareMemoryProtectionDecoders.js";
import { solveAndSynthesizeMemoryProtection } from "./firmwareMemoryProtectionSolver.js";

export type FirmwareMemoryProtectionStepError =
  | SvdCatalogParseError
  | ParseFailureError<"limit">;

const BASE_LIMITATIONS: readonly string[] = [
  "Static linear instruction disassembly recovers constant-propagated ARM MPU MMIO stores and RISC-V PMP CSR writes; dynamic region tables populated at runtime from RAM or RTOS task context switches are not observed.",
];

export function* rewriteFirmwareMemoryProtectionSteps(options: {
  readonly artifact: {
    readonly path: string;
    readonly sha256: string;
    readonly size_bytes: number;
  };
  readonly architecture: MemoryProtectionArchitecture;
  readonly baseAddressText: string;
  readonly baseAddress: bigint;
  readonly mpuVariant: MpuArchitectureVariant;
  readonly targetLanguage: MemoryProtectionTargetLanguage;
  readonly windowBytes: Uint8Array;
  readonly windowFileStart: number;
  readonly scanStart: number;
  readonly scanEnd: number;
  readonly truncatedByMaxScanBytes: boolean;
  readonly maxItems: number;
  readonly maxRepresentationBytes: number;
  readonly svdXml?: string;
  readonly maxSvdXmlNodes: number;
  readonly maxSvdExpandedChars: number;
}): Generator<
  undefined,
  Result<FirmwareMemoryProtectionReport, FirmwareMemoryProtectionStepError>,
  void
> {
  let svdCatalog: ParsedSvdMemoryProtectionCatalog | null = null;
  if (options.svdXml !== undefined) {
    const parsedSvd = parseSvdMemoryProtectionSpecs({
      svdXml: options.svdXml,
      maxXmlNodes: options.maxSvdXmlNodes,
      maxExpandedChars: options.maxSvdExpandedChars,
    });
    if (!parsedSvd.ok) return parsedSvd;
    svdCatalog = parsedSvd.value;
    yield;
  }

  const stream = yield* decodeMemoryProtectionStream({
    architecture: options.architecture,
    windowBytes: options.windowBytes,
    windowFileStart: options.windowFileStart,
    scanStart: options.scanStart,
    scanEnd: options.scanEnd,
    baseAddress: options.baseAddress,
  });

  yield;

  const solved = solveAndSynthesizeMemoryProtection({
    architecture: options.architecture,
    mpuVariant: options.mpuVariant,
    targetLanguage: options.targetLanguage,
    stream,
    svdCatalog,
    maxItems: options.maxItems,
    maxRepresentationBytes: options.maxRepresentationBytes,
  });
  if (!solved.ok) return solved;

  const examinedBytes = Math.max(0, options.scanEnd - options.scanStart);
  const coverageStatus = knownCoverage(
    !options.truncatedByMaxScanBytes,
    "Instruction scan stopped at max_scan_bytes.",
  );
  const limitations = [
    ...BASE_LIMITATIONS,
    ...solved.value.limitations,
    ...(options.truncatedByMaxScanBytes
      ? [
          `Instruction scan stopped at file offset ${String(options.scanEnd)} due to max_scan_bytes (${String(examinedBytes)} bytes examined of ${String(Math.max(0, options.artifact.size_bytes - options.scanStart))} remaining bytes).`,
        ]
      : []),
  ];

  const enabledRegionCount = solved.value.regions.filter(
    (r) => r.enabled,
  ).length;
  const wxViolationCount = solved.value.regions.filter(
    (r) => r.enabled && r.writable && r.executable,
  ).length;

  return ok({
    artifact: options.artifact,
    architecture: options.architecture,
    base_address: options.baseAddressText,
    mpu_architecture_variant: options.mpuVariant,
    resolved_mechanism: solved.value.resolvedMechanism,
    target_language: options.targetLanguage,
    scan_range: {
      start: options.scanStart,
      end: options.scanEnd,
    },
    coverage: {
      status: coverageStatus,
      examined_bytes: examinedBytes,
      decoded_instructions: stream.decodedInstructions,
      observed_protection_writes: stream.events.length,
    },
    svd_profile:
      svdCatalog === null
        ? null
        : {
            device_name: svdCatalog.deviceName,
            peripheral_count: svdCatalog.peripherals.length,
          },
    controller_state: solved.value.controllerState,
    counts: {
      region_count: solved.value.regions.length,
      enabled_region_count: enabledRegionCount,
      wx_violation_count: wxViolationCount,
      anomaly_count: solved.value.anomalies.length,
    },
    regions: [...solved.value.regions],
    anomalies: [...solved.value.anomalies],
    generated_sources: {
      c11_mpu_pmp_source: solved.value.c11Source,
      rust_mpu_pmp_source: solved.value.rustSource,
    },
    limitations,
  });
}
