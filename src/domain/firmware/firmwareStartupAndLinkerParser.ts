import { CoverageAccumulator } from "../coverageAccumulator.js";
import { decodeLimit, type ParseFailureError } from "../parseFailure.js";
import { err, ok, type Result } from "../result.js";
import {
  FIRMWARE_STARTUP_AND_LINKER_FORMAT,
  formatStartupHex,
  type FirmwareStartupAndLinkerReport,
  type StartupArchitecture,
  type StartupLinkerFormat,
  type StartupTargetLanguage,
} from "./firmwareStartupAndLinker.js";
import { decodeFirmwareStartupStream } from "./firmwareStartupAndLinkerDecoders.js";
import {
  deriveMemoryRegionsAndAnomalies,
  synthesizeStartupAndLinkerSources,
} from "./firmwareStartupAndLinkerSolver.js";

export interface RewriteFirmwareStartupAndLinkerOptions {
  readonly artifactPath: string;
  readonly artifactSha256: string;
  readonly artifactSizeBytes: number;
  readonly architecture: StartupArchitecture;
  readonly baseAddress: bigint;
  readonly flashSizeBytes: number | null;
  readonly sramSizeBytes: number | null;
  readonly targetLanguage: StartupTargetLanguage;
  readonly linkerFormat: StartupLinkerFormat;
  readonly scanOffset: number;
  readonly scanBytes: Buffer;
  readonly literalBytes: Buffer;
  readonly truncatedByScanBudget: boolean;
  readonly maxItems: number;
  readonly maxRepresentationBytes: number;
}

export function* rewriteFirmwareStartupAndLinkerSteps(
  options: RewriteFirmwareStartupAndLinkerOptions,
): Generator<
  "step",
  Result<FirmwareStartupAndLinkerReport, ParseFailureError<"limit">>,
  void
> {
  const facts = decodeFirmwareStartupStream({
    architecture: options.architecture,
    scanBytes: options.scanBytes,
    literalBytes: options.literalBytes,
    scanOffset: options.scanOffset,
    baseAddress: options.baseAddress,
  });
  yield "step";

  const { memoryRegions, anomalies } = deriveMemoryRegionsAndAnomalies({
    architecture: options.architecture,
    baseAddress: options.baseAddress,
    artifactSizeBytes: options.artifactSizeBytes,
    flashSizeBytes: options.flashSizeBytes,
    sramSizeBytes: options.sramSizeBytes,
    facts,
  });

  const totalItems =
    facts.sectionLoops.length +
    memoryRegions.length +
    facts.earlyWrites.length +
    anomalies.length;
  if (totalItems > options.maxItems) {
    return err(
      decodeLimit(
        FIRMWARE_STARTUP_AND_LINKER_FORMAT,
        `Startup and linker analysis recovered ${String(totalItems)} records, exceeding max_items (${String(options.maxItems)}).`,
        {
          name: "max_items",
          maximum: options.maxItems,
          required: totalItems,
        },
      ),
    );
  }
  yield "step";

  const generatedSources = synthesizeStartupAndLinkerSources({
    architecture: options.architecture,
    targetLanguage: options.targetLanguage,
    linkerFormat: options.linkerFormat,
    facts,
    memoryRegions,
    earlyWrites: facts.earlyWrites,
    sectionLoops: facts.sectionLoops,
  });

  const coverageAcc = new CoverageAccumulator().recordComplete();
  const limitations: string[] = [
    "Static crt0/Reset_Handler decoding recovers register-materialized .data/.bss loops and early SCB/CSR writes within the scanned window; compressed scatter-loading tables (such as ARM __scatterload_lzss) and runtime boot-ROM memory remaps are not executed.",
  ];
  const availableFromOffset = Math.max(
    0,
    options.artifactSizeBytes - options.scanOffset,
  );
  if (options.truncatedByScanBudget) {
    const msg = `Scanned ${String(options.scanBytes.length)} of ${String(availableFromOffset)} available byte(s) from offset ${String(options.scanOffset)} due to max_scan_bytes.`;
    coverageAcc.recordOmission(msg);
    limitations.push(msg);
  }

  const report: FirmwareStartupAndLinkerReport = {
    artifact: {
      path: options.artifactPath,
      sha256: options.artifactSha256,
      size_bytes: options.artifactSizeBytes,
    },
    architecture: options.architecture,
    base_address: formatStartupHex(options.baseAddress),
    target_language: options.targetLanguage,
    linker_format: options.linkerFormat,
    scan_range: {
      start: options.scanOffset,
      end: options.scanOffset + options.scanBytes.length,
    },
    coverage: {
      status: coverageAcc.finalizeKnown(),
      examined_bytes: options.scanBytes.length,
      available_from_offset_bytes: availableFromOffset,
    },
    entry_point: {
      initial_stack_pointer:
        facts.initialStackPointer === null
          ? null
          : formatStartupHex(facts.initialStackPointer),
      reset_entry_address:
        facts.resetEntryAddress === null
          ? null
          : formatStartupHex(facts.resetEntryAddress),
      global_pointer_address:
        facts.globalPointerAddress === null
          ? null
          : formatStartupHex(facts.globalPointerAddress),
      vtor_relocated_address:
        facts.vtorRelocatedAddress === null
          ? null
          : formatStartupHex(facts.vtorRelocatedAddress),
      fpu_access_state: facts.fpuAccessState,
      main_call_target:
        facts.mainCallTarget === null
          ? null
          : formatStartupHex(facts.mainCallTarget),
    },
    section_loops: [...facts.sectionLoops],
    memory_regions: [...memoryRegions],
    early_hardware_writes: [...facts.earlyWrites],
    anomalies: [...anomalies],
    counts: {
      section_loop_count: facts.sectionLoops.length,
      memory_region_count: memoryRegions.length,
      early_write_count: facts.earlyWrites.length,
      anomaly_count: anomalies.length,
    },
    generated_sources: generatedSources,
    limitations,
  };

  const repBytes = Buffer.byteLength(JSON.stringify(report), "utf8");
  if (repBytes > options.maxRepresentationBytes) {
    return err(
      decodeLimit(
        FIRMWARE_STARTUP_AND_LINKER_FORMAT,
        `Startup and linker report requires ${String(repBytes)} UTF-8 bytes, exceeding max_representation_bytes (${String(options.maxRepresentationBytes)}).`,
        {
          name: "max_representation_bytes",
          maximum: options.maxRepresentationBytes,
          required: repBytes,
        },
      ),
    );
  }

  return ok(report);
}

export const rewriteFirmwareStartupAndLinker = (
  options: RewriteFirmwareStartupAndLinkerOptions,
): Result<FirmwareStartupAndLinkerReport, ParseFailureError<"limit">> => {
  const gen = rewriteFirmwareStartupAndLinkerSteps(options);
  while (true) {
    const step = gen.next();
    if (step.done) return step.value;
  }
};
