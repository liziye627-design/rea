import { knownCoverage } from "../coverageAccumulator.js";
import type { ParseFailureError } from "../parseFailure.js";
import { ok, type Result } from "../result.js";
import type {
  FirmwareTimersAndWatchdogsReport,
  TimersAndWatchdogsArchitecture,
  TimersAndWatchdogsTargetLanguage,
} from "./firmwareTimersAndWatchdogs.js";
import type { ParsedSvdTimerWatchdogCatalog } from "./firmwareTimersAndWatchdogsCatalog.js";
import { decodeTimerWatchdogInstructionStream } from "./firmwareTimersAndWatchdogsDecoders.js";
import { solveFirmwareTimersAndWatchdogs } from "./firmwareTimersAndWatchdogsSolver.js";

export function* rewriteFirmwareTimersAndWatchdogsSteps(options: {
  readonly artifactPath: string;
  readonly artifactSha256: string;
  readonly artifactSizeBytes: number;
  readonly architecture: TimersAndWatchdogsArchitecture;
  readonly baseAddress: bigint;
  readonly clintBase: bigint;
  readonly plicBase: bigint;
  readonly targetLanguage: TimersAndWatchdogsTargetLanguage;
  readonly coreClockHz: number | undefined;
  readonly watchdogClockHz: number | undefined;
  readonly scanOffset: number;
  readonly scanBytes: Uint8Array;
  readonly literalBytes: Uint8Array;
  readonly truncatedByScanBudget: boolean;
  readonly svdCatalog: ParsedSvdTimerWatchdogCatalog | null;
  readonly maxItems: number;
  readonly maxRepresentationBytes: number;
}): Generator<
  void,
  Result<FirmwareTimersAndWatchdogsReport, ParseFailureError<"limit">>,
  void
> {
  const is64Bit = options.architecture === "riscv64";
  const fmtAddr = (v: bigint): string =>
    `0x${v.toString(16).padStart(is64Bit ? 16 : 8, "0")}`;

  const decoded = yield* decodeTimerWatchdogInstructionStream({
    architecture: options.architecture,
    scanBytes: options.scanBytes,
    literalBytes: options.literalBytes,
    baseAddress: options.baseAddress,
    scanOffset: options.scanOffset,
    clintBase: options.clintBase,
    plicBase: options.plicBase,
    svdWatchdogs: options.svdCatalog?.watchdogs ?? [],
  });

  const solvedRes = solveFirmwareTimersAndWatchdogs({
    architecture: options.architecture,
    targetLanguage: options.targetLanguage,
    events: decoded.events,
    clintBase: options.clintBase,
    plicBase: options.plicBase,
    coreClockHz: options.coreClockHz,
    watchdogClockHz: options.watchdogClockHz,
    svdCatalog: options.svdCatalog,
    maxItems: options.maxItems,
    maxRepresentationBytes: options.maxRepresentationBytes,
  });
  if (!solvedRes.ok) return solvedRes;
  const solved = solvedRes.value;

  const limitations: string[] = [
    "Static instruction-window forward constant propagation observes fixed architectural and SVD-supplied MMIO/CSR writes; dynamic RTOS tickless reprogramming, runtime oscillator calibration, and indirect register pointers are not established from static bytes alone.",
  ];
  if (options.truncatedByScanBudget) {
    limitations.push(
      `Instruction scan stopped at max_scan_bytes (${String(options.scanBytes.length)} bytes examined from offset ${String(options.scanOffset)}); increase max_scan_bytes or advance scan_offset to inspect trailing code.`,
    );
  }
  if (options.coreClockHz === undefined && solved.timers.length > 0) {
    limitations.push(
      "core_clock_hz was omitted, so derived_tick_hz and derived_period_us remain null.",
    );
  }
  if (options.watchdogClockHz === undefined && solved.watchdogs.length > 0) {
    limitations.push(
      "watchdog_clock_hz was omitted, so watchdog derived_timeout_ms remains null.",
    );
  }

  return ok({
    artifact: {
      path: options.artifactPath,
      sha256: options.artifactSha256,
      size_bytes: options.artifactSizeBytes,
    },
    architecture: options.architecture,
    base_address: fmtAddr(options.baseAddress),
    clint_base_address: fmtAddr(options.clintBase),
    plic_base_address: fmtAddr(options.plicBase),
    target_language: options.targetLanguage,
    reference_clocks: {
      core_clock_hz: options.coreClockHz ?? null,
      watchdog_clock_hz: options.watchdogClockHz ?? null,
    },
    scan_range: {
      start: options.scanOffset,
      end: options.scanOffset + options.scanBytes.length,
    },
    coverage: {
      status: knownCoverage(!options.truncatedByScanBudget),
      examined_bytes: options.scanBytes.length,
      decoded_instructions: decoded.decodedInstructions,
      truncated_by_scan_budget: options.truncatedByScanBudget,
    },
    svd_profile:
      options.svdCatalog === null
        ? null
        : {
            device_name: options.svdCatalog.deviceName,
            matched_irq_count: solved.matchedIrqCount,
            matched_watchdog_peripherals: [
              ...solved.matchedWatchdogPeripherals,
            ],
          },
    timers: [...solved.timers],
    interrupt_channels: [...solved.interruptChannels],
    watchdogs: [...solved.watchdogs],
    anomalies: [...solved.anomalies],
    counts: {
      timer_count: solved.timers.length,
      interrupt_channel_count: solved.interruptChannels.length,
      watchdog_count: solved.watchdogs.length,
      anomaly_count: solved.anomalies.length,
    },
    generated_sources: {
      c11_timers_and_watchdogs_source: solved.c11Source,
      rust_timers_and_watchdogs_source: solved.rustSource,
    },
    limitations,
  });
}
