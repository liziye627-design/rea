import { AnalysisInputError } from "../../domain/analysisErrorCore.js";
import {
  FIRMWARE_TIMERS_AND_WATCHDOGS_FORMAT,
  firmwareTimersAndWatchdogsBudgetLimit,
  type FirmwareTimersAndWatchdogsReport,
  type RewriteFirmwareTimersAndWatchdogsInput,
  type TimersAndWatchdogsArchitecture,
} from "../../domain/firmware/firmwareTimersAndWatchdogs.js";
import {
  parseSvdTimerWatchdogSpecs,
  type ParsedSvdTimerWatchdogCatalog,
} from "../../domain/firmware/firmwareTimersAndWatchdogsCatalog.js";
import { rewriteFirmwareTimersAndWatchdogsSteps } from "../../domain/firmware/firmwareTimersAndWatchdogsParser.js";
import { FIRMWARE_TIMERS_AND_WATCHDOGS_PROVIDER } from "../../domain/investigationProviders.js";
import {
  decodeLimit,
  malformedInput,
  type ParseFailureError,
} from "../../domain/parseFailure.js";
import {
  isParseLimit,
  parseLimitConstraint,
} from "../../domain/parseFailureAnalysisError.js";
import { err, ok } from "../../domain/result.js";
import { xmlElementDepthConstraint } from "../../domain/xmlDocument.js";
import type { ExecutionOptions } from "../../ports/AnalysisProvider.js";
import type { FirmwareTimersAndWatchdogsPort } from "../../ports/binaryDiagnostics/FirmwareTimersAndWatchdogsPort.js";
import { classifyProviderFailure } from "../../providers/classifyProviderFailure.js";
import { offlineArtifactFailureDialect } from "../../providers/offlineArtifactFailure.js";
import {
  ArtifactResourceScope,
  artifactFilePrimaryFacts,
  assertArtifactReadActive,
  closeArtifactResources,
  projectStableArtifactFailure,
  readAdmittedRange,
  withStableArtifactHandle,
  yieldArtifactRead,
  type StableArtifactFileSystem,
} from "../../resources/index.js";

const OPERATION = "rewrite_firmware_timers_and_watchdogs";

const svdXmlInputError = (
  cause: ParseFailureError<"malformed"> | ParseFailureError<"unsupported">,
): AnalysisInputError =>
  new AnalysisInputError(
    OPERATION,
    {
      cause,
      conformsToInputContract: true,
      userMessage: `Invalid svd_xml for ${OPERATION}: ${cause.failure.detail}`,
      remediationAction:
        "Pass well-formed CMSIS-SVD XML whose root element is <device> without DOCTYPE declarations in svd_xml, or omit svd_xml to rely on architectural timer, interrupt-controller, and watchdog landmarks, then retry.",
      related: { parameters: ["svd_xml"] },
    },
    [
      {
        path: ["svd_xml"],
        reason: "invalid_format",
        message: cause.failure.detail,
      },
    ],
  );

const timersParamInputError = (
  parameter:
    | "base_address"
    | "clint_base_address"
    | "plic_base_address"
    | "scan_offset"
    | "max_scan_bytes",
  reason: "invalid_format" | "out_of_range",
  message: string,
  remediationAction: string,
  relatedParameters: readonly string[],
  extra?: { readonly maximum?: number; readonly minimum?: number },
): AnalysisInputError =>
  new AnalysisInputError(
    OPERATION,
    {
      conformsToInputContract: true,
      userMessage: `Invalid ${parameter} for ${OPERATION}: ${message}`,
      remediationAction,
      related: { parameters: relatedParameters },
    },
    [
      {
        path: [parameter],
        reason,
        message,
        ...(extra?.maximum === undefined ? {} : { maximum: extra.maximum }),
        ...(extra?.minimum === undefined ? {} : { minimum: extra.minimum }),
      },
    ],
  );

const archAlignment = (arch: TimersAndWatchdogsArchitecture): number =>
  arch === "arm-a32" ? 4 : 2;

const archAddressEnd = (arch: TimersAndWatchdogsArchitecture): bigint =>
  arch === "riscv64" ? 0x1_0000_0000_0000_0000n : 0x1_0000_0000n;

const literalReachForArch = (arch: TimersAndWatchdogsArchitecture): number =>
  arch === "arm-thumb" || arch === "arm-a32" ? 4112 : 0;

/** Cooperative bare-metal SysTick/CLINT timer, NVIC/PLIC IRQ, and watchdog C11/Rust rewriter. */
export class FirmwareTimersAndWatchdogsProvider implements FirmwareTimersAndWatchdogsPort {
  readonly identity = FIRMWARE_TIMERS_AND_WATCHDOGS_PROVIDER;
  readonly #resources = new ArtifactResourceScope();
  readonly #fileSystem: StableArtifactFileSystem | undefined;

  constructor(options?: { readonly fileSystem?: StableArtifactFileSystem }) {
    this.#fileSystem = options?.fileSystem;
  }

  close(): Promise<void> {
    return closeArtifactResources(
      () => this.#resources.close(),
      FIRMWARE_TIMERS_AND_WATCHDOGS_PROVIDER,
      OPERATION,
    );
  }

  async inspect(
    input: RewriteFirmwareTimersAndWatchdogsInput,
    options?: ExecutionOptions,
  ) {
    let completed: FirmwareTimersAndWatchdogsReport | undefined;
    let observed:
      | { readonly sha256: string; readonly bytes: number }
      | undefined;

    const align = archAlignment(input.architecture);
    const spaceEnd = archAddressEnd(input.architecture);
    const literalReach = literalReachForArch(input.architecture);
    const windowStart = Math.max(0, input.scan_offset - literalReach);
    const desiredEnd = input.scan_offset + input.max_scan_bytes + literalReach;

    try {
      return await this.#resources.run(async () => {
        assertArtifactReadActive(options?.signal);

        const baseAddress = BigInt(input.base_address);
        const clintBase = BigInt(input.clint_base_address);
        const plicBase = BigInt(input.plic_base_address);

        if (baseAddress >= spaceEnd) {
          throw timersParamInputError(
            "base_address",
            "out_of_range",
            `base_address (${input.base_address}) exceeds the ${input.architecture} address space.`,
            `Pass a hex base_address within the ${input.architecture} address space, then retry.`,
            ["base_address", "architecture"],
          );
        }
        if (baseAddress % BigInt(align) !== 0n) {
          throw timersParamInputError(
            "base_address",
            "invalid_format",
            `base_address (${input.base_address}) must be ${String(align)}-byte aligned for ${input.architecture}.`,
            `Align base_address to a multiple of ${String(align)} bytes for ${input.architecture}, then retry.`,
            ["base_address", "architecture"],
          );
        }
        if (clintBase >= spaceEnd || (clintBase & 3n) !== 0n) {
          throw timersParamInputError(
            "clint_base_address",
            "invalid_format",
            `clint_base_address (${input.clint_base_address}) must be 4-byte aligned within the ${input.architecture} address space.`,
            "Pass a 4-byte aligned clint_base_address within the target address space.",
            ["clint_base_address", "architecture"],
          );
        }
        if (plicBase >= spaceEnd || (plicBase & 3n) !== 0n) {
          throw timersParamInputError(
            "plic_base_address",
            "invalid_format",
            `plic_base_address (${input.plic_base_address}) must be 4-byte aligned within the ${input.architecture} address space.`,
            "Pass a 4-byte aligned plic_base_address within the target address space.",
            ["plic_base_address", "architecture"],
          );
        }
        if (input.scan_offset % align !== 0) {
          throw timersParamInputError(
            "scan_offset",
            "invalid_format",
            `scan_offset (${String(input.scan_offset)}) must be ${String(align)}-byte aligned for ${input.architecture}.`,
            `Align scan_offset to a multiple of ${String(align)} bytes for ${input.architecture}, then retry.`,
            ["scan_offset", "architecture"],
          );
        }
        if (input.max_scan_bytes < align) {
          throw timersParamInputError(
            "max_scan_bytes",
            "out_of_range",
            `max_scan_bytes (${String(input.max_scan_bytes)}) must be at least ${String(align)} bytes for ${input.architecture}.`,
            `Raise max_scan_bytes to at least ${String(align)} bytes, then retry.`,
            ["max_scan_bytes", "architecture"],
            { minimum: align },
          );
        }

        let svdCatalog: ParsedSvdTimerWatchdogCatalog | null = null;
        if (input.svd_xml !== undefined) {
          const svdCheck = parseSvdTimerWatchdogSpecs({
            svdXml: input.svd_xml,
            maxXmlNodes: input.max_svd_xml_nodes,
            maxExpandedChars: input.max_svd_expanded_chars,
          });
          if (!svdCheck.ok) {
            if (svdCheck.error.kind === "limit") throw svdCheck.error;
            throw svdXmlInputError(svdCheck.error);
          }
          svdCatalog = svdCheck.value;
          await yieldArtifactRead(options?.signal);
        }

        const report =
          await withStableArtifactHandle<FirmwareTimersAndWatchdogsReport>(
            input.path,
            input.max_file_bytes,
            {
              signal: options?.signal,
              ...(this.#fileSystem === undefined
                ? {}
                : { fileSystem: this.#fileSystem }),
              resourceScope: this.#resources,
              retainBytes: (size) =>
                windowStart === 0 ? Math.min(size, desiredEnd) : 0,
              onIdentity: (identity) => {
                observed = identity;
              },
              onVerifiedResult: (value) => {
                completed = value;
              },
            },
            async (handle) => {
              assertArtifactReadActive(options?.signal);
              if (handle.size < align) {
                throw malformedInput(
                  FIRMWARE_TIMERS_AND_WATCHDOGS_FORMAT,
                  `Firmware file (${String(handle.size)} bytes) is smaller than one ${String(align)}-byte ${input.architecture} instruction.`,
                );
              }
              if (baseAddress + BigInt(handle.size) > spaceEnd) {
                throw timersParamInputError(
                  "base_address",
                  "out_of_range",
                  `Mapping ${String(handle.size)} byte(s) at base_address ${input.base_address} overflows the ${input.architecture} address space.`,
                  "Lower base_address or select a sliced image that fits within the target address space.",
                  ["base_address", "architecture"],
                );
              }
              if (
                input.scan_offset > 0 &&
                handle.size - input.scan_offset < align
              ) {
                const maxOff =
                  Math.floor((handle.size - align) / align) * align;
                throw timersParamInputError(
                  "scan_offset",
                  "out_of_range",
                  `Selected scan_offset (${String(input.scan_offset)}) leaves fewer than ${String(align)} instruction byte(s) in the ${String(handle.size)}-byte file.`,
                  `Pass a ${String(align)}-byte aligned scan_offset between 0 and ${String(maxOff)} for this ${String(handle.size)}-byte file, then retry.`,
                  ["scan_offset"],
                  { maximum: maxOff },
                );
              }

              let slice: Buffer;
              let sliceOffset = 0;
              if (windowStart === 0) {
                slice = handle.prefix;
              } else {
                const windowEnd = Math.min(handle.size, desiredEnd);
                sliceOffset = windowStart;
                slice = await readAdmittedRange(
                  FIRMWARE_TIMERS_AND_WATCHDOGS_FORMAT,
                  handle,
                  windowStart,
                  Math.max(0, windowEnd - windowStart),
                );
              }

              const availableFromScan = Math.max(
                0,
                handle.size - input.scan_offset,
              );
              const rawSpan = Math.min(availableFromScan, input.max_scan_bytes);
              const alignedSpan = Math.floor(rawSpan / align) * align;
              const scanRelStart = input.scan_offset - sliceOffset;
              const scanRelEnd = scanRelStart + alignedSpan;
              const scanBytes = slice.subarray(scanRelStart, scanRelEnd);
              const literalBytes = slice.subarray(scanRelEnd);
              const truncatedByScanBudget =
                alignedSpan < Math.floor(availableFromScan / align) * align;

              const steps = rewriteFirmwareTimersAndWatchdogsSteps({
                artifactPath: input.path,
                artifactSha256: handle.sha256,
                artifactSizeBytes: handle.size,
                architecture: input.architecture,
                baseAddress,
                clintBase,
                plicBase,
                targetLanguage: input.target_language,
                coreClockHz: input.core_clock_hz,
                watchdogClockHz: input.watchdog_clock_hz,
                scanOffset: input.scan_offset,
                scanBytes,
                literalBytes,
                truncatedByScanBudget,
                svdCatalog,
                maxItems: input.max_items,
                maxRepresentationBytes: input.max_representation_bytes,
              });

              while (true) {
                const next = steps.next();
                if (next.done) {
                  if (!next.value.ok) throw next.value.error;
                  return next.value.value;
                }
                await yieldArtifactRead(options?.signal);
              }
            },
          );
        return ok(report);
      });
    } catch (cause) {
      return err(timersAndWatchdogsFailure(cause, input, observed, completed));
    }
  }
}

const timersAndWatchdogsFailure = (
  cause: unknown,
  input: RewriteFirmwareTimersAndWatchdogsInput,
  observed?: { readonly sha256: string; readonly bytes: number },
  completed?: FirmwareTimersAndWatchdogsReport,
) => {
  const facts = artifactFilePrimaryFacts(cause);
  const primary = classifyProviderFailure(
    facts.cause,
    offlineArtifactFailureDialect(facts, {
      providerId: FIRMWARE_TIMERS_AND_WATCHDOGS_PROVIDER.id,
      operation: OPERATION,
      path: input.path,
      description: "firmware timers and watchdogs",
      fallbackMessage: "Firmware timers and watchdogs rewriting failed.",
      recognise: (failure) => {
        const depth = xmlElementDepthConstraint(OPERATION, undefined, failure);
        if (depth !== undefined) return depth;
        if (isParseLimit(failure, "cmsis-svd")) {
          const { name, maximum } = failure.failure.limit;
          if (name === "max_svd_expanded_chars") {
            return parseLimitConstraint(OPERATION, "memory", failure, {
              retryable: false,
              limit: firmwareTimersAndWatchdogsBudgetLimit(
                "max_svd_expanded_chars",
                maximum,
              ),
            });
          }
          return parseLimitConstraint(OPERATION, "capacity", failure, {
            retryable: false,
            limit: firmwareTimersAndWatchdogsBudgetLimit(
              "max_svd_xml_nodes",
              maximum,
            ),
          });
        }
        if (isParseLimit(failure, FIRMWARE_TIMERS_AND_WATCHDOGS_FORMAT)) {
          const { name, maximum, required } = failure.failure.limit;
          if (name === "max_representation_bytes") {
            return parseLimitConstraint(OPERATION, "memory", failure, {
              retryable: false,
              limit: {
                ...firmwareTimersAndWatchdogsBudgetLimit(
                  "max_representation_bytes",
                  maximum,
                ),
                ...(typeof required === "number"
                  ? { required_value: required }
                  : {}),
              },
            });
          }
          if (name === "max_items") {
            return parseLimitConstraint(OPERATION, "capacity", failure, {
              retryable: false,
              limit: {
                ...firmwareTimersAndWatchdogsBudgetLimit("max_items", maximum),
                ...(typeof required === "number"
                  ? { required_value: required }
                  : {}),
              },
            });
          }
        }
        return undefined;
      },
      fileSize: (failure) => {
        const requiredBytes =
          failure.observedBytes === undefined
            ? undefined
            : failure.observedBytes <= BigInt(Number.MAX_SAFE_INTEGER)
              ? Number(failure.observedBytes)
              : failure.observedBytes;
        return parseLimitConstraint(
          OPERATION,
          "file-size",
          decodeLimit(
            FIRMWARE_TIMERS_AND_WATCHDOGS_FORMAT,
            failure.message,
            {
              name: "max_file_bytes",
              maximum: input.max_file_bytes,
              ...(requiredBytes === undefined
                ? {}
                : { required: requiredBytes }),
            },
            { cause: failure },
          ),
          {
            retryable: false,
            limit: {
              ...firmwareTimersAndWatchdogsBudgetLimit(
                "max_file_bytes",
                input.max_file_bytes,
              ),
              ...(typeof requiredBytes === "number"
                ? { required_value: requiredBytes }
                : {}),
            },
          },
        );
      },
    }),
  );
  if (completed !== undefined) primary.retainPartialObservation(completed);
  return projectStableArtifactFailure(
    cause,
    primary,
    input.path,
    FIRMWARE_TIMERS_AND_WATCHDOGS_PROVIDER.id,
    OPERATION,
    observed,
  );
};
