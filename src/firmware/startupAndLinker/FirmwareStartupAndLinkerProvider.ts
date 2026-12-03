import { AnalysisInputError } from "../../domain/analysisErrorCore.js";
import {
  FIRMWARE_STARTUP_AND_LINKER_BUDGETS,
  FIRMWARE_STARTUP_AND_LINKER_FORMAT,
  firmwareStartupAndLinkerBudgetLimit,
  type FirmwareStartupAndLinkerBudget,
  type FirmwareStartupAndLinkerReport,
  type RewriteFirmwareStartupAndLinkerInput,
  type StartupArchitecture,
} from "../../domain/firmware/firmwareStartupAndLinker.js";
import { rewriteFirmwareStartupAndLinkerSteps } from "../../domain/firmware/firmwareStartupAndLinkerParser.js";
import { FIRMWARE_STARTUP_AND_LINKER_PROVIDER } from "../../domain/investigationProviders.js";
import { decodeLimit, malformedInput } from "../../domain/parseFailure.js";
import {
  isParseLimit,
  parseLimitConstraint,
} from "../../domain/parseFailureAnalysisError.js";
import { err, ok } from "../../domain/result.js";
import type { ExecutionOptions } from "../../ports/AnalysisProvider.js";
import type { FirmwareStartupAndLinkerPort } from "../../ports/binaryDiagnostics/FirmwareStartupAndLinkerPort.js";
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

const OPERATION = "rewrite_firmware_startup_and_linker";

const startupParamInputError = (
  parameter: "base_address" | "scan_offset" | "max_scan_bytes",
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

const archAlignment = (arch: StartupArchitecture): number =>
  arch === "arm-a32" ? 4 : 2;

const archAddressEnd = (arch: StartupArchitecture): bigint =>
  arch === "riscv64" ? 0x1_0000_0000_0000_0000n : 0x1_0000_0000n;

const literalReachForArch = (arch: StartupArchitecture): number =>
  arch === "arm-thumb" || arch === "arm-a32" ? 4112 : 0;

/** Cooperative bare-metal crt0/Reset_Handler startup and GNU LD / Cargo memory.x rewriter. */
export class FirmwareStartupAndLinkerProvider implements FirmwareStartupAndLinkerPort {
  readonly identity = FIRMWARE_STARTUP_AND_LINKER_PROVIDER;
  readonly #resources = new ArtifactResourceScope();
  readonly #fileSystem: StableArtifactFileSystem | undefined;

  constructor(options?: { readonly fileSystem?: StableArtifactFileSystem }) {
    this.#fileSystem = options?.fileSystem;
  }

  close(): Promise<void> {
    return closeArtifactResources(
      () => this.#resources.close(),
      FIRMWARE_STARTUP_AND_LINKER_PROVIDER,
      OPERATION,
    );
  }

  async inspect(
    input: RewriteFirmwareStartupAndLinkerInput,
    options?: ExecutionOptions,
  ) {
    let completed: FirmwareStartupAndLinkerReport | undefined;
    let observed:
      | { readonly sha256: string; readonly bytes: number }
      | undefined;

    const align = archAlignment(input.architecture);
    const spaceEnd = archAddressEnd(input.architecture);
    const literalReach = literalReachForArch(input.architecture);
    const windowStart = input.scan_offset;
    const desiredEnd = input.scan_offset + input.max_scan_bytes + literalReach;

    try {
      return await this.#resources.run(async () => {
        assertArtifactReadActive(options?.signal);

        const baseAddress = BigInt(input.base_address);
        if (baseAddress >= spaceEnd) {
          throw startupParamInputError(
            "base_address",
            "out_of_range",
            `base_address (${input.base_address}) exceeds the ${input.architecture} address space.`,
            `Pass a hex base_address within the ${input.architecture} address space, then retry.`,
            ["base_address", "architecture"],
          );
        }
        if (baseAddress % BigInt(align) !== 0n) {
          throw startupParamInputError(
            "base_address",
            "invalid_format",
            `base_address (${input.base_address}) must be ${String(align)}-byte aligned for ${input.architecture}.`,
            `Align base_address to a multiple of ${String(align)} bytes for ${input.architecture}, then retry.`,
            ["base_address", "architecture"],
          );
        }
        if (input.scan_offset % align !== 0) {
          throw startupParamInputError(
            "scan_offset",
            "invalid_format",
            `scan_offset (${String(input.scan_offset)}) must be ${String(align)}-byte aligned for ${input.architecture}.`,
            `Align scan_offset to a multiple of ${String(align)} bytes for ${input.architecture}, then retry.`,
            ["scan_offset", "architecture"],
          );
        }
        if (input.max_scan_bytes < align) {
          throw startupParamInputError(
            "max_scan_bytes",
            "out_of_range",
            `max_scan_bytes (${String(input.max_scan_bytes)}) must be at least ${String(align)} bytes for ${input.architecture}.`,
            `Raise max_scan_bytes to at least ${String(align)} bytes, then retry.`,
            ["max_scan_bytes", "architecture"],
            { minimum: align },
          );
        }

        const report =
          await withStableArtifactHandle<FirmwareStartupAndLinkerReport>(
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
                  FIRMWARE_STARTUP_AND_LINKER_FORMAT,
                  `Firmware file (${String(handle.size)} bytes) is smaller than one ${String(align)}-byte ${input.architecture} instruction.`,
                );
              }
              if (baseAddress + BigInt(handle.size) > spaceEnd) {
                throw startupParamInputError(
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
                throw startupParamInputError(
                  "scan_offset",
                  "out_of_range",
                  `Selected scan_offset (${String(input.scan_offset)}) leaves fewer than ${String(align)} instruction byte(s) in the ${String(handle.size)}-byte file.`,
                  `Pass a ${String(align)}-byte aligned scan_offset between 0 and ${String(maxOff)} for this ${String(handle.size)}-byte file, then retry.`,
                  ["scan_offset"],
                  { maximum: maxOff },
                );
              }

              let slice: Buffer;
              if (windowStart === 0) {
                slice = handle.prefix;
              } else {
                const windowEnd = Math.min(handle.size, desiredEnd);
                slice = await readAdmittedRange(
                  FIRMWARE_STARTUP_AND_LINKER_FORMAT,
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
              const scanBytes = slice.subarray(0, alignedSpan);
              const literalBytes = slice.subarray(alignedSpan);
              const truncatedByScanBudget =
                alignedSpan < Math.floor(availableFromScan / align) * align;

              const steps = rewriteFirmwareStartupAndLinkerSteps({
                artifactPath: input.path,
                artifactSha256: handle.sha256,
                artifactSizeBytes: handle.size,
                architecture: input.architecture,
                baseAddress,
                flashSizeBytes: input.flash_size_bytes,
                sramSizeBytes: input.sram_size_bytes,
                targetLanguage: input.target_language,
                linkerFormat: input.linker_format,
                scanOffset: input.scan_offset,
                scanBytes,
                literalBytes,
                truncatedByScanBudget,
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
      return err(startupAndLinkerFailure(cause, input, observed, completed));
    }
  }
}

const withBudgetRequirement = (
  parameter: FirmwareStartupAndLinkerBudget,
  effectiveValue: number,
  required: number | bigint | undefined,
) => ({
  ...firmwareStartupAndLinkerBudgetLimit(parameter, effectiveValue),
  ...(typeof required === "number" &&
  required <= FIRMWARE_STARTUP_AND_LINKER_BUDGETS[parameter].maximum
    ? { required_value: required }
    : {}),
});

const startupAndLinkerFailure = (
  cause: unknown,
  input: RewriteFirmwareStartupAndLinkerInput,
  observed?: { readonly sha256: string; readonly bytes: number },
  completed?: FirmwareStartupAndLinkerReport,
) => {
  const facts = artifactFilePrimaryFacts(cause);
  const primary = classifyProviderFailure(
    facts.cause,
    offlineArtifactFailureDialect(facts, {
      providerId: FIRMWARE_STARTUP_AND_LINKER_PROVIDER.id,
      operation: OPERATION,
      path: input.path,
      description: "firmware startup and linker",
      fallbackMessage: "Firmware startup and linker rewriting failed.",
      recognise: (failure) => {
        if (isParseLimit(failure, FIRMWARE_STARTUP_AND_LINKER_FORMAT)) {
          const { name, maximum, required } = failure.failure.limit;
          if (name === "max_items") {
            return parseLimitConstraint(OPERATION, "capacity", failure, {
              retryable: false,
              limit: withBudgetRequirement("max_items", maximum, required),
            });
          }
          if (name === "max_representation_bytes") {
            return parseLimitConstraint(OPERATION, "memory", failure, {
              retryable: false,
              limit: withBudgetRequirement(
                "max_representation_bytes",
                maximum,
                required,
              ),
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
            FIRMWARE_STARTUP_AND_LINKER_FORMAT,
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
            limit: withBudgetRequirement(
              "max_file_bytes",
              input.max_file_bytes,
              requiredBytes,
            ),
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
    FIRMWARE_STARTUP_AND_LINKER_PROVIDER.id,
    OPERATION,
    observed,
  );
};
