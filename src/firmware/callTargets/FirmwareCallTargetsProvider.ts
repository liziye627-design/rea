import { setImmediate as immediate } from "node:timers/promises";
import { AnalysisInputError } from "../../domain/analysisErrorCore.js";
import { decodeLimit } from "../../domain/parseFailure.js";
import {
  isParseLimit,
  parseLimitConstraint,
} from "../../domain/parseFailureAnalysisError.js";
import {
  firmwareCallTargetsBudgetLimit,
  type FirmwareCallTargets,
  type InspectFirmwareCallTargetsInput,
} from "../../domain/firmware/firmwareCallTargets.js";
import {
  maxCallTargetArchAddress,
  minimumCallTargetAlignment,
} from "../../domain/firmware/firmwareCallTargetsDecoders.js";
import { parseFirmwareCallTargetsSteps } from "../../domain/firmware/firmwareCallTargetsParser.js";
import { FIRMWARE_CALL_TARGETS_PROVIDER } from "../../domain/investigationProviders.js";
import { err, ok } from "../../domain/result.js";
import type { ExecutionOptions } from "../../ports/AnalysisProvider.js";
import type { FirmwareCallTargetsPort } from "../../ports/binaryDiagnostics/FirmwareCallTargetsPort.js";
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
  type StableArtifactFileSystem,
} from "../../resources/index.js";

const OPERATION = "inspect_firmware_call_targets";
const FORMAT = "firmware-call-targets";

const drainCooperativeSteps = async <T>(
  steps: Generator<"step", T, void>,
  signal: AbortSignal | undefined,
): Promise<T> => {
  let completed = false;
  try {
    assertArtifactReadActive(signal);
    let step = steps.next();
    while (!step.done) {
      assertArtifactReadActive(signal);
      await immediate(undefined, signal === undefined ? {} : { signal });
      assertArtifactReadActive(signal);
      step = steps.next();
    }
    completed = true;
    return step.value;
  } catch (cause) {
    assertArtifactReadActive(signal);
    throw cause;
  } finally {
    if (!completed) steps.return(undefined as never);
  }
};

const alignmentInputError = (
  field: "base_address" | "scan_offset",
  observedValue: string | number,
  architecture: InspectFirmwareCallTargetsInput["architecture"],
  minAlign: number,
): AnalysisInputError => {
  const message = `${field} (${String(observedValue)}) must be ${String(minAlign)}-byte aligned for ${architecture}.`;
  return new AnalysisInputError(
    OPERATION,
    {
      conformsToInputContract: true,
      userMessage: `Invalid ${field} for ${OPERATION}: ${message}`,
      remediationAction: `Pass a ${String(minAlign)}-byte aligned ${field} for ${architecture}, then retry.`,
      related: { parameters: [field] },
    },
    [
      {
        path: [field],
        reason: "invalid_format",
        message,
        observed: {
          [field]: observedValue,
          architecture,
          required_alignment_bytes: minAlign,
        },
      },
    ],
  );
};

const addressRangeInputError = (
  input: InspectFirmwareCallTargetsInput,
  baseAddress: bigint,
  maxAddress: bigint,
  minAlign: number,
): AnalysisInputError => {
  const baseExceeds = baseAddress > maxAddress;
  const message = baseExceeds
    ? `base_address (${input.base_address}) exceeds the ${input.architecture} address space (0x0..0x${maxAddress.toString(16)}).`
    : `base_address (${input.base_address}) + scan_offset (${String(input.scan_offset)}) leaves fewer than ${String(minAlign)} addressable bytes in the ${input.architecture} address space.`;
  const field = baseExceeds ? "base_address" : "scan_offset";
  return new AnalysisInputError(
    OPERATION,
    {
      conformsToInputContract: true,
      userMessage: `Invalid address selection for ${OPERATION}: ${message}`,
      remediationAction: `Reduce base_address or scan_offset so at least one ${String(minAlign)}-byte instruction fits within 0x0..0x${maxAddress.toString(16)}, then retry.`,
      related: { parameters: ["base_address", "scan_offset"] },
    },
    [
      {
        path: [field],
        reason: "out_of_range",
        message,
        observed: {
          base_address: input.base_address,
          scan_offset: input.scan_offset,
          architecture: input.architecture,
        },
      },
    ],
  );
};

const scanOffsetRangeError = (
  input: InspectFirmwareCallTargetsInput,
  fileBytes: number,
  minAlign: number,
): AnalysisInputError => {
  const maxOffset =
    fileBytes >= minAlign
      ? Math.floor((fileBytes - minAlign) / minAlign) * minAlign
      : null;
  const message =
    input.scan_offset >= fileBytes
      ? `Selected scan_offset (${String(input.scan_offset)}) starts at or beyond the end of the ${String(fileBytes)}-byte file.`
      : `Selected scan_offset (${String(input.scan_offset)}) leaves ${String(fileBytes - input.scan_offset)} byte(s) in the ${String(fileBytes)}-byte file; ${input.architecture} requires at least ${String(minAlign)} bytes.`;
  return new AnalysisInputError(
    OPERATION,
    {
      conformsToInputContract: true,
      userMessage: `Invalid scan_offset for ${OPERATION}: ${message}`,
      remediationAction:
        maxOffset !== null
          ? `Pass a ${String(minAlign)}-byte aligned scan_offset between 0 and ${String(maxOffset)} for this ${String(fileBytes)}-byte file, then retry.`
          : `The ${String(fileBytes)}-byte file at ${input.path} is smaller than one ${String(minAlign)}-byte ${input.architecture} instruction; select the complete firmware image or verify architecture.`,
      related: { parameters: ["scan_offset"] },
    },
    [
      {
        path: ["scan_offset"],
        reason: "out_of_range",
        message,
        ...(maxOffset === null ? {} : { maximum: maxOffset }),
        observed: {
          scan_offset: input.scan_offset,
          file_bytes: fileBytes,
          required_instruction_bytes: minAlign,
        },
      },
    ],
  );
};

/** Offline direct subroutine call-target and prologue disassembler over one regular file. */
export class FirmwareCallTargetsProvider implements FirmwareCallTargetsPort {
  readonly identity = FIRMWARE_CALL_TARGETS_PROVIDER;
  readonly #resources = new ArtifactResourceScope();
  readonly #fileSystem: StableArtifactFileSystem | undefined;

  constructor(options?: { readonly fileSystem?: StableArtifactFileSystem }) {
    this.#fileSystem = options?.fileSystem;
  }

  close(): Promise<void> {
    return closeArtifactResources(
      () => this.#resources.close(),
      FIRMWARE_CALL_TARGETS_PROVIDER,
      OPERATION,
    );
  }

  async inspect(
    input: InspectFirmwareCallTargetsInput,
    options?: ExecutionOptions,
  ) {
    let completed: FirmwareCallTargets | undefined;
    let observed:
      | { readonly sha256: string; readonly bytes: number }
      | undefined;
    const minAlign = minimumCallTargetAlignment(input.architecture);
    const maxAddress = maxCallTargetArchAddress(input.architecture);
    const baseAddress = BigInt(input.base_address);

    try {
      return await this.#resources.run(async () => {
        assertArtifactReadActive(options?.signal);
        if (baseAddress > maxAddress) {
          throw addressRangeInputError(
            input,
            baseAddress,
            maxAddress,
            minAlign,
          );
        }
        if (baseAddress % BigInt(minAlign) !== 0n) {
          throw alignmentInputError(
            "base_address",
            input.base_address,
            input.architecture,
            minAlign,
          );
        }
        if (input.scan_offset % minAlign !== 0) {
          throw alignmentInputError(
            "scan_offset",
            input.scan_offset,
            input.architecture,
            minAlign,
          );
        }
        if (
          baseAddress + BigInt(input.scan_offset) + BigInt(minAlign - 1) >
          maxAddress
        ) {
          throw addressRangeInputError(
            input,
            baseAddress,
            maxAddress,
            minAlign,
          );
        }

        const report = await withStableArtifactHandle<FirmwareCallTargets>(
          input.path,
          input.max_file_bytes,
          {
            signal: options?.signal,
            ...(this.#fileSystem === undefined
              ? {}
              : { fileSystem: this.#fileSystem }),
            resourceScope: this.#resources,
            retainBytes: (size) =>
              input.scan_offset === 0
                ? Math.min(size, input.max_scan_bytes)
                : 0,
            onIdentity: (identity) => {
              observed = identity;
            },
            onVerifiedResult: (value) => {
              completed = value;
            },
          },
          async (handle) => {
            assertArtifactReadActive(options?.signal);
            if (
              input.scan_offset > 0 &&
              handle.size - input.scan_offset < minAlign
            ) {
              throw scanOffsetRangeError(input, handle.size, minAlign);
            }
            let scanSlice: Buffer;
            if (input.scan_offset === 0) {
              scanSlice = handle.prefix;
            } else {
              const sliceLength = Math.min(
                handle.size - input.scan_offset,
                input.max_scan_bytes,
              );
              scanSlice = await readAdmittedRange(
                FORMAT,
                handle,
                input.scan_offset,
                sliceLength,
              );
            }
            assertArtifactReadActive(options?.signal);
            const parsed = await drainCooperativeSteps(
              parseFirmwareCallTargetsSteps({
                artifact: {
                  path: input.path,
                  sha256: handle.sha256,
                  bytes: handle.size,
                },
                architecture: input.architecture,
                baseAddressHex: input.base_address,
                scanOffset: input.scan_offset,
                maxScanBytes: input.max_scan_bytes,
                maxTargets: input.max_targets,
                maxCallSites: input.max_call_sites,
                includeUncalledPrologues: input.include_uncalled_prologues,
                inImageOnly: input.in_image_only,
                maxDistinctTargets: input.max_distinct_targets,
                scanBytes: scanSlice,
              }),
              options?.signal,
            );
            if (!parsed.ok) throw parsed.error;
            return parsed.value;
          },
        );
        return ok(report);
      });
    } catch (cause) {
      return err(callTargetsFailure(cause, input, observed, completed));
    }
  }
}

const callTargetsFailure = (
  cause: unknown,
  input: InspectFirmwareCallTargetsInput,
  observed?: { readonly sha256: string; readonly bytes: number },
  completed?: FirmwareCallTargets,
) => {
  const facts = artifactFilePrimaryFacts(cause);
  const primary = classifyProviderFailure(
    facts.cause,
    offlineArtifactFailureDialect(facts, {
      providerId: FIRMWARE_CALL_TARGETS_PROVIDER.id,
      operation: OPERATION,
      path: input.path,
      description: "firmware call-target stream",
      fallbackMessage: "Firmware call-target inspection failed.",
      recognise: (failure) => {
        if (
          isParseLimit(failure, FORMAT) &&
          failure.failure.limit.name === "max_distinct_targets"
        ) {
          const req = failure.failure.limit.required;
          return parseLimitConstraint(OPERATION, "capacity", failure, {
            retryable: false,
            limit: {
              ...firmwareCallTargetsBudgetLimit(
                "max_distinct_targets",
                input.max_distinct_targets,
              ),
              ...(typeof req === "number" ? { required_value: req } : {}),
            },
          });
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
            FORMAT,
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
              ...firmwareCallTargetsBudgetLimit(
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
    FIRMWARE_CALL_TARGETS_PROVIDER.id,
    OPERATION,
    observed,
  );
};
