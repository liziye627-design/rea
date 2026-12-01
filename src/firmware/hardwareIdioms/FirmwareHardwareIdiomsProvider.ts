import { AnalysisInputError } from "../../domain/analysisErrorCore.js";
import {
  decodeLimit,
  type ParseFailureError,
} from "../../domain/parseFailure.js";
import {
  isParseLimit,
  parseLimitConstraint,
} from "../../domain/parseFailureAnalysisError.js";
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
import type { ExecutionOptions } from "../../ports/AnalysisProvider.js";
import type { FirmwareHardwareIdiomsPort } from "../../ports/binaryDiagnostics/FirmwareHardwareIdiomsPort.js";
import {
  firmwareHardwareIdiomBudgetLimit,
  type FirmwareHardwareIdiomsReport,
  type RewriteFirmwareHardwareIdiomsInput,
} from "../../domain/firmware/firmwareHardwareIdioms.js";
import {
  hardwareIdiomAddressSpaceEnd,
  hardwareIdiomInstructionAlignmentBytes,
  isHardwareIdiomArch32Bit,
  parseFirmwareHardwareIdiomsSteps,
} from "../../domain/firmware/firmwareHardwareIdiomsParser.js";
import { parseSvdHardwareMap } from "../../domain/firmware/firmwareHardwareIdiomsSvd.js";
import { xmlElementDepthConstraint } from "../../domain/xmlDocument.js";
import { FIRMWARE_HARDWARE_IDIOMS_PROVIDER } from "../../domain/investigationProviders.js";
import { err, ok } from "../../domain/result.js";
import { classifyProviderFailure } from "../../providers/classifyProviderFailure.js";
import { offlineArtifactFailureDialect } from "../../providers/offlineArtifactFailure.js";

const OPERATION = "rewrite_firmware_hardware_idioms";
const FORMAT = "firmware-hardware-idioms";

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
        "Pass well-formed CMSIS-SVD XML whose root element is <device> without DOCTYPE declarations in svd_xml, or omit svd_xml to synthesize register bindings from observed MMIO accesses, then retry.",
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

const alignmentOrRangeInputError = (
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

const literalPoolReachBytes = (
  arch: RewriteFirmwareHardwareIdiomsInput["architecture"],
): number =>
  arch === "arm64"
    ? 1024 * 1024
    : arch === "arm-thumb" || arch === "arm-a32"
      ? 4112
      : 0;

/** Cooperative bare-metal MMIO, bit-band, status-poll, and CPU-intrinsic C11/Rust rewriter. */
export class FirmwareHardwareIdiomsProvider implements FirmwareHardwareIdiomsPort {
  readonly identity = FIRMWARE_HARDWARE_IDIOMS_PROVIDER;
  readonly #resources = new ArtifactResourceScope();
  readonly #fileSystem: StableArtifactFileSystem | undefined;

  constructor(options?: { readonly fileSystem?: StableArtifactFileSystem }) {
    this.#fileSystem = options?.fileSystem;
  }

  close(): Promise<void> {
    return closeArtifactResources(
      () => this.#resources.close(),
      FIRMWARE_HARDWARE_IDIOMS_PROVIDER,
      OPERATION,
    );
  }

  async inspect(
    input: RewriteFirmwareHardwareIdiomsInput,
    options?: ExecutionOptions,
  ) {
    let completed: FirmwareHardwareIdiomsReport | undefined;
    let observed:
      | { readonly sha256: string; readonly bytes: number }
      | undefined;

    const align = hardwareIdiomInstructionAlignmentBytes(input.architecture);
    const spaceEnd = hardwareIdiomAddressSpaceEnd(input.architecture);
    const baseAddress = BigInt(input.base_address);
    const reach = literalPoolReachBytes(input.architecture);
    const windowStart =
      Math.floor(Math.max(0, input.scan_offset - reach) / 4) * 4;
    const desiredEnd = input.scan_offset + input.max_scan_bytes + reach;

    try {
      return await this.#resources.run(async () => {
        assertArtifactReadActive(options?.signal);

        if (baseAddress >= spaceEnd) {
          throw alignmentOrRangeInputError(
            "base_address",
            "out_of_range",
            `base_address (${input.base_address}) exceeds the 32-bit address space for ${input.architecture}.`,
            `Pass a 32-bit ${String(align)}-byte aligned base_address in 0x0..0xffffffff for ${input.architecture}, or select a 64-bit architecture.`,
            ["base_address", "architecture"],
          );
        }
        if (baseAddress % BigInt(align) !== 0n) {
          throw alignmentOrRangeInputError(
            "base_address",
            "invalid_format",
            `base_address (${input.base_address}) must be ${String(align)}-byte aligned for ${input.architecture}.`,
            `Align base_address to a multiple of ${String(align)} bytes for ${input.architecture}, then retry.`,
            ["base_address", "architecture"],
          );
        }
        if (input.scan_offset % align !== 0) {
          throw alignmentOrRangeInputError(
            "scan_offset",
            "invalid_format",
            `scan_offset (${String(input.scan_offset)}) must be ${String(align)}-byte aligned for ${input.architecture}.`,
            `Align scan_offset to a multiple of ${String(align)} bytes for ${input.architecture}, then retry.`,
            ["scan_offset", "architecture"],
          );
        }
        if (input.max_scan_bytes < align) {
          throw alignmentOrRangeInputError(
            "max_scan_bytes",
            "out_of_range",
            `max_scan_bytes (${String(input.max_scan_bytes)}) is smaller than one ${String(align)}-byte ${input.architecture} instruction.`,
            `Increase max_scan_bytes to at least ${String(align)} bytes for ${input.architecture}, then retry.`,
            ["max_scan_bytes", "architecture"],
            { minimum: align },
          );
        }

        const svdResult =
          input.svd_xml === undefined
            ? ok({ peripherals: [], skipped: [] })
            : parseSvdHardwareMap(input.svd_xml, {
                maxXmlNodes: input.max_svd_xml_nodes,
                maxExpandedChars: input.max_svd_expanded_chars,
              });
        if (!svdResult.ok) {
          if (svdResult.error.kind === "limit") throw svdResult.error;
          throw svdXmlInputError(svdResult.error);
        }

        const report =
          await withStableArtifactHandle<FirmwareHardwareIdiomsReport>(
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

              if (baseAddress + BigInt(handle.size) > spaceEnd) {
                throw alignmentOrRangeInputError(
                  "base_address",
                  "out_of_range",
                  `base_address (${input.base_address}) + file size (${String(handle.size)} bytes) overflows the ${isHardwareIdiomArch32Bit(input.architecture) ? "32-bit" : "64-bit"} address space.`,
                  `Reduce base_address so base_address + ${String(handle.size)} fits within the ${input.architecture} address space, then retry.`,
                  ["base_address"],
                );
              }
              if (
                input.scan_offset > 0 &&
                handle.size - input.scan_offset < align
              ) {
                const maxOff =
                  handle.size >= align
                    ? Math.floor((handle.size - align) / align) * align
                    : undefined;
                throw alignmentOrRangeInputError(
                  "scan_offset",
                  "out_of_range",
                  `Selected scan_offset (${String(input.scan_offset)}) leaves fewer than ${String(align)} instruction byte(s) in the ${String(handle.size)}-byte file.`,
                  maxOff !== undefined
                    ? `Pass a ${String(align)}-byte aligned scan_offset between 0 and ${String(maxOff)} for this ${String(handle.size)}-byte file, then retry.`
                    : `The ${String(handle.size)}-byte file at ${input.path} is smaller than one ${String(align)}-byte ${input.architecture} instruction.`,
                  ["scan_offset"],
                  maxOff === undefined ? undefined : { maximum: maxOff },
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
                  FORMAT,
                  handle,
                  windowStart,
                  Math.max(0, windowEnd - windowStart),
                );
              }

              const steps = parseFirmwareHardwareIdiomsSteps({
                artifact: {
                  path: input.path,
                  sha256: handle.sha256,
                  bytes: handle.size,
                },
                architecture: input.architecture,
                baseAddressHex: input.base_address,
                targetLanguage: input.target_language,
                scanOffset: input.scan_offset,
                maxScanBytes: input.max_scan_bytes,
                maxIdioms: input.max_idioms,
                maxRepresentationBytes: input.max_representation_bytes,
                fileBytes: slice,
                bufferFileOffset: sliceOffset,
                svdSupplied: input.svd_xml !== undefined,
                svdPeripherals: svdResult.value.peripherals,
                svdSkipped: svdResult.value.skipped,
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
      return err(hardwareIdiomsFailure(cause, input, observed, completed));
    }
  }
}

const hardwareIdiomsFailure = (
  cause: unknown,
  input: RewriteFirmwareHardwareIdiomsInput,
  observed?: { readonly sha256: string; readonly bytes: number },
  completed?: FirmwareHardwareIdiomsReport,
) => {
  const facts = artifactFilePrimaryFacts(cause);
  const primary = classifyProviderFailure(
    facts.cause,
    offlineArtifactFailureDialect(facts, {
      providerId: FIRMWARE_HARDWARE_IDIOMS_PROVIDER.id,
      operation: OPERATION,
      path: input.path,
      description: "firmware hardware idioms",
      fallbackMessage: "Firmware hardware idiom lifting failed.",
      recognise: (failure) => {
        const depth = xmlElementDepthConstraint(OPERATION, undefined, failure);
        if (depth !== undefined) return depth;
        if (isParseLimit(failure, "cmsis-svd")) {
          const { name, maximum } = failure.failure.limit;
          if (name === "max_svd_expanded_chars") {
            return parseLimitConstraint(OPERATION, "memory", failure, {
              retryable: false,
              limit: firmwareHardwareIdiomBudgetLimit(
                "max_svd_expanded_chars",
                maximum,
              ),
            });
          }
          return parseLimitConstraint(OPERATION, "capacity", failure, {
            retryable: false,
            limit: firmwareHardwareIdiomBudgetLimit(
              "max_svd_xml_nodes",
              maximum,
            ),
          });
        }
        if (isParseLimit(failure, FORMAT)) {
          const { name, maximum, required } = failure.failure.limit;
          if (name === "max_representation_bytes") {
            return parseLimitConstraint(OPERATION, "memory", failure, {
              retryable: false,
              limit: firmwareHardwareIdiomBudgetLimit(
                "max_representation_bytes",
                maximum,
              ),
            });
          }
          if (name === "max_idioms") {
            return parseLimitConstraint(OPERATION, "capacity", failure, {
              retryable: false,
              limit: {
                ...firmwareHardwareIdiomBudgetLimit("max_idioms", maximum),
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
              ...firmwareHardwareIdiomBudgetLimit(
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
    FIRMWARE_HARDWARE_IDIOMS_PROVIDER.id,
    OPERATION,
    observed,
  );
};
