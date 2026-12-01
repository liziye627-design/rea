import { AnalysisInputError } from "../../domain/analysisErrorCore.js";
import {
  FIRMWARE_MEMORY_PROTECTION_FORMAT,
  firmwareMemoryProtectionBudgetLimit,
  type FirmwareMemoryProtectionReport,
  type MemoryProtectionArchitecture,
  type RewriteFirmwareMemoryProtectionInput,
} from "../../domain/firmware/firmwareMemoryProtection.js";
import { parseSvdMemoryProtectionSpecs } from "../../domain/firmware/firmwareMemoryProtectionCatalog.js";
import { rewriteFirmwareMemoryProtectionSteps } from "../../domain/firmware/firmwareMemoryProtectionParser.js";
import { FIRMWARE_MEMORY_PROTECTION_PROVIDER } from "../../domain/investigationProviders.js";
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
import type { FirmwareMemoryProtectionPort } from "../../ports/binaryDiagnostics/FirmwareMemoryProtectionPort.js";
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

const OPERATION = "rewrite_firmware_memory_protection";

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
        "Pass well-formed CMSIS-SVD XML whose root element is <device> without DOCTYPE declarations in svd_xml, or omit svd_xml to match protection regions against built-in architectural MMIO landmarks, then retry.",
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

const memoryProtectionParamInputError = (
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

const archAlignment = (arch: MemoryProtectionArchitecture): number =>
  arch === "arm-a32" ? 4 : 2;

const arch32Bit = (arch: MemoryProtectionArchitecture): boolean =>
  arch !== "riscv64";

const archAddressEnd = (arch: MemoryProtectionArchitecture): bigint =>
  arch32Bit(arch) ? 0x1_0000_0000n : 0x1_0000_0000_0000_0000n;

const literalReachForArch = (arch: MemoryProtectionArchitecture): number =>
  arch === "arm-thumb" || arch === "arm-a32" ? 4112 : 0;

/** Cooperative bare-metal ARM MPU and RISC-V PMP hardware protection rewriter. */
export class FirmwareMemoryProtectionProvider implements FirmwareMemoryProtectionPort {
  readonly identity = FIRMWARE_MEMORY_PROTECTION_PROVIDER;
  readonly #resources = new ArtifactResourceScope();
  readonly #fileSystem: StableArtifactFileSystem | undefined;

  constructor(options?: { readonly fileSystem?: StableArtifactFileSystem }) {
    this.#fileSystem = options?.fileSystem;
  }

  close(): Promise<void> {
    return closeArtifactResources(
      () => this.#resources.close(),
      FIRMWARE_MEMORY_PROTECTION_PROVIDER,
      OPERATION,
    );
  }

  async inspect(
    input: RewriteFirmwareMemoryProtectionInput,
    options?: ExecutionOptions,
  ) {
    let completed: FirmwareMemoryProtectionReport | undefined;
    let observed:
      | { readonly sha256: string; readonly bytes: number }
      | undefined;

    const align = archAlignment(input.architecture);
    const spaceEnd = archAddressEnd(input.architecture);
    const baseAddress = BigInt(input.base_address);
    const reach = literalReachForArch(input.architecture);
    const windowStart =
      Math.floor(Math.max(0, input.scan_offset - reach) / 4) * 4;
    const desiredEnd = input.scan_offset + input.max_scan_bytes + reach;

    try {
      return await this.#resources.run(async () => {
        assertArtifactReadActive(options?.signal);
        if (arch32Bit(input.architecture) && baseAddress > 0xffff_ffffn) {
          throw memoryProtectionParamInputError(
            "base_address",
            "out_of_range",
            `base_address (${input.base_address}) exceeds the 32-bit address space of ${input.architecture}.`,
            `Supply a 32-bit base_address at or below 0xffffffff for ${input.architecture}, or select riscv64.`,
            ["base_address", "architecture"],
          );
        }
        if (baseAddress % BigInt(align) !== 0n) {
          throw memoryProtectionParamInputError(
            "base_address",
            "invalid_format",
            `base_address (${input.base_address}) must be ${String(align)}-byte aligned for ${input.architecture}.`,
            `Align base_address to a multiple of ${String(align)} bytes for ${input.architecture}, then retry.`,
            ["base_address", "architecture"],
          );
        }
        if (input.scan_offset % align !== 0) {
          throw memoryProtectionParamInputError(
            "scan_offset",
            "invalid_format",
            `scan_offset (${String(input.scan_offset)}) must be ${String(align)}-byte aligned for ${input.architecture}.`,
            `Align scan_offset to a multiple of ${String(align)} bytes for ${input.architecture}, then retry.`,
            ["scan_offset", "architecture"],
          );
        }
        if (input.max_scan_bytes < align) {
          throw memoryProtectionParamInputError(
            "max_scan_bytes",
            "out_of_range",
            `max_scan_bytes (${String(input.max_scan_bytes)}) must be at least ${String(align)} bytes for ${input.architecture}.`,
            `Raise max_scan_bytes to at least ${String(align)} bytes, then retry.`,
            ["max_scan_bytes", "architecture"],
            { minimum: align },
          );
        }

        if (input.svd_xml !== undefined) {
          const svdCheck = parseSvdMemoryProtectionSpecs({
            svdXml: input.svd_xml,
            maxXmlNodes: input.max_svd_xml_nodes,
            maxExpandedChars: input.max_svd_expanded_chars,
          });
          if (!svdCheck.ok) {
            if (svdCheck.error.kind === "limit") throw svdCheck.error;
            throw svdXmlInputError(svdCheck.error);
          }
          await yieldArtifactRead(options?.signal);
        }

        const report =
          await withStableArtifactHandle<FirmwareMemoryProtectionReport>(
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
                  FIRMWARE_MEMORY_PROTECTION_FORMAT,
                  `Firmware file (${String(handle.size)} bytes) is smaller than one ${String(align)}-byte ${input.architecture} instruction.`,
                );
              }
              if (baseAddress + BigInt(handle.size) > spaceEnd) {
                throw memoryProtectionParamInputError(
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
                throw memoryProtectionParamInputError(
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
                  FIRMWARE_MEMORY_PROTECTION_FORMAT,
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
              const scanEnd = input.scan_offset + alignedSpan;
              const truncatedByMaxScanBytes =
                scanEnd <
                input.scan_offset +
                  Math.floor(availableFromScan / align) * align;

              const normalizedBase = `0x${baseAddress.toString(16)}`;
              const steps = rewriteFirmwareMemoryProtectionSteps({
                artifact: {
                  path: input.path,
                  sha256: handle.sha256,
                  size_bytes: handle.size,
                },
                architecture: input.architecture,
                baseAddressText: normalizedBase,
                baseAddress,
                mpuVariant: input.mpu_architecture_variant,
                targetLanguage: input.target_language,
                windowBytes: slice,
                windowFileStart: sliceOffset,
                scanStart: input.scan_offset,
                scanEnd,
                truncatedByMaxScanBytes,
                maxItems: input.max_items,
                maxRepresentationBytes: input.max_representation_bytes,
                ...(input.svd_xml === undefined
                  ? {}
                  : { svdXml: input.svd_xml }),
                maxSvdXmlNodes: input.max_svd_xml_nodes,
                maxSvdExpandedChars: input.max_svd_expanded_chars,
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
      return err(memoryProtectionFailure(cause, input, observed, completed));
    }
  }
}

const memoryProtectionFailure = (
  cause: unknown,
  input: RewriteFirmwareMemoryProtectionInput,
  observed?: { readonly sha256: string; readonly bytes: number },
  completed?: FirmwareMemoryProtectionReport,
) => {
  const facts = artifactFilePrimaryFacts(cause);
  const primary = classifyProviderFailure(
    facts.cause,
    offlineArtifactFailureDialect(facts, {
      providerId: FIRMWARE_MEMORY_PROTECTION_PROVIDER.id,
      operation: OPERATION,
      path: input.path,
      description: "firmware memory protection",
      fallbackMessage: "Firmware memory protection rewriting failed.",
      recognise: (failure) => {
        const depth = xmlElementDepthConstraint(OPERATION, undefined, failure);
        if (depth !== undefined) return depth;
        if (isParseLimit(failure, "cmsis-svd")) {
          const { name, maximum } = failure.failure.limit;
          if (name === "max_svd_expanded_chars") {
            return parseLimitConstraint(OPERATION, "memory", failure, {
              retryable: false,
              limit: firmwareMemoryProtectionBudgetLimit(
                "max_svd_expanded_chars",
                maximum,
              ),
            });
          }
          return parseLimitConstraint(OPERATION, "capacity", failure, {
            retryable: false,
            limit: firmwareMemoryProtectionBudgetLimit(
              "max_svd_xml_nodes",
              maximum,
            ),
          });
        }
        if (isParseLimit(failure, FIRMWARE_MEMORY_PROTECTION_FORMAT)) {
          const { name, maximum, required } = failure.failure.limit;
          if (name === "max_representation_bytes") {
            return parseLimitConstraint(OPERATION, "memory", failure, {
              retryable: false,
              limit: {
                ...firmwareMemoryProtectionBudgetLimit(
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
                ...firmwareMemoryProtectionBudgetLimit("max_items", maximum),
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
            FIRMWARE_MEMORY_PROTECTION_FORMAT,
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
              ...firmwareMemoryProtectionBudgetLimit(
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
    FIRMWARE_MEMORY_PROTECTION_PROVIDER.id,
    OPERATION,
    observed,
  );
};
