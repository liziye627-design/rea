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
import type { FirmwareClockPinmuxPort } from "../../ports/binaryDiagnostics/FirmwareClockPinmuxPort.js";
import { parseSvdClockPinmuxSpecs } from "../../domain/firmware/firmwareClockPinmuxCatalog.js";
import { rewriteFirmwareClockAndPinmuxSteps } from "../../domain/firmware/firmwareClockPinmuxParser.js";
import {
  FIRMWARE_CLOCK_PINMUX_FORMAT,
  firmwareClockPinmuxBudgetLimit,
  type ClockPinmuxArchitecture,
  type FirmwareClockPinmuxReport,
  type RewriteFirmwareClockAndPinmuxInput,
} from "../../domain/firmware/firmwareClockPinmux.js";
import { xmlElementDepthConstraint } from "../../domain/xmlDocument.js";
import { FIRMWARE_CLOCK_PINMUX_PROVIDER } from "../../domain/investigationProviders.js";
import { err, ok } from "../../domain/result.js";
import { classifyProviderFailure } from "../../providers/classifyProviderFailure.js";
import { offlineArtifactFailureDialect } from "../../providers/offlineArtifactFailure.js";

const OPERATION = "rewrite_firmware_clock_and_pinmux";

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
        "Pass well-formed CMSIS-SVD XML whose root element is <device> without DOCTYPE declarations in svd_xml, or omit svd_xml to match clock and GPIO peripherals using built-in SoC address profiles, then retry.",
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

const clockPinmuxParamInputError = (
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

const archAlignment = (arch: ClockPinmuxArchitecture): number =>
  arch === "arm-a32" || arch === "arm64" ? 4 : 2;

const arch32Bit = (arch: ClockPinmuxArchitecture): boolean =>
  arch === "arm-thumb" || arch === "arm-a32" || arch === "riscv32";

const archAddressEnd = (arch: ClockPinmuxArchitecture): bigint =>
  arch32Bit(arch) ? 0x1_0000_0000n : 0x1_0000_0000_0000_0000n;

const literalReachForArch = (arch: ClockPinmuxArchitecture): number =>
  arch === "arm-thumb" || arch === "arm-a32" ? 4112 : 0;

/** Cooperative bare-metal clock-tree PLL solver and GPIO pinmux rewriter. */
export class FirmwareClockPinmuxProvider implements FirmwareClockPinmuxPort {
  readonly identity = FIRMWARE_CLOCK_PINMUX_PROVIDER;
  readonly #resources = new ArtifactResourceScope();
  readonly #fileSystem: StableArtifactFileSystem | undefined;

  constructor(options?: { readonly fileSystem?: StableArtifactFileSystem }) {
    this.#fileSystem = options?.fileSystem;
  }

  close(): Promise<void> {
    return closeArtifactResources(
      () => this.#resources.close(),
      FIRMWARE_CLOCK_PINMUX_PROVIDER,
      OPERATION,
    );
  }

  async inspect(
    input: RewriteFirmwareClockAndPinmuxInput,
    options?: ExecutionOptions,
  ) {
    let completed: FirmwareClockPinmuxReport | undefined;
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
          throw clockPinmuxParamInputError(
            "base_address",
            "out_of_range",
            `base_address (${input.base_address}) exceeds the 32-bit address space of ${input.architecture}.`,
            `Supply a 32-bit base_address at or below 0xffffffff for ${input.architecture}, or select a 64-bit architecture.`,
            ["base_address", "architecture"],
          );
        }
        if (baseAddress % BigInt(align) !== 0n) {
          throw clockPinmuxParamInputError(
            "base_address",
            "invalid_format",
            `base_address (${input.base_address}) must be ${String(align)}-byte aligned for ${input.architecture}.`,
            `Align base_address to a multiple of ${String(align)} bytes for ${input.architecture}, then retry.`,
            ["base_address", "architecture"],
          );
        }

        if (input.scan_offset % align !== 0) {
          throw clockPinmuxParamInputError(
            "scan_offset",
            "invalid_format",
            `scan_offset (${String(input.scan_offset)}) must be ${String(align)}-byte aligned for ${input.architecture}.`,
            `Align scan_offset to a multiple of ${String(align)} bytes for ${input.architecture}, then retry.`,
            ["scan_offset", "architecture"],
          );
        }
        if (input.max_scan_bytes < align) {
          throw clockPinmuxParamInputError(
            "max_scan_bytes",
            "out_of_range",
            `max_scan_bytes (${String(input.max_scan_bytes)}) must be at least ${String(align)} bytes for ${input.architecture}.`,
            `Raise max_scan_bytes to at least ${String(align)} bytes, then retry.`,
            ["max_scan_bytes", "architecture"],
            { minimum: align },
          );
        }

        if (input.svd_xml !== undefined) {
          const svdCheck = parseSvdClockPinmuxSpecs({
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
          await withStableArtifactHandle<FirmwareClockPinmuxReport>(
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
                throw clockPinmuxParamInputError(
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
                  handle.size >= align
                    ? Math.floor((handle.size - align) / align) * align
                    : undefined;
                throw clockPinmuxParamInputError(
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
                  FIRMWARE_CLOCK_PINMUX_FORMAT,
                  handle,
                  windowStart,
                  Math.max(0, windowEnd - windowStart),
                );
              }

              const steps = rewriteFirmwareClockAndPinmuxSteps({
                artifact: {
                  path: input.path,
                  sha256: handle.sha256,
                  size_bytes: handle.size,
                },
                fileBytes: slice,
                bufferFileOffset: sliceOffset,
                architecture: input.architecture,
                baseAddress,
                targetLanguage: input.target_language,
                scanOffset: input.scan_offset,
                externalCrystalHz: input.external_crystal_hz,
                maxScanBytes: input.max_scan_bytes,
                maxItems: input.max_items,
                maxRepresentationBytes: input.max_representation_bytes,
                svdXml: input.svd_xml,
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
      return err(clockPinmuxFailure(cause, input, observed, completed));
    }
  }
}

const clockPinmuxFailure = (
  cause: unknown,
  input: RewriteFirmwareClockAndPinmuxInput,
  observed?: { readonly sha256: string; readonly bytes: number },
  completed?: FirmwareClockPinmuxReport,
) => {
  const facts = artifactFilePrimaryFacts(cause);
  const primary = classifyProviderFailure(
    facts.cause,
    offlineArtifactFailureDialect(facts, {
      providerId: FIRMWARE_CLOCK_PINMUX_PROVIDER.id,
      operation: OPERATION,
      path: input.path,
      description: "firmware clock and pinmux",
      fallbackMessage: "Firmware clock and pinmux rewriting failed.",
      recognise: (failure) => {
        const depth = xmlElementDepthConstraint(OPERATION, undefined, failure);
        if (depth !== undefined) return depth;
        if (isParseLimit(failure, "cmsis-svd")) {
          const { name, maximum } = failure.failure.limit;
          if (name === "max_svd_expanded_chars") {
            return parseLimitConstraint(OPERATION, "memory", failure, {
              retryable: false,
              limit: firmwareClockPinmuxBudgetLimit(
                "max_svd_expanded_chars",
                maximum,
              ),
            });
          }
          return parseLimitConstraint(OPERATION, "capacity", failure, {
            retryable: false,
            limit: firmwareClockPinmuxBudgetLimit("max_svd_xml_nodes", maximum),
          });
        }
        if (isParseLimit(failure, FIRMWARE_CLOCK_PINMUX_FORMAT)) {
          const { name, maximum, required } = failure.failure.limit;
          if (name === "max_representation_bytes") {
            return parseLimitConstraint(OPERATION, "memory", failure, {
              retryable: false,
              limit: firmwareClockPinmuxBudgetLimit(
                "max_representation_bytes",
                maximum,
              ),
            });
          }
          if (name === "max_items") {
            return parseLimitConstraint(OPERATION, "capacity", failure, {
              retryable: false,
              limit: {
                ...firmwareClockPinmuxBudgetLimit("max_items", maximum),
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
            FIRMWARE_CLOCK_PINMUX_FORMAT,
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
              ...firmwareClockPinmuxBudgetLimit(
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
    FIRMWARE_CLOCK_PINMUX_PROVIDER.id,
    OPERATION,
    observed,
  );
};
