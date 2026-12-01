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
import type { FirmwareStartupIsrsPort } from "../../ports/binaryDiagnostics/FirmwareStartupIsrsPort.js";
import {
  firmwareStartupIsrsBudgetLimit,
  type FirmwareStartupIsrsReport,
  type SynthesizeFirmwareStartupAndIsrsInput,
} from "../../domain/firmware/firmwareStartupIsrs.js";
import { parseFirmwareStartupIsrsSteps } from "../../domain/firmware/firmwareStartupIsrsParser.js";
import { parseStartupSvdProfile } from "../../domain/firmware/firmwareStartupIsrsSvdMmio.js";
import { minimumVectorTableBytes } from "../../domain/firmware/firmwareVectorTableParser.js";
import { xmlElementDepthConstraint } from "../../domain/xmlDocument.js";
import { FIRMWARE_STARTUP_ISRS_PROVIDER } from "../../domain/investigationProviders.js";
import { err, ok } from "../../domain/result.js";
import { classifyProviderFailure } from "../../providers/classifyProviderFailure.js";
import { offlineArtifactFailureDialect } from "../../providers/offlineArtifactFailure.js";

const OPERATION = "synthesize_firmware_startup_and_isrs";
const FORMAT = "firmware-startup-isrs";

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
        "Pass well-formed CMSIS-SVD XML whose root element is <device> without DOCTYPE declarations in svd_xml, or omit svd_xml to synthesize startup and ISR bindings without profile names, then retry.",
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

const startupParamInputError = (
  parameter: "base_address" | "vector_table_offset" | "boot_entry_offset",
  reason: "invalid_format" | "out_of_range",
  message: string,
  remediationAction: string,
  relatedParameters: readonly string[],
  maximum?: number,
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
        ...(maximum === undefined ? {} : { maximum }),
      },
    ],
  );

/** Portable bare-metal startup runtime, GNU LD / memory.x layout, and C11/Rust ISR synthesizer. */
export class FirmwareStartupIsrsProvider implements FirmwareStartupIsrsPort {
  readonly identity = FIRMWARE_STARTUP_ISRS_PROVIDER;
  readonly #resources = new ArtifactResourceScope();
  readonly #fileSystem: StableArtifactFileSystem | undefined;

  constructor(options?: { readonly fileSystem?: StableArtifactFileSystem }) {
    this.#fileSystem = options?.fileSystem;
  }

  close(): Promise<void> {
    return closeArtifactResources(
      () => this.#resources.close(),
      FIRMWARE_STARTUP_ISRS_PROVIDER,
      OPERATION,
    );
  }

  async inspect(
    input: SynthesizeFirmwareStartupAndIsrsInput,
    options?: ExecutionOptions,
  ) {
    let completed: FirmwareStartupIsrsReport | undefined;
    let observed:
      | { readonly sha256: string; readonly bytes: number }
      | undefined;

    const minimumBytes = minimumVectorTableBytes(input.architecture);
    const baseAddress = Number.parseInt(input.base_address.slice(2), 16) >>> 0;

    try {
      return await this.#resources.run(async () => {
        assertArtifactReadActive(options?.signal);

        if (baseAddress % 4 !== 0) {
          throw startupParamInputError(
            "base_address",
            "invalid_format",
            `base_address (${input.base_address}) must be 4-byte aligned for ${input.architecture}.`,
            "Align base_address to a multiple of 4 bytes, then retry.",
            ["base_address"],
          );
        }
        if (baseAddress + input.vector_table_offset > 0xffff_ffff) {
          throw startupParamInputError(
            "vector_table_offset",
            "out_of_range",
            `base_address (${input.base_address}) + vector_table_offset (${String(input.vector_table_offset)}) overflows the 32-bit address space.`,
            "Reduce base_address or vector_table_offset so base_address + vector_table_offset fits within 0x0..0xffffffff, then retry.",
            ["base_address", "vector_table_offset"],
          );
        }
        if (
          input.boot_entry_offset !== undefined &&
          baseAddress + input.boot_entry_offset > 0xffff_ffff
        ) {
          throw startupParamInputError(
            "boot_entry_offset",
            "out_of_range",
            `base_address (${input.base_address}) + boot_entry_offset (${String(input.boot_entry_offset)}) overflows the 32-bit address space.`,
            "Reduce base_address or boot_entry_offset so base_address + boot_entry_offset fits within 0x0..0xffffffff, then retry.",
            ["base_address", "boot_entry_offset"],
          );
        }

        const svdResult =
          input.svd_xml === undefined
            ? ok({ byIrq: new Map(), peripherals: [], skipped: [] })
            : parseStartupSvdProfile(input.svd_xml, {
                maxXmlNodes: input.max_svd_xml_nodes,
                maxExpandedChars: input.max_svd_expanded_chars,
              });
        if (!svdResult.ok) {
          if (svdResult.error.kind === "limit") throw svdResult.error;
          throw svdXmlInputError(svdResult.error);
        }

        const report =
          await withStableArtifactHandle<FirmwareStartupIsrsReport>(
            input.path,
            input.max_file_bytes,
            {
              signal: options?.signal,
              ...(this.#fileSystem === undefined
                ? {}
                : { fileSystem: this.#fileSystem }),
              resourceScope: this.#resources,
              retainBytes: (size) =>
                input.vector_table_offset === 0 && size <= 1024 * 1024
                  ? size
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

              if (baseAddress + handle.size > 0x1_0000_0000) {
                throw startupParamInputError(
                  "base_address",
                  "out_of_range",
                  `base_address (${input.base_address}) + file size (${String(handle.size)} bytes) overflows the 32-bit address space.`,
                  `Reduce base_address so base_address + ${String(handle.size)} fits within 0x0..0x100000000, then retry.`,
                  ["base_address"],
                );
              }
              if (
                input.vector_table_offset > 0 &&
                handle.size - input.vector_table_offset < minimumBytes
              ) {
                const maxOff =
                  handle.size >= minimumBytes
                    ? Math.floor((handle.size - minimumBytes) / 4) * 4
                    : undefined;
                throw startupParamInputError(
                  "vector_table_offset",
                  "out_of_range",
                  `Selected vector_table_offset (${String(input.vector_table_offset)}) leaves fewer than ${String(minimumBytes)} byte(s) in the ${String(handle.size)}-byte file.`,
                  maxOff !== undefined
                    ? `Pass a 4-byte aligned vector_table_offset between 0 and ${String(maxOff)} for this ${String(handle.size)}-byte file, then retry.`
                    : `The ${String(handle.size)}-byte file at ${input.path} is smaller than the ${String(minimumBytes)}-byte minimum ${input.architecture} vector table.`,
                  ["vector_table_offset"],
                  maxOff,
                );
              }
              if (
                input.boot_entry_offset !== undefined &&
                (input.boot_entry_offset >= handle.size ||
                  handle.size - input.boot_entry_offset < 2)
              ) {
                const maxBoot =
                  handle.size >= 2
                    ? Math.floor((handle.size - 2) / 2) * 2
                    : undefined;
                throw startupParamInputError(
                  "boot_entry_offset",
                  "out_of_range",
                  `Selected boot_entry_offset (${String(input.boot_entry_offset)}) leaves fewer than 2 instruction bytes in the ${String(handle.size)}-byte file.`,
                  maxBoot !== undefined
                    ? `Pass a 2-byte aligned boot_entry_offset between 0 and ${String(maxBoot)}, or omit boot_entry_offset, then retry.`
                    : `The ${String(handle.size)}-byte file at ${input.path} is too short to contain startup instructions.`,
                  ["boot_entry_offset"],
                  maxBoot,
                );
              }

              const imageBytes =
                handle.prefix.length === handle.size
                  ? handle.prefix
                  : await readAdmittedRange(FORMAT, handle, 0, handle.size);

              const steps = parseFirmwareStartupIsrsSteps({
                artifact: {
                  path: input.path,
                  sha256: handle.sha256,
                  bytes: handle.size,
                },
                architecture: input.architecture,
                baseAddressHex: input.base_address,
                vectorTableOffset: input.vector_table_offset,
                bootEntryOffset: input.boot_entry_offset,
                targetLanguage: input.target_language,
                maxVectorEntries: input.max_vector_entries,
                maxBootScanBytes: input.max_boot_scan_bytes,
                maxIsrHandlers: input.max_isr_handlers,
                maxIsrScanBytes: input.max_isr_scan_bytes,
                maxRepresentationBytes: input.max_representation_bytes,
                fileBytes: imageBytes,
                svdSupplied: input.svd_xml !== undefined,
                svdByIrq: svdResult.value.byIrq,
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
      return err(startupIsrsFailure(cause, input, observed, completed));
    }
  }
}

const startupIsrsFailure = (
  cause: unknown,
  input: SynthesizeFirmwareStartupAndIsrsInput,
  observed?: { readonly sha256: string; readonly bytes: number },
  completed?: FirmwareStartupIsrsReport,
) => {
  const facts = artifactFilePrimaryFacts(cause);
  const primary = classifyProviderFailure(
    facts.cause,
    offlineArtifactFailureDialect(facts, {
      providerId: FIRMWARE_STARTUP_ISRS_PROVIDER.id,
      operation: OPERATION,
      path: input.path,
      description: "firmware startup and ISRs",
      fallbackMessage: "Firmware startup and ISR synthesis failed.",
      recognise: (failure) => {
        const depth = xmlElementDepthConstraint(OPERATION, undefined, failure);
        if (depth !== undefined) return depth;
        if (isParseLimit(failure, "cmsis-svd")) {
          const { name, maximum } = failure.failure.limit;
          if (name === "max_svd_expanded_chars") {
            return parseLimitConstraint(OPERATION, "memory", failure, {
              retryable: false,
              limit: firmwareStartupIsrsBudgetLimit(
                "max_svd_expanded_chars",
                maximum,
              ),
            });
          }
          return parseLimitConstraint(OPERATION, "capacity", failure, {
            retryable: false,
            limit: firmwareStartupIsrsBudgetLimit("max_svd_xml_nodes", maximum),
          });
        }
        if (isParseLimit(failure, FORMAT)) {
          const { name, maximum, required } = failure.failure.limit;
          if (name === "max_representation_bytes") {
            return parseLimitConstraint(OPERATION, "memory", failure, {
              retryable: false,
              limit: firmwareStartupIsrsBudgetLimit(
                "max_representation_bytes",
                maximum,
              ),
            });
          }
          if (name === "max_isr_handlers") {
            return parseLimitConstraint(OPERATION, "capacity", failure, {
              retryable: false,
              limit: {
                ...firmwareStartupIsrsBudgetLimit("max_isr_handlers", maximum),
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
              ...firmwareStartupIsrsBudgetLimit(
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
    FIRMWARE_STARTUP_ISRS_PROVIDER.id,
    OPERATION,
    observed,
  );
};
