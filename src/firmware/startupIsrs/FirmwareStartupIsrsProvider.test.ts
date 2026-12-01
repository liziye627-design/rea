import { lstat, open, realpath, writeFile } from "node:fs/promises";
import { join } from "node:path";
import { describe, expect, it } from "vitest";
import {
  AnalysisArtifactChangedError,
  AnalysisCancelledError,
  AnalysisInputError,
  AnalysisResourceConstraintError,
  AnalysisTargetFailureError,
} from "../../domain/analysisErrorCore.js";
import { projectAnalysisError } from "../../domain/analysisErrorProjection.js";
import { synthesizeFirmwareStartupAndIsrsInputSchema } from "../../domain/firmware/firmwareStartupIsrs.js";
import {
  XML_ELEMENT_DEPTH_ALLOWANCE,
  XML_ELEMENT_DEPTH_LIMIT,
} from "../../domain/xmlDocument.js";
import { createTestTempDirectory } from "../../../tests/fixtures/temporaryDirectory.js";
import { FirmwareStartupIsrsProvider } from "./FirmwareStartupIsrsProvider.js";
import {
  analysisRefusalRemediation,
  type AdjustableBudget,
} from "../../domain/analysisRefusal.js";

const formattedRecovery = (projected: { readonly details?: unknown }): string =>
  analysisRefusalRemediation({
    kind: "adjustable_budget",
    operation: "synthesize_firmware_startup_and_isrs",
    budget: (projected.details as { readonly limit: AdjustableBudget }).limit,
  });

describe("FirmwareStartupIsrsProvider", () => {
  it("returns typed resource, integrity, and cancellation failures", async () => {
    const dir = await createTestTempDirectory("rea-fw-startup-failures-");
    const fwPath = join(dir, "fw.bin");
    const image = Buffer.alloc(256, 0);
    image.writeUInt32LE(0x2001_0000, 0);
    image.writeUInt32LE(0x0800_0041, 4);
    image.writeUInt32LE(0x0800_0045, 8);
    image.writeUInt32LE(0x0800_0049, 12);
    image.writeUInt16LE(0xe7fe, 0x40);
    image.writeUInt16LE(0xe7fe, 0x44);
    image.writeUInt16LE(0x4770, 0x48);
    await writeFile(fwPath, image);

    const provider = new FirmwareStartupIsrsProvider();

    // 1. max_file_bytes refusal
    const tooSmallBudget = await provider.inspect(
      synthesizeFirmwareStartupAndIsrsInputSchema.parse({
        path: fwPath,
        architecture: "armv7-m",
        base_address: "0x08000000",
        max_file_bytes: 32,
      }),
    );
    if (
      tooSmallBudget.ok ||
      !(tooSmallBudget.error instanceof AnalysisResourceConstraintError)
    )
      throw new Error("Expected max_file_bytes refusal");
    const projFile = projectAnalysisError(tooSmallBudget.error);
    expect(projFile.remediation.action).toBe(formattedRecovery(projFile));
    expect(projFile.details).toMatchObject({
      limit: {
        control_kind: "parameter",
        parameter: "max_file_bytes",
        effective_value: 32,
        required_value: 256,
      },
    });

    // 2. max_isr_handlers refusal with exact required_value
    const tooManyIsrs = await provider.inspect(
      synthesizeFirmwareStartupAndIsrsInputSchema.parse({
        path: fwPath,
        architecture: "armv7-m",
        base_address: "0x08000000",
        max_vector_entries: 8,
        max_isr_handlers: 2,
      }),
    );
    if (
      tooManyIsrs.ok ||
      !(tooManyIsrs.error instanceof AnalysisResourceConstraintError)
    )
      throw new Error("Expected max_isr_handlers refusal");
    const projIsrs = projectAnalysisError(tooManyIsrs.error);
    expect(projIsrs.remediation.action).toBe(formattedRecovery(projIsrs));
    expect(projIsrs.details).toMatchObject({
      limit: {
        control_kind: "parameter",
        parameter: "max_isr_handlers",
        effective_value: 2,
        required_value: 3,
      },
    });

    // 3. XML element depth ceiling
    const tooDeepXml = await provider.inspect(
      synthesizeFirmwareStartupAndIsrsInputSchema.parse({
        path: fwPath,
        architecture: "armv7-m",
        base_address: "0x08000000",
        svd_xml: `<device>${"<a>".repeat(XML_ELEMENT_DEPTH_LIMIT)}x${"</a>".repeat(XML_ELEMENT_DEPTH_LIMIT)}</device>`,
      }),
    );
    if (
      tooDeepXml.ok ||
      !(tooDeepXml.error instanceof AnalysisResourceConstraintError)
    )
      throw new Error("Expected XML depth refusal");
    expect(projectAnalysisError(tooDeepXml.error)).toMatchObject({
      details: {
        refusal: {
          kind: "fixed_ceiling",
          allowance: XML_ELEMENT_DEPTH_ALLOWANCE.name,
          limit: XML_ELEMENT_DEPTH_LIMIT,
        },
      },
    });

    // 4. Caller cancellation preserves abort reason
    const abortReason = { reason: "caller-aborted-startup-synthesis" };
    const cancelled = await provider.inspect(
      synthesizeFirmwareStartupAndIsrsInputSchema.parse({
        path: fwPath,
        architecture: "armv7-m",
        base_address: "0x08000000",
      }),
      { signal: AbortSignal.abort(abortReason) },
    );
    if (cancelled.ok) throw new Error("Expected cancellation");
    expect(cancelled.error).toBeInstanceOf(AnalysisCancelledError);
    expect(cancelled.error.cause).toBe(abortReason);

    // 5. Short positional read when vector_table_offset > 0 classifies as AnalysisArtifactChangedError
    const shortReadProvider = new FirmwareStartupIsrsProvider({
      fileSystem: {
        lstat: (path) => lstat(path, { bigint: true }),
        realpath,
        open: async (path, flags, mode) => {
          const handle = await open(path, flags, mode);
          const originalRead = handle.read.bind(handle);
          let streamed = false;
          handle.read = (async (
            buffer: Buffer,
            bufOffset?: number | null,
            length?: number | null,
            position?: number | bigint | null,
          ) => {
            const res = await originalRead(
              buffer,
              bufOffset ?? 0,
              length ?? buffer.length,
              position ?? null,
            );
            if (res.bytesRead === 0) streamed = true;
            else if (streamed && typeof position === "number") {
              return { bytesRead: 0, buffer };
            }
            return res;
          }) as typeof handle.read;
          return handle;
        },
      },
    });
    const integrityRes = await shortReadProvider.inspect(
      synthesizeFirmwareStartupAndIsrsInputSchema.parse({
        path: fwPath,
        architecture: "armv7-m",
        base_address: "0x08000000",
        vector_table_offset: 128,
        max_vector_entries: 4,
      }),
    );
    await shortReadProvider.close();
    await provider.close();
    if (integrityRes.ok) throw new Error("Expected integrity failure");
    expect(integrityRes.error).toBeInstanceOf(AnalysisArtifactChangedError);
  });

  it("attributes misaligned/out-of-range caller parameters and malformed svd_xml to AnalysisInputError with conformsToInputContract, while keeping 4-byte ARM images at offset 0 as target failures", async () => {
    const dir = await createTestTempDirectory("rea-fw-startup-inputs-");
    const fwPath = join(dir, "fw.bin");
    const shortPath = join(dir, "short4.bin");
    await writeFile(fwPath, Buffer.alloc(64, 0));
    await writeFile(shortPath, Buffer.alloc(4, 0));

    const provider = new FirmwareStartupIsrsProvider();
    try {
      const badAlign = await provider.inspect(
        synthesizeFirmwareStartupAndIsrsInputSchema.parse({
          path: fwPath,
          architecture: "armv7-m",
          base_address: "0x08000002",
        }),
      );
      if (badAlign.ok || !(badAlign.error instanceof AnalysisInputError))
        throw new Error("Expected misaligned base_address input error");
      expect(badAlign.error.conformsToInputContract).toBe(true);

      const badBootOff = await provider.inspect(
        synthesizeFirmwareStartupAndIsrsInputSchema.parse({
          path: fwPath,
          architecture: "riscv",
          base_address: "0x80000000",
          boot_entry_offset: 64,
        }),
      );
      if (badBootOff.ok || !(badBootOff.error instanceof AnalysisInputError))
        throw new Error("Expected out-of-range boot_entry_offset input error");
      expect(badBootOff.error.conformsToInputContract).toBe(true);

      const badSvd = await provider.inspect(
        synthesizeFirmwareStartupAndIsrsInputSchema.parse({
          path: fwPath,
          architecture: "armv7-m",
          base_address: "0x08000000",
          svd_xml: "<wrong/>",
        }),
      );
      if (badSvd.ok || !(badSvd.error instanceof AnalysisInputError))
        throw new Error("Expected svd_xml input error");
      expect(badSvd.error.conformsToInputContract).toBe(true);

      const shortArm = await provider.inspect(
        synthesizeFirmwareStartupAndIsrsInputSchema.parse({
          path: shortPath,
          architecture: "armv7-m",
          base_address: "0x08000000",
        }),
      );
      expect(shortArm.ok).toBe(false);
      if (!shortArm.ok) {
        expect(shortArm.error).toBeInstanceOf(AnalysisTargetFailureError);
      }
    } finally {
      await provider.close();
    }
  });
});
