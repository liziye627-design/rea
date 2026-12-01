import { lstat, open, realpath, writeFile } from "node:fs/promises";
import { join } from "node:path";
import { describe, expect, it } from "vitest";
import { createTestTempDirectory } from "../../../tests/fixtures/temporaryDirectory.js";
import {
  AnalysisArtifactChangedError,
  AnalysisCancelledError,
  AnalysisInputError,
  AnalysisResourceConstraintError,
  AnalysisTargetFailureError,
} from "../../domain/analysisErrorCore.js";
import { projectAnalysisError } from "../../domain/analysisErrorProjection.js";
import {
  analysisRefusalRemediation,
  type AdjustableBudget,
} from "../../domain/analysisRefusal.js";
import { rewriteFirmwareMemoryProtectionInputSchema } from "../../domain/firmware/firmwareMemoryProtection.js";
import {
  XML_ELEMENT_DEPTH_ALLOWANCE,
  XML_ELEMENT_DEPTH_LIMIT,
} from "../../domain/xmlDocument.js";
import { FirmwareMemoryProtectionProvider } from "./FirmwareMemoryProtectionProvider.js";

const formattedRecovery = (projected: { readonly details?: unknown }): string =>
  analysisRefusalRemediation({
    kind: "adjustable_budget",
    operation: "rewrite_firmware_memory_protection",
    budget: (projected.details as { readonly limit: AdjustableBudget }).limit,
  });

describe("FirmwareMemoryProtectionProvider", () => {
  it("returns typed resource, integrity, and cancellation failures", async () => {
    const dir = await createTestTempDirectory("rea-fw-memprot-failures-");
    const fwPath = join(dir, "fw.bin");
    const img = Buffer.alloc(128, 0);
    // RISC-V PMP setup: pmpaddr0 = 0x04000000, pmpcfg0 = 0x1b (unlocked NAPOT RW => 1 region + 1 unlocked_pmp_mmode_bypass anomaly = 2 items)
    img.writeUInt32LE(0x0400_02b7, 0); // lui t0, 0x04000
    img.writeUInt32LE(0x3b02_9073, 4); // csrw pmpaddr0, t0
    img.writeUInt32LE(0x01b0_0313, 8); // addi t1, zero, 0x1b
    img.writeUInt32LE(0x3a03_1073, 12); // csrw pmpcfg0, t1
    img.writeUInt32LE(0x0000_8067, 16); // ret
    await writeFile(fwPath, img);

    const provider = new FirmwareMemoryProtectionProvider();

    const tooSmallFile = await provider.inspect(
      rewriteFirmwareMemoryProtectionInputSchema.parse({
        path: fwPath,
        architecture: "riscv32",
        base_address: "0x80000000",
        max_file_bytes: 32,
      }),
    );
    if (
      tooSmallFile.ok ||
      !(tooSmallFile.error instanceof AnalysisResourceConstraintError)
    ) {
      throw new Error("Expected max_file_bytes refusal");
    }
    const projFile = projectAnalysisError(tooSmallFile.error);
    expect(projFile.remediation.action).toBe(formattedRecovery(projFile));
    expect(projFile.details).toMatchObject({
      limit: {
        control_kind: "parameter",
        parameter: "max_file_bytes",
        effective_value: 32,
        required_value: 128,
      },
    });

    const tooManyItems = await provider.inspect(
      rewriteFirmwareMemoryProtectionInputSchema.parse({
        path: fwPath,
        architecture: "riscv32",
        base_address: "0x80000000",
        max_scan_bytes: 20,
        max_items: 1,
      }),
    );
    if (
      tooManyItems.ok ||
      !(tooManyItems.error instanceof AnalysisResourceConstraintError)
    ) {
      throw new Error("Expected max_items refusal");
    }
    const projItems = projectAnalysisError(tooManyItems.error);
    expect(projItems.remediation.action).toBe(formattedRecovery(projItems));
    expect(projItems.details).toMatchObject({
      limit: {
        control_kind: "parameter",
        parameter: "max_items",
        effective_value: 1,
        required_value: 2,
      },
    });

    const tooDeepXml = await provider.inspect(
      rewriteFirmwareMemoryProtectionInputSchema.parse({
        path: fwPath,
        architecture: "riscv32",
        base_address: "0x80000000",
        svd_xml: `<device>${"<a>".repeat(XML_ELEMENT_DEPTH_LIMIT)}x${"</a>".repeat(XML_ELEMENT_DEPTH_LIMIT)}</device>`,
      }),
    );
    if (
      tooDeepXml.ok ||
      !(tooDeepXml.error instanceof AnalysisResourceConstraintError)
    ) {
      throw new Error("Expected XML depth refusal");
    }
    expect(projectAnalysisError(tooDeepXml.error)).toMatchObject({
      details: {
        refusal: {
          kind: "fixed_ceiling",
          allowance: XML_ELEMENT_DEPTH_ALLOWANCE.name,
          limit: XML_ELEMENT_DEPTH_LIMIT,
        },
      },
    });

    const abortReason = { reason: "caller-aborted-memory-protection" };
    const cancelled = await provider.inspect(
      rewriteFirmwareMemoryProtectionInputSchema.parse({
        path: fwPath,
        architecture: "riscv32",
        base_address: "0x80000000",
      }),
      { signal: AbortSignal.abort(abortReason) },
    );
    if (cancelled.ok) throw new Error("Expected cancellation");
    expect(cancelled.error).toBeInstanceOf(AnalysisCancelledError);
    expect(cancelled.error.cause).toBe(abortReason);

    const shortReadProvider = new FirmwareMemoryProtectionProvider({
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
            else if (streamed && typeof position === "number" && position > 0) {
              return { bytesRead: 0, buffer };
            }
            return res;
          }) as typeof handle.read;
          return handle;
        },
      },
    });
    const integrityRes = await shortReadProvider.inspect(
      rewriteFirmwareMemoryProtectionInputSchema.parse({
        path: fwPath,
        architecture: "riscv32",
        base_address: "0x80000000",
        scan_offset: 64,
        max_scan_bytes: 32,
      }),
    );
    await shortReadProvider.close();
    await provider.close();
    if (integrityRes.ok) throw new Error("Expected integrity failure");
    expect(integrityRes.error).toBeInstanceOf(AnalysisArtifactChangedError);
  });

  it("attributes misaligned caller parameters and malformed svd_xml to AnalysisInputError, and tiny 2-byte files on 4-byte ISAs to AnalysisTargetFailureError", async () => {
    const dir = await createTestTempDirectory("rea-fw-memprot-inputs-");
    const fwPath = join(dir, "fw.bin");
    const tinyPath = join(dir, "tiny2.bin");
    await writeFile(fwPath, Buffer.alloc(64, 0));
    await writeFile(tinyPath, Buffer.alloc(2, 0));

    const provider = new FirmwareMemoryProtectionProvider();
    try {
      const badAlign = await provider.inspect(
        rewriteFirmwareMemoryProtectionInputSchema.parse({
          path: fwPath,
          architecture: "arm-a32",
          base_address: "0x08000002",
        }),
      );
      if (badAlign.ok || !(badAlign.error instanceof AnalysisInputError)) {
        throw new Error("Expected misaligned base_address input error");
      }
      expect(badAlign.error.conformsToInputContract).toBe(true);

      const badSvd = await provider.inspect(
        rewriteFirmwareMemoryProtectionInputSchema.parse({
          path: fwPath,
          architecture: "arm-thumb",
          base_address: "0x08000000",
          svd_xml: "<wrong/>",
        }),
      );
      if (badSvd.ok || !(badSvd.error instanceof AnalysisInputError)) {
        throw new Error("Expected svd_xml input error");
      }
      expect(badSvd.error.conformsToInputContract).toBe(true);

      const tinyA32 = await provider.inspect(
        rewriteFirmwareMemoryProtectionInputSchema.parse({
          path: tinyPath,
          architecture: "arm-a32",
          base_address: "0x08000000",
        }),
      );
      expect(tinyA32.ok).toBe(false);
      if (!tinyA32.ok) {
        expect(tinyA32.error).toBeInstanceOf(AnalysisTargetFailureError);
      }
    } finally {
      await provider.close();
    }
  });
});
