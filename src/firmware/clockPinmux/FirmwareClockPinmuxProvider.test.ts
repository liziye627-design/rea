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
import { rewriteFirmwareClockAndPinmuxInputSchema } from "../../domain/firmware/firmwareClockPinmux.js";
import {
  XML_ELEMENT_DEPTH_ALLOWANCE,
  XML_ELEMENT_DEPTH_LIMIT,
} from "../../domain/xmlDocument.js";
import { createTestTempDirectory } from "../../../tests/fixtures/temporaryDirectory.js";
import { FirmwareClockPinmuxProvider } from "./FirmwareClockPinmuxProvider.js";
import {
  analysisRefusalRemediation,
  type AdjustableBudget,
} from "../../domain/analysisRefusal.js";

const formattedRecovery = (projected: { readonly details?: unknown }): string =>
  analysisRefusalRemediation({
    kind: "adjustable_budget",
    operation: "rewrite_firmware_clock_and_pinmux",
    budget: (projected.details as { readonly limit: AdjustableBudget }).limit,
  });

describe("FirmwareClockPinmuxProvider", () => {
  it("returns typed resource, integrity, and cancellation failures", async () => {
    const dir = await createTestTempDirectory("rea-fw-clock-pinmux-failures-");
    const fwPath = join(dir, "fw.bin");
    const img = Buffer.alloc(128, 0);
    // RISC-V GPIO0 @ 0x10012000: enable IOF0 on GPIO16 & GPIO17 (2 items)
    img.writeUInt32LE(0x1001_2537, 0); // lui a0, 0x10012
    img.writeUInt32LE(0x0003_05b7, 4); // lui a1, 0x30
    img.writeUInt32LE(0x02b5_2c23, 8); // sw a1, 0x38(a0) (IOF_EN)
    img.writeUInt32LE(0x0000_8067, 12); // ret
    await writeFile(fwPath, img);

    const provider = new FirmwareClockPinmuxProvider();

    // 1. max_file_bytes refusal
    const tooSmallFile = await provider.inspect(
      rewriteFirmwareClockAndPinmuxInputSchema.parse({
        path: fwPath,
        architecture: "riscv32",
        base_address: "0x20010000",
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

    // 2. max_items refusal with exact required_value
    const tooManyItems = await provider.inspect(
      rewriteFirmwareClockAndPinmuxInputSchema.parse({
        path: fwPath,
        architecture: "riscv32",
        base_address: "0x20010000",
        max_scan_bytes: 16,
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

    // 3. XML element depth ceiling
    const tooDeepXml = await provider.inspect(
      rewriteFirmwareClockAndPinmuxInputSchema.parse({
        path: fwPath,
        architecture: "riscv32",
        base_address: "0x20010000",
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

    // 4. Caller cancellation preserves abort reason
    const abortReason = { reason: "caller-aborted-clock-pinmux" };
    const cancelled = await provider.inspect(
      rewriteFirmwareClockAndPinmuxInputSchema.parse({
        path: fwPath,
        architecture: "riscv32",
        base_address: "0x20010000",
      }),
      { signal: AbortSignal.abort(abortReason) },
    );
    if (cancelled.ok) throw new Error("Expected cancellation");
    expect(cancelled.error).toBeInstanceOf(AnalysisCancelledError);
    expect(cancelled.error.cause).toBe(abortReason);

    // 5. Short positional read at non-zero windowStart classifies as AnalysisArtifactChangedError
    const shortReadProvider = new FirmwareClockPinmuxProvider({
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
      rewriteFirmwareClockAndPinmuxInputSchema.parse({
        path: fwPath,
        architecture: "riscv32",
        base_address: "0x20010000",
        scan_offset: 64,
        max_scan_bytes: 32,
      }),
    );
    await shortReadProvider.close();
    await provider.close();
    if (integrityRes.ok) throw new Error("Expected integrity failure");
    expect(integrityRes.error).toBeInstanceOf(AnalysisArtifactChangedError);
  });

  it("attributes misaligned/out-of-range caller parameters and malformed svd_xml to AnalysisInputError with conformsToInputContract, while keeping 2-byte files under 4-byte ISAs as target failures", async () => {
    const dir = await createTestTempDirectory("rea-fw-clock-pinmux-inputs-");
    const fwPath = join(dir, "fw.bin");
    const tinyPath = join(dir, "tiny2.bin");
    await writeFile(fwPath, Buffer.alloc(64, 0));
    await writeFile(tinyPath, Buffer.alloc(2, 0));

    const provider = new FirmwareClockPinmuxProvider();
    try {
      const badAlign = await provider.inspect(
        rewriteFirmwareClockAndPinmuxInputSchema.parse({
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
        rewriteFirmwareClockAndPinmuxInputSchema.parse({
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

      const tinyArm64 = await provider.inspect(
        rewriteFirmwareClockAndPinmuxInputSchema.parse({
          path: tinyPath,
          architecture: "arm64",
          base_address: "0x08000000",
        }),
      );
      expect(tinyArm64.ok).toBe(false);
      if (!tinyArm64.ok) {
        expect(tinyArm64.error).toBeInstanceOf(AnalysisTargetFailureError);
      }
    } finally {
      await provider.close();
    }
  });
});
