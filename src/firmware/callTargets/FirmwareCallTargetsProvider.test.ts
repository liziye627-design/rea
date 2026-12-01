import { createHash } from "node:crypto";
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
import { inspectFirmwareCallTargetsInputSchema } from "../../domain/firmware/firmwareCallTargets.js";
import { FirmwareCallTargetsProvider } from "./FirmwareCallTargetsProvider.js";

const formattedRecovery = (projected: { readonly details?: unknown }): string =>
  analysisRefusalRemediation({
    kind: "adjustable_budget",
    operation: "inspect_firmware_call_targets",
    budget: (projected.details as { readonly limit: AdjustableBudget }).limit,
  });

describe("FirmwareCallTargetsProvider", () => {
  it("streams whole-file SHA-256 and reads only the bounded scan slice at non-zero offsets", async () => {
    const dir = await createTestTempDirectory("rea-fw-calls-slice-");
    const fwPath = join(dir, "large.bin");
    const image = Buffer.alloc(128 * 1024, 0);
    const offset = 0x10040;
    // ARM64 at 0x10040: BL +0x10 (0x94000004) -> 0x10050; at 0x10050: STP x29, x30, [sp, #-16]! (0xa9bf7bfd)
    image.writeUInt32LE(0x9400_0004, offset);
    image.writeUInt32LE(0xa9bf_7bfd, offset + 0x10);
    await writeFile(fwPath, image);
    const expectedSha256 = createHash("sha256").update(image).digest("hex");

    const positionalLengths: number[] = [];
    const provider = new FirmwareCallTargetsProvider({
      fileSystem: {
        lstat: (path) => lstat(path, { bigint: true }),
        realpath,
        open: async (path, flags, mode) => {
          const handle = await open(path, flags, mode);
          const originalRead = handle.read.bind(handle);
          handle.read = (async (
            buffer: Buffer,
            bufOffset?: number | null,
            length?: number | null,
            position?: number | bigint | null,
          ) => {
            if (typeof position === "number" && position === offset) {
              positionalLengths.push(length ?? 0);
            }
            return originalRead(
              buffer,
              bufOffset ?? 0,
              length ?? buffer.length,
              position ?? null,
            );
          }) as typeof handle.read;
          return handle;
        },
      },
    });

    const input = inspectFirmwareCallTargetsInputSchema.parse({
      path: fwPath,
      architecture: "arm64",
      base_address: "0x40000000",
      scan_offset: offset,
      max_scan_bytes: 32,
    });
    const res = await provider.inspect(input);
    await provider.close();

    expect(res.ok).toBe(true);
    if (!res.ok) return;
    expect(res.value.artifact).toEqual({
      path: fwPath,
      sha256: expectedSha256,
      bytes: image.length,
    });
    expect(res.value.targets[0]).toMatchObject({
      target_address: "0x40010050",
      has_prologue: true,
      ghidra_seed_line: "0x40010050\tfunction",
    });
    expect(positionalLengths).toEqual([32]);
  });

  it("returns typed resource, integrity, and cancellation failures", async () => {
    const dir = await createTestTempDirectory("rea-fw-calls-failures-");
    const fwPath = join(dir, "fw.bin");
    const image = Buffer.alloc(128, 0);
    for (let i = 0; i < 20; i += 1) {
      image.writeUInt32LE((0x9400_0100 + i) >>> 0, i * 4);
    }
    await writeFile(fwPath, image);

    const provider = new FirmwareCallTargetsProvider();

    const tooSmall = await provider.inspect(
      inspectFirmwareCallTargetsInputSchema.parse({
        path: fwPath,
        architecture: "arm64",
        base_address: "0x40000000",
        max_file_bytes: 32,
      }),
    );
    if (
      tooSmall.ok ||
      !(tooSmall.error instanceof AnalysisResourceConstraintError)
    ) {
      throw new Error("Expected file-size refusal");
    }
    const projectedTooSmall = projectAnalysisError(tooSmall.error);
    expect(projectedTooSmall.remediation.action).toBe(
      formattedRecovery(projectedTooSmall),
    );

    const tooManyDistinct = await provider.inspect(
      inspectFirmwareCallTargetsInputSchema.parse({
        path: fwPath,
        architecture: "arm64",
        base_address: "0x40000000",
        max_distinct_targets: 16,
      }),
    );
    if (
      tooManyDistinct.ok ||
      !(tooManyDistinct.error instanceof AnalysisResourceConstraintError)
    ) {
      throw new Error("Expected max_distinct_targets refusal");
    }
    expect(projectAnalysisError(tooManyDistinct.error).remediation.action).toBe(
      formattedRecovery(projectAnalysisError(tooManyDistinct.error)),
    );

    const abortReason = { reason: "caller-aborted-call-target-read" };
    const cancelled = await provider.inspect(
      inspectFirmwareCallTargetsInputSchema.parse({
        path: fwPath,
        architecture: "arm64",
        base_address: "0x40000000",
      }),
      { signal: AbortSignal.abort(abortReason) },
    );
    if (cancelled.ok) throw new Error("Expected cancellation");
    expect(cancelled.error).toBeInstanceOf(AnalysisCancelledError);
    expect(cancelled.error.cause).toBe(abortReason);

    const shortReadProvider = new FirmwareCallTargetsProvider({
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
      inspectFirmwareCallTargetsInputSchema.parse({
        path: fwPath,
        architecture: "arm64",
        base_address: "0x40000000",
        scan_offset: 32,
        max_scan_bytes: 32,
      }),
    );
    await shortReadProvider.close();
    await provider.close();
    if (integrityRes.ok) throw new Error("Expected read-coverage failure");
    expect(integrityRes.error).toBeInstanceOf(AnalysisArtifactChangedError);
  });

  it("attributes misaligned base_address/scan_offset and address overflow to caller inputs while treating 1-byte files at offset 0 as target failures", async () => {
    const dir = await createTestTempDirectory("rea-fw-calls-inputs-");
    const fwPath = join(dir, "fw.bin");
    const tinyPath = join(dir, "tiny.bin");
    await writeFile(fwPath, Buffer.alloc(64, 0));
    await writeFile(tinyPath, Buffer.alloc(1, 0));

    const provider = new FirmwareCallTargetsProvider();

    const baseAlign = await provider.inspect(
      inspectFirmwareCallTargetsInputSchema.parse({
        path: fwPath,
        architecture: "arm-thumb",
        base_address: "0x08000001",
      }),
    );
    expect(baseAlign.ok).toBe(false);
    if (!baseAlign.ok) {
      expect(baseAlign.error).toBeInstanceOf(AnalysisInputError);
    }

    const offsetAlign = await provider.inspect(
      inspectFirmwareCallTargetsInputSchema.parse({
        path: fwPath,
        architecture: "mips32be",
        base_address: "0xbfc00000",
        scan_offset: 2,
      }),
    );
    expect(offsetAlign.ok).toBe(false);
    if (!offsetAlign.ok) {
      expect(offsetAlign.error).toBeInstanceOf(AnalysisInputError);
    }

    const overflow = await provider.inspect(
      inspectFirmwareCallTargetsInputSchema.parse({
        path: fwPath,
        architecture: "arm-a32",
        base_address: "0x100000000",
      }),
    );
    expect(overflow.ok).toBe(false);
    if (!overflow.ok) {
      expect(overflow.error).toBeInstanceOf(AnalysisInputError);
    }

    const tinyRes = await provider.inspect(
      inspectFirmwareCallTargetsInputSchema.parse({
        path: tinyPath,
        architecture: "arm-thumb",
        base_address: "0x08000000",
      }),
    );
    await provider.close();
    expect(tinyRes.ok).toBe(false);
    if (!tinyRes.ok) {
      expect(tinyRes.error).toBeInstanceOf(AnalysisTargetFailureError);
    }
  });
});
