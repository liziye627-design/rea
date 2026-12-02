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
import { rewriteFirmwareTimersAndWatchdogsInputSchema } from "../../domain/firmware/firmwareTimersAndWatchdogs.js";
import { FirmwareTimersAndWatchdogsProvider } from "./FirmwareTimersAndWatchdogsProvider.js";

const formattedRecovery = (projected: { readonly details?: unknown }): string =>
  analysisRefusalRemediation({
    kind: "adjustable_budget",
    operation: "rewrite_firmware_timers_and_watchdogs",
    budget: (projected.details as { readonly limit: AdjustableBudget }).limit,
  });

describe("FirmwareTimersAndWatchdogsProvider", () => {
  it("returns typed resource, integrity, and cancellation failures", async () => {
    const dir = await createTestTempDirectory("rea-fw-timers-failures-");
    const fwPath = join(dir, "fw.bin");
    const img = Buffer.alloc(128, 0);
    // RV32 CLINT mtimecmp split write without 0xFFFFFFFF guard => 1 timer + 1 anomaly = 2 items
    img.writeUInt32LE(0x0200_42b7, 0); // lui t0, 0x02004
    img.writeUInt32LE(0x3e80_0313, 4); // addi t1, x0, 1000
    img.writeUInt32LE(0x0062_a023, 8); // sw t1, 0(t0)
    img.writeUInt32LE(0x0002_a223, 12); // sw x0, 4(t0)
    img.writeUInt32LE(0x0000_8067, 16); // ret
    await writeFile(fwPath, img);

    const handleBackedLstat = async (p: string) => {
      const s = await lstat(p, { bigint: true });
      if (s.isSymbolicLink()) return s;
      const fh = await open(p, "r");
      try {
        return await fh.stat({ bigint: true });
      } finally {
        await fh.close();
      }
    };

    const provider = new FirmwareTimersAndWatchdogsProvider({
      fileSystem: {
        lstat: handleBackedLstat,
        realpath,
        open,
      },
    });

    const tooSmallFile = await provider.inspect(
      rewriteFirmwareTimersAndWatchdogsInputSchema.parse({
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
      rewriteFirmwareTimersAndWatchdogsInputSchema.parse({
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
      throw new Error(
        `Expected max_items refusal, got: ${tooManyItems.ok ? JSON.stringify(tooManyItems.value.counts) : String(tooManyItems.error)}`,
      );
    }
    const projItems = projectAnalysisError(tooManyItems.error);
    expect(projItems.remediation.action).toBe(formattedRecovery(projItems));
    expect(projItems.details).toMatchObject({
      limit: {
        control_kind: "parameter",
        parameter: "max_items",
        effective_value: 1,
      },
    });

    // Unaligned base_address -> conformsToInputContract AnalysisInputError
    const unaligned = await provider.inspect(
      rewriteFirmwareTimersAndWatchdogsInputSchema.parse({
        path: fwPath,
        architecture: "arm-a32",
        base_address: "0x08000002",
      }),
    );
    expect(unaligned.ok).toBe(false);
    if (!unaligned.ok) {
      expect(unaligned.error).toBeInstanceOf(AnalysisInputError);
      expect(projectAnalysisError(unaligned.error).recovery).toBeUndefined();
    }

    // 1-byte file -> malformed target failure
    const tinyPath = join(dir, "tiny.bin");
    await writeFile(tinyPath, Buffer.from([0x00]));
    const tinyRes = await provider.inspect(
      rewriteFirmwareTimersAndWatchdogsInputSchema.parse({
        path: tinyPath,
        architecture: "arm-a32",
        base_address: "0x08000000",
        max_file_bytes: 16,
      }),
    );
    expect(tinyRes.ok).toBe(false);
    if (!tinyRes.ok) {
      expect(tinyRes.error).toBeInstanceOf(AnalysisTargetFailureError);
    }

    // Pre-aborted signal -> AnalysisCancelledError
    const preAbort = new AbortController();
    preAbort.abort("stop-before-start");
    const cancelled = await provider.inspect(
      rewriteFirmwareTimersAndWatchdogsInputSchema.parse({
        path: fwPath,
        architecture: "riscv32",
        base_address: "0x80000000",
      }),
      { signal: preAbort.signal },
    );
    expect(cancelled.ok).toBe(false);
    if (!cancelled.ok) {
      expect(cancelled.error).toBeInstanceOf(AnalysisCancelledError);
    }

    // Mutated artifact during read -> AnalysisArtifactChangedError
    let reads = 0;
    const mutatingProvider = new FirmwareTimersAndWatchdogsProvider({
      fileSystem: {
        lstat: handleBackedLstat,
        realpath,
        open: async (p, flags) => {
          const h = await open(p, flags);
          const origRead = h.read.bind(h);
          h.read = (async (buf, offset, length, position) => {
            reads += 1;
            const r = await origRead(buf, offset, length, position);
            if (reads === 1) {
              await writeFile(fwPath, Buffer.alloc(128, 0xff));
            }
            return r;
          }) as typeof h.read;
          return h;
        },
      },
    });
    const changed = await mutatingProvider.inspect(
      rewriteFirmwareTimersAndWatchdogsInputSchema.parse({
        path: fwPath,
        architecture: "riscv32",
        base_address: "0x80000000",
      }),
    );
    expect(changed.ok).toBe(false);
    if (!changed.ok) {
      expect(changed.error).toBeInstanceOf(AnalysisArtifactChangedError);
    }

    await provider.close();
    await mutatingProvider.close();
  });
});
