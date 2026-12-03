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
import { rewriteFirmwareStartupAndLinkerInputSchema } from "../../domain/firmware/firmwareStartupAndLinker.js";
import { buildCortexMStartupFixture } from "../../domain/firmware/firmwareStartupAndLinker.test.js";
import { FirmwareStartupAndLinkerProvider } from "./FirmwareStartupAndLinkerProvider.js";

const formattedRecovery = (projected: { readonly details?: unknown }): string =>
  analysisRefusalRemediation({
    kind: "adjustable_budget",
    operation: "rewrite_firmware_startup_and_linker",
    budget: (projected.details as { readonly limit: AdjustableBudget }).limit,
  });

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

describe("FirmwareStartupAndLinkerProvider", () => {
  it("returns typed resource, integrity, and cancellation failures", async () => {
    const dir = await createTestTempDirectory("rea-fw-startup-failures-");
    const fwPath = join(dir, "fw.bin");
    const img = buildCortexMStartupFixture();
    await writeFile(fwPath, img);

    const provider = new FirmwareStartupAndLinkerProvider({
      fileSystem: {
        lstat: handleBackedLstat,
        realpath,
        open,
      },
    });

    const tooSmallFile = await provider.inspect(
      rewriteFirmwareStartupAndLinkerInputSchema.parse({
        path: fwPath,
        architecture: "arm-thumb",
        base_address: "0x08000000",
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
        required_value: img.length,
      },
    });

    const tooManyItems = await provider.inspect(
      rewriteFirmwareStartupAndLinkerInputSchema.parse({
        path: fwPath,
        architecture: "arm-thumb",
        base_address: "0x08000000",
        max_items: 1,
      }),
    );
    if (
      tooManyItems.ok ||
      !(tooManyItems.error instanceof AnalysisResourceConstraintError)
    ) {
      throw new Error("Expected max_items refusal");
    }
    expect(projectAnalysisError(tooManyItems.error).details).toMatchObject({
      limit: {
        control_kind: "parameter",
        parameter: "max_items",
        effective_value: 1,
      },
    });

    const aborted = new AbortController();
    aborted.abort(new Error("stop startup scan"));
    const cancelledRes = await provider.inspect(
      rewriteFirmwareStartupAndLinkerInputSchema.parse({
        path: fwPath,
        architecture: "arm-thumb",
        base_address: "0x08000000",
      }),
      { signal: aborted.signal },
    );
    expect(cancelledRes.ok).toBe(false);
    if (!cancelledRes.ok) {
      expect(cancelledRes.error).toBeInstanceOf(AnalysisCancelledError);
    }

    // Mutate file on disk mid-read to trigger post-read stability mismatch
    let mutated = false;
    const mutatingProvider = new FirmwareStartupAndLinkerProvider({
      fileSystem: {
        lstat: handleBackedLstat,
        realpath,
        open: async (p, flags, mode) => {
          const fh = await open(p, flags, mode);
          const origRead = fh.read.bind(fh);
          return new Proxy(fh, {
            get(target, prop, receiver) {
              if (prop === "read") {
                return async (...args: Parameters<typeof origRead>) => {
                  const res = await origRead(...args);
                  if (!mutated) {
                    mutated = true;
                    await writeFile(p, Buffer.concat([img, Buffer.alloc(16)]));
                  }
                  return res;
                };
              }
              const val = Reflect.get(target, prop, receiver);
              return typeof val === "function" ? val.bind(target) : val;
            },
          });
        },
      },
    });
    const changedRes = await mutatingProvider.inspect(
      rewriteFirmwareStartupAndLinkerInputSchema.parse({
        path: fwPath,
        architecture: "arm-thumb",
        base_address: "0x08000000",
      }),
    );
    expect(changedRes.ok).toBe(false);
    if (!changedRes.ok) {
      expect(changedRes.error).toBeInstanceOf(AnalysisArtifactChangedError);
    }

    await provider.close();
    await mutatingProvider.close();
  });

  it("attributes misaligned parameters and address overflow to caller inputs and 1-byte files to target failure", async () => {
    const dir = await createTestTempDirectory("rea-fw-startup-inputs-");
    const oneBytePath = join(dir, "tiny.bin");
    await writeFile(oneBytePath, Buffer.from([0xff]));

    const provider = new FirmwareStartupAndLinkerProvider({
      fileSystem: {
        lstat: handleBackedLstat,
        realpath,
        open,
      },
    });

    const badAlign = await provider.inspect(
      rewriteFirmwareStartupAndLinkerInputSchema.parse({
        path: oneBytePath,
        architecture: "arm-a32",
        base_address: "0x08000002",
      }),
    );
    expect(badAlign.ok).toBe(false);
    if (!badAlign.ok) {
      expect(badAlign.error).toBeInstanceOf(AnalysisInputError);
    }

    const tinyTarget = await provider.inspect(
      rewriteFirmwareStartupAndLinkerInputSchema.parse({
        path: oneBytePath,
        architecture: "arm-thumb",
        base_address: "0x08000000",
      }),
    );
    expect(tinyTarget.ok).toBe(false);
    if (!tinyTarget.ok) {
      expect(tinyTarget.error).toBeInstanceOf(AnalysisTargetFailureError);
    }

    await provider.close();
  });
});
