import { createHash } from "node:crypto";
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
import { rewriteFirmwareHardwareIdiomsInputSchema } from "../../domain/firmware/firmwareHardwareIdioms.js";
import {
  XML_ELEMENT_DEPTH_ALLOWANCE,
  XML_ELEMENT_DEPTH_LIMIT,
} from "../../domain/xmlDocument.js";
import { createTestTempDirectory } from "../../../tests/fixtures/temporaryDirectory.js";
import { FirmwareHardwareIdiomsProvider } from "./FirmwareHardwareIdiomsProvider.js";
import {
  analysisRefusalRemediation,
  type AdjustableBudget,
} from "../../domain/analysisRefusal.js";

const formattedRecovery = (projected: { readonly details?: unknown }): string =>
  analysisRefusalRemediation({
    kind: "adjustable_budget",
    operation: "rewrite_firmware_hardware_idioms",
    budget: (projected.details as { readonly limit: AdjustableBudget }).limit,
  });

describe("FirmwareHardwareIdiomsProvider", () => {
  it("streams whole-file SHA-256 and reads only the bounded scan window at non-zero scan_offset", async () => {
    const dir = await createTestTempDirectory("rea-fw-hw-slice-");
    const fwPath = join(dir, "large_fw.bin");
    const image = Buffer.alloc(256 * 1024, 0x00);
    const offset = 0x20000;
    // Place CPSID i (0xb672) + WFI (0xbf30) at offset 0x20000
    image.writeUInt16LE(0xb672, offset);
    image.writeUInt16LE(0xbf30, offset + 2);
    await writeFile(fwPath, image);
    const expectedSha256 = createHash("sha256").update(image).digest("hex");

    const positionalLengths: number[] = [];
    const expectedWindowStart = Math.floor((offset - 4112) / 4) * 4;
    const provider = new FirmwareHardwareIdiomsProvider({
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
            if (
              typeof position === "number" &&
              position === expectedWindowStart
            ) {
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

    const input = rewriteFirmwareHardwareIdiomsInputSchema.parse({
      path: fwPath,
      architecture: "arm-thumb",
      base_address: "0x08000000",
      scan_offset: offset,
      max_scan_bytes: 64,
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
    expect(res.value.counts.cpu_intrinsic_idioms).toBe(2);
    expect(res.value.idioms[0]?.start_file_offset).toBe(offset);
    expect(res.value.idioms[0]?.start_address).toBe("0x8020000");
    // Bounded positional read (~8.3 KiB literal-pool window, never 256 KiB)
    expect(positionalLengths).toEqual([4112 + 64 + 4112]);
  });

  it("returns typed resource, integrity, and cancellation failures", async () => {
    const dir = await createTestTempDirectory("rea-fw-hw-failures-");
    const fwPath = join(dir, "fw.bin");
    const image = Buffer.alloc(128, 0);
    image.writeUInt16LE(0xb672, 0); // cpsid i
    image.writeUInt16LE(0xbf30, 2); // wfi
    image.writeUInt16LE(0xbf20, 4); // wfe
    await writeFile(fwPath, image);

    const provider = new FirmwareHardwareIdiomsProvider();

    // 1. max_file_bytes budget refusal
    const tooLargeFile = await provider.inspect(
      rewriteFirmwareHardwareIdiomsInputSchema.parse({
        path: fwPath,
        architecture: "arm-thumb",
        base_address: "0x08000000",
        max_file_bytes: 32,
      }),
    );
    if (
      tooLargeFile.ok ||
      !(tooLargeFile.error instanceof AnalysisResourceConstraintError)
    )
      throw new Error("Expected max_file_bytes refusal");
    const projFile = projectAnalysisError(tooLargeFile.error);
    expect(projFile.remediation.action).toBe(formattedRecovery(projFile));
    expect(projFile.details).toMatchObject({
      limit: {
        control_kind: "parameter",
        parameter: "max_file_bytes",
        effective_value: 32,
        required_value: 128,
      },
    });

    // 2. max_idioms budget refusal with exact required_value
    const tooManyIdioms = await provider.inspect(
      rewriteFirmwareHardwareIdiomsInputSchema.parse({
        path: fwPath,
        architecture: "arm-thumb",
        base_address: "0x08000000",
        max_scan_bytes: 8,
        max_idioms: 2,
      }),
    );
    if (
      tooManyIdioms.ok ||
      !(tooManyIdioms.error instanceof AnalysisResourceConstraintError)
    )
      throw new Error("Expected max_idioms refusal");
    const projIdioms = projectAnalysisError(tooManyIdioms.error);
    expect(projIdioms.remediation.action).toBe(formattedRecovery(projIdioms));
    expect(projIdioms.details).toMatchObject({
      limit: {
        control_kind: "parameter",
        parameter: "max_idioms",
        effective_value: 2,
        required_value: 3,
      },
    });

    // 3. max_svd_xml_nodes & XML depth ceiling
    const tooManyNodes = await provider.inspect(
      rewriteFirmwareHardwareIdiomsInputSchema.parse({
        path: fwPath,
        architecture: "arm-thumb",
        base_address: "0x08000000",
        svd_xml:
          "<device><peripherals><peripheral><name>GPIOA</name><baseAddress>0x40020000</baseAddress><registers><register><name>ODR</name><addressOffset>0x14</addressOffset><fields><field><name>OD5</name><bitOffset>5</bitOffset><bitWidth>1</bitWidth></field></fields></register></registers></peripheral></peripherals></device>",
        max_svd_xml_nodes: 16,
      }),
    );
    expect(tooManyNodes.ok).toBe(false);
    if (!tooManyNodes.ok) {
      expect(tooManyNodes.error).toBeInstanceOf(
        AnalysisResourceConstraintError,
      );
    }

    const tooDeepXml = await provider.inspect(
      rewriteFirmwareHardwareIdiomsInputSchema.parse({
        path: fwPath,
        architecture: "arm-thumb",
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
    const abortReason = { reason: "caller-aborted-hw-idioms" };
    const cancelled = await provider.inspect(
      rewriteFirmwareHardwareIdiomsInputSchema.parse({
        path: fwPath,
        architecture: "arm-thumb",
        base_address: "0x08000000",
      }),
      { signal: AbortSignal.abort(abortReason) },
    );
    if (cancelled.ok) throw new Error("Expected cancellation");
    expect(cancelled.error).toBeInstanceOf(AnalysisCancelledError);
    expect(cancelled.error.cause).toBe(abortReason);

    // 5. Short positional read at non-zero windowStart classifies as changed-target integrity failure
    const largePath = join(dir, "large_changed.bin");
    await writeFile(largePath, Buffer.alloc(16 * 1024, 0));
    const shortReadProvider = new FirmwareHardwareIdiomsProvider({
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
      rewriteFirmwareHardwareIdiomsInputSchema.parse({
        path: largePath,
        architecture: "arm-thumb",
        base_address: "0x08000000",
        scan_offset: 8192,
        max_scan_bytes: 64,
      }),
    );
    await shortReadProvider.close();
    await provider.close();
    if (integrityRes.ok) throw new Error("Expected integrity failure");
    expect(integrityRes.error).toBeInstanceOf(AnalysisArtifactChangedError);
  });

  it("attributes misaligned/overflowing caller parameters and malformed svd_xml to AnalysisInputError with conformsToInputContract, while keeping 2-byte files under 4-byte ISAs as target failures", async () => {
    const dir = await createTestTempDirectory("rea-fw-hw-inputs-");
    const fwPath = join(dir, "fw.bin");
    const tinyPath = join(dir, "tiny2.bin");
    await writeFile(fwPath, Buffer.alloc(64, 0));
    await writeFile(tinyPath, Buffer.alloc(2, 0));

    const provider = new FirmwareHardwareIdiomsProvider();
    try {
      const badAlign = await provider.inspect(
        rewriteFirmwareHardwareIdiomsInputSchema.parse({
          path: fwPath,
          architecture: "arm64",
          base_address: "0x08000002",
        }),
      );
      if (badAlign.ok || !(badAlign.error instanceof AnalysisInputError))
        throw new Error("Expected misaligned base_address input error");
      expect(badAlign.error.conformsToInputContract).toBe(true);

      const badSvd = await provider.inspect(
        rewriteFirmwareHardwareIdiomsInputSchema.parse({
          path: fwPath,
          architecture: "arm-thumb",
          base_address: "0x08000000",
          svd_xml: "<wrong/>",
        }),
      );
      if (badSvd.ok || !(badSvd.error instanceof AnalysisInputError))
        throw new Error("Expected svd_xml input error");
      expect(badSvd.error.conformsToInputContract).toBe(true);

      const tinyArm64 = await provider.inspect(
        rewriteFirmwareHardwareIdiomsInputSchema.parse({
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
