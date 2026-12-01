import { writeFile } from "node:fs/promises";
import { join } from "node:path";
import { Client, InMemoryTransport } from "@modelcontextprotocol/client";
import { describe, expect, it, onTestFinished } from "vitest";
import { createCli } from "../../../src/cli.js";
import { AGENT_RESULT_BUDGET_ENVIRONMENT } from "../../../src/domain/agentResultBudget.js";
import {
  DEFAULT_AGENT_RESULT_BUDGET_BYTES,
  MINIMUM_AGENT_RESULT_BUDGET_BYTES,
} from "../../../src/domain/analysisResourceLimits.js";
import { silentLogger } from "../../../src/logger.js";
import { createServer } from "../../../src/server/createServer.js";
import { createTestBinarySession } from "../../fixtures/binarySession.js";
import { clientProjections } from "../../fixtures/mcpClientProjection.js";
import { createMcpSchemaValidation } from "../../fixtures/mcpSchemaValidation.js";
import { createTestTempDirectory } from "../../fixtures/temporaryDirectory.js";

const buildCortexM4MpuFixture = (): {
  readonly buf: Buffer;
  readonly codeBytes: number;
} => {
  const img = Buffer.alloc(0x100, 0);
  // Pool constants at 0x80..0x98
  img.writeUInt32LE(0xe000_ed90, 0x80); // MPU base
  img.writeUInt32LE(0x0800_0010, 0x84); // Region 0 RBAR: Flash 0x08000000, VALID=1, REGION=0
  img.writeUInt32LE(0x0602_0025, 0x88); // Region 0 RASR: RX, 512 KiB (SIZE=18), ENABLE=1
  img.writeUInt32LE(0x4001_1011, 0x8c); // Region 1 RBAR: USART1 0x40011000, VALID=1, REGION=1
  img.writeUInt32LE(0x0101_0017, 0x90); // Region 1 RASR: XN=0 (RWX W^X violation!), 4 KiB (SIZE=11), ENABLE=1

  let p = 0;
  const put16 = (hw: number) => {
    img.writeUInt16LE(hw, p);
    p += 2;
  };
  const ldrLit = (rt: number, poolOff: number) => {
    const pcAligned = (p + 4) & ~3;
    put16(0x4800 | (rt << 8) | ((poolOff - pcAligned) >>> 2));
  };

  ldrLit(0, 0x80); // r0 = 0xE000ED90
  ldrLit(1, 0x84);
  put16(0x60c1); // str r1, [r0, #0x0c] (RBAR)
  ldrLit(1, 0x88);
  put16(0x6101); // str r1, [r0, #0x10] (RASR)
  ldrLit(1, 0x8c);
  put16(0x60c1); // str r1, [r0, #0x0c] (RBAR)
  ldrLit(1, 0x90);
  put16(0x6101); // str r1, [r0, #0x10] (RASR)
  put16(0x2105); // movs r1, #5 (ENABLE | PRIVDEFENA)
  put16(0x6041); // str r1, [r0, #0x04] (MPU_CTRL)
  // DSB + ISB
  put16(0xf3bf);
  put16(0x8f4f);
  put16(0xf3bf);
  put16(0x8f6f);
  put16(0x4770); // bx lr
  return { buf: img, codeBytes: p };
};

const TEST_SVD = `<device><name>STM32F407</name><peripherals>
  <peripheral>
    <name>USART1</name>
    <baseAddress>0x40011000</baseAddress>
    <addressBlock><offset>0x0</offset><size>0x400</size></addressBlock>
  </peripheral>
</peripherals></device>`;

describe("rewrite_firmware_memory_protection CLI and MCP parity", () => {
  it("decodes ARMv7-M MPU and RISC-V PMP regions and lifts to C11 and Rust with CLI and advertised MCP parity", async () => {
    const dir = await createTestTempDirectory("rea-fw-memprot-mcp-cli-");
    const fwPath = join(dir, "stm32_mpu.bin");
    const { buf, codeBytes } = buildCortexM4MpuFixture();
    await writeFile(fwPath, buf);

    const session = createTestBinarySession(() => {
      throw new Error("No deep provider should start");
    });
    const server = createServer(
      { kind: "session", session },
      { environment: {}, logger: silentLogger },
    );
    const client = new Client(
      { name: "fw-memprot-test", version: "1" },
      { jsonSchemaValidator: createMcpSchemaValidation() },
    );
    onTestFinished(async () => {
      await client.close();
      await server.close();
      await session.close();
    });
    const [clientTransport, serverTransport] =
      InMemoryTransport.createLinkedPair();
    await server.connect(serverTransport);
    await client.connect(clientTransport);

    const mcpRes = await client.callTool({
      name: "rewrite_firmware_memory_protection",
      arguments: {
        path: fwPath,
        architecture: "arm-thumb",
        base_address: "0x08000000",
        max_scan_bytes: codeBytes,
        svd_xml: TEST_SVD,
      },
    });
    expect(mcpRes.isError).not.toBe(true);
    const mcpStructured = mcpRes.structuredContent as {
      parameters: Record<string, unknown>;
      limitations: string[];
      normalized_result: {
        counts: {
          region_count: number;
          enabled_region_count: number;
          wx_violation_count: number;
          anomaly_count: number;
        };
        generated_sources: {
          c11_mpu_pmp_source: string | null;
          rust_mpu_pmp_source: string | null;
        };
      };
    };
    expect(mcpStructured.parameters).toEqual({
      path: fwPath,
      architecture: "arm-thumb",
      base_address: "0x08000000",
      max_scan_bytes: codeBytes,
      svd_xml_sha256: expect.stringMatching(/^[0-9a-f]{64}$/u),
    });
    expect(mcpStructured.normalized_result.counts).toEqual({
      region_count: 2,
      enabled_region_count: 2,
      wx_violation_count: 1,
      anomaly_count: 1,
    });
    expect(
      mcpStructured.normalized_result.generated_sources.rust_mpu_pmp_source,
    ).toContain("pub const PROTECTION_REGIONS");

    let cliStdout = "";
    let cliExitCode = 0;
    await createCli({}).serve(
      [
        "rewrite-firmware-memory-protection",
        fwPath,
        "--architecture",
        "arm-thumb",
        "--base-address",
        "0x08000000",
        "--max-scan-bytes",
        String(codeBytes),
        "--svd-xml",
        TEST_SVD,
        "--json",
      ],
      {
        stdout: (text) => {
          cliStdout += text;
        },
        exit: (code) => {
          cliExitCode = code;
        },
      },
    );
    expect(cliExitCode).toBe(0);
    const cliParsed = JSON.parse(cliStdout) as {
      limitations: string[];
      normalized_result: typeof mcpStructured.normalized_result;
    };
    expect(cliParsed.limitations).toEqual(mcpStructured.limitations);
    expect(cliParsed.normalized_result).toEqual(
      mcpStructured.normalized_result,
    );

    const summaryRes = await client.callTool({
      name: "rewrite_firmware_memory_protection",
      arguments: {
        path: fwPath,
        architecture: "arm-thumb",
        base_address: "0x08000000",
        max_scan_bytes: codeBytes,
        svd_xml: TEST_SVD,
        detail: "summary",
      },
    });
    expect(summaryRes.isError).not.toBe(true);
    const summaryRecord = summaryRes.structuredContent as {
      normalized_result: {
        kind: string;
        parent_evidence_id: string;
        parent_operation: string;
        summary: { counts: { region_count: number } };
      };
    };
    expect(summaryRecord.normalized_result).toMatchObject({
      kind: "summary",
      parent_operation: "rewrite_firmware_memory_protection",
      summary: { counts: { region_count: 2 } },
    });

    const pageRes = await client.callTool({
      name: "inspect_analysis_view",
      arguments: {
        source: {
          kind: "retained-evidence",
          evidence_id: summaryRecord.normalized_result.parent_evidence_id,
        },
        view: {
          kind: "firmware-memory-protection",
          collection: "regions",
          offset: 1,
          limit: 1,
        },
      },
    });
    expect(pageRes.isError).not.toBe(true);
    const pageStructured = pageRes.structuredContent as {
      normalized_result: {
        kind: string;
        items: {
          region_index: number;
          covered_peripherals: string[];
          source_index: number;
        }[];
      };
    };
    expect(pageStructured.normalized_result.kind).toBe(
      "firmware-memory-protection",
    );
    expect(pageStructured.normalized_result.items).toEqual([
      expect.objectContaining({
        region_index: 1,
        covered_peripherals: ["USART1"],
        source_index: 1,
      }),
    ]);
  });

  it("delivers a retained summary automatically when complete output exceeds the selected agent result budget", async () => {
    const dir = await createTestTempDirectory("rea-fw-memprot-budget-");
    const fwPath = join(dir, "rv32_pmp.bin");
    const img = Buffer.alloc(128, 0);
    // Program 4 PMP entries via pmpcfg0 = 0x1b1b1b1b (LUI 0x1b1b2 + ADDI -0x4e5)
    img.writeUInt32LE(0x0400_02b7, 0); // lui t0, 0x04000
    img.writeUInt32LE(0x3b02_9073, 4); // csrw pmpaddr0, t0
    img.writeUInt32LE(0x0800_02b7, 8); // lui t0, 0x08000
    img.writeUInt32LE(0x3b12_9073, 12); // csrw pmpaddr1, t0
    img.writeUInt32LE(0x0c00_02b7, 16); // lui t0, 0x0c000
    img.writeUInt32LE(0x3b22_9073, 20); // csrw pmpaddr2, t0
    img.writeUInt32LE(0x1000_02b7, 24); // lui t0, 0x10000
    img.writeUInt32LE(0x3b32_9073, 28); // csrw pmpaddr3, t0
    img.writeUInt32LE(0x1f1f_1337, 32); // lui t1, 0x1f1f1
    img.writeUInt32LE(0x01f3_6313, 36); // ori t1, t1, 0x01f (4 RWX NAPOT entries)
    img.writeUInt32LE(0x3a03_1073, 40); // csrw pmpcfg0, t1
    img.writeUInt32LE(0x0000_8067, 44); // ret
    await writeFile(fwPath, img);

    const inspectWith = async (environment: NodeJS.ProcessEnv) => {
      const session = createTestBinarySession(() => {
        throw new Error("No deep provider should start");
      });
      const server = createServer(
        { kind: "session", session },
        { environment, logger: silentLogger },
      );
      const client = new Client(
        { name: "fw-memprot-budget-client", version: "1" },
        { jsonSchemaValidator: createMcpSchemaValidation() },
      );
      onTestFinished(async () => {
        await client.close();
        await server.close();
        await session.close();
      });
      const [clientTransport, serverTransport] =
        InMemoryTransport.createLinkedPair();
      await server.connect(serverTransport);
      await client.connect(clientTransport);
      return client.callTool({
        name: "rewrite_firmware_memory_protection",
        arguments: {
          path: fwPath,
          architecture: "riscv32",
          base_address: "0x80000000",
        },
      });
    };

    const { [AGENT_RESULT_BUDGET_ENVIRONMENT]: _seed, ...defaults } =
      process.env;
    const summarized = await inspectWith({
      ...defaults,
      [AGENT_RESULT_BUDGET_ENVIRONMENT]: String(
        MINIMUM_AGENT_RESULT_BUDGET_BYTES,
      ),
    });
    expect(summarized.isError).not.toBe(true);
    const { summary, delivery } = clientProjections(summarized) as {
      readonly summary: unknown;
      readonly delivery: {
        readonly budget_bytes: number;
        readonly complete_bytes: number;
      };
    };
    expect(delivery.budget_bytes).toBe(MINIMUM_AGENT_RESULT_BUDGET_BYTES);
    expect(delivery.complete_bytes).toBeGreaterThan(
      MINIMUM_AGENT_RESULT_BUDGET_BYTES,
    );
    expect(delivery.complete_bytes).toBeLessThanOrEqual(
      DEFAULT_AGENT_RESULT_BUDGET_BYTES,
    );
    expect(summary).toMatchObject({
      operation: "inspect_analysis_view",
      normalized_result: {
        kind: "summary",
        parent_operation: "rewrite_firmware_memory_protection",
        summary: { counts: { region_count: 4 } },
      },
    });
  });
});
