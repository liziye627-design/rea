import { writeFile } from "node:fs/promises";
import { join } from "node:path";
import { Client, InMemoryTransport } from "@modelcontextprotocol/client";
import { describe, expect, it, onTestFinished } from "vitest";
import { createCli } from "../../../src/cli.js";
import { silentLogger } from "../../../src/logger.js";
import { AGENT_RESULT_BUDGET_ENVIRONMENT } from "../../../src/domain/agentResultBudget.js";
import {
  DEFAULT_AGENT_RESULT_BUDGET_BYTES,
  MINIMUM_AGENT_RESULT_BUDGET_BYTES,
} from "../../../src/domain/analysisResourceLimits.js";
import { clientProjections } from "../../fixtures/mcpClientProjection.js";
import { createServer } from "../../../src/server/createServer.js";
import { createTestBinarySession } from "../../fixtures/binarySession.js";
import { createMcpSchemaValidation } from "../../fixtures/mcpSchemaValidation.js";
import { createTestTempDirectory } from "../../fixtures/temporaryDirectory.js";

const buildStm32FixtureBytes = (): Buffer => {
  const bytes: number[] = [];
  const u16 = (v: number) => bytes.push(v & 0xff, (v >>> 8) & 0xff);
  const u32 = (v: number) =>
    bytes.push(
      v & 0xff,
      (v >>> 8) & 0xff,
      (v >>> 16) & 0xff,
      (v >>> 24) & 0xff,
    );

  // 0x00: cpsid i
  u16(0xb672);
  // 0x02: ldr r0, [pc, #28] -> ((2+4)&~3)+28 = 4+28 = 0x20 (0x40020000 GPIOA)
  u16(0x4807);
  // 0x04: ldr r1, [r0, #0] -> GPIOA->MODER
  u16(0x6801);
  // 0x06: movs r2, #3
  u16(0x2203);
  // 0x08: lsls r2, r2, #10 (0x0c00)
  u16(0x0292);
  // 0x0a: bics r1, r2
  u16(0x4391);
  // 0x0c: movs r3, #1
  u16(0x2301);
  // 0x0e: lsls r3, r3, #10 (0x0400)
  u16(0x029b);
  // 0x10: orrs r1, r3
  u16(0x4319);
  // 0x12: str r1, [r0, #0] -> completes RMW
  u16(0x6001);
  // 0x14: ldr r4, [pc, #12] -> ((0x14+4)&~3)+12 = 0x18+12 = 0x24 (0x42400294 bit-band alias GPIOA->ODR bit 5)
  u16(0x4c03);
  // 0x16: movs r5, #1
  u16(0x2501);
  // 0x18: str r5, [r4, #0] -> bit-band set
  u16(0x6025);
  // 0x1a: dsb sy (0xf3bf 0x8f4f)
  u16(0xf3bf);
  u16(0x8f4f);
  // 0x1e: bx lr
  u16(0x4770);
  // 0x20: literal pool
  u32(0x4002_0000);
  u32(0x4240_0294);
  return Buffer.from(bytes);
};

const TEST_SVD = `<device><name>STM32</name><peripherals>
  <peripheral>
    <name>GPIOA</name>
    <baseAddress>0x40020000</baseAddress>
    <registers>
      <register>
        <name>MODER</name>
        <addressOffset>0x0</addressOffset>
        <fields><field><name>MODER5</name><bitOffset>10</bitOffset><bitWidth>2</bitWidth></field></fields>
      </register>
      <register>
        <name>ODR</name>
        <addressOffset>0x14</addressOffset>
        <fields><field><name>OD5</name><bitOffset>5</bitOffset><bitWidth>1</bitWidth></field></fields>
      </register>
    </registers>
  </peripheral>
</peripherals></device>`;

describe("rewrite_firmware_hardware_idioms CLI and MCP parity", () => {
  it("rewrites STM32 Cortex-M hardware idioms into C11, Rust, and Ghidra C types with CLI and advertised MCP parity", async () => {
    const dir = await createTestTempDirectory("rea-fw-hw-mcp-cli-");
    const fwPath = join(dir, "stm32_driver.bin");
    await writeFile(fwPath, buildStm32FixtureBytes());

    const session = createTestBinarySession(() => {
      throw new Error("No deep provider should start");
    });
    const server = createServer(
      { kind: "session", session },
      { environment: {}, logger: silentLogger },
    );
    const client = new Client(
      { name: "fw-hw-idioms-test", version: "1" },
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
      name: "rewrite_firmware_hardware_idioms",
      arguments: {
        path: fwPath,
        architecture: "arm-thumb",
        base_address: "0x08000000",
        max_scan_bytes: 0x20,
        svd_xml: TEST_SVD,
      },
    });
    expect(mcpRes.isError).not.toBe(true);
    const mcpStructured = mcpRes.structuredContent as {
      parameters: Record<string, unknown>;
      limitations: string[];
      normalized_result: {
        counts: {
          rmw_idioms: number;
          bitband_idioms: number;
          cpu_intrinsic_idioms: number;
        };
        generated_sources: {
          ghidra_c_types: string;
          c11_header: string | null;
          rust_module: string | null;
        };
      };
    };
    expect(mcpStructured.parameters).toEqual({
      path: fwPath,
      architecture: "arm-thumb",
      base_address: "0x08000000",
      max_scan_bytes: 0x20,
      svd_xml_sha256: expect.stringMatching(/^[0-9a-f]{64}$/u),
    });
    expect(mcpStructured.normalized_result.counts).toMatchObject({
      rmw_idioms: 1,
      bitband_idioms: 1,
      cpu_intrinsic_idioms: 2,
    });
    expect(
      mcpStructured.normalized_result.generated_sources.c11_header,
    ).toContain(
      "REA_MODIFY_REG(GPIOA->MODER, GPIOA_MODER_MODER5_Msk, 0x400u);",
    );
    expect(
      mcpStructured.normalized_result.generated_sources.c11_header,
    ).toContain("GPIOA->ODR |= GPIOA_ODR_OD5_Msk;");
    expect(
      mcpStructured.normalized_result.generated_sources.rust_module,
    ).toContain("GpioaBlock::write_odr");

    let cliStdout = "";
    let cliExitCode = 0;
    await createCli({}).serve(
      [
        "rewrite-firmware-hardware-idioms",
        fwPath,
        "--architecture",
        "arm-thumb",
        "--base-address",
        "0x08000000",
        "--max-scan-bytes",
        String(0x20),
        "--svd-xml",
        TEST_SVD,
        "--format",
        "json",
      ],
      {
        env: {},
        exit: (code) => {
          cliExitCode = code;
        },
        stdout: (chunk) => {
          cliStdout += chunk;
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

    // Verify summary delivery + inspect_analysis_view pagination over peripherals & idioms
    const summaryRes = await client.callTool({
      name: "rewrite_firmware_hardware_idioms",
      arguments: {
        path: fwPath,
        architecture: "arm-thumb",
        base_address: "0x08000000",
        max_scan_bytes: 0x20,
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
        summary: {
          counts: { total_idioms: number; synthesized_peripherals: number };
          generated_source_bytes: {
            ghidra_c_types_bytes: number;
            c11_header_bytes: number | null;
            rust_module_bytes: number | null;
          };
        };
      };
    };
    expect(summaryRecord.normalized_result).toMatchObject({
      kind: "summary",
      parent_operation: "rewrite_firmware_hardware_idioms",
      summary: {
        counts: { total_idioms: 4, synthesized_peripherals: 1 },
      },
    });
    expect(
      summaryRecord.normalized_result.summary.generated_source_bytes
        .c11_header_bytes,
    ).toBeGreaterThan(100);

    const pageRes = await client.callTool({
      name: "inspect_analysis_view",
      arguments: {
        source: {
          kind: "retained-evidence",
          evidence_id: summaryRecord.normalized_result.parent_evidence_id,
        },
        view: {
          kind: "firmware-hardware-idioms",
          collection: "idioms",
          offset: 1,
          limit: 2,
        },
      },
    });
    expect(pageRes.isError).not.toBe(true);
    const pageStructured = pageRes.structuredContent as {
      normalized_result: {
        kind: string;
        items: { kind: string; source_index: number }[];
      };
    };
    expect(pageStructured.normalized_result.kind).toBe(
      "firmware-hardware-idioms",
    );
    expect(pageStructured.normalized_result.items).toEqual([
      expect.objectContaining({
        kind: "mmio_read_modify_write",
        source_index: 1,
      }),
      expect.objectContaining({
        kind: "cortex_m_bitband_write",
        source_index: 2,
      }),
    ]);
  });

  it("delivers a retained summary automatically when complete output exceeds the selected agent result budget", async () => {
    const dir = await createTestTempDirectory("rea-fw-hw-budget-");
    const fwPath = join(dir, "barriers.bin");
    // 24 Thumb barrier/intrinsic instructions -> complete Evidence > 4096 bytes, <= 32768 bytes
    const buf = Buffer.alloc(24 * 2);
    for (let i = 0; i < 24; i += 1) {
      buf.writeUInt16LE(i % 2 === 0 ? 0xb672 : 0xbf30, i * 2);
    }
    await writeFile(fwPath, buf);

    const inspectWith = async (environment: NodeJS.ProcessEnv) => {
      const session = createTestBinarySession(() => {
        throw new Error("No deep provider should start");
      });
      const server = createServer(
        { kind: "session", session },
        { environment, logger: silentLogger },
      );
      const client = new Client(
        { name: "fw-hw-budget-client", version: "1" },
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
        name: "rewrite_firmware_hardware_idioms",
        arguments: {
          path: fwPath,
          architecture: "arm-thumb",
          base_address: "0x08000000",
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
        parent_operation: "rewrite_firmware_hardware_idioms",
        summary: { counts: { total_idioms: 24 } },
      },
    });
  });
});
