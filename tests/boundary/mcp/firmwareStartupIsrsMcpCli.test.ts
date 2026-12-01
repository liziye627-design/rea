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

const buildStm32BootFixture = (): Buffer => {
  const img = Buffer.alloc(0x180, 0);
  img.writeUInt32LE(0x2002_0000, 0); // InitialSP
  img.writeUInt32LE(0x0800_0081, 4); // Reset_Handler @ 0x80
  img.writeUInt32LE(0x0800_0121, 8); // NMI -> DefaultHandler @ 0x120
  img.writeUInt32LE(0x0800_0121, 12); // HardFault -> DefaultHandler @ 0x120
  img.writeUInt32LE(0x0800_0125, 16 * 4); // IRQ 0 (TIM2) @ 0x124

  // Literal pool @ 0xb0:
  img.writeUInt32LE(0xe000_ed88, 0xb0); // SCB->CPACR
  img.writeUInt32LE(0x2000_0000, 0xb4); // _sbss
  img.writeUInt32LE(0x2000_0100, 0xb8); // _ebss

  let p = 0x80;
  const put16 = (hw: number) => {
    img.writeUInt16LE(hw, p);
    p += 2;
  };
  const ldrLit = (rt: number, poolOff: number) => {
    const pcAligned = (p + 4) & ~3;
    put16(0x4800 | (rt << 8) | ((poolOff - pcAligned) >>> 2));
  };
  // Enable FPU
  ldrLit(0, 0xb0);
  put16(0x210f);
  put16((20 << 6) | (1 << 3) | 1);
  put16(0x6001);
  // .bss zero loop
  ldrLit(0, 0xb4);
  ldrLit(1, 0xb8);
  put16(0x2200);
  const loopOff = p;
  put16(0x6002);
  put16(0x3004);
  put16(0x4288);
  put16(0xd300 | (((loopOff - (p + 4)) >> 1) & 0xff));
  put16(0xe7fe);

  // DefaultHandler @ 0x120: b .
  img.writeUInt16LE(0xe7fe, 0x120);
  // TIM2_IRQHandler @ 0x124: clear TIM2->SR (0x40000010 = 0), bx lr
  img.writeUInt32LE(0x4000_0000, 0x140);
  p = 0x124;
  ldrLit(0, 0x140);
  put16(0x2100);
  put16(0x6101);
  put16(0x4770);
  return img;
};

const TEST_SVD = `<device><name>STM32</name><peripherals>
  <peripheral>
    <name>TIM2</name>
    <baseAddress>0x40000000</baseAddress>
    <interrupt><name>TIM2</name><value>0</value></interrupt>
    <registers><register><name>SR</name><addressOffset>0x10</addressOffset></register></registers>
  </peripheral>
</peripherals></device>`;

describe("synthesize_firmware_startup_and_isrs CLI and MCP parity", () => {
  it("synthesizes STM32 linker.ld, memory.x, C11 startup, and cortex-m-rt Rust with CLI and advertised MCP parity", async () => {
    const dir = await createTestTempDirectory("rea-fw-startup-mcp-cli-");
    const fwPath = join(dir, "stm32_boot.bin");
    await writeFile(fwPath, buildStm32BootFixture());

    const session = createTestBinarySession(() => {
      throw new Error("No deep provider should start");
    });
    const server = createServer(
      { kind: "session", session },
      { environment: {}, logger: silentLogger },
    );
    const client = new Client(
      { name: "fw-startup-test", version: "1" },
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
      name: "synthesize_firmware_startup_and_isrs",
      arguments: {
        path: fwPath,
        architecture: "armv7e-m",
        base_address: "0x08000000",
        max_vector_entries: 17,
        svd_xml: TEST_SVD,
      },
    });
    expect(mcpRes.isError).not.toBe(true);
    const mcpStructured = mcpRes.structuredContent as {
      parameters: Record<string, unknown>;
      limitations: string[];
      normalized_result: {
        memory_layout: {
          inferred_ram_origin: string | null;
          bss_section: { size_bytes: number } | null;
        };
        generated_project: {
          gnu_linker_script: string;
          rust_memory_x: string;
          c11_startup_source: string | null;
          rust_rt_source: string | null;
        };
      };
    };
    expect(mcpStructured.parameters).toEqual({
      path: fwPath,
      architecture: "armv7e-m",
      base_address: "0x08000000",
      max_vector_entries: 17,
      svd_xml_sha256: expect.stringMatching(/^[0-9a-f]{64}$/u),
    });
    expect(mcpStructured.normalized_result.memory_layout).toMatchObject({
      inferred_ram_origin: "0x20000000",
      bss_section: { size_bytes: 256 },
    });
    expect(
      mcpStructured.normalized_result.generated_project.gnu_linker_script,
    ).toContain("ENTRY(Reset_Handler)");
    expect(
      mcpStructured.normalized_result.generated_project.c11_startup_source,
    ).toContain("TIM2_IRQHandler");

    let cliStdout = "";
    let cliExitCode = 0;
    await createCli({}).serve(
      [
        "synthesize-firmware-startup-and-isrs",
        fwPath,
        "--architecture",
        "armv7e-m",
        "--base-address",
        "0x08000000",
        "--max-vector-entries",
        "17",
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

    // Summary delivery + inspect_analysis_view pagination
    const summaryRes = await client.callTool({
      name: "synthesize_firmware_startup_and_isrs",
      arguments: {
        path: fwPath,
        architecture: "armv7e-m",
        base_address: "0x08000000",
        max_vector_entries: 17,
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
          counts: { synthesized_isr_handlers: number };
        };
      };
    };
    expect(summaryRecord.normalized_result).toMatchObject({
      kind: "summary",
      parent_operation: "synthesize_firmware_startup_and_isrs",
      summary: {
        counts: { synthesized_isr_handlers: 3 },
      },
    });

    const pageRes = await client.callTool({
      name: "inspect_analysis_view",
      arguments: {
        source: {
          kind: "retained-evidence",
          evidence_id: summaryRecord.normalized_result.parent_evidence_id,
        },
        view: {
          kind: "firmware-startup-isrs",
          collection: "isr_handlers",
          offset: 2,
          limit: 1,
        },
      },
    });
    expect(pageRes.isError).not.toBe(true);
    const pageStructured = pageRes.structuredContent as {
      normalized_result: {
        kind: string;
        items: { handler_name: string; source_index: number }[];
      };
    };
    expect(pageStructured.normalized_result.kind).toBe("firmware-startup-isrs");
    expect(pageStructured.normalized_result.items).toEqual([
      expect.objectContaining({
        handler_name: "TIM2_IRQHandler",
        source_index: 2,
      }),
    ]);
  });

  it("delivers a retained summary automatically when complete output exceeds the selected agent result budget", async () => {
    const dir = await createTestTempDirectory("rea-fw-startup-budget-");
    const fwPath = join(dir, "many_isrs.bin");
    const img = Buffer.alloc(512, 0);
    img.writeUInt32LE(0x2002_0000, 0);
    for (let i = 1; i <= 12; i += 1) {
      const codeOff = 0x100 + i * 4;
      img.writeUInt32LE((0x0800_0000 + codeOff) | 1, i * 4);
      img.writeUInt16LE(0x4770, codeOff);
    }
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
        { name: "fw-startup-budget-client", version: "1" },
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
        name: "synthesize_firmware_startup_and_isrs",
        arguments: {
          path: fwPath,
          architecture: "armv7e-m",
          base_address: "0x08000000",
          max_vector_entries: 16,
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
        parent_operation: "synthesize_firmware_startup_and_isrs",
      },
    });
  });
});
