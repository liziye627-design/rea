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

const buildStm32DmaSpiI2cFixture = (): {
  readonly buf: Buffer;
  readonly codeBytes: number;
} => {
  const img = Buffer.alloc(0x100, 0);
  img.writeUInt32LE(0x4002_6400, 0xa0); // DMA2
  img.writeUInt32LE(0x4001_1004, 0xa4); // USART1->DR
  img.writeUInt32LE(0x2000_1000, 0xa8); // SRAM buf
  img.writeUInt32LE(0x0000_0441, 0xac); // S0CR (MINC | M2P | EN)
  img.writeUInt32LE(0x4001_3000, 0xb0); // SPI1
  img.writeUInt32LE(0x4000_5400, 0xb4); // I2C1
  img.writeUInt32LE(0x0201_20d0, 0xb8); // I2C1->CR2 (0x68, 1 byte, AUTOEND)

  let p = 0;
  const put16 = (hw: number) => {
    img.writeUInt16LE(hw, p);
    p += 2;
  };
  const ldrLit = (rt: number, poolOff: number) => {
    const pcAligned = (p + 4) & ~3;
    put16(0x4800 | (rt << 8) | ((poolOff - pcAligned) >>> 2));
  };

  // DMA2 Stream 0
  ldrLit(0, 0xa0);
  ldrLit(1, 0xa4);
  put16(0x6181); // S0PAR
  ldrLit(1, 0xa8);
  put16(0x61c1); // S0M0AR
  put16(0x2120); // NDTR = 32
  put16(0x6141); // S0NDTR
  ldrLit(1, 0xac);
  put16(0x6101); // S0CR
  put16(0x4770); // bx lr

  // SPI1 Mode 0 TX 0x9F
  ldrLit(0, 0xb0);
  put16(0x2144); // MSTR | SPE (Mode 0)
  put16(0x6001); // CR1
  put16(0x219f);
  put16(0x60c1); // DR
  put16(0x4770); // bx lr

  // I2C1 write 0x75 to 0x68
  ldrLit(0, 0xb4);
  ldrLit(1, 0xb8);
  put16(0x6041); // CR2
  put16(0x2175);
  put16(0x6281); // TXDR
  put16(0x4770); // bx lr
  return { buf: img, codeBytes: p };
};

const TEST_SVD = `<device><name>STM32</name><peripherals>
  <peripheral><name>DMA2</name><baseAddress>0x40026400</baseAddress>
    <registers>
      <register><name>S0CR</name><addressOffset>0x10</addressOffset></register>
      <register><name>S0NDTR</name><addressOffset>0x14</addressOffset></register>
      <register><name>S0PAR</name><addressOffset>0x18</addressOffset></register>
      <register><name>S0M0AR</name><addressOffset>0x1C</addressOffset></register>
    </registers>
  </peripheral>
  <peripheral><name>SPI1</name><baseAddress>0x40013000</baseAddress>
    <registers>
      <register><name>CR1</name><addressOffset>0x0</addressOffset></register>
      <register><name>DR</name><addressOffset>0xC</addressOffset></register>
    </registers>
  </peripheral>
  <peripheral><name>I2C1</name><baseAddress>0x40005400</baseAddress>
    <registers>
      <register><name>CR2</name><addressOffset>0x4</addressOffset></register>
      <register><name>TXDR</name><addressOffset>0x28</addressOffset></register>
    </registers>
  </peripheral>
</peripherals></device>`;

describe("rewrite_firmware_dma_and_bus_transfers CLI and MCP parity", () => {
  it("rewrites STM32 DMA, SPI, and I2C register setups into C11 HAL and Rust embedded-hal with CLI and advertised MCP parity", async () => {
    const dir = await createTestTempDirectory("rea-fw-dma-bus-mcp-cli-");
    const fwPath = join(dir, "stm32_dma_bus.bin");
    const { buf, codeBytes } = buildStm32DmaSpiI2cFixture();
    await writeFile(fwPath, buf);

    const session = createTestBinarySession(() => {
      throw new Error("No deep provider should start");
    });
    const server = createServer(
      { kind: "session", session },
      { environment: {}, logger: silentLogger },
    );
    const client = new Client(
      { name: "fw-dma-bus-test", version: "1" },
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
      name: "rewrite_firmware_dma_and_bus_transfers",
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
          dma_transfers: number;
          spi_transfers: number;
          i2c_transfers: number;
          total_transfers: number;
        };
        generated_sources: {
          c11_hal_header: string | null;
          rust_embedded_hal_module: string | null;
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
    expect(mcpStructured.normalized_result.counts).toMatchObject({
      dma_transfers: 1,
      spi_transfers: 1,
      i2c_transfers: 1,
      total_transfers: 3,
    });
    expect(
      mcpStructured.normalized_result.generated_sources
        .rust_embedded_hal_module,
    ).toContain("i2c.write(0x68, &[0x75])");

    let cliStdout = "";
    let cliExitCode = 0;
    await createCli({}).serve(
      [
        "rewrite-firmware-dma-and-bus-transfers",
        fwPath,
        "--architecture",
        "arm-thumb",
        "--base-address",
        "0x08000000",
        "--max-scan-bytes",
        String(codeBytes),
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
      name: "rewrite_firmware_dma_and_bus_transfers",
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
        summary: { counts: { total_transfers: number } };
      };
    };
    expect(summaryRecord.normalized_result).toMatchObject({
      kind: "summary",
      parent_operation: "rewrite_firmware_dma_and_bus_transfers",
      summary: { counts: { total_transfers: 3 } },
    });

    const pageRes = await client.callTool({
      name: "inspect_analysis_view",
      arguments: {
        source: {
          kind: "retained-evidence",
          evidence_id: summaryRecord.normalized_result.parent_evidence_id,
        },
        view: {
          kind: "firmware-dma-bus-transfers",
          collection: "transfers",
          offset: 2,
          limit: 1,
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
      "firmware-dma-bus-transfers",
    );
    expect(pageStructured.normalized_result.items).toEqual([
      expect.objectContaining({
        kind: "i2c_bus_transfer",
        source_index: 2,
      }),
    ]);
  });

  it("delivers a retained summary automatically when complete output exceeds the selected agent result budget", async () => {
    const dir = await createTestTempDirectory("rea-fw-dma-bus-budget-");
    const fwPath = join(dir, "many_uart.bin");
    const img = Buffer.alloc(12 * 16, 0);
    for (let i = 0; i < 12; i += 1) {
      const baseOff = i * 16;
      img.writeUInt32LE(0x1001_3537, baseOff); // lui a0, 0x10013
      img.writeUInt32LE(0x0410_0593, baseOff + 4); // li a1, 'A'
      img.writeUInt32LE(0x00b5_2023, baseOff + 8); // sw a1, 0(a0)
      img.writeUInt32LE(0x0000_8067, baseOff + 12); // ret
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
        { name: "fw-dma-bus-budget-client", version: "1" },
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
        name: "rewrite_firmware_dma_and_bus_transfers",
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
        parent_operation: "rewrite_firmware_dma_and_bus_transfers",
        summary: { counts: { total_transfers: 12 } },
      },
    });
  });
});
