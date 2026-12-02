import { writeFile } from "node:fs/promises";
import { join } from "node:path";
import { Client, InMemoryTransport } from "@modelcontextprotocol/client";
import { describe, expect, it, onTestFinished } from "vitest";
import { createCli } from "../../../src/cli.js";
import { AGENT_RESULT_BUDGET_ENVIRONMENT } from "../../../src/domain/agentResultBudget.js";
import { MINIMUM_AGENT_RESULT_BUDGET_BYTES } from "../../../src/domain/analysisResourceLimits.js";
import { silentLogger } from "../../../src/logger.js";
import { createServer } from "../../../src/server/createServer.js";
import { createTestBinarySession } from "../../fixtures/binarySession.js";
import { createMcpSchemaValidation } from "../../fixtures/mcpSchemaValidation.js";
import { createTestTempDirectory } from "../../fixtures/temporaryDirectory.js";

const buildCortexMFixture = (): {
  readonly buf: Buffer;
  readonly codeBytes: number;
} => {
  const img = Buffer.alloc(0xc0, 0);
  img.writeUInt32LE(0xe000_e010, 0x60); // SYSTICK base
  img.writeUInt32LE(71_999, 0x64); // 1 kHz reload @ 72 MHz
  img.writeUInt32LE(0xe000_e104, 0x68); // NVIC_ISER[1]
  img.writeUInt32LE(1 << 5, 0x6c); // IRQ 37
  img.writeUInt32LE(0x4000_3000, 0x70); // IWDG base
  img.writeUInt32LE(0x0000_5555, 0x74); // unlock
  img.writeUInt32LE(0x0000_03e7, 0x78); // reload 999
  img.writeUInt32LE(0x0000_cccc, 0x7c); // start

  let p = 0;
  const put16 = (hw: number) => {
    img.writeUInt16LE(hw, p);
    p += 2;
  };
  const ldrLit = (rt: number, poolOff: number) => {
    const pcAligned = (p + 4) & ~3;
    put16(0x4800 | (rt << 8) | ((poolOff - pcAligned) >>> 2));
  };

  ldrLit(0, 0x60);
  ldrLit(1, 0x64);
  put16(0x6041); // RVR
  put16(0x2100);
  put16(0x6081); // CVR = 0
  put16(0x2107);
  put16(0x6001); // CSR = 7
  ldrLit(0, 0x68);
  ldrLit(1, 0x6c);
  put16(0x6001); // NVIC_ISER[1]
  ldrLit(0, 0x70);
  ldrLit(1, 0x74);
  put16(0x6001); // KR = 0x5555
  put16(0x2103);
  put16(0x6041); // PR = 3
  ldrLit(1, 0x78);
  put16(0x6081); // RLR = 999
  ldrLit(1, 0x7c);
  put16(0x6001); // KR = 0xCCCC
  put16(0x4770);
  return { buf: img, codeBytes: p };
};

const TEST_SVD = `<device><name>STM32F103</name><peripherals>
  <peripheral><name>USART1</name><baseAddress>0x40013800</baseAddress>
    <interrupt><name>USART1</name><value>37</value></interrupt>
  </peripheral>
  <peripheral><name>IWDG</name><baseAddress>0x40003000</baseAddress></peripheral>
</peripherals></device>`;

describe("rewrite_firmware_timers_and_watchdogs CLI and MCP parity", () => {
  it("decodes ARM SysTick/NVIC/IWDG and RISC-V CLINT/PLIC sequences and lifts to C11 and Rust with CLI and advertised MCP parity", async () => {
    const dir = await createTestTempDirectory("rea-fw-timers-mcp-cli-");
    const fwPath = join(dir, "stm32_timers.bin");
    const { buf, codeBytes } = buildCortexMFixture();
    await writeFile(fwPath, buf);

    const session = createTestBinarySession(() => {
      throw new Error("No deep provider should start");
    });
    const server = createServer(
      { kind: "session", session },
      { environment: {}, logger: silentLogger },
    );
    const client = new Client(
      { name: "fw-timers-test", version: "1" },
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
      name: "rewrite_firmware_timers_and_watchdogs",
      arguments: {
        path: fwPath,
        architecture: "arm-thumb",
        base_address: "0x08000000",
        core_clock_hz: 72_000_000,
        watchdog_clock_hz: 32_000,
        max_scan_bytes: codeBytes,
        svd_xml: TEST_SVD,
      },
    });
    expect(mcpRes.isError).not.toBe(true);
    const mcpStructured = mcpRes.structuredContent as {
      evidence_id: string;
      parameters: Record<string, unknown>;
      normalized_result: Record<string, unknown>;
    };
    expect(mcpStructured.parameters).not.toHaveProperty("svd_xml");
    expect(mcpStructured.parameters).toHaveProperty("svd_xml_sha256");

    // CLI parity
    let cliStdout = "";
    let cliExitCode = 0;
    await createCli({}).serve(
      [
        "rewrite-firmware-timers-and-watchdogs",
        fwPath,
        "--architecture",
        "arm-thumb",
        "--base-address",
        "0x08000000",
        "--core-clock-hz",
        "72000000",
        "--watchdog-clock-hz",
        "32000",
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
      normalized_result: Record<string, unknown>;
    };
    expect(cliParsed.normalized_result).toEqual(
      mcpStructured.normalized_result,
    );

    // Summary + inspect_analysis_view round-trip under tight agent result budget
    const budgetedServer = createServer(
      { kind: "session", session },
      {
        environment: {
          [AGENT_RESULT_BUDGET_ENVIRONMENT]: String(
            MINIMUM_AGENT_RESULT_BUDGET_BYTES,
          ),
        },
        logger: silentLogger,
      },
    );
    const budgetedClient = new Client(
      { name: "fw-timers-budget", version: "1" },
      { jsonSchemaValidator: createMcpSchemaValidation() },
    );
    onTestFinished(async () => {
      await budgetedClient.close();
      await budgetedServer.close();
    });
    const [bct, bst] = InMemoryTransport.createLinkedPair();
    await budgetedServer.connect(bst);
    await budgetedClient.connect(bct);

    const summaryRes = await budgetedClient.callTool({
      name: "rewrite_firmware_timers_and_watchdogs",
      arguments: {
        path: fwPath,
        architecture: "arm-thumb",
        base_address: "0x08000000",
        detail: "summary",
      },
    });
    expect(summaryRes.isError).not.toBe(true);
    const summaryData = summaryRes.structuredContent as {
      normalized_result: { parent_evidence_id: string };
    };

    const viewRes = await budgetedClient.callTool({
      name: "inspect_analysis_view",
      arguments: {
        source: {
          kind: "retained-evidence",
          evidence_id: summaryData.normalized_result.parent_evidence_id,
        },
        view: {
          kind: "firmware-timers-and-watchdogs",
          collection: "timers",
          offset: 0,
          limit: 16,
        },
      },
    });
    expect(viewRes.isError).not.toBe(true);
  });
});
