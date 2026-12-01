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

const buildStm32F4ClockPinmuxFixture = (): {
  readonly buf: Buffer;
  readonly codeBytes: number;
} => {
  const img = Buffer.alloc(0x100, 0);
  const pllcfgr = 16 | (336 << 6) | (0 << 16) | (0 << 22) | (7 << 24);
  const cfgr = 2 | (0 << 4) | (5 << 10) | (4 << 13);
  img.writeUInt32LE(0x4002_3800, 0xa0); // RCC
  img.writeUInt32LE(pllcfgr >>> 0, 0xa4); // PLLCFGR
  img.writeUInt32LE(cfgr >>> 0, 0xa8); // CFGR
  img.writeUInt32LE(0x4002_0000, 0xac); // GPIOA
  img.writeUInt32LE(((2 << 18) | (2 << 20)) >>> 0, 0xb0); // MODER: PA9=AF, PA10=AF
  img.writeUInt32LE(((7 << 4) | (7 << 8)) >>> 0, 0xb4); // AFRH: PA9=AF7, PA10=AF7

  let p = 0;
  const put16 = (hw: number) => {
    img.writeUInt16LE(hw, p);
    p += 2;
  };
  const ldrLit = (rt: number, poolOff: number) => {
    const pcAligned = (p + 4) & ~3;
    put16(0x4800 | (rt << 8) | ((poolOff - pcAligned) >>> 2));
  };

  ldrLit(0, 0xa0); // r0 = RCC
  ldrLit(1, 0xa4);
  put16(0x6041); // str r1, [r0, #0x04] (PLLCFGR)
  ldrLit(1, 0xa8);
  put16(0x6081); // str r1, [r0, #0x08] (CFGR)
  put16(0x2101); // movs r1, #1 (GPIOAEN)
  put16(0x6301); // str r1, [r0, #0x30] (AHB1ENR)

  ldrLit(0, 0xac); // r0 = GPIOA
  ldrLit(1, 0xb0);
  put16(0x6001); // str r1, [r0, #0x00] (MODER)
  ldrLit(1, 0xb4);
  put16(0x6241); // str r1, [r0, #0x24] (AFRH)
  put16(0x4770); // bx lr
  return { buf: img, codeBytes: p };
};

const TEST_SVD = `<device><name>STM32F4</name><peripherals>
  <peripheral><name>RCC</name><baseAddress>0x40023800</baseAddress>
    <registers>
      <register><name>PLLCFGR</name><addressOffset>0x04</addressOffset></register>
      <register><name>CFGR</name><addressOffset>0x08</addressOffset></register>
      <register><name>AHB1ENR</name><addressOffset>0x30</addressOffset></register>
    </registers>
  </peripheral>
  <peripheral><name>GPIOA</name><baseAddress>0x40020000</baseAddress>
    <registers>
      <register><name>MODER</name><addressOffset>0x00</addressOffset></register>
      <register><name>AFRH</name><addressOffset>0x24</addressOffset></register>
    </registers>
  </peripheral>
</peripherals></device>`;

describe("rewrite_firmware_clock_and_pinmux CLI and MCP parity", () => {
  it("solves STM32F4 PLL clock domains and lifts GPIO pinmux into C11 and Rust with CLI and advertised MCP parity", async () => {
    const dir = await createTestTempDirectory("rea-fw-clock-pinmux-mcp-cli-");
    const fwPath = join(dir, "stm32_clock_pinmux.bin");
    const { buf, codeBytes } = buildStm32F4ClockPinmuxFixture();
    await writeFile(fwPath, buf);

    const session = createTestBinarySession(() => {
      throw new Error("No deep provider should start");
    });
    const server = createServer(
      { kind: "session", session },
      { environment: {}, logger: silentLogger },
    );
    const client = new Client(
      { name: "fw-clock-pinmux-test", version: "1" },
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
      name: "rewrite_firmware_clock_and_pinmux",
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
          clock_domain_count: number;
          configured_pin_count: number;
          alternate_function_pin_count: number;
        };
        generated_sources: {
          c11_clock_pinmux_source: string | null;
          rust_clock_pinmux_source: string | null;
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
      clock_domain_count: 5,
      configured_pin_count: 2,
      alternate_function_pin_count: 2,
    });
    expect(
      mcpStructured.normalized_result.generated_sources
        .rust_clock_pinmux_source,
    ).toContain("PinMode::Alternate(7)");

    let cliStdout = "";
    let cliExitCode = 0;
    await createCli({}).serve(
      [
        "rewrite-firmware-clock-and-pinmux",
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
      name: "rewrite_firmware_clock_and_pinmux",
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
        summary: { counts: { configured_pin_count: number } };
      };
    };
    expect(summaryRecord.normalized_result).toMatchObject({
      kind: "summary",
      parent_operation: "rewrite_firmware_clock_and_pinmux",
      summary: { counts: { configured_pin_count: 2 } },
    });

    const pageRes = await client.callTool({
      name: "inspect_analysis_view",
      arguments: {
        source: {
          kind: "retained-evidence",
          evidence_id: summaryRecord.normalized_result.parent_evidence_id,
        },
        view: {
          kind: "firmware-clock-pinmux",
          collection: "pin_configs",
          offset: 1,
          limit: 1,
        },
      },
    });
    expect(pageRes.isError).not.toBe(true);
    const pageStructured = pageRes.structuredContent as {
      normalized_result: {
        kind: string;
        items: { pin_name: string; source_index: number }[];
      };
    };
    expect(pageStructured.normalized_result.kind).toBe("firmware-clock-pinmux");
    expect(pageStructured.normalized_result.items).toEqual([
      expect.objectContaining({
        pin_name: "PA10",
        source_index: 1,
      }),
    ]);
  });

  it("delivers a retained summary automatically when complete output exceeds the selected agent result budget", async () => {
    const dir = await createTestTempDirectory("rea-fw-clock-pinmux-budget-");
    const fwPath = join(dir, "many_pins.bin");
    const img = Buffer.alloc(64, 0);
    // RISC-V GPIO0 @ 0x10012000: enable IOF0 on 16 pins (0xFFFF_0000)
    img.writeUInt32LE(0x1001_2537, 0); // lui a0, 0x10012
    img.writeUInt32LE(0xffff_05b7, 4); // lui a1, 0xffff0
    img.writeUInt32LE(0x02b5_2c23, 8); // sw a1, 0x38(a0)
    img.writeUInt32LE(0x0000_8067, 12); // ret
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
        { name: "fw-clock-pinmux-budget-client", version: "1" },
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
        name: "rewrite_firmware_clock_and_pinmux",
        arguments: {
          path: fwPath,
          architecture: "riscv32",
          base_address: "0x20010000",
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
        parent_operation: "rewrite_firmware_clock_and_pinmux",
        summary: { counts: { configured_pin_count: 16 } },
      },
    });
  });
});
