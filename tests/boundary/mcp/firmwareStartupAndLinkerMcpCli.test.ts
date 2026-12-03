import { readFile, writeFile } from "node:fs/promises";
import { join } from "node:path";
import { Client, InMemoryTransport } from "@modelcontextprotocol/client";
import { describe, expect, it, onTestFinished } from "vitest";
import { createCli } from "../../../src/cli.js";
import { AGENT_RESULT_BUDGET_ENVIRONMENT } from "../../../src/domain/agentResultBudget.js";
import { DEFAULT_AGENT_RESULT_BUDGET_BYTES } from "../../../src/domain/analysisResourceLimits.js";
import {
  buildCortexMStartupFixture,
  buildRiscv32StartupFixture,
} from "../../../src/domain/firmware/firmwareStartupAndLinker.test.js";
import { silentLogger } from "../../../src/logger.js";
import { createServer } from "../../../src/server/createServer.js";
import { createTestBinarySession } from "../../fixtures/binarySession.js";
import { clientProjections } from "../../fixtures/mcpClientProjection.js";
import { createMcpSchemaValidation } from "../../fixtures/mcpSchemaValidation.js";
import { createTestTempDirectory } from "../../fixtures/temporaryDirectory.js";

describe("rewrite_firmware_startup_and_linker CLI and MCP parity", () => {
  it("decodes ARM Thumb and RISC-V crt0 startup loops and synthesizes GNU LD, Cargo memory.x, C11, and Rust with CLI and advertised MCP parity", async () => {
    const dir = await createTestTempDirectory("rea-fw-startup-mcp-");
    const armPath = join(dir, "stm32.bin");
    const rvPath = join(dir, "rv32.bin");
    await writeFile(armPath, buildCortexMStartupFixture());
    await writeFile(rvPath, buildRiscv32StartupFixture());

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
      name: "rewrite_firmware_startup_and_linker",
      arguments: {
        path: armPath,
        architecture: "arm-thumb",
        base_address: "0x08000000",
        flash_size_bytes: 524288,
        sram_size_bytes: 131072,
        target_language: "both",
        linker_format: "both",
      },
    });
    expect(mcpRes.isError).not.toBe(true);
    const mcpStructured = mcpRes.structuredContent as {
      operation: string;
      evidence_id: string;
      normalized_result: {
        counts: { section_loop_count: number; memory_region_count: number };
        generated_sources: {
          gnu_ld_script: string | null;
          cargo_memory_x: string | null;
          c11_startup_source: string | null;
          rust_startup_source: string | null;
        };
      };
    };
    expect(mcpStructured.operation).toBe("rewrite_firmware_startup_and_linker");
    expect(mcpStructured.normalized_result.counts).toMatchObject({
      section_loop_count: 2,
      memory_region_count: 2,
    });
    expect(
      mcpStructured.normalized_result.generated_sources.gnu_ld_script,
    ).toContain("MEMORY");

    // Page section_loops through inspect_analysis_view
    const viewRes = await client.callTool({
      name: "inspect_analysis_view",
      arguments: {
        source: {
          kind: "retained-evidence",
          evidence_id: mcpStructured.evidence_id,
        },
        view: {
          kind: "firmware-startup-and-linker",
          collection: "section_loops",
          offset: 0,
          limit: 10,
        },
      },
    });
    expect(viewRes.isError).not.toBe(true);
    expect(viewRes.structuredContent).toMatchObject({
      normalized_result: {
        kind: "firmware-startup-and-linker",
        items: [
          expect.objectContaining({ kind: "data_copy", source_index: 0 }),
          expect.objectContaining({ kind: "bss_zero", source_index: 1 }),
        ],
      },
    });

    // CLI parity & summary bundle output on RV32 fixture
    let cliStdout = "";
    let cliExit = 0;
    await createCli({}).serve(
      [
        "rewrite-firmware-startup-and-linker",
        rvPath,
        "--architecture",
        "riscv32",
        "--base-address",
        "0x08000000",
        "--target-language",
        "rust",
        "--linker-format",
        "cargo_memory_x",
        "--format",
        "json",
      ],
      {
        env: {},
        exit: (c) => {
          cliExit = c;
        },
        stdout: (s) => {
          cliStdout += s;
        },
      },
    );
    expect(cliExit).toBe(0);
    const cliParsed = JSON.parse(cliStdout) as {
      normalized_result: {
        counts: { section_loop_count: number };
        generated_sources: {
          gnu_ld_script: string | null;
          cargo_memory_x: string | null;
          c11_startup_source: string | null;
          rust_startup_source: string | null;
        };
      };
    };
    expect(cliParsed.normalized_result.counts.section_loop_count).toBe(2);
    expect(
      cliParsed.normalized_result.generated_sources.gnu_ld_script,
    ).toBeNull();
    expect(
      cliParsed.normalized_result.generated_sources.c11_startup_source,
    ).toBeNull();
    expect(
      cliParsed.normalized_result.generated_sources.cargo_memory_x,
    ).toContain("MEMORY");
    expect(
      cliParsed.normalized_result.generated_sources.rust_startup_source,
    ).toContain("_start");

    const bundlePath = join(dir, "startup-bundle.json");
    let sumExit = 0;
    await createCli({}).serve(
      [
        "rewrite-firmware-startup-and-linker",
        armPath,
        "--architecture",
        "arm-thumb",
        "--base-address",
        "0x08000000",
        "--detail",
        "summary",
        "--evidence_output",
        bundlePath,
        "--format",
        "json",
      ],
      {
        env: {},
        exit: (c) => {
          sumExit = c;
        },
        stdout: () => {},
      },
    );
    expect(sumExit).toBe(0);
    const saved = JSON.parse(await readFile(bundlePath, "utf8")) as {
      records: { operation: string }[];
    };
    expect(
      saved.records.some(
        (r) => r.operation === "rewrite_firmware_startup_and_linker",
      ),
    ).toBe(true);
  });

  it("delivers a retained summary when the complete result exceeds the selected agent result budget", async () => {
    const SELECTED_BUDGET_BYTES = 5_000;
    const dir = await createTestTempDirectory("rea-fw-startup-budget-");
    const fwPath = join(dir, "many_writes.bin");
    // Build 24 SCB->CCR writes + full sources (~8.5 KB > 5,000 B, summary ~1.5 KB < 5,000 B)
    const base = buildCortexMStartupFixture();
    const extra = Buffer.alloc(512, 0);
    base.copy(extra, 0);
    // At offset 0x80: LDR r0, [pc, #(0x140 - 0x84) = 0xbc] (pool 0x140 = 0xE000ED00), MOVS r1, #i, STR r1, [r0, #0x14] (SCB->CCR)
    extra.writeUInt32LE(0xe000_ed00, 0x140);
    extra.writeUInt16LE(0x4800 | ((0x140 - 0x84) / 4), 0x80);
    for (let i = 0; i < 24; i += 1) {
      extra.writeUInt16LE(0x2100 | (i + 1), 0x82 + i * 4);
      extra.writeUInt16LE(0x6141, 0x84 + i * 4);
    }
    await writeFile(fwPath, extra);

    const inspectWith = async (environment: NodeJS.ProcessEnv) => {
      const session = createTestBinarySession(() => {
        throw new Error("No deep provider should start");
      });
      const server = createServer(
        { kind: "session", session },
        { environment, logger: silentLogger },
      );
      const client = new Client(
        { name: "fw-startup-budget", version: "1" },
        { jsonSchemaValidator: createMcpSchemaValidation() },
      );
      onTestFinished(async () => {
        await client.close();
        await server.close();
        await session.close();
      });
      const [ct, st] = InMemoryTransport.createLinkedPair();
      await server.connect(st);
      await client.connect(ct);
      return client.callTool({
        name: "rewrite_firmware_startup_and_linker",
        arguments: {
          path: fwPath,
          architecture: "arm-thumb",
          base_address: "0x08000000",
          target_language: "both",
          linker_format: "both",
        },
      });
    };

    const { [AGENT_RESULT_BUDGET_ENVIRONMENT]: _seed, ...defaults } =
      process.env;
    const summarized = await inspectWith({
      ...defaults,
      [AGENT_RESULT_BUDGET_ENVIRONMENT]: String(SELECTED_BUDGET_BYTES),
    });
    expect(summarized.isError).not.toBe(true);
    const { summary, delivery } = clientProjections(summarized) as {
      readonly summary: unknown;
      readonly delivery: {
        readonly budget_bytes: number;
        readonly complete_bytes: number;
      };
    };
    expect(delivery.budget_bytes).toBe(SELECTED_BUDGET_BYTES);
    expect(delivery.complete_bytes).toBeGreaterThan(SELECTED_BUDGET_BYTES);
    expect(delivery.complete_bytes).toBeLessThanOrEqual(
      DEFAULT_AGENT_RESULT_BUDGET_BYTES,
    );
    expect(summary).toMatchObject({
      operation: "inspect_analysis_view",
      normalized_result: {
        kind: "summary",
        parent_operation: "rewrite_firmware_startup_and_linker",
      },
    });
  });
});
