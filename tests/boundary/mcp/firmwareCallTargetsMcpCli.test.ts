import { readFile, writeFile } from "node:fs/promises";
import { join } from "node:path";
import { Client, InMemoryTransport } from "@modelcontextprotocol/client";
import { describe, expect, it, onTestFinished } from "vitest";
import { AGENT_RESULT_BUDGET_ENVIRONMENT } from "../../../src/domain/agentResultBudget.js";
import {
  DEFAULT_AGENT_RESULT_BUDGET_BYTES,
  MINIMUM_AGENT_RESULT_BUDGET_BYTES,
} from "../../../src/domain/analysisResourceLimits.js";
import { createCli } from "../../../src/cli.js";
import { toolContract } from "../../../src/contracts/toolContracts.js";
import { silentLogger } from "../../../src/logger.js";
import { createServer } from "../../../src/server/createServer.js";
import { advertisedMcpToolSchemas } from "../../fixtures/advertisedMcpTool.js";
import { createTestBinarySession } from "../../fixtures/binarySession.js";
import { clientProjections } from "../../fixtures/mcpClientProjection.js";
import { createMcpSchemaValidation } from "../../fixtures/mcpSchemaValidation.js";
import { createTestTempDirectory } from "../../fixtures/temporaryDirectory.js";

describe("inspect_firmware_call_targets CLI and MCP parity", () => {
  it("disassembles Thumb direct calls and prologues with CLI and advertised MCP parity and enforces max_file_bytes", async () => {
    const session = createTestBinarySession(() => {
      throw new Error(
        "No deep provider should start for call-target disassembly",
      );
    });
    const server = createServer(
      { kind: "session", session },
      { environment: {}, logger: silentLogger },
    );
    const client = new Client(
      { name: "fw-call-targets-parity", version: "1" },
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

    const schemas = await advertisedMcpToolSchemas(
      client,
      "inspect_firmware_call_targets",
    );

    const dir = await createTestTempDirectory("rea-fw-calls-mcp-cli-");
    const fwPath = join(dir, "thumb_calls.bin");
    const buf = Buffer.alloc(64, 0x00);
    for (let p = 0; p < buf.length; p += 2) buf.writeUInt16LE(0xbf00, p);
    // 0x00: BL +0x20 -> 0x08000020 (`0xf000 0xf80e`, S=0, J1=1, J2=1, imm11=0x0e)
    buf.writeUInt16LE(0xf000, 0x00);
    buf.writeUInt16LE(0xf80e, 0x02);
    // 0x20: `push {r4, lr}` (0xb510); `bx lr` (0x4770)
    buf.writeUInt16LE(0xb510, 0x20);
    buf.writeUInt16LE(0x4770, 0x22);
    await writeFile(fwPath, buf);

    const mcpComplete = await client.callTool(
      {
        name: "inspect_firmware_call_targets",
        arguments: {
          path: fwPath,
          architecture: "arm-thumb",
          base_address: "0x08000000",
          detail: "complete",
        },
      },
      { toolDefinition: schemas.toolDefinition },
    );
    expect(mcpComplete.isError, JSON.stringify(mcpComplete)).not.toBe(true);
    const mcpEvidence = toolContract(
      "inspect_firmware_call_targets",
    ).outputSchema.parse(mcpComplete.structuredContent);

    let stdout = "";
    let exitCode = 0;
    await createCli({}).serve(
      [
        "inspect-firmware-call-targets",
        fwPath,
        "--architecture",
        "arm-thumb",
        "--base-address",
        "0x08000000",
        "--detail",
        "complete",
        "--json",
      ],
      {
        env: {},
        exit: (code) => {
          exitCode = code;
        },
        stdout: (chunk) => {
          stdout += chunk;
        },
      },
    );
    expect(exitCode).toBe(0);
    const cliEvidence = toolContract(
      "inspect_firmware_call_targets",
    ).outputSchema.parse(JSON.parse(stdout));
    expect(cliEvidence.normalized_result).toEqual(
      mcpEvidence.normalized_result,
    );

    // Summary retention + inspect_analysis_view paging
    const mcpSummary = await client.callTool({
      name: "inspect_firmware_call_targets",
      arguments: {
        path: fwPath,
        architecture: "arm-thumb",
        base_address: "0x08000000",
        detail: "summary",
      },
    });
    expect(mcpSummary.isError, JSON.stringify(mcpSummary)).not.toBe(true);
    const summaryPayload = mcpSummary.structuredContent as {
      normalized_result: {
        kind: string;
        parent_evidence_id: string;
        parent_operation: string;
      };
    };
    expect(summaryPayload.normalized_result).toMatchObject({
      kind: "summary",
      parent_operation: "inspect_firmware_call_targets",
    });

    const pageRes = await client.callTool({
      name: "inspect_analysis_view",
      arguments: {
        source: {
          kind: "retained-evidence",
          evidence_id: summaryPayload.normalized_result.parent_evidence_id,
        },
        view: {
          kind: "firmware-call-targets",
          collection: "targets",
          offset: 0,
          limit: 10,
        },
      },
    });
    expect(pageRes.isError).not.toBe(true);
    expect(pageRes.structuredContent).toMatchObject({
      normalized_result: {
        kind: "firmware-call-targets",
        items: [
          {
            target_address: "0x8000020",
            has_prologue: true,
            ghidra_seed_line: "0x8000020\tfunction",
            source_index: 0,
          },
        ],
      },
    });

    const bundlePath = join(dir, "call-targets-bundle.json");
    let cliBundleExit = 0;
    await createCli({}).serve(
      [
        "inspect-firmware-call-targets",
        fwPath,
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
        exit: (code) => {
          cliBundleExit = code;
        },
        stdout: () => {},
      },
    );
    expect(cliBundleExit).toBe(0);
    const savedBundle = JSON.parse(await readFile(bundlePath, "utf8")) as {
      records: { operation: string }[];
    };
    expect(
      savedBundle.records.some(
        (r) => r.operation === "inspect_firmware_call_targets",
      ),
    ).toBe(true);

    const refused = await client.callTool({
      name: "inspect_firmware_call_targets",
      arguments: {
        path: fwPath,
        architecture: "arm-thumb",
        base_address: "0x08000000",
        max_file_bytes: 16,
      },
    });
    expect(refused.isError).toBe(true);
    expect(JSON.stringify(refused)).toContain("max_file_bytes");
  });

  it("delivers a retained summary when the complete result exceeds the selected agent result budget", async () => {
    const dir = await createTestTempDirectory("rea-fw-calls-budget-");
    const fwPath = join(dir, "many_calls.bin");
    const img = Buffer.alloc(60 * 4, 0);
    for (let i = 0; i < 30; i += 1) {
      // ARM64 BL to distinct offsets +32*4..
      img.writeUInt32LE((0x9400_0020 + i) >>> 0, i * 4);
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
        { name: "fw-calls-budget", version: "1" },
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
        name: "inspect_firmware_call_targets",
        arguments: {
          path: fwPath,
          architecture: "arm64",
          base_address: "0x40000000",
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
    expect(summarized.isError, JSON.stringify(summarized)).not.toBe(true);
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
        parent_operation: "inspect_firmware_call_targets",
      },
    });
  });
});
