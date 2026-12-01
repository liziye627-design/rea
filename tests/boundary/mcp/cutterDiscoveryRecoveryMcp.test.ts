import { Client, InMemoryTransport } from "@modelcontextprotocol/client";
import { expect, it, onTestFinished } from "vitest";

import { CutterBridgeClient } from "../../../src/cutter/CutterBridgeClient.js";
import { CutterBridgeService } from "../../../src/cutter/CutterBridgeService.js";
import { parseEvidence } from "../../../src/domain/evidence.js";
import { silentLogger } from "../../../src/logger.js";
import { EvidenceMcpServer } from "../../../src/server/EvidenceMcpServer.js";
import { registerServiceTools } from "../../../src/server/serviceToolBindings.js";
import { ToolResultDelivery } from "../../../src/server/ToolResultDelivery.js";
import {
  authenticatedServer,
  listenCutterServer,
  windowsDescriptorReaderFixture,
  writeDescriptor,
} from "../../fixtures/cutterBridgeProtocol.js";
import { createMcpSchemaValidation } from "../../fixtures/mcpSchemaValidation.js";
import { createTestTempDirectory } from "../../fixtures/temporaryDirectory.js";

it("names list_cutter_sessions in cutter_command description, stale-session recovery, and generation-change recovery", async () => {
  const directory = await createTestTempDirectory(
    "rea-cutter-discovery-recovery-",
  );
  const sessionId = "27d3e3f1-f1e5-49ae-91ec-95af1f343a5a";
  const token = "synthetic-cutter-bridge-token-for-recovery-test";
  const sockets = new Set<import("node:net").Socket>();
  const bridge = authenticatedServer(token, sessionId, (request, respond) => {
    if (request.kind === "ack") {
      respond({ ok: true, acknowledged: true });
      return;
    }
    if (request.expected_generation !== 3) {
      respond({
        ok: false,
        execution_state: "not_started",
        error: "active-document-generation-changed",
        session_id: request.session_id,
        current_file: "/fixtures/sample.bin",
        document_generation: 3,
        cutter_version: "Cutter fixture version",
        identity_status: "partial",
      });
      return;
    }
    respond({
      ok: true,
      execution_state: "complete",
      session_id: request.session_id,
      output: "ok",
      current_file: "/fixtures/sample.bin",
      output_truncated: false,
      cutter_version: "Cutter fixture version",
      identity_status: "partial",
    });
  });
  bridge.on("connection", (socket) => {
    sockets.add(socket);
    socket.on("close", () => sockets.delete(socket));
  });
  onTestFinished(async () => {
    for (const socket of sockets) socket.destroy();
    await new Promise<void>((resolve) => bridge.close(() => resolve()));
  });
  const port = await listenCutterServer(bridge);
  await writeDescriptor(directory, sessionId, port, token, {
    currentFile: "/fixtures/sample.bin",
    documentGeneration: 3,
  });

  const env = { REA_CUTTER_BRIDGE_DIR: directory };
  const bridgeClient =
    process.platform === "win32"
      ? new CutterBridgeClient(env, {
          windowsPrivateReader: windowsDescriptorReaderFixture(),
        })
      : new CutterBridgeClient(env);
  const service = new CutterBridgeService(bridgeClient);
  const delivery = new ToolResultDelivery(1024 * 1024);
  const server = new EvidenceMcpServer(
    { name: "cutter-recovery-test", version: "1" },
    { capabilities: { tools: { listChanged: true } } },
    undefined,
    delivery,
  );
  registerServiceTools(
    server,
    { cutter: { service, session: undefined } },
    {
      logger: silentLogger,
      withAdmittedAnalysis: () =>
        Promise.reject(new Error("cutter entered binary analysis admission")),
    },
  );
  const client = new Client(
    { name: "cutter-recovery-client", version: "1" },
    { jsonSchemaValidator: createMcpSchemaValidation() },
  );
  onTestFinished(async () => {
    await client.close();
    await server.close();
  });
  const [clientTransport, serverTransport] =
    InMemoryTransport.createLinkedPair();
  await server.connect(serverTransport);
  await client.connect(clientTransport);

  const tools = await client.listTools();
  const cutterCommand = tools.tools.find(
    (entry) => entry.name === "cutter_command",
  );
  expect(cutterCommand?.description).toContain("list_cutter_sessions");
  expect(cutterCommand?.description).not.toContain("from discovery");

  const missingSession = await client.callTool({
    name: "cutter_command",
    arguments: {
      session_id: "00000000-0000-4000-8000-000000000099",
      expected_generation: 0,
      command: "iI",
    },
  });
  expect(missingSession.isError).toBe(true);
  expect(
    JSON.parse((missingSession.content[0] as { text: string }).text).error,
  ).toMatchObject({
    code: "invalid_request",
    category: "invalid_input",
    remediation: {
      action:
        "Call list_cutter_sessions and retry with an available session_id.",
    },
    details: {
      related_operations: ["list_cutter_sessions"],
      issues: [{ path: ["session_id"], reason: "invalid_value" }],
    },
  });

  const staleGeneration = await client.callTool({
    name: "cutter_command",
    arguments: {
      session_id: sessionId,
      expected_generation: 1,
      command: "iI",
    },
  });
  expect(staleGeneration.isError).toBe(true);
  expect(
    JSON.parse((staleGeneration.content[0] as { text: string }).text).error,
  ).toMatchObject({
    code: "invalid_request",
    category: "invalid_input",
    remediation: {
      action:
        "Call list_cutter_sessions and retry with the current document_generation.",
    },
    details: {
      related_operations: ["list_cutter_sessions"],
      issues: [{ path: ["expected_generation"], reason: "invalid_value" }],
    },
  });

  const undeclaredGeneration = await client.callTool({
    name: "cutter_command",
    arguments: {
      session_id: sessionId,
      expected_generation: 3,
      command: "iI",
    },
  });
  expect(undeclaredGeneration.isError).not.toBe(true);
  const evidence = parseEvidence(undeclaredGeneration.structuredContent);
  expect(evidence.limitations).toContainEqual(
    expect.stringContaining("list_cutter_sessions"),
  );
});
