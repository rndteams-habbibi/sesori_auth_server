import assert from "node:assert/strict";
import { createHmac } from "node:crypto";
import { afterEach, describe, it } from "node:test";
import type { FastifyInstance } from "fastify";
import { DeviceCanvasTurnService } from "../src/services/device-canvas-turn-service.js";
import { createTestApp, type TestContext } from "./helpers/setup.js";

const now = new Date("2026-08-27T12:00:00.000Z");
const sharedSecret = "0123456789abcdef0123456789abcdef0123456789a";
const urls = ["turn:turn.example.com:3478?transport=udp", "turns:turn.example.com:5349?transport=tcp"];

function turnService(): DeviceCanvasTurnService {
  return new DeviceCanvasTurnService({
    urls,
    sharedSecret,
    credentialTtlSeconds: 300,
    now: () => now,
  });
}

describe("Device Canvas TURN credentials", () => {
  let context: TestContext | undefined;

  afterEach(async () => {
    await context?.cleanup();
    context = undefined;
  });

  it("keeps the route absent while production TURN is disabled", async () => {
    context = await createTestApp();
    const response = await context.app.inject({ method: "POST", url: "/device-canvas/turn-credentials" });

    assert.equal(response.statusCode, 404);
  });

  it("issues an exact lease-bounded coturn REST credential for an owned bridge", async () => {
    context = await createTestApp({ deviceCanvasTurnService: turnService() });
    const user = await context.createUser();
    const bridgeId = await registerBridge(context.app, user.accessToken);
    const operationId = "operation_1";

    const response = await context.app.inject({
      method: "POST",
      url: "/device-canvas/turn-credentials",
      headers: { authorization: `Bearer ${user.accessToken}` },
      payload: {
        bridgeId,
        operationId,
        leaseExpiresAt: now.getTime() + 10 * 60_000,
      },
    });

    assert.equal(response.statusCode, 200);
    assert.equal(response.headers["cache-control"], "no-store");
    const body = response.json();
    const expiresAt = now.getTime() + 5 * 60_000;
    const username = `${Math.floor(expiresAt / 1_000)}:${operationId}`;
    assert.deepEqual(body, {
      urls,
      username,
      credential: createHmac("sha1", sharedSecret).update(username, "utf8").digest("base64"),
      expiresAt,
    });
  });

  it("never issues beyond the Bridge-capped lease", () => {
    const configuration = turnService().issue({
      operationId: "operation_1",
      leaseExpiresAt: now.getTime() + 90_000,
    });

    assert.equal(configuration.expiresAt, now.getTime() + 90_000);
    assert.equal(configuration.username, `${Math.floor(configuration.expiresAt / 1_000)}:operation_1`);
  });

  it("rejects unauthenticated, foreign-bridge, expired, and malformed requests", async () => {
    context = await createTestApp({ deviceCanvasTurnService: turnService() });
    const owner = await context.createUser();
    const other = await context.createUser();
    const bridgeId = await registerBridge(context.app, owner.accessToken);
    const payload = {
      bridgeId,
      operationId: "operation_1",
      leaseExpiresAt: now.getTime() + 60_000,
    };

    const unauthenticated = await context.app.inject({
      method: "POST",
      url: "/device-canvas/turn-credentials",
      payload,
    });
    assert.equal(unauthenticated.statusCode, 401);

    const foreign = await context.app.inject({
      method: "POST",
      url: "/device-canvas/turn-credentials",
      headers: { authorization: `Bearer ${other.accessToken}` },
      payload,
    });
    assert.equal(foreign.statusCode, 404);

    const expired = await context.app.inject({
      method: "POST",
      url: "/device-canvas/turn-credentials",
      headers: { authorization: `Bearer ${owner.accessToken}` },
      payload: { ...payload, leaseExpiresAt: now.getTime() },
    });
    assert.equal(expired.statusCode, 400);

    const malformed = await context.app.inject({
      method: "POST",
      url: "/device-canvas/turn-credentials",
      headers: { authorization: `Bearer ${owner.accessToken}` },
      payload: { ...payload, operationId: "not an opaque id", extra: true },
    });
    assert.equal(malformed.statusCode, 400);
  });

  it("limits issuance per authenticated user", async () => {
    context = await createTestApp({ deviceCanvasTurnService: turnService() });
    const user = await context.createUser();
    const bridgeId = await registerBridge(context.app, user.accessToken);
    const request = {
      method: "POST" as const,
      url: "/device-canvas/turn-credentials",
      headers: { authorization: `Bearer ${user.accessToken}` },
      payload: {
        bridgeId,
        operationId: "operation_1",
        leaseExpiresAt: now.getTime() + 60_000,
      },
    };

    for (let index = 0; index < 12; index += 1) {
      assert.equal((await context.app.inject(request)).statusCode, 200);
    }
    assert.equal((await context.app.inject(request)).statusCode, 429);
  });
});

async function registerBridge(app: FastifyInstance, accessToken: string): Promise<string> {
  const response = await app.inject({
    method: "POST",
    url: "/auth/bridges",
    headers: { authorization: `Bearer ${accessToken}` },
    payload: { name: "Test Bridge", platform: "macos" },
  });
  assert.equal(response.statusCode, 201);
  return response.json().id as string;
}
