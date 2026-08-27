import { createHmac } from "node:crypto";
import { BadRequestError } from "../lib/errors.js";
import {
  isCanonicalProductionTurnUrl,
  MAX_DEVICE_CANVAS_TURN_URLS,
  deviceCanvasTurnOperationIdSchema,
  deviceCanvasTurnSharedSecretSchema,
  type DeviceCanvasTurnConfiguration,
  type IssueDeviceCanvasTurnCredentialsBody,
} from "../types/device-canvas-turn.js";

export class DeviceCanvasTurnService {
  readonly #urls: string[];
  readonly #sharedSecret: string;
  readonly #credentialTtlSeconds: number;
  readonly #now: () => Date;

  constructor(options: { urls: string[]; sharedSecret: string; credentialTtlSeconds: number; now?: () => Date }) {
    if (
      options.urls.length === 0 ||
      options.urls.length > MAX_DEVICE_CANVAS_TURN_URLS ||
      options.urls.some((url) => !isCanonicalProductionTurnUrl(url)) ||
      new Set(options.urls).size !== options.urls.length
    ) {
      throw new TypeError("Device Canvas TURN URLs are invalid");
    }
    if (!deviceCanvasTurnSharedSecretSchema.safeParse(options.sharedSecret).success) {
      throw new TypeError("Device Canvas TURN shared secret is invalid");
    }
    if (
      !Number.isSafeInteger(options.credentialTtlSeconds) ||
      options.credentialTtlSeconds < 60 ||
      options.credentialTtlSeconds > 300
    ) {
      throw new RangeError("Device Canvas TURN credential TTL must be between 60 and 300 seconds");
    }

    this.#urls = [...options.urls];
    this.#sharedSecret = options.sharedSecret;
    this.#credentialTtlSeconds = options.credentialTtlSeconds;
    this.#now = options.now ?? (() => new Date());
  }

  issue(
    input: Pick<IssueDeviceCanvasTurnCredentialsBody, "operationId" | "leaseExpiresAt">,
  ): DeviceCanvasTurnConfiguration {
    if (!deviceCanvasTurnOperationIdSchema.safeParse(input.operationId).success) {
      throw new BadRequestError({ debugMessage: "Invalid Device Canvas TURN operation identifier" });
    }

    const now = this.#now();
    const nowSeconds = Math.floor(now.getTime() / 1_000);
    const leaseExpirySeconds = Math.floor(input.leaseExpiresAt / 1_000);
    const expiresAtSeconds = Math.min(leaseExpirySeconds, nowSeconds + this.#credentialTtlSeconds);
    if (!Number.isSafeInteger(leaseExpirySeconds) || expiresAtSeconds <= nowSeconds) {
      throw new BadRequestError({ debugMessage: "Device Canvas TURN lease has already expired" });
    }

    const username = `${expiresAtSeconds}:${input.operationId}`;
    const credential = createHmac("sha1", this.#sharedSecret).update(username, "utf8").digest("base64");
    return {
      urls: [...this.#urls],
      username,
      credential,
      expiresAt: expiresAtSeconds * 1_000,
    };
  }
}
