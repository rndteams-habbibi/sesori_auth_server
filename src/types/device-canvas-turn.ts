import { z } from "zod";
import { bridgeIdSchema } from "../models/bridge.js";

export const MAX_DEVICE_CANVAS_TURN_URLS = 8;
export const MAX_DEVICE_CANVAS_TURN_URL_LENGTH = 2_048;
export const MAX_DEVICE_CANVAS_TURN_OPERATION_ID_LENGTH = 128;

const canonicalTurnUrlPattern = /^(turns?):([a-z0-9.-]+):([1-9][0-9]{0,4})\?transport=(udp|tcp)$/;
const dnsLabelPattern = /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/;
const ipv4NumberLabelPattern = /^(?:[0-9]+|0x[0-9a-f]*)$/;

export function isCanonicalProductionTurnUrl(value: string): boolean {
  if (value.length === 0 || value.length > MAX_DEVICE_CANVAS_TURN_URL_LENGTH) {
    return false;
  }

  const match = canonicalTurnUrlPattern.exec(value);
  if (!match) {
    return false;
  }

  const [, scheme, host, portValue, transport] = match;
  const port = Number(portValue);
  if (!Number.isSafeInteger(port) || port > 65_535 || String(port) !== portValue) {
    return false;
  }
  if (scheme === "turns" && transport !== "tcp") {
    return false;
  }

  const labels = host.split(".");
  return (
    host.length <= 253 &&
    labels.length >= 2 &&
    labels.every((label) => dnsLabelPattern.test(label)) &&
    !labels.every((label) => ipv4NumberLabelPattern.test(label))
  );
}

export const deviceCanvasTurnUrlsEnvironmentSchema = z.string().transform((value, ctx) => {
  const urls = value.split(",");
  if (
    urls.length === 0 ||
    urls.length > MAX_DEVICE_CANVAS_TURN_URLS ||
    urls.some((url) => !isCanonicalProductionTurnUrl(url)) ||
    new Set(urls).size !== urls.length
  ) {
    ctx.addIssue({
      code: "custom",
      message: "must contain 1-8 unique canonical DNS TURN URLs separated by commas",
    });
    return z.NEVER;
  }
  return urls;
});

export const deviceCanvasTurnSharedSecretSchema = z
  .string()
  .regex(/^[A-Za-z0-9_-]{43,256}$/, "must be a 43-256 character base64url token");

export const deviceCanvasTurnOperationIdSchema = z
  .string()
  .min(1)
  .max(MAX_DEVICE_CANVAS_TURN_OPERATION_ID_LENGTH)
  .regex(/^[A-Za-z0-9_-]+$/);

export const issueDeviceCanvasTurnCredentialsBodySchema = z
  .object({
    bridgeId: bridgeIdSchema,
    operationId: deviceCanvasTurnOperationIdSchema,
    leaseExpiresAt: z.number().int().positive().safe(),
  })
  .strict();

export type IssueDeviceCanvasTurnCredentialsBody = z.infer<typeof issueDeviceCanvasTurnCredentialsBodySchema>;

export type DeviceCanvasTurnConfiguration = {
  urls: string[];
  username: string;
  credential: string;
  expiresAt: number;
};
