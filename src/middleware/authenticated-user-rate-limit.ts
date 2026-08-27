import type { FastifyRequest } from "fastify";
import type { ClientIpRequest } from "../lib/client-ip.js";
import { accessTokenPayloadSchema } from "../models/jwt.js";
import type { TokenService } from "../services/token-service.js";

/**
 * Keys pre-auth route limits by verified account. Invalid or absent bearer
 * tokens fall back to the resolved client address and cannot consume another
 * account's allowance with a forged claim.
 */
export function buildAuthenticatedUserRateLimitKey(
  tokenService: TokenService,
  resolveClientIp: (request: ClientIpRequest) => string,
) {
  return (request: FastifyRequest): string => {
    const authorization = request.headers.authorization;
    if (!authorization?.startsWith("Bearer ")) {
      return resolveClientIp(request);
    }

    try {
      const claims = accessTokenPayloadSchema.safeParse(tokenService.verifyAccessToken(authorization.slice(7)));
      return claims.success ? `user:${claims.data.userId}` : resolveClientIp(request);
    } catch {
      return resolveClientIp(request);
    }
  };
}
