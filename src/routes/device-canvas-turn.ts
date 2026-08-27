import type { FastifyPluginAsync, FastifyReply, FastifyRequest } from "fastify";
import { BadRequestError, NotFoundError, UnauthenticatedError } from "../lib/errors.js";
import type { ClientIpRequest } from "../lib/client-ip.js";
import { buildAuthenticatedUserRateLimitKey } from "../middleware/authenticated-user-rate-limit.js";
import type { BridgeService } from "../services/bridge-service.js";
import type { DeviceCanvasTurnService } from "../services/device-canvas-turn-service.js";
import type { TokenService } from "../services/token-service.js";
import {
  issueDeviceCanvasTurnCredentialsBodySchema,
  type DeviceCanvasTurnConfiguration,
  type IssueDeviceCanvasTurnCredentialsBody,
} from "../types/device-canvas-turn.js";

const TURN_ISSUE_MAX_PER_MINUTE = 12;

export type DeviceCanvasTurnRouteOptions = {
  bridgeService: BridgeService;
  turnService: DeviceCanvasTurnService;
  tokenService: TokenService;
  resolveClientIp: (request: ClientIpRequest) => string;
  requireAuth: (request: FastifyRequest, reply: FastifyReply) => Promise<void>;
};

export const deviceCanvasTurnRoutes: FastifyPluginAsync<DeviceCanvasTurnRouteOptions> = async (fastify, opts) => {
  const issueRateLimit = {
    max: TURN_ISSUE_MAX_PER_MINUTE,
    timeWindow: "1 minute",
    allowList: () => false,
    keyGenerator: buildAuthenticatedUserRateLimitKey(opts.tokenService, opts.resolveClientIp),
  };

  fastify.post<{ Body: IssueDeviceCanvasTurnCredentialsBody; Reply: DeviceCanvasTurnConfiguration }>(
    "/device-canvas/turn-credentials",
    {
      config: { rateLimit: issueRateLimit },
      preHandler: opts.requireAuth,
    },
    async (request, reply) => {
      const bodyResult = issueDeviceCanvasTurnCredentialsBodySchema.safeParse(request.body);
      if (!bodyResult.success) {
        throw new BadRequestError({
          debugMessage: "Invalid Device Canvas TURN request",
          nestedError: bodyResult.error.issues,
        });
      }

      const userId = request.user?.userId;
      if (!userId) {
        throw new UnauthenticatedError();
      }
      if (!(await opts.bridgeService.isRegisteredForUser(userId, bodyResult.data.bridgeId))) {
        throw new NotFoundError({ debugMessage: "Device Canvas TURN bridge is unknown or revoked" });
      }

      const configuration = opts.turnService.issue(bodyResult.data);
      reply.header("Cache-Control", "no-store");
      return configuration;
    },
  );
};
