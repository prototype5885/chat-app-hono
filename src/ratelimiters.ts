import type { Context } from "hono";
import { rateLimiter } from "hono-rate-limiter";

// keys
const ipAddressKey = (c: Context) => {
  return c.req.header("x-forwarded-for") ?? "";
};

const userIdKey = (c: Context) => {
  const { userID } = c.var as any;
  return userID ?? "";
};

// rate limiters
export const registerLogin = rateLimiter({
  windowMs: 15_000,
  limit: 3,
  keyGenerator: ipAddressKey,
});

export const createServer = rateLimiter({
  windowMs: 1_000,
  limit: 1,
  standardHeaders: false,
  keyGenerator: userIdKey,
});

export const createChannel = rateLimiter({
  windowMs: 1_000,
  limit: 1,
  standardHeaders: false,
  keyGenerator: userIdKey,
});

export const chatMessage = rateLimiter({
  windowMs: 3_000,
  limit: 3,
  standardHeaders: false,
  keyGenerator: userIdKey,
});

export const uploadAvatar = rateLimiter({
  windowMs: 60_000,
  limit: 4,
  keyGenerator: userIdKey,
});
