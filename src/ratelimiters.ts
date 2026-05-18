import type { Context, MiddlewareHandler } from "hono";
import { rateLimiter as honoRateLimiter } from "hono-rate-limiter";

// had to make this wrapper so rate limiter won't break
// static typing of path parameters
const wrapper = (config: any): MiddlewareHandler =>
  honoRateLimiter(config) as any;

// keys
const ipAddressKey = (c: Context) => {
  return c.req.header("x-forwarded-for") ?? "";
};

const userIdKey = (c: Context) => {
  const { userID } = c.var as any;
  return userID ?? "";
};

// rate limiters
export const registerLogin = wrapper({
  windowMs: 15_000,
  limit: 3,
  keyGenerator: ipAddressKey,
});

export const createServer = wrapper({
  windowMs: 1_000,
  limit: 1,
  standardHeaders: false,
  keyGenerator: userIdKey,
});

export const createChannel = wrapper({
  windowMs: 1_000,
  limit: 1,
  standardHeaders: false,
  keyGenerator: userIdKey,
});

export const chatMessage = wrapper({
  windowMs: 3_000,
  limit: 3,
  standardHeaders: false,
  keyGenerator: userIdKey,
});

export const uploadAvatar = wrapper({
  windowMs: 60_000,
  limit: 4,
  keyGenerator: userIdKey,
});
