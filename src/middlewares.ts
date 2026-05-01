import { deleteCookie, getCookie } from "hono/cookie";
import { createMiddleware } from "hono/factory";
import { verify } from "hono/jwt";
import { z } from "zod";
import { type JWTPayload } from "hono/utils/jwt/types";
import { db } from "./database.js";
import { JWT_SECRET } from "./index.js";
import * as userCache from "./cache.js";
import { COOKIE_LIFETIME } from "./constants.js";
import { setJwtCookie } from "./helpers.js";
import { LRUCache } from "lru-cache/raw";

const jwtCache = new LRUCache<string, JWTPayload>({
  max: 1000,
  ttl: 1000 * 60, // 1 min
});

export const authUser = createMiddleware<{
  Variables: {
    userID: string;
  };
}>(async (c, next) => {
  const token = getCookie(c, "token");
  if (!token) return c.text("No token", 401);

  let payload: JWTPayload;
  try {
    const result = jwtCache.get(token);
    if (result) {
      payload = result;
    } else {
      payload = await verify(token, JWT_SECRET, "HS256");
      jwtCache.set(token, payload);
    }
  } catch (err: any) {
    deleteCookie(c, "token");
    return c.text(err.name, 401);
  }

  const userID = payload["user_id"];
  if (typeof userID !== "string") {
    deleteCookie(c, "token");
    return c.text("No userID in JWT payload", 401);
  }

  try {
    const { banned } = userCache.get(userID);
    if (banned) {
      return c.text("User is banned", 401);
    }
  } catch {
    deleteCookie(c, "token");
    return c.text("User ID from JWT doesn't exist in database", 401);
  }

  const difference = payload.exp! * 1000 - Date.now();
  const differenceDays = difference / 1000 / 60 / 60 / 24;
  if (differenceDays < COOKIE_LIFETIME - 1) {
    await setJwtCookie(c, userID);
  }

  c.set("userID", userID);
  await next();
});

export const isServerOwner = createMiddleware<{
  Variables: {
    userID: string | undefined;
  };
}>(async (c, next) => {
  // grab userID from previous authUser middleware
  const { userID } = c.var;
  if (!userID) {
    throw new Error("authUser middleware must run before isServerOwner");
  }

  // grab serverID from path parameter
  const result = z.ulid().safeParse(c.req.param("serverID"));
  if (!result.success) {
    return c.json(result.error, 400);
  }
  const serverID = result.data;

  const q = db.prepare(`
    SELECT EXISTS(
      SELECT 1 FROM servers WHERE id = ? AND owner_id = ?
    ) as result
  `);

  const { result: isOwner } = q.get(serverID, userID) as unknown as {
    result: boolean;
  };

  if (!isOwner) {
    return c.text(`You don't own server ID ${serverID}`, 403);
  }

  await next();
});

export const hasServerAccess = createMiddleware<{
  Variables: {
    userID: string | undefined;
  };
}>(async (c, next) => {
  // grab userID from previous authUser middleware
  const { userID } = c.var;
  if (!userID) {
    throw new Error("authUser middleware must run before hasServerAccess");
  }

  // grab serverID from path parameter
  const result = z.ulid().safeParse(c.req.param("serverID"));
  if (!result.success) {
    return c.json(result.error, 400);
  }
  const serverID = result.data;

  const q = db.prepare(`
    SELECT EXISTS (
      SELECT 1 FROM server_members WHERE server_id = :s_id AND member_id = :u_id
      UNION
      SELECT 1 FROM servers WHERE id = :s_id AND owner_id = :u_id
    ) as result
  `);

  const { result: hasAccess } = q.get({
    s_id: serverID,
    u_id: userID,
  }) as unknown as {
    result: boolean;
  };

  if (!hasAccess) {
    return c.text(`You have no access to server ID ${serverID}`, 403);
  }

  await next();
});

export const isChannelOwner = createMiddleware<{
  Variables: {
    userID: string | undefined;
  };
}>(async (c, next) => {
  // grab userID from previous authUser middleware
  const { userID } = c.var;
  if (!userID) {
    throw new Error("authUser middleware must run before isChannelOwner");
  }

  // grab channelID from path parameter
  const result = z.ulid().safeParse(c.req.param("channelID"));
  if (!result.success) {
    return c.json(result.error, 400);
  }
  const channelID = result.data;

  const q = db.prepare(`
    SELECT EXISTS (
      SELECT 1 FROM channels
      JOIN servers ON channels.server_id = servers.id
      WHERE channels.id = ? AND servers.owner_id = ?
    ) as result
  `);

  const { result: isOwner } = q.get(channelID, userID) as unknown as {
    result: boolean;
  };

  if (!isOwner) {
    return c.text(`You don't own channel ID ${channelID}`, 403);
  }

  await next();
});

export const hasChannelAccess = createMiddleware<{
  Variables: {
    userID: string | undefined;
  };
}>(async (c, next) => {
  // grab userID from previous authUser middleware
  const { userID } = c.var;
  if (!userID) {
    throw new Error("authUser middleware must run before hasChannelAccess");
  }

  // grab channelID from path parameter
  const result = z.ulid().safeParse(c.req.param("channelID"));
  if (!result.success) {
    return c.json(result.error, 400);
  }
  const channelID = result.data;

  const q = db.prepare(`
    SELECT EXISTS (
      SELECT 1 FROM channels c
      JOIN servers s ON c.server_id = s.id
      LEFT JOIN server_members m ON s.id = m.server_id AND m.member_id = :u_id
      WHERE c.id = :c_id
      AND (s.owner_id = :u_id OR m.member_id IS NOT NULL)
    ) as result
  `);

  const { result: hasAccess } = q.get({
    c_id: channelID,
    u_id: userID,
  }) as unknown as {
    result: boolean;
  };

  if (!hasAccess) {
    return c.text(`You have no access to channel ID ${channelID}`, 403);
  }

  await next();
});
