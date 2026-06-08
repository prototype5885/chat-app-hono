import { deleteCookie, getCookie } from "hono/cookie";
import { createMiddleware } from "hono/factory";
import { z } from "zod";
import { db } from "./database.ts";
import { TOKEN_COOKIE_NAME, TOKEN_LIFETIME_DAYS } from "./constants.ts";
import {
  deleteTokenFromDatabase,
  delTokenCookieHeaders,
  setTokenCookieHeaders,
  updateTokenExpInDatabase,
} from "./token.ts";
import { TokenSchema } from "./schemas.ts";

export const authUser = createMiddleware<{
  Variables: {
    userID: string;
  };
}>(async (c, next) => {
  const token = getCookie(c, TOKEN_COOKIE_NAME);
  if (!token) return c.text("No token", 401);

  const tokenResult = TokenSchema.safeParse(token);
  if (!tokenResult.success) {
    deleteCookie(c, TOKEN_COOKIE_NAME);
    return c.text("Invalid token", 401);
  }

  const row = db
    .prepare("SELECT user_id, expiration FROM tokens WHERE token = ?")
    .get(token);

  if (!row) {
    deleteCookie(c, TOKEN_COOKIE_NAME);
    return c.text("Token was not found in database", 401);
  }

  const userID = z.ulid().parse(row["user_id"]);
  const expiration = z.number().parse(row["expiration"]);

  {
    const row = db.prepare("SELECT banned FROM users WHERE id = ?").get(userID);

    if (!row) {
      throw `User ID ${userID} was not found in database during banned check`;
    }

    const banned = z.coerce.boolean().parse(row["banned"]);
    if (banned) {
      deleteTokenFromDatabase(token);
      return c.text("User is banned", 401);
    }
  }

  const difference = expiration - Math.floor(Date.now() / 1000);
  const differenceInDays = difference / 60 / 60 / 24;

  // if expired difference will be in minus
  if (differenceInDays < 0) {
    deleteTokenFromDatabase(token);
    const setCookieHeader = delTokenCookieHeaders();
    c.header("Set-Cookie", setCookieHeader);

    return c.text("Token has expired", 401);
  }

  // renew if it's been at least 1 day since token was issued
  if (differenceInDays < TOKEN_LIFETIME_DAYS - 1) {
    updateTokenExpInDatabase(token);
    const setCookieHeader = setTokenCookieHeaders(token);
    c.header("Set-Cookie", setCookieHeader);
  }

  c.set("userID", userID);
  await next();
  return c.body(null, 500);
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
  return c.body(null, 500);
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
  return c.body(null, 500);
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
  return c.body(null, 500);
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
  return c.body(null, 500);
});
