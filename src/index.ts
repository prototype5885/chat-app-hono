import { access, readFile, stat } from "node:fs/promises";
import { join } from "node:path";
import { randomBytes } from "node:crypto";
import process from "node:process";
import { setTimeout } from "timers/promises";
import { Hono } from "hono";
import { serve } from "@hono/node-server";
import { serveStatic } from "@hono/node-server/serve-static";
import { deleteCookie, getCookie } from "hono/cookie";
import { bodyLimit } from "hono/body-limit";
import * as argon2 from "argon2";
import { streamSSE } from "hono/streaming";
import { poweredBy } from "hono/powered-by";
import { timeout } from "hono/timeout";
import {
  MAX_ATTACHMENT_COUNT,
  PATH_AVATARS,
  TOKEN_COOKIE_NAME,
} from "./constants.ts";
import { zValidator } from "@hono/zod-validator";
import * as s from "./schemas.ts";
import * as sessions from "./sessions.ts";
import { db, initDatabase } from "./database.ts";
import { ulid } from "ulid";
import { z } from "zod";
import {
  authUser,
  hasChannelAccess,
  hasServerAccess,
  isChannelOwner,
  isServerOwner,
} from "./middlewares.ts";
import { generateResizedAvatar, saveAvatar } from "./media.ts";
import { getAttachmentFolder, saveAttachment } from "./attachments.ts";
import {
  deleteTokenFromDatabase,
  delTokenCookieHeaders,
  expiredTokenDeleter,
  generateToken,
  insertTokenInDatabase,
  setTokenCookieHeaders,
} from "./token.ts";
import * as rl from "./ratelimiters.ts";
import "dotenv/config";

// env
const envSchema = z.object({
  ADDRESS: z.string().default("127.0.0.1"),
  PORT: z.coerce.number().default(1848),
  CORS_ORIGIN: z.string().optional(),
  PRINT_REQUESTS: z.stringbool().default(true),
});

const env = envSchema.parse(process.env);

// start server
initDatabase();
expiredTokenDeleter();

const app = new Hono();

// middlewares
if (env.CORS_ORIGIN) {
  const { cors } = await import("hono/cors");
  app.use(
    "*",
    cors({
      origin: env.CORS_ORIGIN,
      credentials: true,
    }),
  );
}
app.use(poweredBy());
app.use(timeout(10_000));
app.use(bodyLimit({ maxSize: 20 * 1024 * 1024 })); // limit body size to 20 mb
if (env.PRINT_REQUESTS) {
  const { logger } = await import("hono/logger");
  app.use(logger());
}

// endpoints
app.get("/api/v1/test", (c) => {
  return c.text("Hello Hono!");
});

app.get("/api/v1/test_auth", authUser, (c) => {
  const { userID } = c.var;
  return c.text(`Hello ${userID}!`);
});

app.get("/api/v1/session", authUser, (c) => {
  const { userID } = c.var;
  const sessionID = randomBytes(16).toString("hex");

  return streamSSE(c, async (stream) => {
    await stream.writeSSE({ event: "session_id", data: sessionID });

    const handler = async (e: Event) => {
      const customEvent = e as CustomEvent<{ event: string; data: object }>;
      const payload = customEvent.detail;

      await stream.writeSSE({
        event: payload.event,
        data: JSON.stringify(payload.data),
      });
    };

    sessions.addSession(sessionID, userID);
    sessions.eventBus.addEventListener(sessionID, handler);

    stream.onAbort(() => {
      sessions.eventBus.removeEventListener(sessionID, handler);
      sessions.removeSession(sessionID, userID);
    });

    // do a ping every min
    while (true) {
      await stream.sleep(60_000);
      await stream.write(":\n\n");
    }
  });
});

// register_user
app.post(
  "/api/v1/user/register",
  rl.registerLogin,
  zValidator(
    "form",
    z
      .object({
        username: s.UsernameSchema,
        password: s.PasswordSchema,
        password_repeat: s.PasswordSchema,
      })
      .refine((data) => data.password === data.password_repeat, {
        message: "Passwords do not match",
        path: ["password_repeat"],
      }),
  ),
  async (c) => {
    const { username, password } = c.req.valid("form");
    const hashedPassword = await argon2.hash(password);
    try {
      const q = db.prepare(`
        INSERT INTO users (id, username, display_name, password)
        VALUES (?, ?, ?, ?)
      `);
      q.run(ulid(), username, username, hashedPassword);
    } catch (e: unknown) {
      if (
        e &&
        typeof e === "object" &&
        "code" in e &&
        "errcode" in e &&
        e.code === "ERR_SQLITE_ERROR" &&
        e.errcode === 2067
      ) {
        return c.text("User with same username already exists", 409);
      }
      throw e;
    }
    return c.body(null, 200);
  },
);

// login_user
app.post(
  "/api/v1/user/login",
  rl.registerLogin,
  zValidator(
    "form",
    z.object({
      username: s.UsernameSchema,
      password: s.PasswordSchema,
    }),
  ),
  async (c) => {
    const { username, password } = c.req.valid("form");

    const row = db
      .prepare("SELECT id, password FROM users WHERE username = ?")
      .get(username);
    if (!row) {
      // await delay(Math.random() * 1800 + 200, { persistent: false });
      await setTimeout(Math.random() * 1800 + 200);
      return c.text("Bad login", 401);
    }

    const dataSchema = z.object({
      id: z.ulid(),
      password: z.string(),
    });
    const data = dataSchema.parse(row);

    const isMatch = await argon2.verify(data.password, password);
    if (!isMatch) {
      await setTimeout(Math.random() * 1800 + 200);
      return c.text("Bad login", 401);
    }

    const token = generateToken();
    insertTokenInDatabase(data.id, token);
    const setCookieHeader = setTokenCookieHeaders(token);
    c.header("Set-Cookie", setCookieHeader);

    return c.body(null, 200);
  },
);

// logout_user
app.get("/api/v1/user/logout", authUser, (c) => {
  const token = getCookie(c, TOKEN_COOKIE_NAME);
  if (token) {
    deleteTokenFromDatabase(token);
    const setCookieHeader = delTokenCookieHeaders();
    c.header("Set-Cookie", setCookieHeader);
    return c.body(null, 204);
  } else {
    return c.body(null, 400);
  }
});

// delete_user
app.delete("/api/v1/user/delete", authUser, (c) => {
  const { userID } = c.var;
  db.prepare("DELETE FROM users WHERE id = ?").run(userID);
  deleteCookie(c, TOKEN_COOKIE_NAME);
  return c.body(null, 204);
});

// get_user_id
app.get("/api/v1/user_id", authUser, (c) => {
  const { userID } = c.var;
  return c.text(userID);
});

// get_user_info
app.get("/api/v1/user", authUser, (c) => {
  const { userID } = c.var;

  const q = db.prepare(`
    SELECT id, username, display_name, picture, custom_status
    FROM users
    WHERE id = ?
  `);
  const row = q.get(userID);

  if (!row) {
    return c.text("User not found", 404);
  }

  const user = s.UserResponseSchema.parse({
    ...row,
    online: sessions.isOnline(userID),
  });
  return c.json(user);
});

// update_user_info
app.patch(
  "/api/v1/user",
  authUser,
  zValidator(
    "form",
    z.object({
      display_name: s.DisplayNameSchema.optional(),
    }),
  ),
  (c) => {
    const { userID } = c.var;
    const data = c.req.valid("form");

    try {
      db.exec("BEGIN");
      if (data.display_name) {
        const q = db.prepare("UPDATE users SET display_name = ? WHERE id = ?");
        q.run(data.display_name, userID);
      }
      db.exec("COMMIT");
    } catch (err) {
      db.exec("ROLLBACK");
      throw err;
    }

    const responseData = s.UserEditResponseSchema.parse({
      id: userID,
      ...data,
    });

    sessions.emit(userID, {
      event: "self_user_info",
      data: responseData,
    });

    sessions.emitToServersUserisOn(userID, {
      event: "user_info",
      data: responseData,
    });

    return c.json(responseData);
  },
);

// upload_user_avatar
app.post("/api/v1/user/upload/avatar", authUser, rl.uploadAvatar, async (c) => {
  const { userID } = c.var;
  const body = await c.req.parseBody();
  const file = body["file"];

  if (!(file instanceof File)) {
    return c.text("No file provided or invalid form data", 400);
  }

  try {
    const fileName = await saveAvatar(file);

    const q = db.prepare("UPDATE users SET picture = ? WHERE id = ?");
    q.run(fileName, userID);

    const data = s.UserAvatarResponseSchema.parse({
      id: userID,
      picture: fileName,
    });

    sessions.emit(userID, {
      event: "self_user_info",
      data: data,
    });

    sessions.emitToServersUserisOn(userID, {
      event: "user_info",
      data: data,
    });

    return c.text(fileName);
  } catch (e) {
    console.error(e);
    return c.text("Failed to process avatar", 500);
  }
});

// create_server
app.post(
  "/api/v1/server",
  authUser,
  rl.createServer,
  zValidator(
    "json",
    z.object({
      name: s.ServerNameSchema,
    }),
  ),
  (c) => {
    const { userID } = c.var;
    const { name } = c.req.valid("json");

    const serverID = ulid();
    const channelID = ulid();

    try {
      db.exec("BEGIN");
      {
        const q = db.prepare(`
          INSERT INTO servers (id, owner_id, name)
          VALUES (?, ?, ?)
        `);
        q.run(serverID, userID, name);
      }
      {
        const q = db.prepare(`
          INSERT INTO channels (id, server_id, name)
          VALUES (?, ?, ?)
        `);
        q.run(channelID, serverID, "Default channel");
      }
      db.exec("COMMIT");
    } catch (err) {
      db.exec("ROLLBACK");
      throw err;
    }

    const q = db.prepare("SELECT * FROM servers WHERE id = ?");
    const row = q.get(serverID);

    const server = s.ServerSchema.parse(row);
    return c.json(server);
  },
);

// get_server_info
app.get("/api/v1/server/:serverID", authUser, (c) => {
  const { serverID } = c.req.param();
  const { userID } = c.var;

  const q = db.prepare("SELECT * FROM servers WHERE id = ? AND owner_id = ?");
  const row = q.get(serverID, userID);

  if (!row) {
    return c.text(`You don't own any server with ID ${serverID}`, 403);
  }

  const server = s.ServerSchema.parse(row);
  return c.json(server);
});

// update_server_info
app.patch(
  "/api/v1/server/:serverID",
  authUser,
  isServerOwner,
  zValidator(
    "form",
    z.object({
      name: s.ServerNameSchema.optional(),
    }),
  ),
  (c) => {
    const { serverID } = c.req.param();
    const { userID } = c.var;
    const { name } = c.req.valid("form");

    try {
      db.exec("BEGIN");
      if (name) {
        const q = db.prepare(`
          UPDATE servers SET name = ?
          WHERE id = ? AND owner_id = ?
        `);
        q.run(name, serverID, userID);
      }
      db.exec("COMMIT");
    } catch (err) {
      db.exec("ROLLBACK");
      throw err;
    }

    const q = db.prepare("SELECT * FROM servers WHERE id = ?");
    const row = q.get(serverID);
    const server = s.ServerSchema.parse(row);

    sessions.emitToServerList(serverID, {
      event: "server_info",
      data: server,
    });

    return c.json(server);
  },
);

// upload_server_avatar
app.post(
  "/api/v1/server/:serverID/upload/avatar",
  authUser,
  rl.uploadAvatar,
  isServerOwner,
  async (c) => {
    const { serverID } = c.req.param();
    const { userID } = c.var;

    const body = await c.req.parseBody();
    const file = body["file"];

    if (!(file instanceof File)) {
      return c.text("No file provided or invalid form data", 400);
    }

    let fileName = "";
    try {
      fileName = await saveAvatar(file);
    } catch {
      return c.text("Failed to process avatar", 500);
    }

    const q = db.prepare(`
      UPDATE servers SET picture = ?
      WHERE id = ? AND owner_id = ? RETURNING *
    `);
    const row = q.get(fileName, serverID, userID);

    const server = s.ServerSchema.parse(row);
    sessions.emitToServerList(serverID, {
      event: "server_info",
      data: server,
    });

    return c.text(fileName);
  },
);

// get_servers
app.get("/api/v1/servers", authUser, (c) => {
  const { userID } = c.var;

  const q = db.prepare(`
    SELECT s.* FROM servers s WHERE s.owner_id = :u_id
    UNION
    SELECT s.* FROM servers s
    JOIN server_members m ON s.id = m.server_id
    WHERE m.member_id = :u_id
  `);
  const rows = q.all({ u_id: userID });

  const servers = z.array(s.ServerSchema).parse(rows);
  return c.json(servers);
});

// delete_server
app.delete("/api/v1/server/:serverID", authUser, isServerOwner, (c) => {
  const { userID } = c.var;
  const { serverID } = c.req.param();

  // need to emit event before deletion as it would be no longer possible to get affected clients after
  sessions.emitToServerList(serverID, {
    event: "delete_server",
    data: { id: serverID },
  });

  const q = db.prepare("DELETE FROM servers WHERE id = ? AND owner_id = ?");
  q.run(serverID, userID);

  return c.body(null, 202);
});

// create_channel
app.post(
  "/api/v1/server/:serverID/channel",
  authUser,
  rl.createChannel,
  isServerOwner,
  zValidator(
    "json",
    z.object({
      name: s.ChannelNameSchema,
    }),
  ),
  (c) => {
    const { serverID } = c.req.param();
    const data = c.req.valid("json");
    const channelID = ulid();

    const q = db.prepare(`
      INSERT INTO channels (id, server_id, name)
      VALUES (?, ?, ?)
    `);
    q.run(channelID, serverID, data.name);

    const channel = s.ChannelSchema.parse({
      id: channelID,
      server_id: serverID,
      name: data.name,
    });

    sessions.emit(serverID, {
      event: "create_channel",
      data: channel,
    });

    return c.body(null, 202);
  },
);

// get_channel_info
app.get("/api/v1/channel/:channelID", authUser, isChannelOwner, (c) => {
  const { channelID } = c.req.param();

  const q = db.prepare("SELECT * FROM channels WHERE id = ?");
  const row = q.get(channelID);

  const channel = s.ChannelSchema.parse(row);
  return c.json(channel);
});

// update_channel_info
app.patch(
  "/api/v1/channel/:channelID",
  authUser,
  isChannelOwner,
  zValidator(
    "form",
    z.object({
      name: s.ChannelNameSchema.optional(),
    }),
  ),
  (c) => {
    const { channelID } = c.req.param();
    const data = c.req.valid("form");

    try {
      db.exec("BEGIN");
      if (data.name) {
        const q = db.prepare("UPDATE channels SET name = ? WHERE id = ?");
        q.run(data.name, channelID);
      }
      db.exec("COMMIT");
    } catch (err) {
      db.exec("ROLLBACK");
      throw err;
    }

    const q = db.prepare("SELECT * FROM channels WHERE id = ?");
    const row = q.get(channelID);

    const channel = s.ChannelSchema.parse(row);

    sessions.emit(channel.server_id, {
      event: "modify_channel",
      data: channel,
    });

    return c.json(channel);
  },
);

// get_channels
app.get("/api/v1/server/:serverID/channels", authUser, hasServerAccess, (c) => {
  const { serverID } = c.req.param();

  const q = db.prepare("SELECT * FROM channels WHERE server_id = ?");
  const rows = q.all(serverID);

  const sessionID = c.req.header("Session-Id");
  if (sessionID) {
    sessions.setServer(sessionID, serverID);
  }

  const channels = z.array(s.ChannelSchema).parse(rows);
  return c.json(channels);
});

// delete_channel
app.delete("/api/v1/channel/:channelID", authUser, isChannelOwner, (c) => {
  const { userID } = c.var;
  const { channelID } = c.req.param();

  const q = db.prepare(`
      DELETE FROM channels WHERE id = ?
      RETURNING server_id
    `);
  const row = q.get(channelID);

  if (!row) {
    throw `Row was ${typeof row} while user ID ${userID} was trying to delete channel ID ${channelID}`;
  }

  const serverID = z.ulid().parse(row["server_id"]);
  sessions.emit(serverID, {
    event: "delete_channel",
    data: { id: channelID },
  });

  return c.body(null, 202);
});

// get_members
app.get("/api/v1/server/:serverID/members", authUser, hasServerAccess, (c) => {
  const { serverID } = c.req.param();

  const q = db.prepare(`
      SELECT u.id, u.username, u.display_name, u.picture, u.custom_status
      FROM users u JOIN servers s ON s.owner_id = u.id WHERE s.id = :s_id
      UNION
      SELECT u.id, u.username, u.display_name, u.picture, u.custom_status
      FROM users u JOIN server_members sm ON sm.member_id = u.id WHERE sm.server_id = :s_id
    `);

  const rows = q.all({ s_id: serverID }) as any[];

  for (const row of rows) {
    row["online"] = sessions.isOnline(row["id"]);
  }

  const members = z.array(s.UserResponseSchema).parse(rows);
  return c.json(members);
});

// create_message
app.post(
  "/api/v1/channel/:channelID/message",
  authUser,
  rl.chatMessage,
  hasChannelAccess,
  zValidator(
    "form",
    z.object({
      message: s.MessageTextSchema,
    }),
  ),
  async (c) => {
    const { userID } = c.var;
    const { channelID } = c.req.param();
    const { message } = c.req.valid("form");

    const body = await c.req.parseBody({ all: true });
    const value = body["files"];

    const files = Array.isArray(value)
      ? value.filter((item): item is File => item instanceof File)
      : value instanceof File
        ? [value]
        : [];

    if (files.length > MAX_ATTACHMENT_COUNT) {
      return c.body(
        `You can't upload more than ${MAX_ATTACHMENT_COUNT} attachments in a message`,
        400,
      );
    }

    const attachments: z.infer<typeof s.AttachmentSchema>[] = [];
    for (const file of files) {
      const fileName = await saveAttachment(file);
      attachments.push(
        s.AttachmentSchema.parse({
          name: file.name,
          file: fileName,
        }),
      );
    }

    const attachmentsCount = attachments.length > 0 ? attachments.length : null;

    const messageID = ulid();

    try {
      db.exec("BEGIN");
      {
        const q = db.prepare(`
          INSERT INTO messages (id, sender_id, channel_id, message, attachment_count)
          VALUES (?, ?, ?, ?, ?)
        `);
        q.run(messageID, userID, channelID, message, attachmentsCount);
      }
      {
        if (attachmentsCount) {
          const q = db.prepare(`
            INSERT INTO attachments (message_id, channel_id, name, file)
            VALUES (?, ?, ?, ?)
          `);
          for (const attachment of attachments) {
            q.run(messageID, channelID, attachment.name, attachment.file);
          }
        }
      }
      db.exec("COMMIT");
    } catch (err) {
      db.exec("ROLLBACK");
      throw err;
    }

    const row = db
      .prepare("SELECT display_name, picture FROM users WHERE id = ?")
      .get(userID) as any;

    const data = s.MessageResponseSchema.parse({
      id: messageID,
      sender_id: userID,
      channel_id: channelID,
      message: message,
      display_name: row["display_name"],
      picture: row["picture"],
      attachments: attachmentsCount !== null ? attachments : null,
    });

    sessions.emit(channelID, {
      event: "create_message",
      data: data,
    });

    return c.body(null, 202);
  },
);

// edit_message
app.patch(
  "/api/v1/message/:messageID",
  authUser,
  rl.chatMessage,
  zValidator(
    "json",
    z.object({
      message: s.MessageTextSchema,
    }),
  ),
  (c) => {
    const { userID } = c.var;
    const { messageID } = c.req.param();
    const { message } = c.req.valid("json");

    const q = db.prepare(`
      UPDATE messages SET message = ?, edited = CURRENT_TIMESTAMP
      WHERE id = ? AND sender_id = ?
      RETURNING id, sender_id, channel_id, message, edited
    `);

    const row = q.get(message, messageID, userID);
    if (!row) {
      return c.text(`Not authorised to edit message ID ${messageID}`, 403);
    }

    const messageRes = s.MessageSchema.parse(row);
    sessions.emit(messageRes.channel_id, {
      event: "edit_message",
      data: messageRes,
    });

    return c.body(null, 202);
  },
);

// delete_message
app.delete("/api/v1/message/:messageID", authUser, rl.chatMessage, (c) => {
  const { userID } = c.var;
  const { messageID } = c.req.param();

  const q = db.prepare(`
    DELETE FROM messages
    WHERE id = ? AND sender_id = ?
    RETURNING channel_id
  `);
  const row = q.get(messageID, userID);

  if (!row) {
    return c.text(`Not authorised to delete message ID ${messageID}`, 403);
  }

  const channelID = z.ulid().parse(row["channel_id"]);
  sessions.emit(channelID, {
    event: "delete_message",
    data: { id: messageID },
  });

  return c.body(null, 202);
});

// get_messages
app.get(
  "/api/v1/channel/:channelID/messages",
  authUser,
  hasChannelAccess,
  zValidator(
    "query",
    z.object({
      messageID: z.ulid().optional(),
      direction: z.enum(["before", "after"]).optional(),
    }),
  ),
  (c) => {
    const { channelID } = c.req.param();
    const { messageID, direction } = c.req.valid("query");

    const limit = 100;
    let rows: any[];

    if (messageID && direction === "after") {
      // fetch newer messages scrolling down
      const q = db.prepare(`
        SELECT m.*, u.display_name, u.picture FROM messages m
        JOIN users u ON m.sender_id = u.id
        WHERE m.channel_id = :c_id AND m.id > :m_id
        ORDER BY m.id ASC LIMIT :limit
      `);
      rows = q.all({ c_id: channelID, m_id: messageID, limit: limit });
    } else if (messageID && direction === "before") {
      // fetch older messages scrolling up
      const q = db.prepare(`
        SELECT m.*, u.display_name, u.picture FROM messages m
        JOIN users u ON m.sender_id = u.id
        WHERE m.channel_id = :c_id AND m.id < :m_id
        ORDER BY m.id DESC LIMIT :limit
      `);
      rows = q.all({ c_id: channelID, m_id: messageID, limit: limit });
    } else {
      // fetch last messages
      const q = db.prepare(`
        SELECT m.*, u.display_name, u.picture FROM messages m
        JOIN users u ON m.sender_id = u.id
        WHERE m.channel_id = :c_id
        ORDER BY m.id DESC LIMIT :limit
      `);
      rows = q.all({ c_id: channelID, limit: limit });
    }

    const attachmentQuery = db.prepare(
      "SELECT name, file FROM attachments WHERE message_id = ?",
    );
    rows.forEach((row) => {
      const attachmentCount = z.coerce
        .number()
        .default(0)
        .parse(row["attachment_count"]);
      if (attachmentCount > 0) {
        const attachmentRows = attachmentQuery.all(z.ulid().parse(row["id"]));
        row["attachments"] = z.array(s.AttachmentSchema).parse(attachmentRows);
      }
    });

    const messages = z.array(s.MessageResponseSchema).parse(rows);

    // subscribe for events if first request
    const sessionID = c.req.header("Session-Id");
    if (sessionID && !messageID) {
      sessions.setChannel(sessionID, channelID);
    }

    return c.json(messages);
  },
);

// typing
app.post(
  "/api/v1/channel/:channelID/typing/:value",
  authUser,
  hasChannelAccess,
  zValidator("param", z.object({ value: z.enum(["start", "stop"]) })),
  (c) => {
    const { userID } = c.var;
    const { channelID } = c.req.param();
    const { value } = c.req.valid("param");

    let data;
    if (value === "start") {
      const row = db
        .prepare("SELECT display_name FROM users WHERE id = ?")
        .get(userID);
      const displayName = s.DisplayNameSchema.parse(row!["display_name"]);

      data = { action: "start", id: userID, display_name: displayName };
    } else {
      data = { action: "stop", id: userID };
    }

    sessions.emit(channelID, {
      event: "typing",
      data: data,
    });

    return c.body(null, 202);
  },
);

// serve_avatars
const pendingResizes = new Map();
app.get(
  "/avatars/:name{[a-f0-9]{64}\\.webp$}",
  zValidator(
    "query",
    z.object({
      size: z.enum(["80", "96"]).optional(),
    }),
  ),
  authUser,
  async (c) => {
    const { name } = c.req.param();
    const { size } = c.req.valid("query");

    const headers = { "Cache-Control": "public, max-age=2592000, immutable" };
    const originalFilepath = `${PATH_AVATARS}/${name}`;

    function rethrowIfUnknownError(error: unknown) {
      // rethrow if error was not file not found error
      if (!(
        error instanceof Error &&
        "code" in error &&
        error.code === "ENOENT"
      )) {
        throw error;
      }
    }

    // return original avatar file
    if (!size) {
      try {
        const data = await readFile(originalFilepath);
        return new Response(data, { headers: headers });
      } catch (e) {
        rethrowIfUnknownError(e);
        return c.notFound();
      }
    }

    // return resized avatar file
    const resizedFilePath = `${PATH_AVATARS}/${size}/${name}`;
    try {
      const data = await readFile(resizedFilePath);
      return new Response(data, { headers: headers });
    } catch (e) {
      rethrowIfUnknownError(e);
    }

    // if requested a resized avatar but it wasn't found,
    // and then the original of it wasn't found either,
    // no point continuing with generating resized variant
    try {
      await access(originalFilepath);
      // TODO maybe stat is better?
      // await stat(originalFilepath);
    } catch (e) {
      rethrowIfUnknownError(e);
      return c.notFound();
    }

    // this works as an async lock to prevent generating resized avatar file
    // for the same avatar multiple times if multiple users are requesting generation
    // at the same time
    const lockKey = `${size}/${name}`;
    let resizePromise = pendingResizes.get(lockKey);

    if (!resizePromise) {
      resizePromise = (async () => {
        try {
          // skip the generation for next user in queue if it
          // has been generated already by the previous user
          await access(resizedFilePath);
        } catch {
          await generateResizedAvatar(name, size);
        } finally {
          pendingResizes.delete(lockKey);
        }
      })();

      pendingResizes.set(lockKey, resizePromise);
    }

    await resizePromise;

    const data = await readFile(resizedFilePath);
    return new Response(data, { headers });
  },
);

// get_attachment
app.get(
  "/attachments/:fileName{[a-f0-9]{64}\..+}",
  authUser,
  serveStatic({
    root: "./",
    rewriteRequestPath: (path) => {
      const fileName = path.split("/").pop()!;
      return "/" + join(getAttachmentFolder(fileName), fileName);
    },
    onFound: (_path, c) => {
      c.header("Cache-Control", "public, max-age=2592000, immutable");
    },
  }),
);

app.get(
  "/svelte/*",
  serveStatic({
    root: "./public/svelte/dist",
    rewriteRequestPath: (path: any) => path.replace(/^\/svelte/, ""),
  }),
);

app.get(
  "/flutter/*",
  serveStatic({
    root: "./public/flutter/web",
    rewriteRequestPath: (path: any) => path.replace(/^\/flutter/, ""),
  }),
);

console.log(`Hosting server on http://${env.ADDRESS}:${env.PORT}`);

serve({
  hostname: env.ADDRESS,
  port: env.PORT,
  fetch: app.fetch,
});

// handling shutdown
const handleShutdown = (signal: string) => {
  console.warn(`\nReceived signal ${signal}`);
  console.log("Closing database...");
  db.close();
  console.log("Exiting...");
  process.exit(0);
};

process.on("SIGINT", () => handleShutdown("SIGINT"));
// process.on("SIGTERM", () => handleShutdown("SIGTERM"));
