import { existsSync } from "fs";
import { readFile } from "fs/promises";
import { join } from "path";
import { Hono } from "hono";
import { serve } from "@hono/node-server";
import { serveStatic } from "@hono/node-server/serve-static";
import { bodyLimit } from "hono/body-limit";
import { compress } from "hono/compress";
import { randomBytes } from "crypto";
import * as argon2 from "argon2";
import { streamSSE } from "hono/streaming";
import { deleteCookie } from "hono/cookie";
import { logger } from "hono/logger";
import { poweredBy } from "hono/powered-by";
import { timeout } from "hono/timeout";
import { MAX_ATTACHMENT_COUNT, PATH_AVATARS } from "./constants.js";
import { zValidator } from "@hono/zod-validator";
import * as s from "./schemas.js";
import * as sessions from "./sessions.js";
import { db, initDatabase } from "./database.js";
import { ulid } from "ulid";
import { z } from "zod";
import {
  authUser,
  hasChannelAccess,
  hasServerAccess,
  isChannelOwner,
  isServerOwner,
} from "./middlewares.js";
import { UserCache } from "./cache.js";
import { generateResizedAvatar, saveAvatar } from "./media.js";
import { getAttachmentFolder, saveAttachment } from "./attachments.js";
import { setJwtCookie } from "./helpers.js";
import * as rl from "./ratelimiters.js";
import "dotenv/config";

// env
const envSchema = z.object({
  JWT_SECRET: z.string().min(64, `JWT secret should be at least 64 characters`),
});

const env = envSchema.safeParse(process.env);
if (!env.success) {
  console.error(env.error.issues);
  console.log("JWT_SECRET environment variable is missing or too short");
  console.log(
    "You can use the following randomly generated hexadecimal string by adding it to the .env file",
  );
  console.log(`---\nJWT_SECRET=${randomBytes(32).toString("hex")}\n---`);
  process.exit(1);
}
export const { JWT_SECRET } = env.data;

// start server
initDatabase();
export const app = new Hono();

// middlewares
app.use(poweredBy());
app.use(logger());
app.use(timeout(10_000));
app.use(bodyLimit({ maxSize: 20 * 1024 * 1024 })); // limit body size to 20 mb
// app.use(compress());

// endpoints
app.get("/api/v1/test", (c) => {
  return c.text("Hello Hono!");
});

app.get("/api/v1/test_auth", authUser, (c) => {
  const { userID } = c.var;
  return c.text(`Hello ${userID}!`);
});

app.get("/api/v1/session", authUser, async (c) => {
  const { userID } = c.var;
  const sessionID = randomBytes(16).toString("hex");

  return streamSSE(c, async (stream) => {
    await stream.writeSSE({ event: "session_id", data: sessionID });

    const handler = async (e: { event: string; data: any }) => {
      await stream.writeSSE({
        event: e.event,
        data: JSON.stringify(e.data),
      });
    };

    sessions.addSession(sessionID, userID);
    sessions.eventBus.on(sessionID, handler);

    stream.onAbort(() => {
      sessions.eventBus.off(sessionID, handler);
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
    } catch (e: any) {
      if (e.code === "SQLITE_CONSTRAINT_UNIQUE") {
        return c.text("user with same username already exists", 409);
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

    interface userRow {
      id: string;
      password: string;
    }

    const row = db
      .prepare("SELECT id, password FROM users WHERE username = ?")
      .get(username) as unknown as userRow | null;
    if (!row) return c.text("Bad login", 401);

    const isMatch = await argon2.verify(row.password, password);
    if (!isMatch) return c.text("Bad login", 401);

    await setJwtCookie(c, row.id);

    return c.body(null, 200);
  },
);

// logout_user
app.get("/api/v1/user/logout", (c) => {
  deleteCookie(c, "token");
  return c.body(null, 204);
});

// delete_user
app.delete("/api/v1/user/delete", authUser, async (c) => {
  const { userID } = c.var;

  const q = db.prepare("DELETE FROM users WHERE id = ?");
  q.run(userID);

  UserCache.del(userID);

  return c.body(null, 204);
});

// get_user_id
app.get("/api/v1/user_id", authUser, async (c) => {
  const { userID } = c.var;
  return c.text(userID);
});

// get_user_info
app.get("/api/v1/user", authUser, async (c) => {
  const { userID } = c.var;

  const q = db.prepare(`
    SELECT id, username, display_name, picture, custom_status 
    FROM users 
    WHERE id = ?
  `);
  const row = q.get(userID) as any;

  if (!row) {
    return c.text("User not found", 404);
  }

  row.online = sessions.isOnline(userID);

  return c.json(row);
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
  async (c) => {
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

    if (data.display_name) {
      UserCache.set(userID, data.display_name, undefined, undefined);
    }

    const responseData = { ...data, id: userID };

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

    UserCache.set(userID, undefined, fileName, undefined);

    const data = { id: userID, picture: fileName };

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
  async (c) => {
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

    return c.json(row);
  },
);

// get_server_info
app.get("/api/v1/server/:serverID", authUser, async (c) => {
  const { serverID } = c.req.param();
  const { userID } = c.var;

  const q = db.prepare("SELECT * FROM servers WHERE id = ? AND owner_id = ?");
  const row = q.get(serverID, userID) as any | null;

  if (!row) {
    return c.text(`You don't own any server with ID ${serverID}`, 403);
  }

  return c.json(row);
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
  async (c) => {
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
    const row = q.get(serverID) as any;

    sessions.emitToServerList(serverID, {
      event: "server_info",
      data: row,
    });

    return c.json(row);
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
    } catch (e) {
      return c.text("Failed to process avatar", 500);
    }

    const q = db.prepare(`
      UPDATE servers SET picture = ? 
      WHERE id = ? AND owner_id = ? RETURNING *
    `);
    const row = q.get(fileName, serverID, userID);

    sessions.emitToServerList(serverID, {
      event: "server_info",
      data: row,
    });

    return c.text(fileName);
  },
);

// get_servers
app.get("/api/v1/servers", authUser, async (c) => {
  const { userID } = c.var;

  const q = db.prepare(`
    SELECT s.* FROM servers s WHERE s.owner_id = :u_id
    UNION
    SELECT s.* FROM servers s
    JOIN server_members m ON s.id = m.server_id
    WHERE m.member_id = :u_id
  `);
  const rows = q.all({ u_id: userID });

  return c.json(rows);
});

// delete_server
app.delete("/api/v1/server/:serverID", authUser, isServerOwner, async (c) => {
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
  async (c) => {
    const { serverID } = c.req.param();
    const data = c.req.valid("json");
    const channelID = ulid();

    const q = db.prepare(`
      INSERT INTO channels (id, server_id, name) 
      VALUES (?, ?, ?)
    `);
    q.run(channelID, serverID, data.name);

    const channel = {
      id: channelID,
      server_id: serverID,
      name: data.name,
    };

    sessions.emit(serverID, {
      event: "create_channel",
      data: channel,
    });

    return c.body(null, 202);
  },
);

// get_channel_info
app.get("/api/v1/channel/:channelID", authUser, isChannelOwner, async (c) => {
  const { channelID } = c.req.param();

  const q = db.prepare("SELECT * FROM channels WHERE id = ?");
  const row = q.get(channelID);

  return c.json(row);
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
  async (c) => {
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
    const row = q.get(channelID) as any;

    sessions.emit(row.server_id, {
      event: "modify_channel",
      data: row,
    });

    return c.json(row);
  },
);

// get_channels
app.get(
  "/api/v1/server/:serverID/channels",
  authUser,
  hasServerAccess,
  async (c) => {
    const { serverID } = c.req.param();

    const q = db.prepare("SELECT * FROM channels WHERE server_id = ?");
    const rows = q.all(serverID);

    const sessionID = c.req.header("Session-Id");
    if (sessionID) {
      sessions.setServer(sessionID, serverID);
    }

    return c.json(rows);
  },
);

// delete_channel
app.delete(
  "/api/v1/channel/:channelID",
  authUser,
  isChannelOwner,
  async (c) => {
    const { userID } = c.var;
    const { channelID } = c.req.param();

    const q = db.prepare(`
      DELETE FROM channels WHERE id = ? 
      RETURNING server_id
    `);
    const row = q.get(channelID) as { server_id: string } | null;

    if (!row) {
      throw `Row was ${typeof row} while user ID ${userID} was trying to delete channel ID ${channelID}`;
    }

    sessions.emit(row.server_id, {
      event: "delete_channel",
      data: { id: channelID },
    });

    return c.body(null, 202);
  },
);

// get_members
app.get(
  "/api/v1/server/:serverID/members",
  authUser,
  hasServerAccess,
  async (c) => {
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

    return c.json(rows);
  },
);

// create_message
app.post(
  "/api/v1/channel/:channelID/message",
  authUser,
  rl.chatMessage,
  hasChannelAccess,
  zValidator(
    "form",
    z.object({
      message: s.MessageSchema,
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

    const attachments = [];
    for (const file of files) {
      const fileName = await saveAttachment(file);
      attachments.push({ name: file.name, file: fileName });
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

    const { display_name, picture } = UserCache.get(userID);

    const data: s.MessageResponse = {
      id: messageID,
      sender_id: userID,
      channel_id: channelID,
      message: message,
      display_name: display_name,
      picture: picture,
      attachments: attachmentsCount !== null ? attachments : undefined,
    };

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
      message: s.MessageSchema,
    }),
  ),
  async (c) => {
    const { userID } = c.var;
    const { messageID } = c.req.param();
    const { message } = c.req.valid("json");

    const q = db.prepare(`
      UPDATE messages SET message = ?, edited = CURRENT_TIMESTAMP
      WHERE id = ? AND sender_id = ?
      RETURNING *
    `);

    const row = q.get(message, messageID, userID) as any | null;
    if (!row) {
      return c.text(`Not authorised to edit message ID ${messageID}`, 403);
    }

    sessions.emit(row.channel_id, {
      event: "edit_message",
      data: row,
    });

    return c.body(null, 202);
  },
);

// delete_message
app.delete(
  "/api/v1/message/:messageID",
  authUser,
  rl.chatMessage,
  async (c) => {
    const { userID } = c.var;
    const { messageID } = c.req.param();

    const q = db.prepare(`
    DELETE FROM messages 
    WHERE id = ? AND sender_id = ? 
    RETURNING channel_id
  `);
    const row = q.get(messageID, userID) as { channel_id: string } | null;

    if (!row) {
      return c.text(`Not authorised to delete message ID ${messageID}`, 403);
    }
    const channelID = row.channel_id;

    sessions.emit(channelID, {
      event: "delete_message",
      data: { id: messageID },
    });

    return c.body(null, 202);
  },
);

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
  async (c) => {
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

    const messages = rows as s.MessageResponse[];

    const attachmentQuery = db.prepare(
      "SELECT name, file FROM attachments WHERE message_id = ?",
    );
    messages.forEach((message) => {
      if (message.attachment_count) {
        const rows = attachmentQuery.all(message.id);
        message.attachments = rows as unknown as s.Attachment[];
      }
    });

    // subscribe for events if has session id in header and not the first request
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
  async (c) => {
    const { userID } = c.var;
    const channelID = c.req.param("channelID");
    const { value } = c.req.valid("param");

    let data;
    if (value === "start") {
      const { display_name } = UserCache.get(userID);
      data = { action: "start", id: userID, display_name: display_name };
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

    // return original avatar file
    if (!size) {
      if (existsSync(originalFilepath)) {
        const data = await readFile(originalFilepath);
        return new Response(data, { headers: headers });
      }
      return c.notFound();
    }

    // return resized avatar file
    const resizedFilePath = `${PATH_AVATARS}/${size}/${name}`;
    if (existsSync(resizedFilePath)) {
      const data = await readFile(resizedFilePath);
      return new Response(data, { headers: headers });
    }

    // if requested a resized avatar but it wasn't found,
    // and then the original of it wasn't found either,
    // no point continuing with generating resized variant
    if (!existsSync(originalFilepath)) {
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
          if (!existsSync(resizedFilePath)) {
            await generateResizedAvatar(name, size);
          }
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
// app.get("/attachments/:fileName{[a-f0-9]{64}\..+}", authUser, async (c) => {
//   const { fileName } = c.req.param();
//   const filePath = join(getAttachmentFolder(fileName), fileName);

//   const MIME_TYPES: Record<string, string> = {
//     jpg: "image/jpeg",
//     jpeg: "image/jpeg",
//     png: "image/png",
//     gif: "image/gif",
//     webp: "image/webp",
//     mp4: "video/mp4",
//     webm: "video/webm",
//     ogg: "video/ogg",
//   };

//   const ext = fileName.split(".").pop()?.toLowerCase();
//   const contentType = (ext && MIME_TYPES[ext]) || "application/octet-stream";

//   try {
//     const { size } = await stat(filePath);
//     const stream = createReadStream(filePath);

//     return new Response(Readable.toWeb(stream) as unknown as BodyInit, {
//       headers: {
//         "Content-Type": contentType,
//         "Content-Length": size.toString(),
//         "Cache-Control": "public, max-age=2592000, immutable",
//       },
//     });
//   } catch (err: any) {
//     if (err.code === "ENOENT") {
//       return c.notFound();
//     } else {
//       throw err;
//     }
//   }
// });

// app.use("/*", serveStatic({ root: "./public" }));

process.on("SIGINT", () => {
  console.log(`\n'SIGINT received, exiting...`);
  db.close();
  process.exit();
});
process.on("SIGTERM", () => {
  console.log(`\n'SIGTERM received, exiting...`);
  db.close();
  process.exit();
});

serve({
  hostname: "127.0.0.1",
  port: 8000,
  fetch: app.fetch,
});
