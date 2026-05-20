import { DatabaseSync } from "node:sqlite";
import { mkdirSync } from "node:fs";
import * as s from "./schemas.ts";

mkdirSync("database", { recursive: true });
export const db = new DatabaseSync("database/database.db");

export function initDatabase() {
  db.exec("PRAGMA journal_mode = WAL");
  db.exec("PRAGMA synchronous = NORMAL");
  db.exec("PRAGMA foreign_keys = ON");
  db.exec(`
    CREATE TABLE IF NOT EXISTS users (
        id CHAR(26) PRIMARY KEY,
        username VARCHAR(${s.UsernameSchema.maxLength}) NOT NULL UNIQUE,
        display_name VARCHAR(${s.DisplayNameSchema.maxLength}) NOT NULL,
        picture TEXT,
        password TEXT NOT NULL,
        banned BOOLEAN NOT NULL DEFAULT 0,
        custom_status TEXT
    );
`);
  db.exec(`
    CREATE TABLE IF NOT EXISTS servers (
        id CHAR(26) PRIMARY KEY,
        owner_id CHAR(26) NOT NULL,
        name VARCHAR(${s.ServerNameSchema.maxLength}) NOT NULL,
        picture TEXT,
        banner TEXT,
        roles TEXT,
        FOREIGN KEY (owner_id) REFERENCES users (id) ON DELETE CASCADE
    );
`);
  db.exec(`
    CREATE TABLE IF NOT EXISTS channels (
        id CHAR(26) PRIMARY KEY,
        server_id CHAR(26) NOT NULL,
        name VARCHAR(${s.ChannelNameSchema.maxLength}) NOT NULL,
        FOREIGN KEY (server_id) REFERENCES servers (id) ON DELETE CASCADE
    );
`);
  db.exec(`
    CREATE TABLE IF NOT EXISTS messages (
        id CHAR(26) PRIMARY KEY,
        sender_id CHAR(26) NOT NULL,
        channel_id CHAR(26) NOT NULL,
        message VARCHAR(${s.MessageTextSchema.maxLength}) NOT NULL,
        attachment_count SMALLINT,
        edited TEXT,
        FOREIGN KEY (sender_id) REFERENCES users (id) ON DELETE CASCADE,
        FOREIGN KEY (channel_id) REFERENCES channels (id) ON DELETE CASCADE
    );
`);
  db.exec(`
    CREATE TABLE IF NOT EXISTS attachments (
        message_id CHAR(26) NOT NULL,
        channel_id CHAR(26) NOT NULL,
        name TEXT NOT NULL,
        file TEXT NOT NULL,
        FOREIGN KEY (message_id) REFERENCES messages (id) ON DELETE CASCADE,
        FOREIGN KEY (channel_id) REFERENCES channels (id) ON DELETE CASCADE
    );
`);
  db.exec(`
     CREATE TABLE IF NOT EXISTS server_members (
        server_id CHAR(26) NOT NULL,
        member_id CHAR(26) NOT NULL,
        member_since DATETIME DEFAULT CURRENT_TIMESTAMP,
        PRIMARY KEY (server_id, member_id),
        FOREIGN KEY (server_id) REFERENCES servers (id) ON DELETE CASCADE,
        FOREIGN KEY (member_id) REFERENCES users (id) ON DELETE CASCADE
    );
`);
  db.exec(`
     CREATE TABLE IF NOT EXISTS tokens (
        token CHAR(${s.TokenSchema.maxLength}) PRIMARY KEY,
        user_id CHAR(26) NOT NULL,
        expiration BIGINT NOT NULL,
        FOREIGN KEY (user_id) REFERENCES users (id) ON DELETE CASCADE
    );
`);
}
