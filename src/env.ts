import { randomBytes } from "node:crypto";
import { existsSync, appendFileSync, readFileSync } from "node:fs";

import { z } from "zod";

import "dotenv/config";

const envSchema = z.object({
  JWT_SECRET: z.string().min(64, `JWT secret should be at least 64 characters`),
});

// generate a random JWT secret if it was not found in env
if (!process.env["JWT_SECRET"]) {
  // 32 bytes = 64 character hex
  const hash = randomBytes(32).toString("hex");

  // make sure it will be appended on a new empty line if .env exists already
  if (existsSync(".env")) {
    const content = readFileSync(".env", "utf-8");
    if (content && !content.endsWith("\n")) {
      appendFileSync(".env", "\n");
    }
  }

  appendFileSync(".env", `JWT_SECRET=${hash}\n`);
  process.env["JWT_SECRET"] = hash;
}

const env = envSchema.safeParse(process.env);
if (!env.success) {
  console.error(env.error.issues);
  process.exit(1);
}

export const { JWT_SECRET } = env.data;
