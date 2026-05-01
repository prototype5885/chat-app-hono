import type { Context } from "hono";
import { setCookie } from "hono/cookie";
import { JWT_SECRET } from "./index.js";
import { sign } from "hono/jwt";
import { COOKIE_LIFETIME } from "./constants.js";

export async function setJwtCookie(c: Context, userID: string) {
  const age = 60 * 60 * 24 * COOKIE_LIFETIME;

  const token = await sign(
    {
      user_id: userID,
      exp: Date.now() / 1000 + age,
    },
    JWT_SECRET,
    "HS256",
  );

  setCookie(c, "token", token, {
    httpOnly: true,
    secure: false,
    sameSite: "Lax",
    path: "/",
    maxAge: age,
  });
}
