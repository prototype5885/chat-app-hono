import type { Context } from "hono";
import { deleteCookie, getCookie, setCookie } from "hono/cookie";
import { encodeBase64Url } from "@std/encoding";
import { db } from "./database.ts";
import { TOKEN_COOKIE_NAME, TOKEN_LIFETIME_DAYS } from "./constants.ts";
import { TokenSchema } from "./schemas.ts";

// days in miliseconds
const TOKEN_LIFETIME = 1000 * 60 * 60 * 24 * TOKEN_LIFETIME_DAYS;

// get expiration unix timestamp in seconds relative to now
function getExpirationDay() {
  return Math.floor((Date.now() + TOKEN_LIFETIME) / 1000);
}

export function insertToken(c: Context, userID: string) {
  const buffer = new Uint8Array(32);
  crypto.getRandomValues(buffer);
  const token = TokenSchema.parse(encodeBase64Url(buffer));

  const expirationTimestamp = getExpirationDay();

  const stmt = db.prepare(
    "INSERT INTO tokens (token, user_id, expiration) VALUES (?, ?, ?)",
  );
  stmt.run(token, userID, expirationTimestamp);

  setTokenCookie(c, token);
}

export function updateToken(c: Context, token: string) {
  const expiration = getExpirationDay();

  const stmt = db.prepare("UPDATE tokens SET expiration = ? WHERE token = ?");
  stmt.run(expiration, token);

  setTokenCookie(c, token);
}

function setTokenCookie(c: Context, token: string) {
  setCookie(c, TOKEN_COOKIE_NAME, token, {
    httpOnly: true,
    secure: false,
    sameSite: "Lax",
    path: "/",
    maxAge: TOKEN_LIFETIME / 1000, // expires in x seconds
  });
}

export function deleteToken(c: Context) {
  const token = getCookie(c, TOKEN_COOKIE_NAME)!;
  const stmt = db.prepare("DELETE FROM tokens WHERE token = ?");
  stmt.run(token);
  deleteCookie(c, TOKEN_COOKIE_NAME);
}

export function expiredTokenDeleter() {
  const interval = 1000 * 60 * 60 * 8; // 8 hours
  const stmt = db.prepare("DELETE FROM tokens WHERE expiration < ? ");

  function clean() {
    const now = Math.floor(Date.now() / 1000);
    const result = stmt.run(now);
    if (result.changes > 0) {
      console.log(`Deleted ${result.changes} expired tokens from database`);
    }
  }
  clean();
  setInterval(clean, interval);
}
