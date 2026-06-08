import { encodeBase64Url } from "@std/encoding";
import { db } from "./database.ts";
import { TOKEN_COOKIE_NAME, TOKEN_LIFETIME_DAYS } from "./constants.ts";
import { TokenSchema } from "./schemas.ts";

// days in miliseconds
const TOKEN_LIFETIME = 1000 * 60 * 60 * 24 * TOKEN_LIFETIME_DAYS;

// get expiration unix timestamp in seconds relative to now
function getExpirationTimestamp(): number {
  return Math.floor((Date.now() + TOKEN_LIFETIME) / 1000);
}

export function generateToken(): string {
  const buffer = new Uint8Array(32);
  crypto.getRandomValues(buffer);
  return TokenSchema.parse(encodeBase64Url(buffer));
}

export function insertTokenInDatabase(userID: string, token: string) {
  const stmt = db.prepare(
    "INSERT INTO tokens (token, user_id, expiration) VALUES (?, ?, ?)",
  );
  stmt.run(token, userID, getExpirationTimestamp());
}

export function deleteTokenFromDatabase(token: string) {
  const stmt = db.prepare("DELETE FROM tokens WHERE token = ?");
  stmt.run(token);
}

export function updateTokenExpInDatabase(token: string) {
  const stmt = db.prepare("UPDATE tokens SET expiration = ? WHERE token = ?");
  stmt.run(getExpirationTimestamp(), token);
}

export function setTokenCookieHeaders(token: string) {
  const maxAgeSeconds = TOKEN_LIFETIME / 1000;
  const setCookieHeader =
    `${TOKEN_COOKIE_NAME}=${token}; Path=/; Max-Age=${maxAgeSeconds}; HttpOnly; SameSite=Lax`;
  return setCookieHeader;
}

export function delTokenCookieHeaders() {
  const setCookieHeader =
    `${TOKEN_COOKIE_NAME}=; Path=/; Max-Age=0; HttpOnly; SameSite=Lax`;
  return setCookieHeader;
}

export function expiredTokenDeleter() {
  const interval = 1000 * 60 * 60 * 8; // 8 hours
  const stmt = db.prepare("DELETE FROM tokens WHERE expiration < ?");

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
