import { LRUCache } from "lru-cache";
import { db } from "./database.js";

interface UserCache {
  display_name: string;
  picture: string;
  banned: number;
}

const userCache = new LRUCache<string, UserCache>({ max: 1000 });

function getFromDatabase(userID: string) {
  const row = db
    .prepare("SELECT display_name, picture, banned FROM users WHERE id = ?")
    .get(userID) as unknown as UserCache | null;

  if (!row) {
    userCache.delete(userID);
    throw new Error("getUserData db returned null");
  }

  return row;
}

export function get(userID: string) {
  if (!userCache.has(userID)) {
    userCache.set(userID, getFromDatabase(userID));
  }
  return userCache.get(userID)!;
}

export function set(
  userID: string,
  displayName: string | null,
  picture: string | null,
  banned: number | null,
) {
  const cache = userCache.get(userID);
  if (cache) {
    if (displayName) {
      cache.display_name = displayName;
    }
    if (picture) {
      cache.picture = picture;
    }
    if (banned) {
      cache.banned = banned;
    }
    userCache.set(userID, cache);
  }
}

export function del(userID: string) {
  userCache.delete(userID);
}
