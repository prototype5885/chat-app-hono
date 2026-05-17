import { LRUCache } from "lru-cache";
import { db } from "./database.ts";
import * as s from "./schemas.ts";
import z from "zod";

interface UserData {
  display_name: string;
  picture: string | null;
  banned: boolean;
}

export class UserCache {
  private static readonly cache = new LRUCache<string, UserCache>({
    max: 1000,
  });

  public display_name: string;
  public picture: string | null;
  public banned: boolean;

  constructor({ display_name, picture, banned }: UserData) {
    this.display_name = display_name;
    this.picture = picture;
    this.banned = banned;
  }

  private static getFromDatabase(userID: string): UserCache {
    const row = db
      .prepare("SELECT display_name, picture, banned FROM users WHERE id = ?")
      .get(userID) as any;

    if (!row) {
      throw new Error("User doesn't exist in db");
    }

    return new UserCache({
      display_name: s.UsernameSchema.parse(row["display_name"]),
      picture: s.PictureSchema.parse(row["picture"]),
      banned: s.BannedSchema.parse(row["banned"]),
    });
  }

  static get(userID: string): UserCache {
    if (!this.cache.has(userID)) {
      const user = this.getFromDatabase(userID);
      this.cache.set(userID, user);
    }
    return this.cache.get(userID)!;
  }

  static set(
    userID: string,
    display_name?: string,
    picture?: string,
    banned?: boolean,
  ): void {
    const cachedUser = this.cache.get(userID);
    if (cachedUser) {
      if (display_name !== undefined) cachedUser.display_name = display_name;
      if (picture !== undefined) cachedUser.picture = picture;
      if (banned !== undefined) cachedUser.banned = banned;
    }
  }

  static del(userID: string): void {
    this.cache.delete(userID);
  }
}
