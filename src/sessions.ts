import { EventEmitter } from "events";
import { LocalPubSub } from "./subscriptions.js";
import { db } from "./database.js";

interface Session {
  userID: string;
  serverID?: string;
  channelID?: string;
}

const pubsub = new LocalPubSub();

const sessions = new Map<string, Session>();
const onlineTracker = new Map<string, Set<string>>();

export const eventBus = new EventEmitter();

function getSession(sessionID: string) {
  let session = sessions.get(sessionID);
  if (!session) {
    throw `Session ID '${sessionID}' is supposed to be in sessions, but wasn't`;
  }
  return session;
}

export function addSession(sessionID: string, userID: string) {
  let session = sessions.get(sessionID);
  if (session) {
    throw `Session ID '${sessionID}' is already in sessions`;
  }
  // console.log(`Adding session ID '${sessionID}'`);
  sessions.set(sessionID, {
    userID: userID,
    serverID: undefined,
    channelID: undefined,
  });

  pubsub.subscribe(sessionID, userID);

  addOnline(sessionID, userID);
}

export function setServer(sessionID: string, serverID: string) {
  let session = getSession(sessionID);

  if (session.serverID) {
    pubsub.unsubscribe(sessionID, session.serverID);
  }
  pubsub.subscribe(sessionID, serverID);

  session.serverID = serverID;
  sessions.set(sessionID, session);
}

export function setChannel(sessionID: string, channelID: string) {
  let session = getSession(sessionID);

  if (session.channelID) {
    pubsub.unsubscribe(sessionID, session.channelID);
  }
  pubsub.subscribe(sessionID, channelID);

  session.channelID = channelID;
  sessions.set(sessionID, session);
}

export function emit(room: string, msg: { event: string; data: any }) {
  const sessions = pubsub.getSessionsInRoom(room);
  if (sessions) {
    sessions.forEach((session) => {
      eventBus.emit(session, msg);
    });
  }
}

// will send to those who have visual on affected change (like: someone changed name),
// so tell it to users who are in same server with the affected user,
// to have it updated on their client
export function emitToServersUserisOn(
  userID: string,
  msg: { event: string; data: any },
) {
  const stmt = `
    SELECT id FROM servers WHERE owner_id = :u_id
    UNION
    SELECT server_id FROM server_members WHERE member_id = :u_id
  `;
  const rows = db.prepare(stmt).all({ u_id: userID }) as { id: string }[];

  rows.forEach((row) => {
    emit(row.id, msg);
  });
}

// sends stuff like server name or picture changes so they are updated on left side
export function emitToServerList(
  serverID: string,
  msg: { event: string; data: any },
) {
  const stmt = `
    SELECT owner_id AS user_id FROM servers WHERE id = :s_id
    UNION
    SELECT member_id AS user_id FROM server_members WHERE server_id = :s_id
  `;
  const rows = db.prepare(stmt).all({ s_id: serverID }) as {
    user_id: string;
  }[];

  rows.forEach((row) => {
    emit(row.user_id, msg);
  });
}

export function removeSession(sessionID: string, userID: string) {
  // console.log(`Removing session ID ${sessionID}`);
  const session = sessions.get(sessionID);
  if (session) {
    if (session.serverID) {
      pubsub.unsubscribe(sessionID, session.serverID);
    }
    if (session.channelID) {
      pubsub.unsubscribe(sessionID, session.channelID);
    }
    pubsub.unsubscribe(sessionID, userID);
  }

  sessions.delete(sessionID);

  removeOnline(sessionID, userID);
}

// online user tracking
function addOnline(sessionID: string, userID: string) {
  const onlineSessions = onlineTracker.get(userID);
  if (onlineSessions) {
    onlineSessions.add(sessionID);
  } else {
    onlineTracker.set(userID, new Set<string>([sessionID]));
    const data = { id: userID, online: true };
    emitToServersUserisOn(userID, { event: "user_online", data: data });
  }
}

export function removeOnline(sessionID: string, userID: string) {
  const onlineSessions = onlineTracker.get(userID);
  if (!onlineSessions) return;

  onlineSessions.delete(sessionID);

  // if no sessions are left of an user then tell everyone that user is fully offline
  if (onlineSessions!.size === 0) {
    onlineTracker.delete(userID);
    const data = { id: userID, online: false };
    emitToServersUserisOn(userID, { event: "user_online", data: data });
  }
}

export function isOnline(userID: string): boolean {
  return onlineTracker.has(userID);
}
