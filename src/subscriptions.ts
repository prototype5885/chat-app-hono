export class LocalPubSub {
  private roomSubscriptions = new Map<string, Set<string>>();

  subscribe(sessionID: string, room: string): void {
    // console.log(`Subscribing session ID ${sessionID} to room ${room}`);
    if (!this.roomSubscriptions.has(room)) {
      this.roomSubscriptions.set(room, new Set());
    }
    this.roomSubscriptions.get(room)!.add(sessionID);
  }

  unsubscribe(sessionID: string, room: string): void {
    // console.log(`Unsubscribing session ID ${sessionID} from room ${room}`);
    const sessions = this.roomSubscriptions.get(room);
    if (sessions) {
      sessions.delete(sessionID);

      if (sessions.size === 0) {
        this.roomSubscriptions.delete(room);
      }
    }
  }

  getSessionsInRoom(room: string) {
    // console.log(`Getting sessions subscribed to room ${room}`);
    return this.roomSubscriptions.get(room);
  }
}
