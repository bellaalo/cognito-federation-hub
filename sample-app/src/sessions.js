import { randomBytes } from "node:crypto";

export function createSessionStore(maxSessions = 100) {
  const sessions = new Map();
  return {
    save(record) {
      const id = randomBytes(32).toString("base64url");
      sessions.set(id, record);
      while (sessions.size > maxSessions) {
        const oldest = sessions.keys().next().value;
        sessions.delete(oldest);
      }
      return id;
    },
    read(id) {
      if (!id) {
        return null;
      }
      return sessions.get(id) ?? null;
    },
    delete(id) {
      const record = sessions.get(id) ?? null;
      sessions.delete(id);
      return record;
    },
  };
}
