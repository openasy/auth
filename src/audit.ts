// The audit log every product keeps (ADR 0013): sign-ins, changes to people and tokens, every change made through the
// API by someone who may edit or manage, and what was refused. Rows can be added and never changed; they go after 400
// days. The same events go to the product's JSON log, so a SIEM keeps a copy the product cannot touch.
import type { DatabaseSync } from "node:sqlite";

export const KEEP_DAYS = 400;
/** An actor's same action is written this many times an hour; one more row then says that it went on. */
export const PER_HOUR = 60;

export interface AuditEntry {
  id: number;
  at: string;
  /** What happened: an event of sign-in and members, or `change` and `refused` for the product's own API. */
  type: string;
  actorKind: "person" | "token" | "system";
  actorId: string | null;
  /** The name and email, or the token's name, at that time: it stays when the person is removed. */
  actorName: string | null;
  target: string | null;
  /** For `change` and `refused`: the request's method and path, without its query. */
  method: string | null;
  path: string | null;
  status: number | null;
  ip: string | null;
  detail: string | null;
}
export type NewAuditEntry = Omit<Partial<AuditEntry>, "id" | "at"> & { type: string };

export function createAuditLog(db: DatabaseSync, now: () => number) {
  const insert = db.prepare(
    "INSERT INTO auth_audit (at, type, actor_kind, actor_id, actor_name, target, method, path, status, ip, detail) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
  );
  let hour = 0;
  let counts = new Map<string, number>();

  /** Writes the entry, unless the same actor did the same more often this hour than is kept. Returns what was written. */
  function record(e: NewAuditEntry, sameAs = ""): NewAuditEntry | undefined {
    const h = Math.floor(now() / 3_600_000);
    if (h !== hour) {
      hour = h;
      counts = new Map();
    }
    const key = `${e.type} ${e.actorId ?? e.ip ?? ""} ${sameAs}`;
    const n = (counts.get(key) ?? 0) + 1;
    counts.set(key, n);
    if (n > PER_HOUR + 1) return undefined;
    const entry = n > PER_HOUR ? { ...e, detail: `more than ${PER_HOUR} of these this hour: the rest are only in the product's log` } : e;
    insert.run(
      new Date(now()).toISOString(),
      entry.type,
      entry.actorKind ?? "system",
      entry.actorId ?? null,
      entry.actorName ?? null,
      entry.target ?? null,
      entry.method ?? null,
      entry.path ?? null,
      entry.status ?? null,
      entry.ip ?? null,
      entry.detail ?? null,
    );
    return entry;
  }

  /** The newest first; `before` is the last id of the page before, `q` looks in names, paths, targets and details. */
  function list({ limit = 100, before, type, q }: { limit?: number; before?: number; type?: string; q?: string } = {}): AuditEntry[] {
    const like = q ? `%${q.replace(/[\\%_]/g, "\\$&")}%` : null;
    return db
      .prepare(
        `SELECT id, at, type, actor_kind AS actorKind, actor_id AS actorId, actor_name AS actorName, target, method, path, status, ip, detail
         FROM auth_audit
         WHERE (?1 IS NULL OR id < ?1) AND (?2 IS NULL OR type = ?2)
           AND (?3 IS NULL OR actor_name LIKE ?3 ESCAPE '\\' OR path LIKE ?3 ESCAPE '\\' OR target LIKE ?3 ESCAPE '\\' OR detail LIKE ?3 ESCAPE '\\')
         ORDER BY id DESC LIMIT ?4`,
      )
      .all(before ?? null, type ?? null, like, limit) as unknown as AuditEntry[];
  }

  const purge = () => void db.prepare("DELETE FROM auth_audit WHERE at < ?").run(new Date(Math.min(now(), Date.now()) - KEEP_DAYS * 86_400_000).toISOString());

  return { record, list, purge };
}
