import { afterEach, beforeEach, describe, expect, it } from "vitest";
import { PER_HOUR, type AuditEntry } from "../src/audit.ts";
import { addTotp, createOwner, startProduct, type Browser } from "./helpers.ts";

let app: Awaited<ReturnType<typeof startProduct>>;
let owner: Browser;
beforeEach(async () => {
  app = await startProduct();
  owner = await createOwner(app);
  await addTotp(app, owner);
});
afterEach(() => app.close());

const read = async (query = "") => (await owner.json<{ entries: AuditEntry[]; next: number | null }>(`/api/v1/auth/audit${query}`)).body;
const token = async (role: string) => (await owner.json<{ token: string }>("/api/v1/auth/tokens", { body: { name: `CI ${role}`, role } })).body.token;
const withToken = (secret: string, path: string, method = "POST") => fetch(app.origin + path, { method, headers: { authorization: `Bearer ${secret}` } });

describe("audit log (ADR 0013)", () => {
  it("keeps who signed in and what they changed, with names", async () => {
    await owner.json("/api/v1/needs/editor", { method: "DELETE" });
    const { entries } = await read();
    expect(entries.map((e) => e.type)).toEqual(["change", "mfa-enabled", "sign-in", "setup"]);
    expect(entries[0]).toMatchObject({
      actorKind: "person",
      actorName: "Olivia Owner (owner@example.com)",
      method: "DELETE",
      path: "/api/v1/needs/editor",
      status: 200,
    });
    expect(app.events.at(-1)).toMatchObject({ type: "change", method: "DELETE", path: "/api/v1/needs/editor", status: 200 });
  });

  it("leaves out reading, and what every viewer may do", async () => {
    await owner.json("/api/v1/needs/admin");
    await owner.json("/api/v1/needs/viewer", { method: "POST" });
    expect((await read("?type=change")).entries).toEqual([]);
  });

  it("keeps what a token did, and what it was refused, reading too", async () => {
    const editor = await token("editor");
    await withToken(editor, "/api/v1/needs/editor?secret=1");
    expect((await withToken(editor, "/api/v1/needs/admin", "GET")).status).toBe(403);
    expect((await withToken(editor, "/api/v1/auth/members", "GET")).status).toBe(403);
    const { entries } = await read();
    expect(entries.slice(0, 3)).toMatchObject([
      { type: "refused", path: "/api/v1/auth/members", method: "GET", status: 403 },
      { type: "refused", path: "/api/v1/needs/admin", detail: "needs the admin role" },
      { type: "change", actorKind: "token", actorName: "CI editor", path: "/api/v1/needs/editor" },
    ]);
    expect(JSON.stringify(entries)).not.toContain(editor);
  });

  it("cannot be changed, nor deleted before 400 days", async () => {
    expect(() => app.db.exec("UPDATE auth_audit SET actor_name = 'someone else'")).toThrow(/cannot be changed/);
    app.db.prepare("INSERT INTO auth_audit (at, type, actor_kind) VALUES (?, 'change', 'system')").run(new Date().toISOString());
    expect(() => app.db.exec("DELETE FROM auth_audit")).toThrow(/cannot be deleted/);
    app.db.prepare("INSERT INTO auth_audit (at, type, actor_kind) VALUES ('2020-01-01T00:00:00.000Z', 'change', 'system')").run();
    app.auth.purge();
    expect((await read("?q=")).entries.every((e) => e.at > "2026")).toBe(true);
  });

  it("does not fill up with one script's calls", async () => {
    const editor = await token("editor");
    for (let i = 0; i < PER_HOUR + 5; i++) await withToken(editor, "/api/v1/needs/editor");
    const { entries } = await read("?type=change&limit=1000");
    expect(entries).toHaveLength(PER_HOUR + 1);
    expect(entries[0]!.detail).toMatch(/more than 60/);
    // Two steps, so the session is not idle for an hour.
    app.clock.t += 1_800_000;
    await read();
    app.clock.t += 1_800_000;
    await withToken(editor, "/api/v1/needs/editor");
    expect((await read("?type=change&limit=1000")).entries).toHaveLength(PER_HOUR + 2);
  });

  it("is read in pages and searched, by admins only", async () => {
    for (const role of ["viewer", "editor", "admin"]) await owner.json(`/api/v1/needs/${role}`, { method: "PUT" });
    const first = await read("?limit=2");
    expect(first.entries).toHaveLength(2);
    const second = await read(`?limit=2&before=${first.next}`);
    expect(second.entries[0]!.id).toBeLessThan(first.entries[1]!.id);
    expect((await read("?q=needs/admin")).entries).toHaveLength(1);
    expect((await read("?q=100%25")).entries).toEqual([]);
    expect((await owner.json("/api/v1/auth/audit?limit=0")).status).toBe(400);
    expect((await withToken(await token("editor"), "/api/v1/auth/audit", "GET")).status).toBe(403);
  });

  it("is off for a product with a log of its own", async () => {
    const own = await startProduct({ audit: false });
    try {
      const b = await createOwner(own);
      await addTotp(own, b);
      await b.json("/api/v1/needs/editor", { method: "POST" });
      expect((await b.json("/api/v1/auth/audit")).status).toBe(404);
      expect(own.events.map((e) => e.type)).toEqual(["setup", "sign-in", "mfa-enabled"]);
    } finally {
      await own.close();
    }
  });
});
