import { execFileSync } from "node:child_process";
import { randomBytes } from "node:crypto";
import { mkdtempSync, readdirSync, readFileSync, rmSync, writeFileSync, existsSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { DatabaseSync } from "node:sqlite";
import { afterEach, beforeEach, describe, expect, it } from "vitest";
import { main } from "../src/backup-cli.ts";
import { backupBeforeUpgrade, createBackups, expired, KEEP, keepFromEnv, restoreBackup, type Backup } from "../src/backup.ts";
import { createAuth } from "../src/index.ts";
import { migrate } from "../src/db.ts";

let dir: string;
let path: string;
let db: DatabaseSync;
const key = randomBytes(32);

beforeEach(() => {
  dir = mkdtempSync(join(tmpdir(), "oa-backup-"));
  path = join(dir, "crm.db");
  db = new DatabaseSync(path);
  db.exec("PRAGMA journal_mode = WAL; CREATE TABLE deals (id INTEGER PRIMARY KEY, name TEXT); INSERT INTO deals (name) VALUES ('Harbour cranes')");
});
afterEach(() => {
  if (db.isOpen) db.close();
  rmSync(dir, { recursive: true, force: true });
});

const names = (p = path) => {
  const d = new DatabaseSync(p);
  try {
    return (d.prepare("SELECT name FROM deals ORDER BY id").all() as Array<{ name: string }>).map((r) => r.name);
  } finally {
    d.close();
  }
};
const files = () => readdirSync(join(dir, "backups"));

describe("backups (ADR 0012)", () => {
  it("makes an encrypted copy, and restores the database from it", async () => {
    const b = createBackups({ db, product: "crm", secretsKey: key, env: {} });
    await b.make();
    const [made] = b.state().backups;
    expect(made).toMatchObject({ kind: "manual", sealed: true });
    // Nothing but the finished copy is left, and it does not hold the data in the clear.
    expect(files()).toEqual([made!.name]);
    const raw = readFileSync(join(dir, "backups", made!.name));
    expect(raw.includes("Harbour")).toBe(false);
    expect(raw.subarray(0, 7).toString()).toBe("OABACK1");

    db.exec("DELETE FROM deals; INSERT INTO deals (name) VALUES ('A mistake')");
    db.close();
    const { kept } = await restoreBackup({ dbPath: path, file: join(dir, "backups", made!.name), key });
    expect(names()).toEqual(["Harbour cranes"]);
    expect(names(kept)).toEqual(["A mistake"]);
  });

  it("copies larger than one chunk, with and without a key", async () => {
    const fill = db.prepare("INSERT INTO deals (name) VALUES (?)");
    for (let i = 0; i < 400; i++) fill.run(randomBytes(3000).toString("hex"));
    const all = names();
    for (const secretsKey of [key, undefined]) {
      const b = createBackups({ db, product: "crm", secretsKey, env: { OPENASY_BACKUP_DIR: join(dir, secretsKey ? "sealed" : "plain") } });
      await b.make();
      const { folder, backups } = b.state();
      const to = join(dir, `${secretsKey ? "a" : "b"}.db`);
      await restoreBackup({ dbPath: to, file: join(folder!, backups[0]!.name), key: secretsKey });
      expect(names(to)).toEqual(all);
    }
  });

  it("refuses a damaged copy, another key and no key, and leaves the database alone", async () => {
    const b = createBackups({ db, product: "crm", secretsKey: key, env: {} });
    await b.make();
    db.close();
    const file = join(dir, "backups", b.state().backups[0]!.name);
    await expect(restoreBackup({ dbPath: path, file, key: randomBytes(32) })).rejects.toThrow();
    await expect(restoreBackup({ dbPath: path, file })).rejects.toThrow(/secrets key/);
    const raw = readFileSync(file);
    raw[raw.length - 20]! ^= 1;
    writeFileSync(file, raw);
    await expect(restoreBackup({ dbPath: path, file, key })).rejects.toThrow();
    writeFileSync(file, raw.subarray(0, 40));
    await expect(restoreBackup({ dbPath: path, file, key })).rejects.toThrow();
    expect(names()).toEqual(["Harbour cranes"]);
    expect(readdirSync(dir).sort()).toEqual(["backups", "crm.db"]);
  });

  it("does not replace the database of a product that is running", async () => {
    const b = createBackups({ db, product: "crm", secretsKey: key, env: {} });
    await b.make();
    db.prepare("SELECT * FROM deals").all();
    await expect(restoreBackup({ dbPath: path, file: join(dir, "backups", b.state().backups[0]!.name), key })).rejects.toThrow(/still running/);
    expect(names()).toEqual(["Harbour cranes"]);
  });

  it("makes one a day, and one more try an hour after a failure", async () => {
    let t = Date.parse("2026-10-20T10:00:00Z");
    const events: string[] = [];
    const b = createBackups({ db, product: "crm", secretsKey: key, env: {}, now: () => t, onEvent: (e) => events.push(e.type) });
    await b.tick();
    await b.tick();
    expect(events).toEqual(["backup-made"]);
    t += 24 * 3_600_000;
    await b.tick();
    expect(b.state().backups.map((x) => x.at)).toEqual(["2026-10-21T10:00:00.000Z", "2026-10-20T10:00:00.000Z"]);

    const blocked = join(dir, "blocked");
    writeFileSync(blocked, "a file where the folder should be");
    const failing = createBackups({ db, product: "crm", env: { OPENASY_BACKUP_DIR: blocked }, now: () => t, onEvent: (e) => events.push(e.type) });
    await failing.tick();
    await failing.tick();
    expect(events.slice(2)).toEqual(["backup-failed"]);
    expect(failing.state().error?.detail).toBeTruthy();
    t += 3_600_000;
    await failing.tick();
    expect(events.slice(2)).toEqual(["backup-failed", "backup-failed"]);
  });

  it("keeps 7 daily, 4 weekly and 12 monthly copies, and those made by hand apart", () => {
    const day = (n: number, kind: Backup["kind"] = "daily"): Backup => {
      const at = new Date(Date.parse("2026-12-25T03:00:00Z") - n * 86_400_000).toISOString();
      return { name: `${kind}-${n}`, kind, at, bytes: 1, sealed: true };
    };
    const all = [...Array.from({ length: 500 }, (_, n) => day(n)), ...Array.from({ length: 7 }, (_, n) => day(n * 30, "upgrade"))];
    const gone = new Set(expired(all, KEEP));
    const kept = all.filter((b) => !gone.has(b));
    expect(kept.filter((b) => b.kind === "upgrade")).toHaveLength(5);
    const daily = kept.filter((b) => b.kind === "daily");
    expect(daily.slice(0, 7).map((b) => b.name)).toEqual(Array.from({ length: 7 }, (_, n) => `daily-${n}`));
    expect(new Set(daily.map((b) => b.at.slice(0, 7))).size).toBe(12);
    expect(daily.length).toBeLessThanOrEqual(23);
    // Deleting them day by day keeps the same ones: the year's copies do not vanish as time goes on.
    let held: Backup[] = [];
    for (let n = 499; n >= 0; n--) {
      held = [day(n), ...held];
      const drop = new Set(expired(held, KEEP));
      held = held.filter((b) => !drop.has(b));
    }
    expect(new Set(held.map((b) => b.at.slice(0, 7))).size).toBe(12);
  });

  it("reads OPENASY_BACKUP_KEEP", () => {
    expect(keepFromEnv({})).toEqual(KEEP);
    expect(keepFromEnv({ OPENASY_BACKUP_KEEP: "3, 0, 6" })).toEqual({ daily: 3, weekly: 0, monthly: 6 });
    expect(keepFromEnv({ OPENASY_BACKUP_KEEP: "off" })).toBeNull();
    for (const bad of ["0,1,1", "7", "a,b,c"]) expect(() => keepFromEnv({ OPENASY_BACKUP_KEEP: bad })).toThrow(/OPENASY_BACKUP_KEEP/);
  });
});

describe("before an upgrade (ADR 0010)", () => {
  it("copies the database as it was, once, and packs the copy after the start", async () => {
    migrate(db, 3);
    backupBeforeUpgrade(db, {});
    db.exec("ALTER TABLE deals RENAME COLUMN name TO title");
    // The sign-in tables migrate too, with the copy already made.
    const auth = createAuth({ db, product: "crm", productName: "CRM", origin: "http://localhost", secretsKey: key });
    expect(files()).toHaveLength(1);
    await auth.backups.tick();
    const { backups } = auth.backups.state();
    expect(backups.map((b) => b.kind).sort()).toEqual(["daily", "upgrade"]);
    expect(files()).toHaveLength(2);
    db.close();
    await restoreBackup({ dbPath: path, file: join(dir, "backups", backups.find((b) => b.kind === "upgrade")!.name), key });
    expect(names()).toEqual(["Harbour cranes"]);
  });

  it("does not upgrade when no copy can be written", () => {
    const blocked = join(dir, "blocked");
    writeFileSync(blocked, "");
    expect(() => backupBeforeUpgrade(db, { OPENASY_BACKUP_DIR: blocked })).toThrow(/left as it is/);
    backupBeforeUpgrade(db, { OPENASY_BACKUP_DIR: blocked, OPENASY_BACKUP_KEEP: "off" });
  });

  it("makes no copy for a new database or one in memory", () => {
    migrate(db);
    expect(existsSync(join(dir, "backups"))).toBe(false);
    backupBeforeUpgrade(new DatabaseSync(":memory:"), {});
  });
});

describe("the command", () => {
  it("lists, makes, checks and restores with the product's own environment", async () => {
    const keyFile = join(dir, "kek");
    writeFileSync(keyFile, key.toString("hex"));
    const env = { CRM_DB: path, CRM_SECRETS_KEY_FILE: keyFile };
    const run = async (...args: string[]) => {
      const out: string[] = [];
      await main(args, env, (l) => out.push(l));
      return out.join("\n");
    };
    expect(await run("list")).toMatch(/No backups/);
    await expect(run("restore", "latest")).rejects.toThrow(/no backups/);
    expect(await run("make")).toMatch(/^Made crm-.*-manual\.db\.gz\.sealed\.$/);
    expect(await run("list")).toMatch(/manual .* kB|manual .* MB/);
    expect(await run("check")).toMatch(/sound: 1 tables/);
    await expect(run("restore")).rejects.toThrow(/which backup/);
    db.exec("DELETE FROM deals");
    db.close();
    expect(await run("restore", "latest")).toMatch(/Start the product again/);
    expect(names()).toEqual(["Harbour cranes"]);
    await expect(run("nonsense")).rejects.toThrow(/unknown command/);
  });

  it("waits for the copy when it runs as a program of its own", () => {
    const cli = new URL("../src/backup-cli.ts", import.meta.url).pathname;
    expect(execFileSync(process.execPath, [cli, "make"], { env: { CRM_DB: path }, encoding: "utf8" })).toMatch(/^Made crm-/);
  });
});
