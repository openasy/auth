// Backups of a product's SQLite file (ADR 0012): one a day and one before every upgrade, kept as 7 daily, 4 weekly and
// 12 monthly copies. A copy is made in a worker thread, so requests are answered meanwhile, and gets its name only
// after it was read back from disk, opened and checked: a backup that is listed is one that restores.
import { createCipheriv, createDecipheriv, hkdfSync, randomBytes } from "node:crypto";
import {
  createReadStream,
  createWriteStream,
  existsSync,
  mkdirSync,
  openSync,
  readSync,
  closeSync,
  readdirSync,
  renameSync,
  rmSync,
  statfsSync,
  statSync,
} from "node:fs";
import { basename, dirname, join } from "node:path";
import { DatabaseSync } from "node:sqlite";
import { Transform, type TransformCallback } from "node:stream";
import { pipeline } from "node:stream/promises";
import { isMainThread, parentPort, Worker, workerData } from "node:worker_threads";
import { createGunzip, createGzip } from "node:zlib";

export type BackupKind = "daily" | "upgrade" | "manual";
export interface Backup {
  name: string;
  kind: BackupKind;
  at: string;
  bytes: number;
  /** Encrypted with the product's key; without a key a copy is only compressed. */
  sealed: boolean;
}
export interface Keep {
  daily: number;
  weekly: number;
  monthly: number;
}
export const KEEP: Keep = { daily: 7, weekly: 4, monthly: 12 };
/** Copies made before an upgrade or by hand are kept apart from the daily ones: this many of each. */
const KEEP_OTHERS = 5;
const DAY = 86_400_000;

// A sealed file: the magic, a 12-byte nonce, the gzipped database encrypted with AES-256-GCM, and the 16-byte tag.
const MAGIC = Buffer.from("OABACK1\n");
const HEAD = MAGIC.length + 12;
const TAG = 16;
/** Backups have a key of their own, derived from the product's. */
const backupKey = (key: Uint8Array) => Buffer.from(hkdfSync("sha256", key, "", "openasy backup v1", 32));

const NAME = /^(.+)-(\d{4})(\d\d)(\d\d)T(\d\d)(\d\d)(\d\d)(\d{3})Z-(daily|upgrade|manual)\.db\.gz(\.sealed)?$/;
const fileName = (product: string, at: Date, kind: BackupKind, sealed: boolean) =>
  `${product}-${at.toISOString().replace(/[-:.]/g, "")}-${kind}.db.gz${sealed ? ".sealed" : ""}`;

/** Where backups go: OPENASY_BACKUP_DIR with a folder per product, or `backups` next to the database. */
export const backupDir = (dbPath: string, env: Record<string, string | undefined> = process.env) =>
  env.OPENASY_BACKUP_DIR?.trim() ? join(env.OPENASY_BACKUP_DIR.trim(), basename(dbPath, ".db")) : join(dirname(dbPath), "backups");

/** OPENASY_BACKUP_KEEP as "daily,weekly,monthly", such as 7,4,12; "off" turns backups off. */
export function keepFromEnv(env: Record<string, string | undefined> = process.env): Keep | null {
  const v = env.OPENASY_BACKUP_KEEP?.trim();
  if (!v) return KEEP;
  if (v === "off") return null;
  const m = /^(\d{1,3}),(\d{1,3}),(\d{1,3})$/.exec(v.replace(/\s/g, ""));
  if (!m || Number(m[1]) < 1) throw new Error('OPENASY_BACKUP_KEEP must be "daily,weekly,monthly" with at least one daily, such as 7,4,12, or off');
  return { daily: Number(m[1]), weekly: Number(m[2]), monthly: Number(m[3]) };
}

/** The backups in a folder, the newest first. */
export function listBackups(dir: string): Backup[] {
  if (!existsSync(dir)) return [];
  const out: Backup[] = [];
  for (const name of readdirSync(dir)) {
    const m = NAME.exec(name);
    if (!m) continue;
    const at = `${m[2]}-${m[3]}-${m[4]}T${m[5]}:${m[6]}:${m[7]}.${m[8]}Z`;
    out.push({ name, kind: m[9] as BackupKind, at, bytes: statSync(join(dir, name)).size, sealed: !!m[10] });
  }
  return out.sort((a, b) => b.at.localeCompare(a.at));
}

/** Monday of the day's week, in UTC. */
const week = (at: string) => {
  const d = new Date(at.slice(0, 10));
  return new Date(d.getTime() - ((d.getUTCDay() + 6) % 7) * DAY).toISOString().slice(0, 10);
};

/** The backups to delete: of the daily ones, all but the newest of each of the last days, weeks and months kept. */
export function expired(backups: Backup[], keep: Keep): Backup[] {
  const kept = new Set<Backup>();
  const daily = backups.filter((b) => b.kind === "daily");
  const newestOf = (count: number, period: (at: string) => string) => {
    const seen = new Set<string>();
    for (const b of daily) {
      if (seen.has(period(b.at))) continue;
      if (seen.size >= count) break;
      seen.add(period(b.at));
      kept.add(b);
    }
  };
  newestOf(keep.daily, (at) => at.slice(0, 10));
  newestOf(keep.weekly, week);
  newestOf(keep.monthly, (at) => at.slice(0, 7));
  for (const kind of ["upgrade", "manual"] as const) for (const b of backups.filter((x) => x.kind === kind).slice(0, KEEP_OTHERS)) kept.add(b);
  return backups.filter((b) => !kept.has(b));
}

/** Throws when the file is not a sound database; returns how many tables it has. */
export function checkDatabase(path: string): number {
  const db = new DatabaseSync(path);
  try {
    const bad = db.prepare("PRAGMA quick_check(3)").all() as Array<{ quick_check: string }>;
    if (bad[0]?.quick_check !== "ok") throw new Error(`the database is damaged: ${bad.map((b) => b.quick_check).join("; ")}`);
    const { n } = db.prepare("SELECT COUNT(*) AS n FROM sqlite_schema WHERE type = 'table'").get() as { n: number };
    if (!n) throw new Error("the database is empty");
    return n;
  } finally {
    db.close();
  }
}

/** Holds back the last 16 bytes, which are the tag, and gives them to the decipher at the end. */
class Unseal extends Transform {
  #rest = Buffer.alloc(0);
  readonly #decipher;
  constructor(key: Buffer, nonce: Buffer) {
    super();
    this.#decipher = createDecipheriv("aes-256-gcm", key, nonce);
  }
  override _transform(chunk: Buffer, _: BufferEncoding, done: TransformCallback) {
    const all = Buffer.concat([this.#rest, chunk]);
    const cut = Math.max(0, all.length - TAG);
    this.#rest = all.subarray(cut);
    done(null, this.#decipher.update(all.subarray(0, cut)));
  }
  override _flush(done: TransformCallback) {
    try {
      this.#decipher.setAuthTag(this.#rest);
      done(null, this.#decipher.final());
    } catch {
      done(new Error("the backup is damaged, or it was made with another key"));
    }
  }
}

/** Compresses `from` into `to`, encrypted when there is a key. */
async function pack(from: string, to: string, key?: Uint8Array) {
  if (!key) return pipeline(createReadStream(from), createGzip(), createWriteStream(to, { mode: 0o600 }));
  const nonce = randomBytes(12);
  const cipher = createCipheriv("aes-256-gcm", backupKey(key), nonce);
  const seal = new Transform({
    transform: (chunk: Buffer, _, done) => done(null, cipher.update(chunk)),
    flush(done) {
      this.push(cipher.final());
      done(null, cipher.getAuthTag());
    },
  });
  seal.push(Buffer.concat([MAGIC, nonce]));
  return pipeline(createReadStream(from), createGzip(), seal, createWriteStream(to, { mode: 0o600 }));
}

/** Writes the database in a backup to `to`. Throws when the backup is damaged or the key is not the one it was made with. */
export async function unpack(from: string, to: string, key?: Uint8Array) {
  const head = Buffer.alloc(HEAD);
  const fd = openSync(from, "r");
  const n = readSync(fd, head, 0, HEAD, 0);
  closeSync(fd);
  const out = () => createWriteStream(to, { mode: 0o600 });
  if (n < HEAD || !head.subarray(0, MAGIC.length).equals(MAGIC)) return pipeline(createReadStream(from), createGunzip(), out());
  if (!key) throw new Error("the backup is encrypted: the product's secrets key (openasy-kek) is needed");
  return pipeline(createReadStream(from, { start: HEAD }), new Unseal(backupKey(key), head.subarray(MAGIC.length)), createGunzip(), out());
}

const remove = (path: string) => {
  for (const p of [path, `${path}-wal`, `${path}-shm`, `${path}-journal`]) rmSync(p, { force: true });
};

function snapshot(db: DatabaseSync, to: string) {
  remove(to);
  db.prepare("VACUUM INTO ?").run(to);
}

interface Job {
  /** The database to copy, or a snapshot already taken. */
  db: string;
  taken: boolean;
  dir: string;
  name: string;
  key?: Uint8Array;
}

/** One backup, from the database to a checked file. Runs in the worker. */
async function make({ db: path, taken, dir, name, key }: Job) {
  const target = join(dir, name);
  const plain = taken ? path : join(dir, `.${name}.snapshot`);
  const part = join(dir, `.${name}.part`);
  const back = join(dir, `.${name}.check`);
  try {
    if (!taken) {
      const db = new DatabaseSync(path);
      try {
        db.exec("PRAGMA busy_timeout = 10000");
        snapshot(db, plain);
      } finally {
        db.close();
      }
    }
    await pack(plain, part, key);
    remove(plain);
    // Read back what was written, the way a restore does.
    await unpack(part, back, key);
    checkDatabase(back);
    renameSync(part, target);
  } finally {
    remove(back);
    remove(part);
    // A snapshot from before an upgrade is kept when it could not be packed: the next start tries again.
    if (!taken) remove(plain);
  }
}

const WORKER = "openasy-backup";
if (!isMainThread && (workerData as { task?: string } | null)?.task === WORKER) {
  const { job } = workerData as { job: Job };
  make(job).then(
    () => parentPort!.postMessage({}),
    (err: Error) => parentPort!.postMessage({ error: err.message }),
  );
}

function inWorker(job: Job) {
  return new Promise<void>((resolve, reject) => {
    const w = new Worker(new URL(import.meta.url), { workerData: { task: WORKER, job } });
    w.once("message", (m: { error?: string }) => (m.error ? reject(new Error(m.error)) : resolve()));
    w.once("error", reject);
    w.once("exit", (code) => reject(new Error(`the backup stopped with code ${code}`)));
  });
}

/** A snapshot taken before migrations ran, waiting in the backup folder to be packed. */
const PENDING = /^\.upgrade-(\d+)\.snapshot$/;

/**
 * Call it before a product migrates an existing database (ADR 0010): copies it as it is, so the release before can be
 * restored. The copy is compressed and encrypted once the product has started. Throws when it cannot be written, so
 * no upgrade happens without a way back; OPENASY_BACKUP_KEEP=off skips it.
 */
export function backupBeforeUpgrade(db: DatabaseSync, env: Record<string, string | undefined> = process.env) {
  const path = db.location();
  if (!path || !keepFromEnv(env)) return;
  const dir = backupDir(path, env);
  try {
    mkdirSync(dir, { recursive: true, mode: 0o700 });
    // The product's own migrations and the sign-in tables' run one after the other: one copy, from before both.
    if (readdirSync(dir).some((f) => Date.now() - Number(PENDING.exec(f)?.[1] ?? 0) < 60_000)) return;
    snapshot(db, join(dir, `.upgrade-${Date.now()}.snapshot`));
  } catch (err) {
    throw new Error(`no backup could be made before the upgrade, so the database was left as it is: ${(err as Error).message}`, { cause: err });
  }
}

export interface BackupsOptions {
  db: DatabaseSync;
  product: string;
  secretsKey?: Buffer;
  env?: Record<string, string | undefined>;
  now?: () => number;
  onEvent?: (event: { type: "backup-made" | "backup-failed"; detail: string }) => void;
}

/** The backups of one product. `tick()` makes the one that is due; call it every few minutes. */
export function createBackups({ db, product, secretsKey, env = process.env, now = Date.now, onEvent }: BackupsOptions) {
  const path = db.location();
  const keep = path ? keepFromEnv(env) : null;
  const dir = path ? backupDir(path, env) : "";
  let running: Promise<void> | undefined;
  let error: { at: string; detail: string } | undefined;
  let retryAt = 0;

  const freeBytes = () => {
    try {
      const s = statfsSync(existsSync(dir) ? dir : dirname(path!));
      return s.bavail * s.bsize;
    } catch {
      return null;
    }
  };

  async function run(kind: BackupKind, taken?: string) {
    const name = fileName(product, new Date(taken ? Number(PENDING.exec(basename(taken))![1]) : now()), kind, !!secretsKey);
    try {
      mkdirSync(dir, { recursive: true, mode: 0o700 });
      const size = statSync(path!).size;
      const free = freeBytes();
      // The snapshot, or the copy read back, and the compressed file are on the disk together.
      if (free !== null && free < size * 2)
        throw new Error(`not enough space in ${dir}: ${Math.round(free / 1e6)} MB free for a database of ${Math.round(size / 1e6)} MB`);
      await inWorker({ db: taken ?? path!, taken: !!taken, dir, name, key: secretsKey });
      for (const b of expired(listBackups(dir), keep!)) rmSync(join(dir, b.name), { force: true });
      error = undefined;
      onEvent?.({ type: "backup-made", detail: name });
    } catch (err) {
      error = { at: new Date(now()).toISOString(), detail: (err as Error).message };
      retryAt = now() + 3_600_000;
      onEvent?.({ type: "backup-failed", detail: error.detail });
      throw err;
    }
  }

  /** One at a time: a second call waits for the first and then runs. */
  function start(kind: BackupKind, taken?: string) {
    const next = (running ?? Promise.resolve()).catch(() => undefined).then(() => run(kind, taken));
    running = next;
    const clear = () => {
      if (running === next) running = undefined;
    };
    next.then(clear, clear);
    return next;
  }

  const pending = () => (existsSync(dir) ? readdirSync(dir).filter((f) => PENDING.test(f)) : []);

  return {
    enabled: !!keep,
    /** Packs a snapshot from before an upgrade, and makes the daily backup when the last one is a day old. */
    async tick() {
      if (!keep || running || now() < retryAt) return;
      try {
        for (const f of pending()) await start("upgrade", join(dir, f));
        const last = listBackups(dir).find((b) => b.kind === "daily");
        if (!last || now() - Date.parse(last.at) >= DAY) await start("daily");
      } catch {
        // Told through onEvent and state(); tried again in an hour.
      }
    },
    make: () => start("manual"),
    state() {
      const backups = keep ? listBackups(dir) : [];
      return {
        enabled: !!keep,
        folder: dir || null,
        keep,
        encrypted: !!secretsKey,
        running: !!running,
        bytes: backups.reduce((n, b) => n + b.bytes, 0),
        freeBytes: keep ? freeBytes() : null,
        error: error ?? null,
        backups,
      };
    },
  };
}

/**
 * Puts a backup in the place of the database. The product must be stopped. The backup is unpacked and checked first;
 * the database it replaces is kept next to it. Returns where.
 */
export async function restoreBackup({ dbPath, file, key, now = new Date() }: { dbPath: string; file: string; key?: Uint8Array; now?: Date }) {
  const fresh = `${dbPath}.restoring`;
  remove(fresh);
  mkdirSync(dirname(dbPath), { recursive: true });
  try {
    await unpack(file, fresh, key);
    const tables = checkDatabase(fresh);
    let kept: string | undefined;
    if (existsSync(dbPath)) {
      kept = `${dbPath}.before-restore-${now.toISOString().replace(/[-:.]/g, "")}`;
      closeForGood(dbPath);
      for (const end of ["", "-wal", "-shm"]) if (existsSync(dbPath + end)) renameSync(dbPath + end, kept + end);
    }
    renameSync(fresh, dbPath);
    return { tables, kept };
  } finally {
    remove(fresh);
  }
}

/**
 * Leaves WAL mode, which SQLite allows only when no other process has the database open: a product still running
 * would go on writing to the file that is moved away. A database too damaged to open is moved as it is.
 */
function closeForGood(path: string) {
  let db: DatabaseSync | undefined;
  try {
    db = new DatabaseSync(path);
    db.exec("PRAGMA journal_mode = DELETE");
  } catch (err) {
    if (/locked|busy/i.test((err as Error).message)) throw new Error("the product is still running: stop it first (docker compose stop)", { cause: err });
  } finally {
    db?.close();
  }
}
