#!/usr/bin/env node
// Lists, makes, checks and restores a product's backups (ADR 0012), run in the product's own container, where its
// environment names the database and the key:
//
//   docker compose run --rm crm node_modules/@openasy/auth/dist/backup-cli.js list
import { existsSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { isAbsolute, join } from "node:path";
import { DatabaseSync } from "node:sqlite";
import { backupDir, checkDatabase, createBackups, listBackups, restoreBackup, unpack } from "./backup.ts";
import { readSecretsKey } from "./env.ts";

const USAGE = `Usage: backup-cli <command>
  list                 the backups, the newest first
  make                 make one now
  check [name]         unpack a backup and check its database, without changing anything
  restore <name>       put a backup in the place of the database; stop the product first
A name is one from the list, "latest", or the path of a file.
  --db <path>          the database, when the environment does not name it
  --key <path>         the secrets key file, when it is not the product's own`;

/** The database and the key file from the product's environment: CRM_DB and CRM_SECRETS_KEY_FILE for CRM. */
export function settings(args: string[], env: Record<string, string | undefined>) {
  const rest = [...args];
  const option = (name: string) => {
    const i = rest.indexOf(name);
    if (i < 0) return undefined;
    const [, value] = rest.splice(i, 2);
    if (!value) throw new Error(`${name} needs a path`);
    return value;
  };
  const fromEnv = Object.keys(env).filter((k) => /^[A-Z][A-Z0-9_]*_DB$/.test(k) && env[k]?.endsWith(".db"));
  const db = option("--db") ?? (fromEnv.length === 1 ? env[fromEnv[0]!] : undefined);
  if (!db) throw new Error("name the database with --db, such as --db /data/crm.db");
  const keyFile = option("--key") ?? env[`${fromEnv[0]?.slice(0, -3)}_SECRETS_KEY_FILE`] ?? "/run/secrets/openasy-kek";
  return { db, keyFile, command: rest[0], name: rest[1] };
}

const mb = (n: number) => (n < 1e6 ? `${(n / 1e3).toFixed(1)} kB` : `${(n / 1e6).toFixed(1)} MB`);

export async function main(args: string[], env: Record<string, string | undefined>, print: (line: string) => void) {
  if (!args[0] || args[0] === "--help") return print(USAGE);
  const s = settings(args, env);
  const dir = backupDir(s.db, env);
  const key = readSecretsKey(s.keyFile);
  const file = (name = "latest") => {
    if (isAbsolute(name)) return name;
    const all = listBackups(dir);
    const found = name === "latest" ? all[0] : all.find((b) => b.name === name);
    if (!found) throw new Error(name === "latest" ? `there are no backups in ${dir}` : `there is no backup ${name} in ${dir}`);
    return join(dir, found.name);
  };
  switch (s.command) {
    case "list": {
      const all = listBackups(dir);
      if (!all.length) print(`No backups in ${dir}.`);
      for (const b of all) print(`${b.at.slice(0, 16).replace("T", " ")}  ${b.kind.padEnd(7)}  ${mb(b.bytes).padStart(9)}  ${b.name}`);
      return;
    }
    case "make": {
      if (!existsSync(s.db)) throw new Error(`there is no database at ${s.db}`);
      const db = new DatabaseSync(s.db);
      try {
        const product = /([^/]+)\.db$/.exec(s.db)![1]!;
        const b = createBackups({ db, product, secretsKey: key, env });
        if (!b.enabled) throw new Error("backups are off (OPENASY_BACKUP_KEEP)");
        await b.make();
        return print(`Made ${b.state().backups[0]!.name}.`);
      } finally {
        db.close();
      }
    }
    case "check": {
      const from = file(s.name);
      const to = join(existsSync(dir) ? dir : tmpdir(), `.check-${process.pid}.db`);
      try {
        await unpack(from, to, key);
        return print(`${from} is sound: ${checkDatabase(to)} tables.`);
      } finally {
        for (const end of ["", "-wal", "-shm", "-journal"]) rmSync(to + end, { force: true });
      }
    }
    case "restore": {
      if (!s.name) throw new Error('say which backup: a name from the list, or "latest"');
      const from = file(s.name);
      const { tables, kept } = await restoreBackup({ dbPath: s.db, file: from, key });
      print(`Restored ${from}: ${tables} tables. Start the product again.`);
      if (kept) print(`The database it replaced is at ${kept}. Delete it once everything looks right.`);
      return;
    }
    default:
      throw new Error(`unknown command ${s.command ?? ""}\n${USAGE}`);
  }
}

if (import.meta.main)
  main(process.argv.slice(2), process.env, (line) => process.stdout.write(`${line}\n`)).catch((err: Error) => {
    process.stderr.write(`${err.message}\n`);
    process.exit(1);
  });
