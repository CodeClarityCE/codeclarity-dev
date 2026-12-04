// Scan record: a scan.json header plus an append-only, hash-chained events.jsonl.

import { createHash } from "node:crypto";
import { existsSync, readFileSync } from "node:fs";
import { appendFile, mkdir, writeFile } from "node:fs/promises";
import { dirname, join, resolve } from "node:path";

import { redact } from "./redact.ts";

export const RECORD_FORMAT = "ai-scan-record/1";
const HEAD_FILE = "events.head";

export interface ScanEvent<T = unknown> {
  seq: number;
  type: string;
  time: string;
  prevHash: string;
  data: T;
}

const sha256 = (data: string): string => createHash("sha256").update(data).digest("hex");

// Walks up from dir and returns the first folder holding .git, if any.
export function enclosingRepository(dir: string): string | null {
  let current = resolve(dir);
  for (;;) {
    if (existsSync(join(current, ".git"))) return current;
    const parent = dirname(current);
    if (parent === current) return null;
    current = parent;
  }
}

export class ScanRecordWriter {
  readonly dir: string;
  private readonly secrets: string[];
  private readonly now: () => Date;
  private prevHash: string;
  private seq = 0;
  private queue: Promise<unknown> = Promise.resolve();

  private constructor(dir: string, headerHash: string, secrets: string[], now: () => Date) {
    this.dir = dir;
    this.prevHash = headerHash;
    this.secrets = secrets;
    this.now = now;
  }

  // Writes scan.json in a new folder under recordsDir, which must be outside any repository.
  static async create(
    recordsDir: string,
    name: string,
    header: Record<string, unknown>,
    secrets: string[],
    now: () => Date,
  ): Promise<ScanRecordWriter> {
    const repo = enclosingRepository(recordsDir);
    if (repo) throw new Error(`scan records must live outside any repository, but ${recordsDir} is inside ${repo}`);
    const dir = join(resolve(recordsDir), name);
    await mkdir(dir, { recursive: true });
    const headerText = JSON.stringify(redact(header, secrets), null, 2) + "\n";
    await writeFile(join(dir, "scan.json"), headerText, { flag: "wx" });
    await writeFile(join(dir, "events.jsonl"), "", { flag: "wx" });
    return new ScanRecordWriter(dir, sha256(headerText), secrets, now);
  }

  // Appends one event; appends are serialised so the chain stays in order.
  append<T>(type: string, data: T): Promise<ScanEvent<T>> {
    const next = this.queue.then(async () => {
      const event: ScanEvent<T> = {
        seq: this.seq,
        type,
        time: this.now().toISOString(),
        prevHash: this.prevHash,
        data: redact(data, this.secrets),
      };
      const line = JSON.stringify(event);
      await appendFile(join(this.dir, "events.jsonl"), line + "\n");
      this.prevHash = sha256(line);
      // The head file anchors the last event, which no later event hashes.
      await writeFile(join(this.dir, HEAD_FILE), this.prevHash + "\n");
      this.seq += 1;
      return event;
    });
    this.queue = next.catch(() => undefined);
    return next;
  }
}

export interface VerifiedRecord {
  dir: string;
  header: Record<string, any>;
  events: Array<ScanEvent<any>>;
}

// Reads a scan record and checks its hash chain; throws naming the first event that does not match.
export function readScanRecord(dir: string): VerifiedRecord {
  const headerText = readFileSync(join(dir, "scan.json"), "utf8");
  const header = JSON.parse(headerText);
  const lines = readFileSync(join(dir, "events.jsonl"), "utf8").split("\n");
  if (lines.at(-1) === "") lines.pop();
  const events: Array<ScanEvent<any>> = [];
  let prevHash = sha256(headerText);
  let prevName = "scan.json";
  lines.forEach((line, i) => {
    let event: ScanEvent<any>;
    try {
      event = JSON.parse(line);
    } catch {
      throw new Error(`hash chain broken: event ${i} (line ${i + 1}) is not valid JSON`);
    }
    if (event.prevHash !== prevHash || event.seq !== i) {
      throw new Error(`hash chain broken: ${prevName} does not match the hash recorded in event ${i} (${event.type})`);
    }
    events.push(event);
    prevHash = sha256(line);
    prevName = `event ${i} (${event.type})`;
  });
  const headFile = join(dir, HEAD_FILE);
  if (!existsSync(headFile)) throw new Error(`hash chain unanchored: ${HEAD_FILE} is missing`);
  if (readFileSync(headFile, "utf8").trim() !== prevHash)
    throw new Error(`hash chain broken: ${prevName} does not match the hash in ${HEAD_FILE}`);
  return { dir, header, events };
}
