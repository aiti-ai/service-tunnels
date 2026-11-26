/**
 * Per-file write serialization for read-modify-write JSON stores.
 *
 * The credential stores (users.json, tokens.json) are read → mutate → atomic
 * rename. Two concurrent in-process callers read the same base state and the
 * later rename silently drops the other's entry (a lost update — the file
 * stays valid JSON, which is why it goes unnoticed). `serialize` queues the
 * whole read-mutate-write cycle per absolute path.
 *
 * Scope: this is an IN-PROCESS queue. Independent processes (a daemon plus an
 * embedded library instance) still need an external lock; today every store has
 * a single writer by design (the daemon is the writer when it runs), so the
 * queue closes the realistic window without adding a lockfile dependency.
 */
const queues = new Map<string, Promise<void>>();

/** Run `fn` exclusively for `key` (FIFO). A rejected call does not poison the queue. */
export function serialize<T>(key: string, fn: () => Promise<T> | T): Promise<T> {
  const prev = queues.get(key) ?? Promise.resolve();
  const run = prev.then(fn, fn);
  const tail = run.then(
    () => undefined,
    () => undefined,
  );
  queues.set(key, tail);
  void tail.then(() => {
    if (queues.get(key) === tail) queues.delete(key);
  });
  return run;
}
