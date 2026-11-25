import type { ChildProcess } from "node:child_process";

/**
 * Event-driven child-exit wait — the replacement for pid-liveness polling loops
 * (stop/restart paths). Resolves true when the child exits within the grace window,
 * false on timeout (the caller then escalates to SIGKILL). No setInterval/polling:
 * `exit` is emitted exactly once, and the timer is the timeout backstop.
 */
export function waitForChildExit(child: ChildProcess, timeoutMs: number): Promise<boolean> {
  if (child.exitCode !== null || child.signalCode !== null) return Promise.resolve(true);
  return new Promise((resolve) => {
    let done = false;
    const finish = (ok: boolean) => {
      if (done) return;
      done = true;
      clearTimeout(timer);
      child.removeListener("exit", onExit);
      resolve(ok);
    };
    const onExit = () => finish(true);
    const timer = setTimeout(() => finish(false), Math.max(1, timeoutMs));
    timer.unref?.();
    child.once("exit", onExit);
  });
}
