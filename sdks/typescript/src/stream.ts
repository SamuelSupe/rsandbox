import { RSandboxError } from "./errors.js";

function parseJsonFrame<T>(line: string): T {
  let parsed: unknown;
  try {
    parsed = JSON.parse(line);
  } catch (err) {
    throw new RSandboxError(`Malformed NDJSON stream frame: ${err instanceof Error ? err.message : String(err)}`);
  }
  if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) {
    throw new RSandboxError("Malformed NDJSON stream frame: expected JSON object");
  }
  return parsed as T;
}

function abortErrorFor(signal: AbortSignal): unknown {
  return signal.reason ?? new DOMException("Aborted", "AbortError");
}

export async function* parseNdjsonStream<T>(body: ReadableStream<Uint8Array> | null, signal?: AbortSignal): AsyncGenerator<T, void, unknown> {
  if (signal?.aborted) {
    if (body) {
      const reader = body.getReader();
      await reader.cancel().catch(() => {});
      reader.releaseLock();
    }
    throw abortErrorFor(signal);
  }
  if (!body) return;
  const reader = body.getReader();
  const decoder = new TextDecoder("utf-8");
  let buffer = "", finished = false;
  const onAbort = () => void reader.cancel().catch(() => {});
  signal?.addEventListener("abort", onAbort, { once: true });
  try {
    while (!signal?.aborted) {
      const { value, done } = await reader.read();
      if (done) { finished = true; break; }
      buffer += decoder.decode(value, { stream: true });
      let start = 0;
      for (let nl = buffer.indexOf("\n"); nl !== -1; start = nl + 1, nl = buffer.indexOf("\n", start)) {
        const line = buffer.slice(start, nl).trim();
        if (line) yield parseJsonFrame<T>(line);
      }
      if (start > 0) buffer = buffer.slice(start);
    }
    if (signal?.aborted) throw abortErrorFor(signal);
    const trailing = (buffer + decoder.decode()).trim();
    if (trailing) yield parseJsonFrame<T>(trailing);
  } finally {
    signal?.removeEventListener("abort", onAbort);
    if (!finished) await reader.cancel().catch(() => {});
    reader.releaseLock();
  }
}
