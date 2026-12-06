import { RSandboxError } from "./errors.js";

function parseJsonFrame<T>(line: string): T {
  try {
    return JSON.parse(line) as T;
  } catch (err) {
    throw new RSandboxError(
      `Malformed NDJSON stream frame: ${err instanceof Error ? err.message : String(err)}`
    );
  }
}

export async function* parseNdjsonStream<T>(
  body: ReadableStream<Uint8Array> | null,
  signal?: AbortSignal
): AsyncGenerator<T, void, unknown> {
  if (!body) return;
  const reader = body.getReader();
  const decoder = new TextDecoder("utf-8");
  let buffer = "";
  let finished = false;

  const onAbort = () => {
    void reader.cancel().catch(() => {});
  };
  if (signal?.aborted) {
    await reader.cancel().catch(() => {});
    reader.releaseLock();
    return;
  }
  signal?.addEventListener("abort", onAbort, { once: true });

  try {
    while (true) {
      if (signal?.aborted) {
        await reader.cancel().catch(() => {});
        return;
      }
      const { value, done } = await reader.read();
      if (done) {
        finished = true;
        break;
      }
      buffer += decoder.decode(value, { stream: true });
      let start = 0;
      let nl = buffer.indexOf("\n", start);
      while (nl !== -1) {
        const line = buffer.slice(start, nl).trim();
        start = nl + 1;
        if (line.length > 0) {
          yield parseJsonFrame<T>(line);
        }
        nl = buffer.indexOf("\n", start);
      }
      if (start > 0) {
        buffer = buffer.slice(start);
      }
    }
    if (!signal?.aborted) {
      buffer += decoder.decode();
      const trailing = buffer.trim();
      if (trailing.length > 0) {
        yield parseJsonFrame<T>(trailing);
      }
    }
  } finally {
    signal?.removeEventListener("abort", onAbort);
    if (!finished) {
      await reader.cancel().catch(() => {});
    }
    reader.releaseLock();
  }
}
