/**
 * Reads a UTF-8 newline-delimited byte stream with O(M) slicing, immediate AbortSignal
 * cancellation, and guaranteed reader release on completion or early exit.
 */
export async function readLineStream(
  body: ReadableStream<Uint8Array>,
  onLine: (line: string) => void,
  signal?: AbortSignal,
): Promise<void> {
  const reader = body.getReader();
  const decoder = new TextDecoder();
  let buffer = '';
  let finished = false;

  const onAbort = () => {
    void reader.cancel().catch(() => {});
  };
  if (signal?.aborted) {
    await reader.cancel().catch(() => {});
    reader.releaseLock();
    return;
  }
  signal?.addEventListener('abort', onAbort, { once: true });

  try {
    while (!signal?.aborted) {
      const { value, done } = await reader.read();
      if (done) {
        finished = true;
        break;
      }
      buffer += decoder.decode(value, { stream: true });
      let start = 0;
      let nl = buffer.indexOf('\n', start);
      while (nl !== -1) {
        const line = buffer.slice(start, nl).trim();
        start = nl + 1;
        if (line.length > 0) {
          onLine(line);
        }
        nl = buffer.indexOf('\n', start);
      }
      if (start > 0) {
        buffer = buffer.slice(start);
      }
    }
    if (!signal?.aborted) {
      buffer += decoder.decode();
      const rest = buffer.trim();
      if (rest.length > 0) {
        onLine(rest);
      }
    }
  } finally {
    signal?.removeEventListener('abort', onAbort);
    if (!finished) {
      await reader.cancel().catch(() => {});
    }
    reader.releaseLock();
  }
}

export async function readNdjsonStream<T>(
  body: ReadableStream<Uint8Array>,
  onEvent: (event: T) => void,
  signal?: AbortSignal,
): Promise<void> {
  await readLineStream(
    body,
    (line) => {
      try {
        onEvent(JSON.parse(line) as T);
      } catch {
        // ignore malformed chunk
      }
    },
    signal,
  );
}
