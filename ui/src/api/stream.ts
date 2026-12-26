export async function readLineStream(
  body: ReadableStream<Uint8Array>,
  onLine: (line: string) => void,
  signal?: AbortSignal,
): Promise<void> {
  const reader = body.getReader();
  const decoder = new TextDecoder();
  let buffer = '', finished = false;
  const onAbort = () => void reader.cancel().catch(() => {});
  if (signal?.aborted) {
    await reader.cancel().catch(() => {});
    reader.releaseLock();
    return;
  }
  signal?.addEventListener('abort', onAbort, { once: true });
  try {
    while (!signal?.aborted) {
      const { value, done } = await reader.read();
      if (done) { finished = true; break; }
      buffer += decoder.decode(value, { stream: true });
      let start = 0, nl = buffer.indexOf('\n', start);
      while (nl !== -1) {
        const line = buffer.slice(start, nl).trim();
        start = nl + 1;
        if (line) onLine(line);
        nl = buffer.indexOf('\n', start);
      }
      if (start > 0) buffer = buffer.slice(start);
    }
    if (!signal?.aborted) {
      const rest = (buffer + decoder.decode()).trim();
      if (rest) onLine(rest);
    }
  } finally {
    signal?.removeEventListener('abort', onAbort);
    if (!finished) await reader.cancel().catch(() => {});
    reader.releaseLock();
  }
}

export async function readNdjsonStream<T>(
  body: ReadableStream<Uint8Array>,
  onEvent: (event: T) => void,
  signal?: AbortSignal,
): Promise<void> {
  await readLineStream(body, (line) => {
    let parsed: unknown;
    try {
      parsed = JSON.parse(line);
    } catch (err) {
      throw new Error(`Malformed NDJSON stream frame: ${err instanceof Error ? err.message : String(err)}`);
    }
    if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) {
      throw new Error('Malformed NDJSON stream frame: expected JSON object');
    }
    onEvent(parsed as T);
  }, signal);
}
