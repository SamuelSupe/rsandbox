import test from 'node:test';
import assert from 'node:assert/strict';
import { fileURLToPath } from 'node:url';
import { createServer } from 'vite';

const vite = await createServer({
  root: fileURLToPath(new URL('../', import.meta.url)),
  configFile: false,
  optimizeDeps: { noDiscovery: true },
  server: { middlewareMode: true, watch: null, ws: false },
});
const [prometheus, client, fileOps, streamMod] = await Promise.all([
  vite.ssrLoadModule('/src/api/prometheus.ts'),
  vite.ssrLoadModule('/src/api/client.ts'),
  vite.ssrLoadModule('/src/utils/fileOps.ts'),
  vite.ssrLoadModule('/src/api/stream.ts'),
]).finally(() => vite.close());
const { parsePrometheusText, sumMetric, sumMetricExcluding, getHistogramStats } = prometheus;
const {
  api, ApiError, CSRF_HEADER_NAME, encodeKeychainKey, keychainPath, mapOidcErrorKey,
  parseMcpResponse, sanitizeReturnToPath, setApiToken, setOnUnauthorized,
  validateKeychainKey, validatePathSegment,
} = client;
const { copyToClipboard, filenameFromPath, prepareFileDownload, resolveActiveFile } = fileOps;
const { readNdjsonStream } = streamMod;

function mulberry32(seed) {
  let a = seed >>> 0;
  return () => {
    a = (a + 0x6d2b79f5) >>> 0;
    let t = Math.imul(a ^ (a >>> 15), 1 | a);
    t = (t + Math.imul(t ^ (t >>> 7), 61 | t)) ^ t;
    return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
  };
}

function escapePromValue(v) {
  return v.replace(/\\/g, '\\\\').replace(/"/g, '\\"').replace(/\n/g, '\\n');
}

test('UI-BUG-1: Axum parameterized route metric parses cleanly', () => {
  const text = [
    '# HELP rsandboxd_http_requests_total Total HTTP requests',
    '# TYPE rsandboxd_http_requests_total counter',
    'rsandboxd_http_requests_total{method="POST",route="/v1/sandboxes/{id}/exec",status="200"} 42',
    'rsandboxd_http_requests_total{method="DELETE",route="/v1/sandboxes/{id}/keychain/{*key}",status="200"} 7',
    'rsandboxd_http_requests_total{method="GET",route="/v1/readyz",status="200"} 100',
  ].join('\n');

  const fams = parsePrometheusText(text);
  assert.equal(fams.length, 1);
  assert.equal(fams[0].samples.length, 3);
  assert.deepEqual(fams[0].samples[0].labels, {
    method: 'POST',
    route: '/v1/sandboxes/{id}/exec',
    status: '200',
  });
  assert.equal(fams[0].samples[0].value, 42);
  assert.equal(fams[0].samples[1].labels.route, '/v1/sandboxes/{id}/keychain/{*key}');
  assert.equal(sumMetric(fams, 'rsandboxd_http_requests_total'), 149);
  assert.equal(
    sumMetricExcluding(fams, 'rsandboxd_http_requests_total', 'route', new Set(['/v1/readyz'])),
    49,
  );
});

test('UI-BUG-1 property test: 250 generated Prometheus metric lines round-trip 100% accurately', () => {
  const rand = mulberry32(0x5eed1234);
  const pick = (arr) => arr[Math.floor(rand() * arr.length)];

  const routeFragments = [
    '/v1/sandboxes/{id}/exec',
    '/v1/sandboxes/{id}/snapshots/{name}/restore',
    '/v1/sandboxes/{id}/keychain/{*key}',
    '/v1/types/{type_name}/tools/{tool_id}',
    '/v1/{a}/{b}/{c}',
    '/mcp/sandboxes/{id}',
  ];
  const trickyFragments = [
    'plain',
    'has {braces} inside',
    'nested {{a}{b}}',
    'quote "inside" value',
    'backslash \\ path \\\\ end\\',
    'combo \\" {id}=1,2 \\\\"',
    'comma,separated,k=v,x={y}',
    'equals=foo=bar="baz"',
    'line1\nline2\\nliteral',
    'empty{}braces,and=signs',
    'trailing\\',
    '"""',
    '\\\\\\',
    '',
  ];
  const labelKeys = ['method', 'route', 'status', 'node_id', 'detail', 'error_msg', 'path'];

  const expected = [];
  const lines = [
    '# HELP prop_test_metric Generated property test metrics',
    '# TYPE prop_test_metric counter',
  ];

  for (let i = 0; i < 250; i++) {
    const metricName = i % 10 === 0 ? `prop_metric_${i}` : 'prop_test_metric';
    const labelCount = i === 0 ? 0 : 1 + (i % 5);
    const labels = {};
    for (let j = 0; j < labelCount; j++) {
      const key = labelKeys[(i + j) % labelKeys.length];
      let val;
      if (key === 'route') {
        val = pick(routeFragments) + (rand() > 0.5 ? `?k=${pick(trickyFragments)}` : '');
      } else {
        val = `${pick(trickyFragments)}|${pick(trickyFragments)}`;
      }
      labels[key] = val;
    }
    const value = Number((rand() * 10000).toFixed(3));
    const entries = Object.entries(labels);
    const trailingComma = rand() > 0.85 && entries.length > 0 ? ',' : '';
    const sep = rand() > 0.7 ? ' , ' : ',';
    const labelStr = entries.map(([k, v]) => `${k}="${escapePromValue(v)}"`).join(sep) + trailingComma;
    const timestamp = rand() > 0.75 ? ` ${1700000000000 + i}` : '';
    const line =
      i % 25 === 0
        ? `${metricName} ${value}${timestamp}`
        : `${metricName}{${labelStr}} ${value}${timestamp}`;
    lines.push(line);
    expected.push({ name: metricName, labels: i % 25 === 0 ? {} : labels, value });
  }

  const families = parsePrometheusText(lines.join('\n'));
  const parsedSamples = families.flatMap((f) => f.samples);
  assert.equal(parsedSamples.length, expected.length, 'Every generated line must parse');

  // Verify every single expected sample appears with exact labels and value
  const byLineOrder = [];
  for (const line of lines) {
    if (line.startsWith('#')) continue;
    const found = parsePrometheusText(line);
    assert.equal(found.length, 1, `Line failed single-line parse: ${line}`);
    assert.equal(found[0].samples.length, 1);
    byLineOrder.push(found[0].samples[0]);
  }
  assert.equal(byLineOrder.length, 250);
  for (let i = 0; i < 250; i++) {
    assert.equal(byLineOrder[i].name, expected[i].name, `Sample ${i} name mismatch`);
    assert.deepEqual(byLineOrder[i].labels, expected[i].labels, `Sample ${i} labels mismatch`);
    assert.equal(byLineOrder[i].value, expected[i].value, `Sample ${i} value mismatch`);
  }
});

test('UI-BUG-1: Histogram with parameterized routes computes stats accurately', () => {
  const text = [
    '# TYPE rsandboxd_http_request_duration_seconds histogram',
    'rsandboxd_http_request_duration_seconds_bucket{route="/v1/sandboxes/{id}/exec",le="0.05"} 2',
    'rsandboxd_http_request_duration_seconds_bucket{route="/v1/sandboxes/{id}/exec",le="0.1"} 8',
    'rsandboxd_http_request_duration_seconds_bucket{route="/v1/sandboxes/{id}/exec",le="+Inf"} 10',
    'rsandboxd_http_request_duration_seconds_sum{route="/v1/sandboxes/{id}/exec"} 0.6',
    'rsandboxd_http_request_duration_seconds_count{route="/v1/sandboxes/{id}/exec"} 10',
  ].join('\n');
  const fams = parsePrometheusText(text);
  const stats = getHistogramStats(fams, 'rsandboxd_http_request_duration_seconds');
  assert.equal(stats.count, 10);
  assert.ok(stats.avgMs !== null && Math.abs(stats.avgMs - 60) < 0.01);
  assert.ok(stats.p50Ms !== null && stats.p50Ms >= 50 && stats.p50Ms <= 100);
  assert.ok(stats.p95Ms !== null);
});

test('UI-BUG-2: Keychain key encoding strips leading slashes and validates key segments', async () => {
  const cases = [
    ['openai/api_key', 'openai/api_key'],
    ['/openai/api_key', 'openai/api_key'],
    ['///nested/secret/key', 'nested/secret/key'],
    ['/ns:v1/key-2.0_prod', 'ns%3Av1/key-2.0_prod'],
    ['/single', 'single'],
    ['plain', 'plain'],
  ];
  for (const [input, expected] of cases) {
    assert.equal(encodeKeychainKey(input), expected, `encodeKeychainKey(${input})`);
    const url = keychainPath('sbx-1', input, '/workspace/custom.db');
    assert.ok(!url.includes('/keychain//'), `Double slash in URL: ${url}`);
    assert.equal(url, `/v1/sandboxes/sbx-1/keychain/${expected}?db_path=%2Fworkspace%2Fcustom.db`);
  }

  // Verify actual fetch URLs from api.keychainGet / Set / Delete
  const origFetch = globalThis.fetch;
  const calls = [];
  globalThis.fetch = async (url, init) => {
    calls.push({ url: String(url), method: init?.method ?? 'GET' });
    return new Response(JSON.stringify({ key: 'k', value: 'v', updated_at: '', deleted: true }), {
      status: 200,
      headers: { 'content-type': 'application/json' },
    });
  };
  try {
    await api.keychainGet('sbx-1', '/leading/slash');
    await api.keychainSet('sbx-1', '///triple/slash', 'secret-val');
    await api.keychainDelete('sbx-1', '/a_b/c:1', '/workspace/k.db');
    assert.deepEqual(calls, [
      { url: '/v1/sandboxes/sbx-1/keychain/leading/slash', method: 'GET' },
      { url: '/v1/sandboxes/sbx-1/keychain/triple/slash', method: 'PUT' },
      { url: '/v1/sandboxes/sbx-1/keychain/a_b/c%3A1?db_path=%2Fworkspace%2Fk.db', method: 'DELETE' },
    ]);
  } finally {
    globalThis.fetch = origFetch;
  }
});

test('UI-BUG-3: mcpRpc sends Accept: application/json and handles both JSON and SSE responses', async () => {
  const origFetch = globalThis.fetch;
  let capturedHeaders = null;

  globalThis.fetch = async (_url, init) => {
    capturedHeaders = init?.headers ?? {};
    return new Response(JSON.stringify({ jsonrpc: '2.0', id: 1, result: { tools: [] } }), {
      status: 200,
      headers: { 'content-type': 'application/json', 'x-request-id': 'req-json-1' },
    });
  };

  try {
    const jsonRes = await api.mcpRpc('/mcp', 'tools/list', {}, undefined, 1);
    assert.equal(capturedHeaders['Accept'], 'application/json');
    assert.deepEqual(jsonRes.result, { tools: [] });
    assert.equal(jsonRes.requestId, 'req-json-1');

    // Graceful SSE fallback if server returns text/event-stream anyway
    const sseBody = [
      'event: message',
      'data: {"jsonrpc":"2.0","method":"notifications/progress","params":{"progress":10}}',
      '',
      'event: message',
      'data: {"jsonrpc":"2.0","id":2,"result":{"content":[{"type":"text","text":"ok-from-sse"}]}}',
      '',
    ].join('\n');

    globalThis.fetch = async () =>
      new Response(sseBody, {
        status: 200,
        headers: { 'content-type': 'text/event-stream; charset=utf-8' },
      });

    const sseRes = await api.mcpRpc('/mcp', 'tools/call', { name: 'echo' }, undefined, 2);
    assert.deepEqual(sseRes.result, { content: [{ type: 'text', text: 'ok-from-sse' }] });

    // Direct parseMcpResponse error check on empty SSE
    await assert.rejects(
      () =>
        parseMcpResponse(
          new Response(': comment only\n\n', {
            status: 200,
            headers: { 'content-type': 'text/event-stream' },
          }),
        ),
      /INVALID_MCP_SSE|No JSON-RPC payload/,
    );
  } finally {
    globalThis.fetch = origFetch;
  }
});

test('Vault keychain API client supports vault_ref payload and raw_ref query param', async () => {
  const origFetch = globalThis.fetch;
  const calls = [];
  globalThis.fetch = async (url, init) => {
    calls.push({ url: String(url), method: init?.method ?? 'GET', body: init?.body ? JSON.parse(String(init.body)) : null });
    return new Response(JSON.stringify({ key: 'gh/token', value: '', source: 'vault', vault_ref: 'vault://secret/app#tok', updated_at: '' }), {
      status: 200,
      headers: { 'content-type': 'application/json' },
    });
  };
  try {
    await api.keychainSet('sbx-v', '/gh/token', { vault_ref: 'vault://secret/app#tok' });
    await api.keychainGet('sbx-v', '/gh/token', undefined, true);
    await api.keychainGet('sbx-v', '/gh/token', '/workspace/custom.db', true);
    assert.deepEqual(calls, [
      { url: '/v1/sandboxes/sbx-v/keychain/gh/token', method: 'PUT', body: { vault_ref: 'vault://secret/app#tok', auto_wake: true } },
      { url: '/v1/sandboxes/sbx-v/keychain/gh/token?raw_ref=true', method: 'GET', body: null },
      { url: '/v1/sandboxes/sbx-v/keychain/gh/token?db_path=%2Fworkspace%2Fcustom.db&raw_ref=true', method: 'GET', body: null },
    ]);
  } finally {
    globalThis.fetch = origFetch;
  }
});

test('OIDC console client: CSRF header on mutations, same-origin credentials, authMe/logout, and error/returnTo helpers', async () => {
  const origFetch = globalThis.fetch;
  const calls = [];
  globalThis.fetch = async (url, init) => {
    calls.push({
      url: String(url),
      method: init?.method ?? 'GET',
      credentials: init?.credentials,
      csrf: init?.headers?.[CSRF_HEADER_NAME],
    });
    if (String(url) === '/v1/auth/me') {
      return new Response(JSON.stringify({ authenticated: true, user: { subject: 'u1', email: 'a@corp.example', role: 'viewer', auth_method: 'oidc' } }), {
        status: 200,
        headers: { 'content-type': 'application/json' },
      });
    }
    return new Response(JSON.stringify({ ok: true, logout_redirect_url: 'https://idp.example/logout' }), {
      status: 200,
      headers: { 'content-type': 'application/json' },
    });
  };
  try {
    const me = await api.authMe();
    assert.equal(me.authenticated, true);
    assert.equal(me.user.role, 'viewer');

    const lo = await api.logout();
    assert.equal(lo.ok, true);
    assert.equal(lo.logout_redirect_url, 'https://idp.example/logout');

    await api.listAudit({ limit: 25, actor: 'oidc:a@corp.example' });
    await api.fsGlob('sbx-1', '*.rs', { auto_wake: false });

    assert.deepEqual(calls, [
      { url: '/v1/auth/me', method: 'GET', credentials: 'same-origin', csrf: undefined },
      { url: '/v1/auth/logout', method: 'POST', credentials: 'same-origin', csrf: '1' },
      { url: '/v1/audit?limit=25&actor=oidc%3Aa%40corp.example', method: 'GET', credentials: 'same-origin', csrf: undefined },
      { url: '/v1/sandboxes/sbx-1/fs/glob', method: 'POST', credentials: 'same-origin', csrf: '1' },
    ]);

    assert.equal(mapOidcErrorKey('role_denied'), 'login.err.roleDenied');
    assert.equal(mapOidcErrorKey('state_invalid'), 'login.err.stateInvalid');
    assert.equal(mapOidcErrorKey('something_else'), 'login.err.unknown');
    assert.equal(mapOidcErrorKey(null), null);

    assert.equal(sanitizeReturnToPath('/ui/sandboxes', '?state=active'), '/ui/sandboxes?state=active');
    assert.equal(sanitizeReturnToPath('/ui'), '/ui/');
    assert.equal(sanitizeReturnToPath('//evil.com'), '/ui/');
    assert.equal(sanitizeReturnToPath('/v1/metrics'), '/ui/');
  } finally {
    globalThis.fetch = origFetch;
  }
});

test('P1-14: fsWrite sends create_new=true only when requested for atomic new-file creation', async () => {
  const origFetch = globalThis.fetch;
  const calls = [];
  globalThis.fetch = async (url, init) => {
    calls.push({ url: String(url), method: init?.method, body: JSON.parse(String(init?.body)) });
    return new Response(JSON.stringify({ path: '/workspace/new.txt', bytes_written: 0 }), {
      status: 200,
      headers: { 'content-type': 'application/json' },
    });
  };
  try {
    await api.fsWrite('sbx-1', '/workspace/existing.txt', '', false, true, 'utf-8', true);
    await api.fsWrite('sbx-1', '/workspace/edit.txt', 'hello', false, true, 'utf-8');
    assert.deepEqual(calls, [
      {
        url: '/v1/sandboxes/sbx-1/fs/write',
        method: 'POST',
        body: {
          path: '/workspace/existing.txt',
          content: '',
          encoding: 'utf-8',
          append: false,
          create_new: true,
          auto_wake: true,
        },
      },
      {
        url: '/v1/sandboxes/sbx-1/fs/write',
        method: 'POST',
        body: {
          path: '/workspace/edit.txt',
          content: 'hello',
          encoding: 'utf-8',
          append: false,
          auto_wake: true,
        },
      },
    ]);
  } finally {
    globalThis.fetch = origFetch;
  }
});

test('P1-15: fsDownload fetches complete >2 MiB binary file and binds filename to the exact read path', async () => {
  const origFetch = globalThis.fetch;
  const fullPayload = new Uint8Array(3 * 1024 * 1024);
  for (let i = 0; i < fullPayload.length; i++) fullPayload[i] = (i * 31) & 0xff;
  const calls = [];
  globalThis.fetch = async (url, init) => {
    calls.push({ url: String(url), method: init?.method, body: JSON.parse(String(init?.body)) });
    return new Response(fullPayload, {
      status: 200,
      headers: {
        'content-type': 'application/octet-stream',
        'content-length': String(fullPayload.length),
        'x-rsandbox-file-path': '/workspace/payload.bin',
      },
    });
  };
  try {
    // Even when preview state has truncated=true and only 2 MiB preview content,
    // prepareFileDownload must fetch the full 3 MiB payload via /fs/download.
    const truncatedPreview = {
      path: '/workspace/payload.bin',
      content: 'AAAA',
      encoding: 'base64',
      size: fullPayload.length,
      size_bytes: fullPayload.length,
      truncated: true,
    };
    const result = await prepareFileDownload({
      sandboxId: 'sbx-1',
      targetPath: '/workspace/payload.bin',
      activeFile: truncatedPreview,
      editable: false,
      dirty: false,
      editorText: '',
      autoWake: false,
      fetchDownload: api.fsDownload,
    });
    assert.equal(calls.length, 1);
    assert.equal(calls[0].url, '/v1/sandboxes/sbx-1/fs/download');
    assert.deepEqual(calls[0].body, { path: '/workspace/payload.bin', auto_wake: false });
    assert.equal(result.filename, 'payload.bin');
    assert.equal(result.path, '/workspace/payload.bin');
    assert.equal(result.blob.size, 3 * 1024 * 1024);
    const downloadedBytes = new Uint8Array(await result.blob.arrayBuffer());
    assert.equal(downloadedBytes[0], fullPayload[0]);
    assert.equal(downloadedBytes[2 * 1024 * 1024], fullPayload[2 * 1024 * 1024]);
    assert.equal(downloadedBytes[fullPayload.length - 1], fullPayload[fullPayload.length - 1]);

    // Switching files while preview is still loading must yield null activeFile
    // and never pair old preview bytes with the new filename.
    assert.equal(resolveActiveFile(truncatedPreview, '/workspace/other.bin'), null);
    assert.equal(resolveActiveFile(truncatedPreview, '/workspace/payload.bin'), truncatedPreview);
    assert.equal(filenameFromPath('/workspace/dir/nested.tar.gz'), 'nested.tar.gz');

    // Even if an unsaved editor buffer exists for another file, prepareFileDownload
    // must ignore it when targetPath doesn't match and download the targetPath cleanly.
    const switchedResult = await prepareFileDownload({
      sandboxId: 'sbx-1',
      targetPath: '/workspace/payload.bin',
      activeFile: {
        path: '/workspace/stale.txt',
        content: 'STALE_CONTENT',
        encoding: 'utf-8',
        size: 13,
        size_bytes: 13,
        truncated: false,
      },
      editable: true,
      dirty: true,
      editorText: 'STALE_EDITED',
      autoWake: true,
      fetchDownload: api.fsDownload,
    });
    assert.equal(switchedResult.filename, 'payload.bin');
    assert.equal(switchedResult.blob.size, 3 * 1024 * 1024);
  } finally {
    globalThis.fetch = origFetch;
  }
});

test('OR-01: UI API client rejects traversal, dot segments, and invalid keychain keys before fetch', async () => {
  const origFetch = globalThis.fetch;
  let fetchCalled = 0;
  globalThis.fetch = async () => {
    fetchCalled++;
    return new Response('{}', { status: 200 });
  };
  try {
    for (const bad of ['', '.', '..', 'a/b', 'a\\b', 'a?x=1', 'a#frag', 'a%20b', 'x\x00y', 'x\ny', 'x\x7fy']) {
      assert.throws(() => validatePathSegment(bad, 'id'), ApiError);
      assert.throws(() => api.getSandbox(bad), ApiError);
      assert.throws(() => api.drainNode(bad), ApiError);
      assert.throws(() => api.deleteImage(bad), ApiError);
      assert.throws(() => api.deleteProfile(bad), ApiError);
      assert.throws(() => api.deleteType(bad), ApiError);
      assert.throws(() => api.killExec('sbx-1', bad), ApiError);
      assert.throws(() => api.closeSession('sbx-1', bad), ApiError);
      assert.throws(() => api.stopService('sbx-1', bad), ApiError);
      assert.throws(() => api.deleteSnapshot('sbx-1', bad), ApiError);
    }
    for (const badKey of ['', '/', '///', '.', '..', '../../sbx2/keychain/secret', 'a/./b', 'a/../b', 'a..b', 'a//b', 'a/b/', ' a', 'a b', 'a?x=1', 'a#f', 'a%2fb', 'a\\b', 'a\x00b', 'k'.repeat(129)]) {
      assert.throws(() => validateKeychainKey(badKey), ApiError);
      assert.throws(() => api.keychainGet('sbx-1', badKey), ApiError);
      assert.throws(() => api.keychainSet('sbx-1', badKey, 'secret'), ApiError);
      assert.throws(() => api.keychainDelete('sbx-1', badKey), ApiError);
    }
    assert.equal(fetchCalled, 0);
  } finally {
    globalThis.fetch = origFetch;
  }
});

test('OR-14: mcpRpc/mcpNotify suppress 401 admin logout and empty overrideToken does not leak admin token', async () => {
  const origFetch = globalThis.fetch;
  let logoutCount = 0;
  const authHeaders = [];
  setApiToken('admin-secret-token');
  setOnUnauthorized(() => { logoutCount++; });
  globalThis.fetch = async (_url, init) => {
    authHeaders.push(init?.headers?.Authorization ?? null);
    return new Response(JSON.stringify({ error: { code: 'UNAUTHORIZED', message: 'invalid mcp token' } }), {
      status: 401,
      headers: { 'content-type': 'application/json' },
    });
  };
  try {
    // Empty string overrideToken MUST NOT fall back to admin token, and 401 MUST NOT log out admin
    await assert.rejects(() => api.mcpRpc('/mcp', 'tools/list', {}, ''), ApiError);
    assert.equal(authHeaders.at(-1), null);
    assert.equal(logoutCount, 0);

    // undefined overrideToken attaches admin token, yet 401 on MCP MUST NOT log out admin
    await assert.rejects(() => api.mcpRpc('/mcp', 'tools/list', {}, undefined), ApiError);
    assert.equal(authHeaders.at(-1), 'Bearer admin-secret-token');
    assert.equal(logoutCount, 0);

    // mcpNotify with empty string overrideToken also does not attach admin token or log out
    await assert.rejects(() => api.mcpNotify('/mcp', 'notifications/cancelled', {}, ''), ApiError);
    assert.equal(authHeaders.at(-1), null);
    assert.equal(logoutCount, 0);

    // Normal admin API 401 MUST still trigger onUnauthorized
    await assert.rejects(() => api.listSandboxes(), ApiError);
    assert.equal(authHeaders.at(-1), 'Bearer admin-secret-token');
    assert.equal(logoutCount, 1);
  } finally {
    setApiToken(null);
    setOnUnauthorized(null);
    globalThis.fetch = origFetch;
  }
});

test('OR-26: caller AbortSignal stays bound during response body consumption (fsDownload blob)', async () => {
  const origFetch = globalThis.fetch;
  let fetchSignalAbortedDuringBody = false;
  let releaseHeaders;
  const headersReady = new Promise((r) => { releaseHeaders = r; });

  globalThis.fetch = async (_url, init) => {
    const stream = new ReadableStream({
      start(controller) {
        init?.signal?.addEventListener('abort', () => {
          fetchSignalAbortedDuringBody = true;
          controller.error(new DOMException('Aborted', 'AbortError'));
        }, { once: true });
      },
    });
    releaseHeaders();
    return new Response(stream, {
      status: 200,
      headers: { 'content-type': 'application/octet-stream', 'x-rsandbox-file-path': '/workspace/big.bin' },
    });
  };
  try {
    const ac = new AbortController();
    const dlPromise = api.fsDownload('sbx-1', '/workspace/big.bin', true, ac.signal);
    await headersReady;
    // Wait a tick so rawFetch has passed headers and entered resp.blob()
    await new Promise((r) => setTimeout(r, 15));
    ac.abort();
    await assert.rejects(() => dlPromise);
    assert.equal(fetchSignalAbortedDuringBody, true);
  } finally {
    globalThis.fetch = origFetch;
  }
});

test('OR-17: LoginGate defaults persistSession to false', async () => {
  const { readFile } = await import('node:fs/promises');
  const src = await readFile(fileURLToPath(new URL('../src/components/LoginGate.tsx', import.meta.url)), 'utf8');
  assert.match(src, /useState\(false\)/);
  assert.doesNotMatch(src, /\[persistSession,\s*setPersistSession\]\s*=\s*useState\(true\)/);
});

test('OR-27 & OR-32: readNdjsonStream throws on malformed/non-object JSON and copyToClipboard tolerates missing clipboard', async () => {
  for (const badLine of ['{not json\n', 'null\n', '123\n', '[1,2]\n']) {
    const body = new ReadableStream({
      start(c) { c.enqueue(new TextEncoder().encode(badLine)); c.close(); },
    });
    await assert.rejects(() => readNdjsonStream(body, () => {}), /Malformed NDJSON stream frame/);
  }

  // onEvent exception must propagate instead of being swallowed
  const okBody = new ReadableStream({
    start(c) { c.enqueue(new TextEncoder().encode('{"stage":"resolving"}\n')); c.close(); },
  });
  await assert.rejects(
    () => readNdjsonStream(okBody, () => { throw new Error('callback boom'); }),
    /callback boom/,
  );

  // copyToClipboard safely returns false when navigator.clipboard is unavailable
  const origDesc = Object.getOwnPropertyDescriptor(globalThis, 'navigator');
  Object.defineProperty(globalThis, 'navigator', { value: {}, configurable: true });
  try {
    assert.equal(await copyToClipboard('secret'), false);
  } finally {
    if (origDesc) Object.defineProperty(globalThis, 'navigator', origDesc);
    else delete globalThis.navigator;
  }
});
