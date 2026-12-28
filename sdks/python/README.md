# `rsandbox` Python SDK

Official lightweight Python SDK for **rsandbox** AI Agent Sandboxes.

[Project documentation](https://samuelsupe.github.io/rsandbox/integrations.html#python) · [GitHub Releases](https://github.com/SamuelSupe/rsandbox/releases)

- **Minimal dependency**: only `httpx>=0.27`
- **Sync & Async**: `RSandboxClient` / `Sandbox` and `AsyncRSandboxClient` / `AsyncSandbox` with context managers (`auto_hibernate` / `auto_destroy`)
- **Automatic 1-Hop `LeaseTicket` acceleration**: caches per-sandbox worker tickets, pre-refreshes before expiry, and falls back transparently to the Controller on `401` / `409 LEASE_FENCED` / worker network failure
- **Full Agent Runtime Surface**: `fs.{read,write,write_bytes,patch,grep,glob,list,mkdir,delete}`, `db.{query,exec,schema}`, persistent `sessions.{create,exec,exec_stream,interrupt,close}`, managed `services.{start,list,logs,stop}`, `fork()`, `snapshots.*`, and `keychain.*`
- **Framework Adapters**: built-in `rsandbox.adapters.openai_agents`, `rsandbox.adapters.anthropic` (with multimodal image `tool_result`), and `rsandbox.adapters.langgraph`

## Quick Start

With Python 3.10 or later, download the wheel for your release and install it locally.

```bash
python -m pip install ./rsandbox-0.5.2-py3-none-any.whl
```

```python
from rsandbox import RSandboxClient
from rsandbox.adapters import build_anthropic_tools

with RSandboxClient("http://127.0.0.1:8080", api_token="...") as client:
    with client.create_sandbox(profile="default", auto_hibernate=True) as sbx:
        sbx.fs.write("/workspace/app.py", "print('hello')\n")
        sbx.fs.patch(
            "/workspace/app.py",
            edits=[{"old_string": "hello", "new_string": "rsandbox"}],
        )
        with sbx.sessions.create(kind="shell") as sh:
            sh.exec("cd /workspace && export MODE=prod")
            res = sh.exec("echo $MODE")
            print(res.stdout)

        toolkit = build_anthropic_tools(sbx, include_shell=True, include_sqlite=True)
        print([t["name"] for t in toolkit.tools])
```

For Vault-backed sandbox Keychain entries, store a dynamic `vault://` reference via the Controller and optionally inspect the raw reference URI without resolving the secret:

```python
sbx.keychain.set("github/token", vault_ref="vault://secret/rsandbox/sandboxes/app#github_token")
ref_info = sbx.keychain.get("github/token", raw_ref=True)
```

## Build and test

Persistent `session.exec_stream(code, max_output_bytes=1024)` yields NDJSON events. The limit applies separately to stdout and stderr, and the stream still delivers the command's exit event when output is truncated.

Run `python -m pip install '.[dev]'` and `python -m pytest` in this directory. Set `RSANDBOX_E2E_URL` to a running test `rsandboxd` to include the live tests. Use `RSANDBOX_E2E_TOKEN` for its API token and `RSANDBOX_E2E_PROFILE` for its sandbox profile (defaults to `default`).
