---
layout: guide
lang: en
title: Deployment
description: Start on a single Linux host, split execution across Workers and add Controller replicas when you need failover.
section: deployment
---

## Standalone
{: #standalone }

Run the Controller and Worker in one process to serve the console, SDKs and MCP on one host. If you only need local commands and files, the [daemonless CLI](getting-started.html#run-a-sandbox) is enough.

After installing the Linux package, export a generated `RSANDBOXD_API_TOKEN` in both terminals. Start the service with a persistent directory.

```sh
rsandboxd standalone --listen 127.0.0.1:8080 \
  --data-dir "$HOME/.local/share/rsandboxd"
```

In the second terminal, wait for readiness and register a profile. With local storage, the Worker imports a missing `default` image from the archive beside the binaries.

```sh
export RSANDBOXD_URL=http://127.0.0.1:8080
rsandboxd ctl ready
rsandboxd ctl profile apply --name default --image default
rsandboxd ctl node ls
```

Open `http://127.0.0.1:8080/ui/` and sign in with the token. Reuse the data directory after a restart. Without an object store, use `stop` to retain a sandbox locally. Hibernation and cross-node migration require object storage.

## Multiple Workers
{: #cluster }

Use a separate Controller to schedule work across Linux hosts. The example assumes a TLS reverse proxy on each host, forwarding requests to its local listener. Replace the example hostnames with your own.

| Setting | Where to configure it |
| --- | --- |
| `RSANDBOXD_CLUSTER_TOKEN` | Set the same private token on the Controller and every Worker. |
| `RSANDBOX_STORE_URL` | Give all hosts access to the same dedicated prefix, such as `s3://my-bucket/rsandbox`. Configure storage credentials on each host. |
| `RSANDBOXD_API_TOKEN` | Configure this on the Controller and management clients for the commands below. |
| `RSANDBOXD_MCP_TOKEN` | Set a separate token on the Controller and MCP clients when exposing tools. |

On the Controller host, publish the default image to the configured store once, then start the Controller.

```sh
rsandbox image bootstrap default
rsandboxd controller --listen 127.0.0.1:8080 \
  --state-dir "$HOME/.local/share/rsandbox-controller" \
  --max-running-sandboxes 100
```

Give each Worker a unique node ID and advertised URL. The Controller must be able to reach that URL. For browser terminals, the browser also needs access and the proxy must forward WebSocket upgrades.

```sh
rsandboxd worker --node-id worker-1 --listen 127.0.0.1:8081 \
  --advertise-url https://worker-1.example.com \
  --controller-url https://controller.example.com \
  --max-sandboxes 32 --max-cache-mb 4096
```

Set `RSANDBOXD_URL` to the Controller URL on your management client. Check `rsandboxd ctl node ls` for a ready Worker, then register the profile as in standalone mode. For team logins and managed secrets, see [OIDC and roles](getting-started.html#enable-oidc-and-role-based-access) and [Vault or OpenBao](getting-started.html#configure-vault-or-openbao).

## PostgreSQL high availability
{: #ha }

The default file-backed Controller stores its state in `state.json`. For multiple active replicas, set `RSANDBOXD_DATABASE_URL` to the same PostgreSQL database on each Controller. Share the object store, tokens, encryption keys and capacity settings. Give each replica a distinct `--controller-id`.

For an existing file-backed cluster, stop the original Controller and back up its state directory and keys. With the database URL and original cluster token set, import the directory once before starting the replicas. Skip this step for a new cluster.

```sh
rsandboxd migrate-state \
  --from-state-dir "$HOME/.local/share/rsandbox-controller"
```

Start each replica with the Controller command above and its own ID. Workers and `ctl` accept a load balancer URL or comma-separated Controller URLs. Check `GET /v1/readyz` on each replica for `active_controllers` and `is_reconcile_leader`. All replicas can serve requests. One leader handles recovery, idle hibernation and warm pool replenishment.

## Rolling upgrades
{: #upgrades }

1. Back up Controller state, encryption keys and storage together. Upgrade the Controller first.
2. Start a new Worker and confirm its registration with `rsandboxd ctl node ls`. Verify it can open a test sandbox from the shared store.
3. Migrate individual sandboxes or run `rsandboxd ctl node drain worker-1`. Wait for the drain to succeed before replacing both binaries on that Worker.
4. Restart the Worker. Once its heartbeat returns, run `rsandboxd ctl node uncordon worker-1`. Check files and SQLite in a restored sandbox before continuing to the next node.

If the old Worker lacks the required fencing protocol, reconnect it to confirm shutdown before handing over its sandboxes. When local state is lost, the replacement Worker recovers the last **committed** checkpoint. See the [upgrade test checklist](https://github.com/SamuelSupe/rsandbox/blob/main/docs/E2E_TEST_CHECKLIST.md) for recovery scenarios.

## Observability
{: #observability }

Use `GET /v1/healthz` for Controller liveness and `GET /v1/readyz` for readiness, including database connectivity in HA mode. With `RSANDBOXD_URL` set to one Controller, inspect the operational summary, Prometheus metrics and recent failures.

```sh
rsandboxd ctl metrics
auth="Authorization: Bearer $RSANDBOXD_API_TOKEN"
curl -fsS -H "$auth" "$RSANDBOXD_URL/metrics"
curl -fsS -H "$auth" "$RSANDBOXD_URL/v1/audit?outcome=failure&limit=20"
```

Prometheus metrics are enabled by default. Compare `rsandboxd_sandboxes_state` with `rsandboxd_wake_duration_seconds` to see how many sandboxes are active and how long wake-ups take. Each separate Worker protects its own `/metrics` endpoint with the cluster token in `X-Cluster-Token`.

To export traces, set `RSANDBOXD_OTLP_ENABLED=true` before starting the service. The default HTTP/protobuf endpoint is `http://127.0.0.1:4318/v1/traces`. Set `RSANDBOXD_OTLP_ENDPOINT` to use a different collector.
