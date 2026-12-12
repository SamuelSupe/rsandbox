---
title: Getting started
lang: en
---

**English** · [简体中文](getting-started.zh-CN.html)

[Documentation home](./) · [GitHub Releases](https://github.com/SamuelSupe/rsandbox/releases)

## Install the Linux binaries

Use a Linux host or virtual machine with glibc 2.39 or newer and unprivileged user namespaces enabled. Copy the Linux release archive for your architecture and its matching `SHA256SUMS` into the same directory. For offline installation, transfer both files from a connected machine before running the commands below.

For [v0.5.6](https://github.com/SamuelSupe/rsandbox/releases/tag/v0.5.6), download [AMD64](https://github.com/SamuelSupe/rsandbox/releases/download/v0.5.6/rsandbox-v0.5.6-linux-amd64.tar.gz) or [ARM64](https://github.com/SamuelSupe/rsandbox/releases/download/v0.5.6/rsandbox-v0.5.6-linux-arm64.tar.gz) and [SHA256SUMS](https://github.com/SamuelSupe/rsandbox/releases/download/v0.5.6/SHA256SUMS). The commands below detect the CPU architecture. For another release, set `version` to its tag.

```sh
version=v0.5.6
case "$(uname -m)" in
  x86_64) arch=amd64 ;;
  aarch64) arch=arm64 ;;
  *) echo "Unsupported Linux architecture" >&2; exit 1 ;;
esac
archive="rsandbox-$version-linux-$arch.tar.gz"
package="${archive%.tar.gz}"

awk -v archive="$archive" '$2 == archive' SHA256SUMS | sha256sum --check &&
  tar -xzf "$archive" &&
  install -d "$HOME/.local/bin" &&
  install -m 755 "$package/rsandbox" "$package/rsandboxd" "$HOME/.local/bin/" &&
  install -m 644 "$package/rsandbox-default-rootfs.tar.gz" "$HOME/.local/bin/" &&
  export PATH="$HOME/.local/bin:$PATH" &&
  rsandbox --version &&
  rsandboxd --version
```

## Run a sandbox

With local storage, the CLI initializes a missing `default` image from the archive beside the executable. The image includes Python 3.13 and its standard library.

```sh
export RSANDBOX_HOME="$(mktemp -d)"
rsandbox --json create --name hello --quota-mb 256
rsandbox --json exec hello -- python3 -c 'print("hello rsandbox")'
```

## Start the standalone console

Set `RSANDBOXD_API_TOKEN` to a generated admin token. With no object store configured, the local Worker initializes a missing `default` from the bundled image while starting. Use a persistent data directory to retain state between restarts.

```sh
demo_dir="$(mktemp -d)"
rsandboxd standalone --listen 127.0.0.1:8080 --data-dir "$demo_dir"
```

In a second terminal, set the same `RSANDBOXD_API_TOKEN` and register the default profile.

```sh
export RSANDBOXD_URL=http://127.0.0.1:8080
rsandboxd ctl ready
rsandboxd ctl profile apply --name default --image default
```

Open `http://127.0.0.1:8080/ui/`, sign in with the admin token, and choose the `default` profile when creating a sandbox.

## Run Python through MCP

Register the **Coding Agent** SandboxType preset with the `default` profile and create a sandbox of that type. Connect the Agent to `/mcp/sandboxes/{id}`. Write `task.py` with `fs_write`, then call `shell_exec` with `{"code":"python3 /workspace/task.py"}`. The Agent and Controller can communicate over loopback while the sandbox has isolated networking. Package any additional Python dependencies in a custom image, or transfer the dependencies from a connected machine.

Source builds and older packages may lack the bundled archive. Use `image bootstrap default` to download the basic Alpine image, or import a local Python image into the CLI or Worker data directory.

## Install an SDK

Download the SDK from the [v0.5.2 GitHub Release](https://github.com/SamuelSupe/rsandbox/releases/tag/v0.5.2) and verify it against the included `SHA256SUMS`.

| SDK | Install from a local file |
| --- | --- |
| [Python 3.10+](https://github.com/SamuelSupe/rsandbox/tree/main/sdks/python) | `python -m pip install ./rsandbox-0.5.2-py3-none-any.whl` |
| [Node.js 20+](https://github.com/SamuelSupe/rsandbox/tree/main/sdks/typescript) | `npm install ./rsandbox-sdk-0.5.2.tgz` |

## Enable OIDC and role-based access

Register the Controller callback URL with your identity provider. The console uses Authorization Code with PKCE and an encrypted session cookie. Replicas in an HA deployment must use the same cookie encryption key. The example maps identity-provider groups to the `admin` and `viewer` roles.

```sh
rsandboxd standalone \
  --listen 0.0.0.0:8080 \
  --cluster-token "$CLUSTER_TOKEN" \
  --oidc-issuer-url "https://idp.example.com/realms/prod" \
  --oidc-client-id "rsandbox-console" \
  --oidc-client-secret "vault://secret/rsandbox/oidc#client_secret" \
  --oidc-redirect-url "https://sandbox.example.com/v1/auth/oidc/callback" \
  --oidc-groups-claim "realm_access.roles" \
  --oidc-admin-groups "rsandbox-admin" \
  --oidc-viewer-groups "rsandbox-viewer"
```

Use `--oidc-session-secret` to configure the cookie key explicitly. By default it is derived from the private cluster token. For an internal identity provider, use `--oidc-ca-cert` to supply its PEM CA. An issuer outside loopback uses HTTPS unless insecure HTTP is explicitly enabled for development. Use `--oidc-disable-token-login=true` to hide the console's token form.

## Configure Vault or OpenBao

A Kubernetes deployment can use its projected ServiceAccount JWT for Vault Kubernetes Auth. rsandbox keeps its Vault token in process memory and renews it or logs in again as needed. Use HTTPS and configure the appropriate CA and client certificates for your deployment.

```sh
export VAULT_ADDR="http://vault-test.internal:8200"
export RSANDBOX_VAULT_AUTH_METHOD="kubernetes"
export RSANDBOX_VAULT_K8S_ROLE="rsandbox-standalone"
export RSANDBOX_VAULT_KMS_ALLOWED_PREFIXES="secret/rsandbox/kms/"
export RSANDBOX_VAULT_KEYCHAIN_ALLOWED_PREFIXES="secret/rsandbox/sandboxes/"

rsandboxd standalone \
  --listen 127.0.0.1:8080 \
  --cluster-token "vault://secret/rsandbox/cluster#token" \
  --api-token "vault://secret/rsandbox/auth#api_token" \
  --vault-default-key-ref "vault://secret/rsandbox/kms/default#kek?encoding=base64"
```

References are resolved against the configured Vault endpoint. Use `vault://<mount>/<path>#<field>` for automatic KV version detection, or `vault+kv1://` and `vault+kv2://` to set the backend version explicitly. Configure separate allowed path prefixes for Keychain, KMS, and OCI credentials as needed. [Multi-node deployment and authentication](https://github.com/SamuelSupe/rsandbox#single-node-and-multi-node-orchestration)
