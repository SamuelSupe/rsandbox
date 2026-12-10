---
title: Getting started
lang: en
---

**English** · [简体中文](getting-started.zh-CN.html)

[Documentation home](./) · [GitHub Releases](https://github.com/SamuelSupe/rsandbox/releases)

## Install the Linux binaries

Use a Linux host or virtual machine with glibc 2.39 or newer and unprivileged user namespaces enabled. The commands below download the archive for your architecture and check its SHA-256 before installation.

```sh
version=v0.5.2
case "$(uname -m)" in
  x86_64) arch=amd64 ;;
  aarch64) arch=arm64 ;;
  *) printf 'Unsupported architecture: %s\n' "$(uname -m)" >&2; exit 1 ;;
esac
package="rsandbox-${version}-linux-${arch}"
archive="${package}.tar.gz"
release="https://github.com/SamuelSupe/rsandbox/releases/download/${version}"

curl -fSLO "$release/$archive" &&
  curl -fSLO "$release/SHA256SUMS" &&
  awk -v archive="$archive" '$2 == archive' SHA256SUMS | sha256sum --check &&
  tar -xzf "$archive" &&
  install -d "$HOME/.local/bin" &&
  install -m 755 "$package/rsandbox" "$package/rsandboxd" "$HOME/.local/bin/" &&
  export PATH="$HOME/.local/bin:$PATH" &&
  rsandbox --version &&
  rsandboxd --version
```

## Run a sandbox

The first bootstrap downloads an Alpine root filesystem. This example runs a local shell command in a new sandbox.

```sh
export RSANDBOX_HOME="$(mktemp -d)"
rsandbox --json image bootstrap default
rsandbox --json create --name hello --quota-mb 256
rsandbox --json exec hello --timeout-ms 10000 -- /bin/sh -c 'printf "hello rsandbox\n"'
```

## Start the standalone console

Set `RSANDBOXD_API_TOKEN` to a generated admin token. The following commands prepare an image for the local Worker and start the daemon. Use a persistent data directory if you want to retain its state between restarts.

```sh
demo_dir="$(mktemp -d)"
rsandbox --home "$demo_dir/worker" image bootstrap default
rsandboxd standalone --listen 127.0.0.1:8080 --data-dir "$demo_dir"
```

In a second terminal, set the same `RSANDBOXD_API_TOKEN` and register the default profile.

```sh
export RSANDBOXD_URL=http://127.0.0.1:8080
rsandboxd ctl ready
rsandboxd ctl profile apply --name default --image default
```

Open `http://127.0.0.1:8080/ui/`, sign in with the admin token, and choose the `default` profile when creating a sandbox.

## Install an SDK

Download the SDK from the [same GitHub Release](https://github.com/SamuelSupe/rsandbox/releases/tag/v0.5.2) and verify it against the included `SHA256SUMS`.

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
