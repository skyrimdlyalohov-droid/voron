#!/usr/bin/env bash
# Install pinned Kubernetes tooling into .tools/bin with SHA-256 verification.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
BIN="$ROOT/.tools/bin"
TMP="$ROOT/.tools/tmp"
KUBECTL_VERSION="v1.37.3"
KIND_VERSION="v0.33.0"
HELM_VERSION="v4.3.2"

case "$(uname -m)" in
  x86_64) ARCH="amd64" ;;
  aarch64 | arm64) ARCH="arm64" ;;
  *) echo "unsupported architecture: $(uname -m)" >&2; exit 1 ;;
esac

mkdir -p "$BIN" "$TMP"
trap 'rm -rf "$TMP"' EXIT
cd "$TMP"

echo "==> kubectl ${KUBECTL_VERSION}"
curl --proto '=https' --tlsv1.2 -fsSLO \
  "https://dl.k8s.io/release/${KUBECTL_VERSION}/bin/linux/${ARCH}/kubectl"
curl --proto '=https' --tlsv1.2 -fsSLO \
  "https://dl.k8s.io/release/${KUBECTL_VERSION}/bin/linux/${ARCH}/kubectl.sha256"
echo "$(cat kubectl.sha256)  kubectl" | sha256sum -c -
install -m 0755 kubectl "$BIN/kubectl"

echo "==> kind ${KIND_VERSION}"
curl --proto '=https' --tlsv1.2 -fsSLo kind \
  "https://kind.sigs.k8s.io/dl/${KIND_VERSION}/kind-linux-${ARCH}"
curl --proto '=https' --tlsv1.2 -fsSLo kind.sha256sum \
  "https://github.com/kubernetes-sigs/kind/releases/download/${KIND_VERSION}/kind-linux-${ARCH}.sha256sum"
expected="$(awk '{print $1}' kind.sha256sum)"
actual="$(sha256sum kind | awk '{print $1}')"
[ "$expected" = "$actual" ] || { echo "kind checksum mismatch" >&2; exit 1; }
install -m 0755 kind "$BIN/kind"

echo "==> helm ${HELM_VERSION}"
curl --proto '=https' --tlsv1.2 -fsSLO \
  "https://get.helm.sh/helm-${HELM_VERSION}-linux-${ARCH}.tar.gz"
curl --proto '=https' --tlsv1.2 -fsSLO \
  "https://get.helm.sh/helm-${HELM_VERSION}-linux-${ARCH}.tar.gz.sha256sum"
sha256sum -c "helm-${HELM_VERSION}-linux-${ARCH}.tar.gz.sha256sum"
tar -xzf "helm-${HELM_VERSION}-linux-${ARCH}.tar.gz"
install -m 0755 "linux-${ARCH}/helm" "$BIN/helm"

"$BIN/kubectl" version --client=true
"$BIN/kind" version
"$BIN/helm" version --short
