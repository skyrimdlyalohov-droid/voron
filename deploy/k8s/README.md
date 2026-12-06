# Kubernetes demo: kind + Strimzi

Pinned toolchain (installed into `.tools/bin`, SHA-256 verified):

| Tool | Version | Source |
|---|---|---|
| kubectl | v1.37.3 | `dl.k8s.io` |
| kind | v0.33.0 | `kind.sigs.k8s.io` / GitHub release |
| Helm | v4.3.2 | `get.helm.sh` |
| Strimzi | 1.3.1 | `https://strimzi.io/charts/` |
| Kafka | 4.3.2 (KRaft) | Strimzi-managed |

## Layout

```text
deploy/k8s/kind-config.yaml     single-node kind, NodePort 30080 -> host 8081
deploy/k8s/kafka/kafka.yaml     KafkaNodePool + Kafka (KRaft, 1 dual-role node)
deploy/k8s/kafka/topics.yaml    KafkaTopic CRs
deploy/helm/voron/         app chart
```

## Create

```bash
make k8s-up
```

What it does:

1. creates the `voron` kind cluster;
2. creates the `voron` namespace with Pod Security `restricted`;
3. installs Strimzi 1.3.1 into the `kafka` namespace;
4. applies a single-node KRaft Kafka cluster and three topics;
5. builds the app image, loads it into kind, and installs the Helm chart.

## Verify

```bash
make k8s-status
make k8s-demo
curl -s http://localhost:8081/v1/stats | python3 -m json.tool
curl -s http://localhost:8081/v1/findings | python3 -m json.tool
```

## Operational details

* **Pod Security:** the app namespace enforces `restricted`; containers run as
  UID 10001, drop all capabilities, disable privilege escalation, use a
  read-only root filesystem and `RuntimeDefault` seccomp.
* **Probes:** API `/healthz` + `/readyz`; analyzer liveness on its Prometheus
  port (9100), readiness on `/metrics`.
* **NetworkPolicy:** default-deny; DNS to `kube-system`, Kafka 9092 to the
  `kafka` namespace, API 8000 from outside for the demo NodePort. Tighten
  `allowExternalApi` when an ingress controller is added. Note that kind's
  default CNI (kindnet) does **not** enforce NetworkPolicy; the manifests are
  validated here and enforced only on a policy-capable CNI (Calico, Cilium,
  etc.).
* **Storage:** one RWO PVC shared by API and analyzer on the single kind node.
  `strategy: Recreate` avoids concurrent rollouts. This is a deliberate SQLite
  trade-off, not an HA design.
* **Kafka storage:** ephemeral in the demo. Use `persistent-claim` node pools
  for anything that must survive a pod restart.
* **Image updates:** the demo tags the image `0.1.0`. `make k8s-up` loads it
  into kind and then forces a `rollout restart`, because a mutable tag with
  `imagePullPolicy: IfNotPresent` would otherwise leave old pods running after
  a local image reload. Use immutable tags or digests in production.

## Teardown

```bash
make k8s-down
```
