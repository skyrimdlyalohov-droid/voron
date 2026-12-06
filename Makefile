PY := .venv/bin/python
PIP := .venv/bin/pip
COMPOSE := docker compose

# Pinned Kubernetes toolchain installed by scripts/install-tools.sh
KUBECTL := .tools/bin/kubectl
KIND := .tools/bin/kind
HELM := .tools/bin/helm
K8S_CLUSTER := voron
K8S_NS := voron
KAFKA_NS := kafka

.PHONY: help venv install doctor migrate demo test lint api up down logs ps \
	demo-kafka stix stats kafka-topics build clean \
	tools helm-lint k8s-up k8s-down k8s-status k8s-demo k8s-forward k8s-logs

help:
	@printf '%s\n' \
	  'make install      create venv and install editable package' \
	  'make doctor       check rules, SQLite, Kafka reachability' \
	  'make demo         synthetic analysis without Kafka' \
	  'make test         run pytest' \
	  'make lint         run ruff' \
	  'make api          run FastAPI on :8000' \
	  'make up           docker compose up --build -d' \
	  'make demo-kafka   publish synthetic artifacts through Kafka' \
	  'make logs         follow API and analyzer logs' \
	  'make stix         export build/stix-bundle.json' \
	  'make stats        print store statistics' \
	  'make down         stop compose services' \
	  '--- Kubernetes (kind + Strimzi + Helm) ---' \
	  'make tools        install pinned kubectl/kind/helm into .tools/bin' \
	  'make helm-lint    lint and render the Helm chart' \
	  'make k8s-up       create cluster, Kafka, image and Helm release' \
	  'make k8s-status   show nodes, Kafka, app workloads' \
	  'make k8s-demo     publish synthetic events inside the cluster' \
	  'make k8s-forward  port-forward API to localhost:8080' \
	  'make k8s-logs     follow analyzer logs' \
	  'make k8s-down     delete the kind cluster'

venv:
	python3 -m venv .venv

install: venv
	$(PIP) install --upgrade pip
	$(PIP) install -e ".[dev]"

doctor:
	$(PY) -m voron doctor

migrate:
	$(PY) -m voron migrate

demo:
	$(PY) -m voron demo

test:
	$(PY) -m pytest -q

lint:
	$(PY) -m ruff check src tests

api:
	$(PY) -m voron api

up:
	$(COMPOSE) up --build -d

down:
	$(COMPOSE) down

logs:
	$(COMPOSE) logs -f api analyzer

ps:
	$(COMPOSE) ps

demo-kafka:
	$(COMPOSE) --profile demo run --rm demo

stix:
	mkdir -p build
	$(PY) -m voron export-stix --output build/stix-bundle.json

stats:
	$(PY) -m voron stats

kafka-topics:
	$(COMPOSE) exec kafka /opt/kafka/bin/kafka-topics.sh --bootstrap-server localhost:29092 --list

build:
	$(COMPOSE) build

clean:
	find . -type d -name __pycache__ -prune -exec rm -rf {} +
	rm -rf .pytest_cache .ruff_cache build dist *.egg-info

# ---------------------------------------------------------------- Kubernetes

tools:
	@if [ -x "$(KUBECTL)" ] && [ -x "$(KIND)" ] && [ -x "$(HELM)" ]; then \
	  echo "toolchain present: $$($(KUBECTL) version --client -o yaml | grep gitVersion | head -1 | awk '{print $$2}'), $$($(KIND) version), $$($(HELM) version --short)"; \
	else \
	  scripts/install-tools.sh; \
	fi

helm-lint: tools
	$(HELM) lint deploy/helm/voron
	$(HELM) template voron deploy/helm/voron >/dev/null
	@echo "helm template: ok"

k8s-up: tools
	@$(KIND) get clusters 2>/dev/null | grep -qx $(K8S_CLUSTER) || \
	  $(KIND) create cluster --config deploy/k8s/kind-config.yaml
	$(KUBECTL) create namespace $(K8S_NS) --dry-run=client -o yaml | $(KUBECTL) apply -f -
	$(KUBECTL) label namespace $(K8S_NS) \
	  pod-security.kubernetes.io/enforce=restricted \
	  pod-security.kubernetes.io/warn=restricted \
	  pod-security.kubernetes.io/audit=restricted --overwrite
	$(KUBECTL) create namespace $(KAFKA_NS) --dry-run=client -o yaml | $(KUBECTL) apply -f -
	@$(HELM) repo add strimzi https://strimzi.io/charts/ >/dev/null 2>&1 || true
	@$(HELM) repo update strimzi >/dev/null
	$(HELM) upgrade --install strimzi-kafka-operator strimzi/strimzi-kafka-operator \
	  --namespace $(KAFKA_NS) --version 1.3.1 \
	  --set watchAnyNamespace=true --wait --timeout 6m
	$(KUBECTL) -n $(KAFKA_NS) apply -f deploy/k8s/kafka/kafka.yaml
	$(KUBECTL) -n $(KAFKA_NS) wait --for=condition=Ready kafka/voron --timeout=360s
	$(KUBECTL) -n $(KAFKA_NS) apply -f deploy/k8s/kafka/topics.yaml
	$(KUBECTL) -n $(KAFKA_NS) wait --for=condition=Ready \
	  kafkatopic/ti-artifacts-v1 kafkatopic/ti-findings-v1 kafkatopic/ti-dlq-v1 --timeout=180s
	docker build -t voron:0.1.0 .
	$(KIND) load docker-image voron:0.1.0 --name $(K8S_CLUSTER)
	$(HELM) upgrade --install voron deploy/helm/voron \
	  --namespace $(K8S_NS) --wait --timeout 5m
	# The image tag is mutable in this demo; force pods onto the freshly loaded
	# image instead of relying on IfNotPresent to notice a new local image ID.
	$(KUBECTL) -n $(K8S_NS) rollout restart deployment/voron-api deployment/voron-analyzer
	$(KUBECTL) -n $(K8S_NS) rollout status deployment/voron-api --timeout=120s
	$(KUBECTL) -n $(K8S_NS) rollout status deployment/voron-analyzer --timeout=120s
	@echo "API: http://localhost:8081 (NodePort 30080 via kind)"

k8s-status: tools
	$(KUBECTL) get nodes -o wide
	$(KUBECTL) -n $(KAFKA_NS) get kafka,kafkatopic,pods
	$(KUBECTL) -n $(K8S_NS) get deploy,svc,pvc,pdb,networkpolicy,pods

k8s-demo: tools
	$(KUBECTL) -n $(K8S_NS) exec deploy/voron-api -- \
	  python -m voron publish-demo --count 8
	@echo "waiting for analyzer..."
	@sleep 6
	@curl -sf http://localhost:8081/v1/stats || \
	  echo "NodePort not reachable; run 'make k8s-forward'"

k8s-forward: tools
	$(KUBECTL) -n $(K8S_NS) port-forward svc/voron-api 8080:80

k8s-logs: tools
	$(KUBECTL) -n $(K8S_NS) logs deploy/voron-analyzer -f

k8s-down: tools
	-$(KIND) delete cluster --name $(K8S_CLUSTER)
