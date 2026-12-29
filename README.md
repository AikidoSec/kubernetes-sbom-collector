# Kubernetes SBOM Collector

A Kubernetes agent that collects Software Bill of Materials (SBOM) data from container images running in a Kubernetes cluster.

## Overview

The Kubernetes SBOM Collector monitors pods in a Kubernetes cluster and collects SBOM information from their container images.

It watches for pod events and processes images to generate comprehensive SBOM data, which can be sent to configured output destinations.

The collector operates as a sidecar component of the [kubernetes agent](https://github.com/AikidoSec/kubernetes-agent), which manages its lifecycle and provides essential runtime services:

- **Configuration management**: Fetches initial configuration from the agent, including namespace filters and watcher settings
- **Authentication**: Retrieves API tokens from the agent for each SBOM submission request
- **Cluster-wide deduplication**: Queries the agent's cache to ensure each image is processed only once across the entire cluster, preventing duplicate SBOM generation
- **Error reporting**: Reports processing errors directly to the agent for centralized monitoring and alerting

## Features

- **Node-specific monitoring**: Can be configured to monitor pods on a specific node or across the entire cluster
- **Namespace filtering**: Exclude or include namespaces from SBOM collection using glob patterns
- **Image filtering**: Exclude known infrastructure registries and configured image name patterns
- **Pod lifecycle tracking**: Monitors the initial pod snapshot and relevant pod status updates
- **Image analysis**: Extracts and analyzes container, init container, and ephemeral container images
- **Automated SBOM generation**: Collects SBOM data for discovered images
- **Flexible output**: Sends SBOM data to configured destinations

## Releases

Production releases require a manually created annotated `vX.Y.Z` tag pointing to a commit on `main`. After its staging image builds finish, create and push the tag:

```bash
git tag -a v1.2.3 <commit-on-main> -m "Release v1.2.3"
git push origin v1.2.3
```

The production workflow validates the tag, promotes the existing standard and FIPS images for that commit, and publishes a GitHub release with generated notes. It does not create Git tags. Manual workflow dispatch must target an existing release tag, not a branch.

Release tags are immutable. Fixes are released under a new version.

## Image Source Resolution

By default, the collector runs as a DaemonSet and watches Pods on the same node. When a mirror rule matches and the `registry` source is enabled,
it tries these sources in order:

1. **Local sources**: Try the configured non-registry sources, if any. Docker and containerd can pull images on a cache miss.
2. **Registry mirror**: Try the mirror selected by the first matching rule.
3. **Upstream registry**: Try the original lookup reference.

Each attempt runs SBOM generation with its own rate-limit and platform retries. If an attempt fails, the collector moves to the next source.
If no rule matches or the `registry` source is disabled, the collector uses the original source list.

## Pod Filtering

The collector filters pods in two places: before objects enter the controller cache, and again before a reconcile is enqueued. This keeps memory use predictable in large clusters and avoids processing pods before their image IDs are available.

- Filters namespaces with glob patterns from `excludedNamespaces` and `includedNamespaces`. If both are set, `includedNamespaces` takes precedence.
- When running as a DaemonSet, only caches and reconciles pods assigned to the collector's node. Set `RUN_COLLECTOR_AS_DAEMONSET=false` to watch across nodes.
- Skips old completed pods (`Succeeded` or `Failed`) that were created before the collector started, while still processing pods that complete during the current run.
- Skips pending pods until their container image IDs are resolved, then reconciles them when they move into `Running`, `Succeeded`, or `Failed`.
- Detects pod specification changes and phase transitions.

## Image Filtering

The collector automatically skips images from built-in infrastructure registries. To exclude additional images, configure `EXCLUDED_IMAGE_NAMES`, which accepts a JSON array of glob patterns, for example `["docker.io/library/*", "*/pause"]`.

## Architecture

```
kubernetes-sbom-collector/
├── cmd/
│   └── main.go                         # Application entry point and initialization
├── internal/
│   ├── clients/
│   │   ├── agent/
│   │   │   └── agent.go                # Client for SBOM collection agent communication
│   │   └── output/
│   │       └── output.go               # Client for sending SBOM data to destinations
│   ├── controllers/
│   │   └── watcher.go                  # Kubernetes controller and reconciliation logic
│   ├── predicates/
│   │   ├── pod.go                      # Pod-specific event filtering predicates
│   │   └── predicates.go               # Common predicate utilities
│   └── service/
│       └── service.go                  # Core business logic and orchestration
└── pkg/
    ├── config/
    │   └── config.go                   # Environment configuration parsing
    ├── image/
    │   └── image.go                    # Image reference parsing and manipulation
    ├── imagefilter/
    │   └── imagefilter.go              # Image name glob filtering
    ├── keychain/
    │   └── kubernetes_secrets.go       # Kubernetes pull secret keychain helpers
    ├── logger/
    │   └── logger.go                   # Logging configuration and utilities
    ├── models/                         # Data models and structures
    └── sbom/
        ├── config.go                   # Syft SBOM config loading
        └── sbom.go                     # SBOM processing and generation logic
```

---

## Local Debugging

You can run the collector locally against your current Kubernetes context (`~/.kube/config`). It requires access to a running [kubernetes agent](https://github.com/AikidoSec/kubernetes-agent).

### Required Environment Variables

Before running the collector, set the following:

```bash
export POD_NAME="kubernetes-agent-rs001-001"
export AGENT_NAMESPACE="aikido"
export ENVIRONMENT="local"
export AGENT_URL="http://localhost:8080"
export RUN_COLLECTOR_AS_DAEMONSET="false"
```

Optional settings:

```bash
export SECRETS_ACCESS_ENABLED="true"
export SUPPRESS_ERROR_LOGS="false"
export EXCLUDED_IMAGE_NAMES='["docker.io/library/*"]'
export REGISTRY_MIRRORS='[{"source":"^docker\\.io/","endpointHost":"mirror.example.com"}]'
export SYFT_CREATE_SBOM_CONFIG_PATH="/path/to/create-sbom-config.yaml"
```

The `source` regex matches the normalized `registry/repository`, without the tag or digest.
Set `endpointHost` to the mirror host, with a port if needed.
Set `insecure` to `true` to allow plain HTTP for that mirror.

For example, `{"source":"^quay\\.io/team/app$","endpointHost":"mirror.svc:5000","insecure":true}` matches only `quay.io/team/app`.
It rewrites `quay.io/team/app:1.2.3` to `mirror.svc:5000/team/app:1.2.3`, changing only the host.

## Local Deployment with Minikube

Deploy the collector to a local **Minikube** cluster using a locally built image and the Helm chart.

> Prerequisites: Minikube is installed and running (`minikube start`), Docker is installed.

### 1) Point Docker to Minikube’s Docker daemon
This ensures the image you build is placed **inside** Minikube’s Docker registry, so the cluster can pull it without pushing to a remote registry.

```bash
eval $(minikube docker-env)
```

After this, all docker commands run against the Docker daemon inside the Minikube VM.

### 2) Build the collector image for the cluster
Build (and tag) the container image used by the Helm release. The --platform flag ensures compatibility with the Minikube node’s architecture.

```bash
docker buildx build --platform linux/amd64 -t kubernetes-sbom-collector:$imageTag .
```

### 3) Install the chart with your API settings
Use Helm to install the [chart](https://github.com/AikidoSec/helm-charts), passing your API endpoint and token at install time.
This command will create a new namespace called `aikido` if it doesn’t already exist and install the kubernetes-agent and kubernetes-sbom-collector components.

```bash
helm install aikido ./kubernetes-agent -n aikido \
  --set sbomCollector.enabled=true \
  --set sbomCollector.image.repository=kubernetes-sbom-collector \
  --set sbomCollector.image.tag=$imageTag \
  --set config.apiEndpoint=$apiEndpoint \
  --set config.apiToken=$apiToken \
  --create-namespace
```
