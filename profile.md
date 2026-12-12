# Profile (trusted input for the privileged LLM)

Only this file and the closed vocabularies in `src/judge/schemas.js` are ever shown to the privileged
LLM. It compiles them into `data/policy.json`. No finding text reaches it.

## Who the findings are for

A technical consultant at a Zürich data and AI consultancy, building and running platforms for
regulated DACH clients (manufacturing, insurance, reinsurance). Responsible for advising clients
quickly when something in their stack is exploited or compromised.

## Stack, most important first

- Azure Databricks with Private Endpoints to Key Vault, Storage and external databases; Entra ID for
  identity; Unity Catalog, MLflow, Spark.
- Streaming: Apache Kafka / Confluent Platform and Confluent Cloud, Apache Flink, Azure Event Hubs.
- Kubernetes and k3s at the edge in factories; containerd, runc, Helm; Terraform and Vault for
  infrastructure and secrets.
- Agentic software delivery: Claude Code and other coding agents, MCP servers, Podman-based
  ephemeral containers in CI, GitHub Actions.
- Python ML: PyTorch, Lightning, Hugging Face, LangChain; packages from PyPI.
- Languages and runtimes used across client and internal code: Java/JVM (Kafka, Flink and Spark
  apps, Spring, Maven/Gradle), JavaScript/TypeScript on Node.js and Bun (npm), Rust (Cargo, crates.io, Tokio),
  Python (CPython, pip). A vulnerability in a runtime, compiler, package manager or registry, or a
  compromised popular package in these ecosystems, matters as much as one in a platform product.

- Other clouds and data platforms some clients use: AWS, Google Cloud, Snowflake.
- Enterprise and industrial systems at manufacturing and insurance clients: SAP (S/4HANA, NetWeaver,
  BTP, Datasphere) as a key data source; OT/ICS at factories (Siemens, Rockwell, Schneider, OPC UA,
  MQTT brokers), which the edge platforms connect to.
- Delivery tooling: GitLab, Jenkins, Atlassian Jira/Confluence, Docker and container registries.
- Infrastructure underneath: Linux on edge nodes (kernel, OpenSSH, glibc, OpenSSL), databases
  (PostgreSQL, SQL Server, Redis, MongoDB, Elasticsearch), observability (Grafana, Prometheus,
  OpenTelemetry).
- Client perimeter appliances (Fortinet, Palo Alto, Ivanti, Citrix, Cisco ASA, SonicWall): not
  operated by the consultant, but worth an alert when actively exploited so clients can be warned;
  otherwise low priority.

## What deserves an alert (same day)

- A vulnerability in the stack that is exploited in the wild, or critical and reachable over the
  network without authentication.
- A malicious or compromised release of a package, image or GitHub Action the stack uses.
- A breach of a vendor in the stack (HashiCorp, Databricks, Confluent, Microsoft Azure/Entra,
  GitHub, PyPI, Hugging Face, Anthropic) that may expose credentials, tokens or build pipelines.
- A practical new attack on coding agents or MCP that works against a setup like the one above.

## What deserves a watch entry

High-severity issues without known exploitation, issues that need unusual configuration, useful
incident write-ups about the stack, and vendor advisories worth reading.

## What to ignore

Keyword false positives (crypto "Lightning", consumer Microsoft products, Windows desktop bugs),
products outside the stack, low-severity issues, marketing and product news.
