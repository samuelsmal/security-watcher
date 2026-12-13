'use strict';
// Display names for the judge's product vocabulary and the collector's watch areas.
// Each product belongs to one group, used to group the technology filter and the "Affects" row.
window.SW_LABELS = (() => {
  const G = {
    data: 'Azure & Databricks', stream: 'Streaming', k8s: 'Kubernetes, edge & IaC', agents: 'AI, ML & agents',
    lang: 'Languages & runtimes', cloud: 'Other clouds', sap: 'SAP', ot: 'OT / ICS', dev: 'Dev tooling',
    perim: 'Perimeter appliances', linux: 'Linux', db: 'Databases', obs: 'Observability', other: 'Other',
  };
  const P = {
    'azure-databricks': ['Azure Databricks', 'data'], databricks: ['Databricks', 'data'], 'unity-catalog': ['Unity Catalog', 'data'],
    mlflow: ['MLflow', 'data'], spark: ['Apache Spark', 'data'], 'delta-lake': ['Delta Lake', 'data'],
    'azure-key-vault': ['Azure Key Vault', 'data'], 'azure-storage': ['Azure Storage', 'data'], 'entra-id': ['Entra ID', 'data'],
    'azure-private-link': ['Azure Private Link', 'data'], 'azure-event-hubs': ['Azure Event Hubs', 'stream'], 'azure-other': ['Azure (other)', 'data'],
    kafka: ['Apache Kafka', 'stream'], confluent: ['Confluent', 'stream'], flink: ['Apache Flink', 'stream'], debezium: ['Debezium', 'stream'],
    kubernetes: ['Kubernetes', 'k8s'], k3s: ['k3s', 'k8s'], containerd: ['containerd', 'k8s'], runc: ['runc', 'k8s'], podman: ['Podman', 'k8s'],
    helm: ['Helm', 'k8s'], istio: ['Istio', 'k8s'], 'argo-cd': ['Argo CD', 'k8s'], etcd: ['etcd', 'k8s'], 'ingress-nginx': ['ingress-nginx', 'k8s'],
    terraform: ['Terraform', 'k8s'], opentofu: ['OpenTofu', 'k8s'], vault: ['HashiCorp Vault', 'k8s'], consul: ['Consul', 'k8s'], 'hashicorp-other': ['HashiCorp (other)', 'k8s'],
    'claude-code': ['Claude Code', 'agents'], 'coding-agents': ['Coding agents', 'agents'], mcp: ['MCP', 'agents'],
    'github-actions': ['GitHub Actions', 'dev'], github: ['GitHub', 'dev'], pytorch: ['PyTorch', 'agents'], lightning: ['Lightning', 'agents'],
    huggingface: ['Hugging Face', 'agents'], langchain: ['LangChain', 'agents'], vllm: ['vLLM', 'agents'], ollama: ['Ollama', 'agents'],
    jupyter: ['Jupyter', 'agents'], anthropic: ['Anthropic', 'agents'], pypi: ['PyPI', 'lang'], npm: ['npm', 'lang'],
    'java-jvm': ['Java / JVM', 'lang'], spring: ['Spring', 'lang'], log4j: ['Log4j', 'lang'], tomcat: ['Tomcat', 'lang'], netty: ['Netty', 'lang'],
    maven: ['Maven', 'lang'], nodejs: ['Node.js', 'lang'], bun: ['Bun', 'lang'], typescript: ['TypeScript', 'lang'], express: ['Express', 'lang'],
    nextjs: ['Next.js', 'lang'], rust: ['Rust', 'lang'], 'crates-io': ['crates.io', 'lang'], tokio: ['Tokio', 'lang'], python: ['Python', 'lang'],
    aws: ['AWS', 'cloud'], gcp: ['Google Cloud', 'cloud'], snowflake: ['Snowflake', 'cloud'], sap: ['SAP', 'sap'],
    'ot-ics': ['OT / ICS', 'ot'], siemens: ['Siemens', 'ot'], 'opc-ua': ['OPC UA', 'ot'], mqtt: ['MQTT', 'ot'],
    gitlab: ['GitLab', 'dev'], jenkins: ['Jenkins', 'dev'], atlassian: ['Atlassian', 'dev'], docker: ['Docker', 'dev'], 'container-registry': ['Container registry', 'dev'],
    'perimeter-appliance': ['VPN / firewall appliance', 'perim'], 'linux-kernel': ['Linux kernel', 'linux'], openssh: ['OpenSSH', 'linux'],
    openssl: ['OpenSSL', 'linux'], glibc: ['glibc', 'linux'], sudo: ['sudo', 'linux'], postgresql: ['PostgreSQL', 'db'], 'sql-server': ['SQL Server', 'db'],
    redis: ['Redis', 'db'], mongodb: ['MongoDB', 'db'], elasticsearch: ['Elasticsearch', 'db'], grafana: ['Grafana', 'obs'],
    prometheus: ['Prometheus', 'obs'], opentelemetry: ['OpenTelemetry', 'obs'], other: ['Other', 'other'],
  };
  const AREAS = {
    'azure-databricks': 'data', streaming: 'stream', 'k8s-edge-iac': 'k8s', 'python-ml-agents': 'agents', 'languages-runtimes': 'lang',
    'other-clouds': 'cloud', sap: 'sap', 'ot-ics': 'ot', 'dev-tooling': 'dev', perimeter: 'perim', 'linux-edge': 'linux', databases: 'db', observability: 'obs',
  };
  const ECO = { pip: 'PyPI', npm: 'npm', maven: 'Maven', go: 'Go', rust: 'crates.io', actions: 'GitHub Actions' };
  return {
    groups: G,
    product: (p) => (P[p] ? P[p][0] : p),
    productGroup: (p) => G[(P[p] || [])[1] || 'other'],
    area: (a) => G[AREAS[a]] || a,
    ecosystem: (e) => ECO[String(e).toLowerCase()] || e,
  };
})();
