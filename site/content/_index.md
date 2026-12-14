---
title: Causewalk
layout: hextra-home
---

{{< hextra/hero-headline >}}
  Stop guessing. Start diagnosing.
{{< /hextra/hero-headline >}}

{{< hextra/hero-subtitle >}}
  An open-source infrastructure diagnostic engine for humans and AI agents. Agentless, local-first, read-only.
{{< /hextra/hero-subtitle >}}

{{< hextra/hero-button text="Get started" link="docs/getting-started/" >}}
{{< hextra/hero-button text="Rule catalogue" link="rules/" >}}

{{< hextra/feature-grid >}}
  {{< hextra/feature-card
    title="Root cause, not a wall of alerts"
    subtitle="Your backend returns 503; the cause is a Redis container in a restart loop because its AOF file is corrupted. Causewalk separates cause, symptom and impact along the dependency graph and shows the evidence."
  >}}
  {{< hextra/feature-card
    title="Nothing to install on targets"
    subtitle="It reads Docker, Linux hosts, PostgreSQL, Redis and Kubernetes over the Docker API, SSH and your own kubectl. Host keys are verified; commands come from a fixed read-only allowlist."
  >}}
  {{< hextra/feature-card
    title="Read-only by design"
    subtitle="No code path starts, stops, restarts or changes anything. Suggested steps are text you run yourself, with a backup before anything that touches data."
  >}}
  {{< hextra/feature-card
    title="CLI, TUI and MCP"
    subtitle="One engine behind a terminal command, an interactive TUI and an MCP server, so Claude, Codex and other agents can diagnose through read-only tools."
  >}}
  {{< hextra/feature-card
    title="Rules you can read"
    subtitle="Diagnostics are YAML rules and pure Go detectors, each tested against recorded scenarios. Every finding is a candidate with confidence and evidence."
    link="rules/"
  >}}
  {{< hextra/feature-card
    title="Extensible"
    subtitle="Add rules from repositories you clone, pinned by content, or plugins for other technologies that reach targets only through Causewalk."
    link="docs/extending/plugins/"
  >}}
{{< /hextra/feature-grid >}}
