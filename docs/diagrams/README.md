# Diagrams

## 1. Where it sits

Source data flows into this collector, then to the Eshu host process, then to
Eshu core. The collector stores nothing itself.

```mermaid
flowchart LR
    S["Terraform state: local, S3, GCS, AzureRM, or TFE"] --> C["This collector"]
    C --> H["Eshu host process"]
    H --> E["Eshu core"]
```

Text version: Terraform state (local file, S3, GCS, AzureRM, or HCP Terraform /
TFE) -> this collector -> Eshu host process -> Eshu core.

## 2. One claim, start to finish

One process invocation serves one claim across any configured backend.

```mermaid
sequenceDiagram
    participant H as Eshu host process
    participant C as This collector
    participant S as State backend (local, S3, GCS, AzureRM, TFE)
    participant E as Eshu core
    H->>C: one claim on stdin (--sdk-stdio)
    C->>S: read claimed state snapshot (conditional If-None-Match)
    S-->>C: state JSON or 304 Not Modified
    C-->>H: one result with redacted facts on stdout
    H->>E: validate and commit the facts
```

Text version: the host writes one request to stdin, the collector fetches the
claimed state snapshot from local disk, S3, GCS, AzureRM, or HCP Terraform /
TFE (sending `If-None-Match` when a stored cursor ETag exists), builds redacted
facts, and writes one result to stdout.

## 3. When something goes wrong

```mermaid
flowchart TD
    S["Claim arrives"] --> A{"Passes target_scopes allow-list?"}
    A -- no --> F["Fail the claim closed"]
    A -- yes --> R["Read state object"]
    R --> X{"Outcome?"}
    X -- missing --> P["Partial with state-missing warning"]
    X -- throttled --> Q["Retryable (terminal past queue 8)"]
    X -- ok --> O["Return facts on stdout"]
    P --> O
```

Text version: candidates outside `target_scopes` fail closed. Missing state
objects degrade to partial with a `state-missing` warning. Throttling returns
retryable (terminal past the retry queue bound of 8).
