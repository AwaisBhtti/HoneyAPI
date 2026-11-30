# HoneyAPI Data Flow Diagram

Single-host deployment on localhost. Dashed boxes are trust zones; the numbers **TB1 to TB5** mark the trust boundaries crossed.

```mermaid
flowchart LR
    subgraph Z1["Untrusted network"]
        ATT["Attacker or scanner"]
    end
    subgraph Z2["Operator browser"]
        USER["Admin, analyst, viewer"]
    end
    subgraph Z5["Fixture files"]
        FIX["Uploaded .jsonl"]
    end
    subgraph APP["FastAPI application"]
        DECOY["Decoy routes (public)"]
        API["Console pages and /api (session, role, CSRF)"]
        REPLAY["POST /api/replay (type, size, per-line checks)"]
        PIPE["Pipeline: normalize and redact"]
        subgraph ENG["Security engine (pure functions)"]
            RULES["Fingerprint, rules, score, alert"]
        end
        EXPORT["Export (redacted)"]
    end
    subgraph Z4["Storage"]
        DB[("SQLite: telemetry, synthetic records, users, sessions")]
        AUDIT[("audit_events (append-only triggers)")]
    end

    ATT -- "TB1: HTTP request" --> DECOY
    DECOY -- "template plus tagged synthetic record" --> ATT
    DECOY -- "TB4: store served record" --> DB
    USER -- "TB2: credentials, cookie, CSRF token" --> API
    API -- "JSON and HTML" --> USER
    FIX -- "TB5: file upload" --> REPLAY
    REPLAY --> PIPE
    DECOY --> PIPE
    PIPE -- "TB3: normalized, redacted request" --> RULES
    RULES -- "results, decision, alert" --> PIPE
    PIPE -- "TB4: parameterized SQL" --> DB
    PIPE -- "ALERT_RAISED" --> AUDIT
    API -- "TB4: parameterized SQL" --> DB
    API -- "login, changes, denials" --> AUDIT
    API --> EXPORT
    EXPORT -- "JSON or CSV download" --> USER
    DB --> EXPORT
```

| Boundary | Between | Main controls |
|---|---|---|
| TB1 | network and decoys | method and path limits, 1 MiB body cap, responses built from fixed templates and generated fake records |
| TB2 | browser and authenticated API | password hashing, lockout, session cookie, CSRF header, role checks |
| TB3 | API and engine | engine receives normalized data and has no web or database access |
| TB4 | application and SQLite | parameterized queries, foreign keys, audit triggers |
| TB5 | uploaded fixture and replay | role, CSRF, rate limit, extension, size, UTF-8 and per-line checks |

The pipeline runs rules on the in-memory request; the injection rule reads the decoded path before storage.
