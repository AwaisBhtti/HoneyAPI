# HoneyAPI Detection and Scoring (Role B)

How a request becomes a decision and an alert. All of this lives in `app/engine/*`
as pure functions (no web or database code), so every result is reproducible.

## 1. Pipeline

```
RawRequest -> normalize -> fingerprint -> 5 rules -> decide -> maybe_alert -> timeline
```

| Stage | Function | Output |
|---|---|---|
| Normalize | `normalize_request` | `NormalizedRequest` (clean, redacted, truncated) |
| Fingerprint | `compute_fingerprint` | `Fingerprint` (actor identity + evidence) |
| Rules | `evaluate_rules` | one `RuleResult` per enabled rule |
| Decide | `decide` | `Decision` (score, severity, confidence, action) |
| Alert | `maybe_alert` | `Alert` or nothing |
| Timeline | `build_timeline` | ordered `TimelineEntry` list per actor |

## 2. Normalization

- Method must be one of GET, POST, PUT, DELETE, PATCH, HEAD, OPTIONS, else `ValidationError`.
- Path must start with `/` and be at most 2048 characters, else `ValidationError`.
- Path is decoded once. `path` has dot-segments removed; `raw_path` keeps them so
  path traversal (`/../../etc/passwd`) is still detectable.
- Control characters are shown as `\xNN`. Query (50 params, 64/256 chars), headers
  (100, 512 chars) and body excerpt (1024 chars) are truncated. Body length is recorded.
- Header order is preserved (the fingerprint uses it); header names are lower-cased.
- Secrets are redacted before anything is stored: `Authorization`, `Cookie`,
  `X-API-Key`, bearer tokens, `password`/`pwd`/`token`/`secret` values in query strings,
  form bodies and JSON bodies.

## 3. Fingerprint

`fingerprint_id = "fp-" + sha256(version | src_ip | header_order_hash | ua_family)[:12]`

Only stable parts form the identity. Timing bucket (`first/burst/fast/normal/slow`)
and path-sequence hash change per request, so they are stored in `components` as
evidence but do not change the ID. Otherwise one attacker would get a new ID on every
request and could never be grouped. Version: `fp-1.0`.

## 4. Rules (all version 1.0)

"Actor" = requests with the same source IP inside the rule's window.
Defaults come from the `rule_config` table and can be changed by an admin
(each change bumps the rule version and is audited).

| Rule | Triggers when | Threshold | Window | Score |
|---|---|---|---|---|
| `scanner` | distinct sensitive paths (`/.env`, `/admin`, `/wp-login.php`, `/backup.zip`, `/.git*` ...) reach the threshold, **or** the User-Agent is a known scanner (sqlmap, nikto, nmap, gobuster, dirbuster, wpscan, masscan, hydra) | 4 paths | 60 s | `scale`; at least 80 for a scanner UA |
| `cred_stuffing` | POSTs to login paths reach the threshold (labelled "credential stuffing" with 3+ distinct usernames, else "brute force") | 8 POSTs | 30 s | `scale` |
| `enumeration` | distinct numeric IDs under one parent path (e.g. `/api/v1/users/{id}`) reach the threshold | 5 IDs | 60 s | `scale`, +10 if the longest sequential run reaches the threshold |
| `injection` | any SQLi, XSS, path-traversal or command-injection pattern matches the path, query values or body (matching only, never executed) | 1 match | 60 s | 60 + 20 per additional category (sqli / xss / traversal / cmd), max 100 |
| `rate_spike` | requests from one actor reach the threshold | 10 requests | 10 s | `scale` |

`scale(count, threshold) = min(100, 100 * count / (2 * threshold))`: 50 at the
threshold, 100 at twice the threshold. An untriggered rule always scores 0.

Every `RuleResult` carries `rule_id`, `rule_version`, `triggered`, `score`,
`threshold`, a human-readable `reason` (counts, window, threshold) and `evidence`
(request IDs, matched patterns, counts). Usernames are never copied into evidence.

## 5. Decision (`decide`)

```
triggered   = rules with triggered = true
total_score = min(100, top_score + 10 * (number_of_other_triggered_rules))   (0 if none)
confidence  = 0.6                                                           if none triggered
              min(0.95, 0.5 + 0.15 * other_triggered + 0.3 * top_score/100) otherwise
```

| total_score | severity | recommended action |
|---|---|---|
| 0 | info | monitor |
| < 30 | low | monitor |
| 30 to 54 | medium | review |
| 55 to 79 | high | investigate |
| 80 or more | critical | recommend_block |

HoneyAPI only *recommends*: it never blocks anyone. Agreement between several rules
raises both score and confidence.

## 6. Alerts (`maybe_alert`)

Applied in this order:
1. **Severity gate:** only `medium` or higher (`min_severity`).
2. **Rate limit:** at most 5 alerts per fingerprint per 300 s (stops alert flooding).
3. **Dedupe:** same fingerprint and rule within 60 s is suppressed, unless severity escalated.

The alert is named after the top-scoring triggered rule and lists the evidence request IDs
(max 20). The pipeline stores it and writes an `ALERT_RAISED` audit event.

## 7. Evaluation (`tools/evaluate.py` -> `docs/eval_results.json`)

Labelled fixtures are replayed offline through the same engine. Reported:
per-case PASS/FAIL (Baseline, T1 to T6, malformed input), TP/FP/FN/TN with precision and
recall at request level and session level, per-rule coverage, and decision latency
(mean and p95, engine only).

## 8. Known limitations

- **Early requests of an attack are not flagged.** A threshold rule needs several
  requests first, so request-level recall is lower than session-level recall.
- **Actor = source IP.** Behind NAT or a proxy, several users share one actor; one user
  switching IPs looks like several.
- **No response status.** The engine sees requests only, so "many 404s" is not used for
  enumeration; ID walking is.
- **Passwords are redacted before scoring,** so credential stuffing counts attempts and
  distinct usernames, not distinct passwords.
- **Signature-based injection detection** can be evaded by unusual encodings and can
  match odd benign text; thresholds and patterns are tunable via configuration.
- **Live path decoding:** the web server already decodes the path once, so a live
  decoy request is decoded a second time by the normalizer. This only makes detection
  more sensitive; `raw_path` shows the result.
- **Live replay ignores the `t` offsets** in fixtures, so attacks arrive as bursts and
  can also trigger `rate_spike`; the offline evaluation honours `t`.
- Thresholds are defaults tuned on the supplied fixtures, not on real traffic.