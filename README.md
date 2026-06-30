# mugarri

> **Note:** This project was renamed from `queryguard` to `mugarri` as part of the Haritzarri tool family. The GitHub repository redirects automatically from the old name. No functional changes — this is a naming-only update.

> Given a named operation contract, runtime context, and an observed flat result set, did the result stay within declared cardinality, field, and row-value constraints?

That is the one claim. mugarri does not parse SQL, connect to databases, inspect HTTP traffic, or analyze application code. It receives a result set and a contract, and it returns a verdict.

---

## Quick start

```
python mugarri.py        # runs the embedded test suite (59 cases)
python live_db_lab.py       # runs 9 live SQLite cases + adapter-risk demo
```

No dependencies. Python 3.10+.

---

## The hook position

This is the most important integration decision. mugarri must sit **immediately after query execution and before any result shaping, filtering, serialization, or response mapping**.

```python
cursor = conn.execute(sql, bindings)
rows   = [dict(row) for row in cursor.fetchall()]   # convert cursor to flat dicts

evidence = mugarri.run_check(contract, {
    "contract_id":      "user_profile_lookup",
    "contract_version": "0.1.0",
    "params":           {"user_id": user_id},
    "session":          {"tenant_id": tenant_id},
    "result":           rows,                       # raw cursor output, no shaping
})

if evidence["verdict"] != "PASS":
    raise mugarriViolation(evidence)

return rows   # only reaches here on PASS
```

`UNKNOWN` is not safe to pass through. Any verdict other than `PASS` should block in test and enforce modes. If rows are shaped, filtered, or transformed before reaching `run_check()`, mugarri cannot detect violations in the discarded or modified data. The adapter-risk demo in `live_db_lab.py` shows this explicitly.

---

## Contract schema

One contract per named operation. Contracts declare **intent**, not SQL implementation. The checker never sees the query.

```yaml
id: string                  # unique operation name, snake_case, required
version: string             # semver, required, immutable once published
operation: read             # fixed in v0.1
description: string         # human-readable, optional but recommended

result:

  cardinality:
    min_rows: integer       # optional, default 0
    max_rows: integer       # optional, unconstrained if absent
    exact_rows: integer     # optional, overrides min/max

  fields:
    allowed:                # required, non-empty list of non-empty strings
      - string              # every key in every result row must appear here
    required:               # optional, keys that must be present in every row
      - string
    forbidden:              # optional, keys that must never appear in any row
      - string

  row_constraints:
    required:
      - field: string       # must be in fields.allowed
        operator: string    # see operators below
        value_from: string  # dot-path into runtime context, commonly params.X or session.X
        type: string        # for matches_type only: string | integer | uuid
```

### Operators

| Operator | Behavior | Uses |
|---|---|---|
| `equals` | field must equal scalar resolved from `value_from` | `value_from` |
| `in` | field must be a member of list resolved from `value_from` | `value_from` |
| `not_null` | field must be present and non-null | — |
| `matches_type` | field must match the declared `type` | `type` |

**Type coercion:** `equals` and `in` coerce both sides to string before comparison. `"5"` equals `5`. Strict typing is v0.2.

**Comparable scalars:** `equals` and `in` accept non-bool strings, non-bool integers, and finite floats only. `null`, `true`, `false`, nested objects, and non-finite floats produce `UNKNOWN` to prevent coercion bypass attacks.

### Contract self-consistency rules

Validated at `contract_valid`:

- `fields.required` must be a subset of `fields.allowed`
- `fields.forbidden` must be disjoint from `fields.allowed`
- Every `row_constraints` field must appear in `fields.allowed`
- No duplicate entries in `allowed`, `required`, or `forbidden`
- Contract body must be fully JSON-serializable

### Contract immutability

Published contracts must not be edited. Changes require a new version. The evidence hash includes the contract body hash, so a different contract body produces a different evidence hash, proving which exact policy was applied.

---

## Check sequence

Gateway checks run in order and stop evaluation early when later checks would not be meaningful — for example, if `input_data` is not a dict, there is nothing to extract from it. Once the input envelope, contract, and result shape are all valid, row-level checks run completely so that multiple row and field violations can be reported together.

Verdict: `FAIL` if any check fails; `UNKNOWN` if no check failed but one or more produced UNKNOWN; `PASS` only if all pass.

| # | Check | Fires when |
|---|---|---|
| 1 | `input_shape` | `input_data` is not a dict — stops evaluation |
| 2 | `input_metadata` | `contract_id` or `contract_version` is not a non-empty string — stops evaluation |
| 3 | `context_shape` | `params` or `session` is not a dict — stops evaluation |
| 4 | `input_json_domain` | `params`, `session`, or `result` contains NaN, Infinity, bytes, cycles, depth > 64, or non-string dict keys — stops evaluation |
| 5 | `contract_exists` | contract is None, not a dict, or identity/operation mismatch — stops evaluation |
| 6 | `contract_valid` | contract has structural errors, self-contradictions, or non-JSON body — stops evaluation |
| 7 | `result_shape` | result is not an array of plain objects — stops evaluation |
| 8 | `cardinality` | row count violates `min_rows` / `max_rows` / `exact_rows` |
| 9 | `field_allowlist` | a result row contains a key not in `fields.allowed` |
| 10 | `required_fields` | a result row is missing a key in `fields.required` |
| 11 | `forbidden_fields` | a result row contains a key in `fields.forbidden` |
| 12 | `nested_value` | a result row contains a nested object or array value |
| 13 | `row_constraints` | a row fails a declared constraint |

---

## Evidence output

Every verification produces this structure:

```json
{
  "contract_id":      "user_profile_lookup",
  "contract_version": "0.1.0",
  "contract_hash":    "sha256:...",
  "verdict":          "PASS | FAIL | UNKNOWN",
  "mode":             "observe | test | enforce",
  "checks": [
    {
      "check":     "cardinality | field_allowlist | row_constraints | ...",
      "result":    "PASS | FAIL | UNKNOWN",
      "expected":  {},
      "observed":  {},
      "row_index": 0,
      "path":      "$[0].customer_id"
    }
  ],
  "context":          {"params": {}, "session": {}},
  "short_circuited":  false,
  "checks_complete":  true,
  "evidence_hash":    "sha256:...",
  "timestamp":        "ISO8601"
}
```

**`contract_hash`:** SHA-256 of the full contract body. Populated only after the contract passes `contract_valid`. Before that point, the field is present but empty. Proves which exact policy was applied, not just which identity was claimed.

**`evidence_hash`:** SHA-256 of `{contract_hash, contract_id, contract_version, params, result, session}` with keys sorted alphabetically. Reproducible: the same inputs always produce the same hash. Row order matters — if reproducible hashes are required across runs, queries returning multiple rows should use a deterministic `ORDER BY`.

**`sha256:unhashable`:** returned when the evidence inputs cannot be safely serialized by the deterministic JSON hasher, such as when they contain bytes, sets, or non-string dict keys. Some `input_json_domain` failures — such as exceeding the configured depth limit — may still produce a normal hash because the value may remain `json.dumps`-serializable under Python's default settings. The check result is the authoritative finding; the hash is supporting evidence.

---

## Runtime modes

mugarri records the `mode` value in evidence but does not enforce mode behavior internally. The caller decides what to do with the verdict:

- `observe` — log verdict and findings, do not block
- `test` — fail test or build on FAIL or UNKNOWN
- `enforce` — block response on FAIL or UNKNOWN

The safe default for test and enforce modes is to block on anything other than `PASS`:

```python
if evidence["verdict"] != "PASS":
    raise mugarriViolation(evidence)
```

---

## Known limitations (v0.1)

These are explicit exclusions, not oversights.

**Row uniqueness.** mugarri does not enforce row uniqueness. Duplicate authorized rows produce `PASS` because every row satisfies the declared constraints. Detection requires either a `max_rows` cardinality constraint or a v0.2 `unique_by` primitive.

**Adapter shaping.** mugarri only verifies what it receives. Rows shaped, filtered, or transformed before reaching `run_check()` are not verified. The integration contract is absolute: mugarri must sit immediately after query execution and before any result shaping, filtering, serialization, or response mapping.

**Multi-row evidence hashes.** Row order affects `evidence_hash`. The same logical result set in different orders produces different hashes. Use a deterministic `ORDER BY` clause in queries when reproducible hashes are required.

**Shared Python object references.** If the same Python dict object appears multiple times in the result list, the bounded JSON-domain walker detects shared identity and produces `input_json_domain` UNKNOWN. SQLite cursor conversion (`dict(row)` per row) always produces independent objects. This only affects programmatically constructed inputs.

**Nested result rows.** A result row with a nested object or array value produces `nested_value` UNKNOWN. Flat rows only in v0.1. JSONPath column declarations are v0.2.

**Write operations.** No INSERT, UPDATE, DELETE. No result set, nothing to verify.

**Aggregate operations.** COUNT, SUM, AVG, GROUP BY are out of scope. Row-level predicate enforcement requires individual rows.

**NL2SQL.** The contract must exist before verification runs. If the NL2SQL layer does not emit a contract alongside its generated query, the result is UNKNOWN.

**Type coercion.** `equals` and `in` coerce both sides to string. `"5"` equals `5`. Strict type enforcement is v0.2.

**session_lookup and token-scoped operations.** Operations where the scoping predicate (such as a session token) is not returned in the checker-visible result are not verifiable in v0.1. The scoping field must be present in the result for the row constraint to evaluate.

---

## Test suite

```
python mugarri.py
```

59 cases across five batches:

| Batch | Cases | Covers |
|---|---|---|
| Documented | 15 | clean reads, injections, cross-user rows, nested objects |
| Adversarial 1 | 10 | contract identity binding, object validity |
| Adversarial 2 | 10 | envelope integrity, NaN, bytes, malformed context |
| Adversarial 3 | 11 | semantic hardening, null/bool coercion, input_shape |
| Adversarial 4 | 7 | contract integrity, bounded JSON walk, duplicates |
| Adversarial 5 | 6 | meta-tests: determinism, hash sensitivity, known limitations |

```
python live_db_lab.py
```

9 live SQLite cases with real SQL against real data, plus an adapter-risk demonstration.
