# mugarri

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
    raise QueryguardViolation(evidence)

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

**`contract_hash`:** SHA-256 of the full contract body. Computed as soon as the contract's identity is confirmed — before `contract_valid` runs — so an invalid contract still carries a real, distinguishing hash of the exact body that was submitted, rather than leaving `evidence_hash` unable to tell two different malformed contracts apart. Empty only when no contract was found at all (`contract_exists` failed). Falls back to `sha256:unhashable` for a contract body that cannot be JSON-serialized at all — bytes, sets, or cycles in the raw Python object — which is only reachable through hand-constructed test fixtures, never through any real JSON-based contract source; different non-serializable bodies are not distinguished from each other, since they share the same unhashable fallback value.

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
    raise QueryguardViolation(evidence)
```

---

## Known limitations (v0.1)

These are explicit exclusions, not oversights.

**Row uniqueness.** mugarri does not enforce row uniqueness. Duplicate authorized rows produce `PASS` because every row satisfies the declared constraints. Detection requires either a `max_rows` cardinality constraint or a v0.2 `unique_by` primitive.

**Adapter shaping.** mugarri only verifies what it receives. Rows shaped, filtered, or transformed before reaching `run_check()` are not verified. The integration contract is absolute: mugarri must sit immediately after query execution and before any result shaping, filtering, serialization, or response mapping.

**Column provenance.** The `equals_field` operator verifies that two observed field values are equal. It does not verify that either value actually originated from the table or column its name implies. A query that aliases, duplicates, or fabricates a compared field — for example, projecting `invoices.tenant_id AS account_tenant_id` instead of the real `accounts.tenant_id` — can satisfy `equals_field` even though the underlying joined resource does not actually match. The values agree; one of them is not what its name claims. This is not resolved by SQL inspection, which is out of scope by design — it is the practical edge of the same boundary that applies to every field in every contract: mugarri verifies what a row contains, not where each value came from.

**Context provenance.** mugarri verifies the `params` and `session` values it is given. It has no way to know whether those values reflect trusted server-side authorization state or were copied upstream from request-controlled input, such as a routing header used to select tenant context before authentication. This extends the existing integration requirement — that params must be captured at query construction time — to session values explicitly. Both are the caller's responsibility.

**Evidence size for large scalar values is unbounded.** A finding for `equals`, `equals_field`, or `matches_type` embeds the full observed and expected values for a failing check. A single row containing a very large string value that fails a check produces evidence proportional to that value's size, with no truncation or hashing. The verdict is always correct; the evidence payload is not bounded. This is a property of v0.1's evidence design for individual scalar values, not specific to any one operator. Bounding or summarizing large scalar values in evidence is a general evidence-hardening decision for a future version, evaluated on its own terms rather than as part of any single operator's scope.

**Fixed: `in`-operator evidence no longer duplicates the allowed list per row.** Earlier v0.1 builds embedded the full resolved `value_from` list in every failing row's finding for the `in` operator — the same list, unchanged across rows within a single check, duplicated once per failing row. This was a multiplicative amplification (rows × list size), not the linear case above, and was reachable from realistic input sizes: a permission list of a few thousand IDs combined with a query returning many non-matching rows could produce evidence in the hundreds of megabytes from a functionally correct verdict. This was fixed because, unlike the general case above, the duplication was structurally avoidable — `value_from` resolves once per constraint from context, not per row, so repeating it added no information. Failing `in` findings now report `expected_one_of_count` and a bounded `expected_one_of_sample` (first 5 entries) instead of the full list.

**Multi-row evidence hashes.** Row order affects `evidence_hash`. The same logical result set in different orders produces different hashes. Use a deterministic `ORDER BY` clause in queries when reproducible hashes are required.

**Shared Python object references across different rows.** If the same Python dict object appears as two different rows, this now passes — it is subsumed by the row-uniqueness limitation above, since two rows that are identical, whether by value or by object identity, both satisfy the same constraints for the same reason. A row containing a genuine self-reference (a value that contains itself) is still caught, independently, on that row's own check. SQLite cursor conversion (`dict(row)` per row) always produces independent objects, so this only ever affects programmatically constructed inputs.

**Fixed: node/depth limits no longer scale with row count, or with legitimate params/session size.** Earlier v0.1 builds applied the bounded JSON-domain walk to the entire result list as one combined structure, so node count accumulated across every row together. A completely ordinary, non-adversarial result set of roughly 1,400 or more rows for a typical 5-7 column table would silently produce `UNKNOWN` — not because anything was wrong with the data, but because legitimate row count alone exceeded a cap designed to stop one pathologically deep or cyclic value. In enforce mode this meant blocking legitimate traffic on any endpoint that could return more than about 1,400 rows, for a reason with no clear diagnostic path. Fixed by scoping the node/depth budget to each row independently, since rows are mugarri's atomic flat unit by design. A single pathological row among any number of ordinary ones is still caught, now identified by row index in the evidence.

The same class of issue existed for `params` and `session`: a legitimately large embedded value — for example, a delegated-access permission list of several thousand IDs under one session key, the exact pattern the `in` operator is built for — hit the same node-count cap well before any real complexity was present. Since `params` and `session` are single request-context objects rather than a list of independent rows, the per-row scoping fix doesn't apply the same way. Fixed instead by raising the node cap itself from 10,000 to 1,000,000: the walk is iterative, not recursive, so width was never a stack-overflow risk, only a wall-clock cost, measured at roughly 400ms for 500,000 nodes. The actual protections against pathological input — nesting depth and cycle detection — are both unaffected by this change and remain exactly as strict as before.

**Fixed: evidence could fail to serialize even when the checker never crashed.** Several evidence fields — the embedded `context`, and the observed contract identity on a `contract_exists` mismatch — could be populated with raw values before those values had been confirmed JSON-domain-safe. A contract or context containing bytes, a cyclic structure, or other non-serializable content could produce a verdict of `UNKNOWN` with correct reasoning, while the evidence object itself failed to serialize as JSON. Fixed by sanitizing these two fields at the point they're written into evidence — each replaced with a safe type descriptor when not JSON-serializable — without touching the actual values used for real constraint resolution elsewhere in the check. Evidence is now unconditionally serializable, regardless of which check fires or how early it fires.

**Fixed: the `in` operator no longer scales as rows × allowed-list size.** The allowed list resolved from `value_from` is identical for every row within a single check, since context doesn't change per row, but the previous implementation re-resolved and re-stringified that list on every row, making a large allowed list combined with a large result set expensive — measured at over 6 seconds for a 100,000-entry list against 300 rows. Fixed by precomputing the resolved, stringified allowed set once per constraint before the row loop begins, the same way `equals_field` is already handled outside the per-row operator dispatch. The same case now completes in roughly 0.18 seconds. Evidence content and shape are unchanged — verdicts, `expected_one_of_count`, and `expected_one_of_sample` are identical to before; only the redundant per-row recomputation was removed.

**Case sensitivity in field matching.** Field matching is exact-string, case-sensitive. Some database engines fold unquoted column identifiers differently (for example, lowercase by default in PostgreSQL, uppercase in Oracle). If a contract is authored against one engine's casing convention and deployed against a data source with different casing, legitimate fields may be rejected as unrecognized. This fails safe — it blocks rather than silently accepting mismatched data — but can produce confusing false failures across engines. Contract authors should match the exact casing their actual query adapter produces.

**Dot-path context keys.** `value_from` paths are always split on `.` and every segment is treated as a nested key. There is no way to reference a flat `params` or `session` key that itself contains a literal dot character. This fails safe (`UNKNOWN`, not a bypass), but a contract depending on such a key will always produce `UNKNOWN` for a reason that has no row-level explanation. Avoid dots in context key names used with `value_from`.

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
| Adversarial 5 | 7 | meta-tests: determinism, hash sensitivity, known limitations |
| Adversarial 6 | 13 | equals_field operator, known-limitation controls |
| Adversarial 7 | 4 | malformed-contract type confusion, crash-vector hardening |
| Adversarial 8 | 6 | explicit-null handling, exact_rows contradictions |
| Adversarial 9 | 6 | in-operator hardening & performance, node-count fixes, hash-aliasing, evidence-safety |

```
python live_db_lab.py
```

9 live SQLite cases with real SQL against real data, plus an adapter-risk demonstration.

---

## External validation

Three additional scripts validate mugarri against real, external, or standardized reference points rather than hand-crafted unit test data. Each answers a different question and none substitutes for the others.

```
python railsgoat_validation.py
```

Validates against a real, currently maintained, disclosed vulnerability class in OWASP railsgoat — an unauthenticated, unscoped `model.find(params[:id])` endpoint that leaks any user's row, including credentials. Schema, seed data, and the vulnerable query pattern are faithfully reproduced from the cited real source. Answers: does mugarri catch a real, documented vulnerability in an external target?

```
python chinook_validation.py
```

Validates against the real Chinook sample database — genuine relational structure, real Unicode names, a real multi-hop foreign-key chain (`Invoice → Customer → Employee`) not invented for this project. Chinook has no disclosed vulnerabilities; this validates the engine's correctness against organically messy real-world data rather than a security scenario. Answers: does the engine hold up against real relational complexity it wasn't designed around?

```
python owasp_sql_boundary_suite.py
```

Maps mugarri's checks against specific, named OWASP categories — A01 Broken Access Control, A03 Injection (result effects only, not payload detection), API1 Broken Object Level Authorization, and API3 Broken Object Property Level Authorization — using a dedicated SQLite fixture built to exercise each category's failure mode as an observable result-set effect. Explicitly not a SQL injection scanner; it tests only the result-boundary consequences mugarri can honestly observe. Answers: how does mugarri's one claim map onto established security taxonomy?
