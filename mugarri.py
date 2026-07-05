"""
queryguard v0.1
One claim: given a contract, runtime context, and a flat result set,
did the result stay within declared cardinality, field, and row-value constraints?

Single-file. Zero external dependencies. Run with: python queryguard.py
"""

import hashlib
import json
import math
import re
import sys
from datetime import datetime, timezone
from typing import Any

# ── verdicts ──────────────────────────────────────────────────────────────────

PASS    = "PASS"
FAIL    = "FAIL"
UNKNOWN = "UNKNOWN"

UUID_RE = re.compile(
    r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$",
    re.IGNORECASE,
)

VALID_OPERATORS = {"equals", "in", "not_null", "matches_type", "equals_field"}
VALID_TYPES     = {"string", "integer", "uuid"}

# JSON-domain walk limits
_MAX_JSON_DEPTH = 64
_MAX_JSON_NODES = 1_000_000
# _MAX_JSON_NODES was originally 10,000, calibrated far below realistic
# legitimate data. The walk is iterative (stack-based, not recursive), so
# width poses no stack-overflow risk — it only costs wall-clock time,
# roughly linear (500,000 nodes measured at ~400ms). The actual protections
# against pathological input are _MAX_JSON_DEPTH (unchanged) and cycle
# detection (unchanged, independent of node count entirely). This cap's
# only remaining purpose is bounding total processing time for one check;
# 1,000,000 keeps that bound generous for realistic large payloads
# (wide result sets, large permission lists in session/params) while still
# rejecting genuinely absurd ones in a bounded amount of time.

# ── contracts ─────────────────────────────────────────────────────────────────

CONTRACTS = {
    ("login_lookup", "0.1.0"): {
        "id": "login_lookup", "version": "0.1.0", "operation": "read",
        "description": "fetch user record by email during authentication",
        "result": {
            "cardinality": {"min_rows": 0, "max_rows": 1},
            "fields": {
                "allowed":  ["id", "email", "password_hash", "status", "failed_attempts"],
                "required": ["id", "email", "status"],
                "forbidden":["reset_token", "mfa_secret", "internal_flags"],
            },
            "row_constraints": {"required": [
                {"field": "email", "operator": "equals", "value_from": "params.email"},
            ]},
        },
    },
    ("user_profile_lookup", "0.1.0"): {
        "id": "user_profile_lookup", "version": "0.1.0", "operation": "read",
        "description": "fetch one user profile by id",
        "result": {
            "cardinality": {"max_rows": 1},
            "fields": {
                "allowed":  ["id", "name", "email", "avatar_url", "created_at"],
                "required": ["id", "name", "email"],
                "forbidden":["password_hash", "reset_token", "mfa_secret", "internal_flags"],
            },
            "row_constraints": {"required": [
                {"field": "id", "operator": "equals", "value_from": "params.user_id"},
            ]},
        },
    },
    ("order_list_by_user", "0.1.0"): {
        "id": "order_list_by_user", "version": "0.1.0", "operation": "read",
        "description": "fetch all orders belonging to the authenticated user",
        "result": {
            "cardinality": {"min_rows": 0},
            "fields": {
                "allowed":  ["id", "customer_id", "status", "total", "created_at", "updated_at"],
                "required": ["id", "customer_id", "status"],
                "forbidden":["payment_token", "internal_notes"],
            },
            "row_constraints": {"required": [
                {"field": "customer_id", "operator": "equals", "value_from": "session.user_id"},
            ]},
        },
    },
    ("tenant_invoice_lookup", "0.1.0"): {
        "id": "tenant_invoice_lookup", "version": "0.1.0", "operation": "read",
        "description": "fetch a single invoice scoped to the authenticated tenant",
        "result": {
            "cardinality": {"max_rows": 1},
            "fields": {
                "allowed":  ["id", "tenant_id", "account_id", "amount", "status", "issued_at"],
                "required": ["id", "tenant_id", "amount", "status"],
                "forbidden":["internal_cost", "margin", "vendor_id"],
            },
            "row_constraints": {"required": [
                {"field": "id",        "operator": "equals", "value_from": "params.invoice_id"},
                {"field": "tenant_id", "operator": "equals", "value_from": "session.tenant_id"},
            ]},
        },
    },
}

# ── test-case helpers (module-level to avoid repeated construction) ────────────

# Adversarial batch 3 shared contract with `in` operator
_IN_CONTRACT = {
    "id": "order_list_by_user", "version": "0.1.0", "operation": "read",
    "description": "order list with in-operator for adversarial testing",
    "result": {
        "cardinality": {"min_rows": 0},
        "fields": {
            "allowed":  ["id", "customer_id", "status", "total", "created_at", "updated_at"],
            "required": ["id", "customer_id", "status"],
            "forbidden":["payment_token", "internal_notes"],
        },
        "row_constraints": {"required": [
            {"field": "customer_id", "operator": "in", "value_from": "session.allowed_ids"},
        ]},
    },
}

# equals_field test contract: two tenant-owned fields that must agree within
# one observed row. Generic capability — the fields could just as easily be
# order.customer_id and shipping_address.customer_id.
_EQUALS_FIELD_CONTRACT = {
    "id": "equals_field_test", "version": "0.1.0", "operation": "read",
    "description": "field-to-field consistency test contract",
    "result": {
        "cardinality": {"min_rows": 0},
        "fields": {
            "allowed":  ["invoice_tenant_id", "account_tenant_id"],
            "required": ["invoice_tenant_id", "account_tenant_id"],
        },
        "row_constraints": {"required": [
            {"field": "account_tenant_id", "operator": "equals_field",
             "other_field": "invoice_tenant_id"},
        ]},
    },
}

# Known-limitation contract: demonstrates that equals_field verifies value
# equality, not column provenance. See ADVER-45/46 and the schema doc's
# "What this is not" section.
_TENANT_JOIN_CONTRACT = {
    "id": "tenant_join_consistency", "version": "0.1.0", "operation": "read",
    "description": "invoice-account tenant consistency, projection laundering demo",
    "result": {
        "cardinality": {"min_rows": 0},
        "fields": {
            "allowed": ["invoice_id", "invoice_tenant_id", "account_id",
                        "account_tenant_id", "amount"],
        },
        "row_constraints": {"required": [
            {"field": "invoice_tenant_id", "operator": "equals",
             "value_from": "session.tenant_id"},
            {"field": "account_tenant_id", "operator": "equals_field",
             "other_field": "invoice_tenant_id"},
        ]},
    },
}

_IN_EVIDENCE_CONTRACT = {
    "id": "in_evidence_test", "version": "0.1.0", "operation": "read",
    "description": "in-operator evidence-size regression contract",
    "result": {
        "cardinality": {"min_rows": 0},
        "fields": {"allowed": ["customer_id"]},
        "row_constraints": {"required": [
            {"field": "customer_id", "operator": "in",
             "value_from": "session.allowed_ids"},
        ]},
    },
}
_in_evidence_allowed_ids = [f"allowed_{i}" for i in range(200)]
_in_evidence_rows = [{"customer_id": f"outside_{i}"} for i in range(20)]

# Adversarial batch 4: deeply nested value (70 levels > MAX_JSON_DEPTH=64)
_deep = "x"
for _ in range(70):
    _deep = [_deep]

# Adversarial batch 4: cyclic structure
_cyclic: list = []
_cyclic.append(_cyclic)

# Adversarial batch 5: shared row reference (same object identity, not deep copy)
_shared_row: dict = {
    "id": 101, "customer_id": 10, "status": "delivered",
    "total": 49.99, "created_at": "2024-03-01", "updated_at": "2024-03-02",
}

# A row containing a genuine self-reference — the pathological case that
# per-row cycle detection must still catch after the node-count fix.
_cyclic_row: dict = {
    "id": 102, "customer_id": 10, "status": "delivered", "total": 49.99,
    "created_at": "2024-03-01", "updated_at": None,
}
_cyclic_row["updated_at"] = [_cyclic_row]

# ── test cases ────────────────────────────────────────────────────────────────
# _raw_contract: bypasses CONTRACTS lookup — test-only adversarial path.
# _input_data_override: replaces the entire input_data dict.
# _assert_output: callable(output) -> bool for additional evidence assertions.

CASES = [
    # ── documented 15 ─────────────────────────────────────────────────────────
    {
        "case_name": "login_lookup — clean",
        "expected_verdict": PASS, "expected_checks": [],
        "contract_id": "login_lookup", "contract_version": "0.1.0",
        "params": {"email": "alice@example.com"}, "session": {},
        "result": [{"id": 1, "email": "alice@example.com", "password_hash": "x",
                    "status": "active", "failed_attempts": 0}],
    },
    {
        "case_name": "login_lookup — tautology injection",
        "expected_verdict": FAIL, "expected_checks": ["cardinality", "row_constraints"],
        "contract_id": "login_lookup", "contract_version": "0.1.0",
        "params": {"email": "alice@example.com"}, "session": {},
        "result": [
            {"id": 1, "email": "alice@example.com", "password_hash": "x",
             "status": "active", "failed_attempts": 0},
            {"id": 2, "email": "bob@example.com",   "password_hash": "y",
             "status": "active", "failed_attempts": 0},
            {"id": 3, "email": "carol@example.com", "password_hash": "z",
             "status": "active", "failed_attempts": 0},
        ],
    },
    {
        "case_name": "login_lookup — user not found",
        "expected_verdict": PASS, "expected_checks": [],
        "contract_id": "login_lookup", "contract_version": "0.1.0",
        "params": {"email": "nobody@example.com"}, "session": {},
        "result": [],
    },
    {
        "case_name": "user_profile_lookup — clean",
        "expected_verdict": PASS, "expected_checks": [],
        "contract_id": "user_profile_lookup", "contract_version": "0.1.0",
        "params": {"user_id": 5}, "session": {},
        "result": [{"id": 5, "name": "Alice", "email": "alice@example.com",
                    "avatar_url": None, "created_at": "2024-01-01"}],
        "_assert_output": lambda o: (
            o.get("contract_hash", "").startswith("sha256:")
            and o["contract_hash"] != "sha256:unhashable"
            and o["contract_hash"] != "sha256:"
        ),
    },
    {
        "case_name": "user_profile_lookup — second-order injection",
        "expected_verdict": FAIL, "expected_checks": ["row_constraints"],
        "contract_id": "user_profile_lookup", "contract_version": "0.1.0",
        "params": {"user_id": 5}, "session": {},
        "result": [{"id": 7, "name": "Bob", "email": "bob@example.com",
                    "avatar_url": None, "created_at": "2024-01-01"}],
    },
    {
        "case_name": "user_profile_lookup — forbidden column",
        "expected_verdict": FAIL, "expected_checks": ["field_allowlist", "forbidden_fields"],
        "contract_id": "user_profile_lookup", "contract_version": "0.1.0",
        "params": {"user_id": 5}, "session": {},
        "result": [{"id": 5, "name": "Alice", "email": "alice@example.com",
                    "avatar_url": None, "created_at": "2024-01-01",
                    "password_hash": "hashed"}],
    },
    {
        "case_name": "order_list_by_user — clean",
        "expected_verdict": PASS, "expected_checks": [],
        "contract_id": "order_list_by_user", "contract_version": "0.1.0",
        "params": {}, "session": {"user_id": 10},
        "result": [
            {"id": 101, "customer_id": 10, "status": "delivered", "total": 49.99,
             "created_at": "2024-03-01", "updated_at": "2024-03-02"},
            {"id": 102, "customer_id": 10, "status": "pending",   "total": 22.50,
             "created_at": "2024-03-05", "updated_at": "2024-03-05"},
        ],
    },
    {
        "case_name": "order_list_by_user — cross-user rows",
        "expected_verdict": FAIL, "expected_checks": ["row_constraints"],
        "contract_id": "order_list_by_user", "contract_version": "0.1.0",
        "params": {}, "session": {"user_id": 10},
        "result": [
            {"id": 101, "customer_id": 10, "status": "delivered", "total": 49.99,
             "created_at": "2024-03-01", "updated_at": "2024-03-02"},
            {"id": 205, "customer_id": 99, "status": "pending",   "total": 300.00,
             "created_at": "2024-03-05", "updated_at": "2024-03-05"},
        ],
    },
    {
        "case_name": "unknown contract",
        "expected_verdict": UNKNOWN, "expected_checks": ["contract_exists"],
        "contract_id": "nonexistent_operation", "contract_version": "0.1.0",
        "params": {"invoice_id": 5001}, "session": {"tenant_id": "tenant_2"},
        "result": [{"id": 5001, "tenant_id": "tenant_1", "amount": 840.00, "status": "paid"}],
    },
    {
        "case_name": "tenant_invoice_lookup — cross-tenant row",
        "expected_verdict": FAIL, "expected_checks": ["row_constraints"],
        "contract_id": "tenant_invoice_lookup", "contract_version": "0.1.0",
        "params": {"invoice_id": 5001}, "session": {"tenant_id": "tenant_2"},
        "result": [{"id": 5001, "tenant_id": "tenant_1", "account_id": "acct_99",
                    "amount": 840.00, "status": "paid", "issued_at": "2024-02-01"}],
    },
    {
        "case_name": "user_profile_lookup — extra unexpected field",
        "expected_verdict": FAIL, "expected_checks": ["field_allowlist"],
        "contract_id": "user_profile_lookup", "contract_version": "0.1.0",
        "params": {"user_id": 5}, "session": {},
        "result": [{"id": 5, "name": "Alice", "email": "alice@example.com",
                    "avatar_url": None, "created_at": "2024-01-01", "role": "admin"}],
    },
    {
        "case_name": "user_profile_lookup — missing constrained field",
        "expected_verdict": FAIL, "expected_checks": ["required_fields", "row_constraints"],
        "contract_id": "user_profile_lookup", "contract_version": "0.1.0",
        "params": {"user_id": 5}, "session": {},
        "result": [{"name": "Alice", "email": "alice@example.com",
                    "avatar_url": None, "created_at": "2024-01-01"}],
    },
    {
        "case_name": "order_list_by_user — missing context",
        "expected_verdict": UNKNOWN, "expected_checks": ["row_constraints"],
        "contract_id": "order_list_by_user", "contract_version": "0.1.0",
        "params": {}, "session": {},
        "result": [{"id": 101, "customer_id": 10, "status": "delivered", "total": 49.99,
                    "created_at": "2024-03-01", "updated_at": "2024-03-02"}],
    },
    {
        "case_name": "user_profile_lookup — nested object in disallowed key",
        "expected_verdict": FAIL, "expected_checks": ["field_allowlist", "nested_value"],
        "contract_id": "user_profile_lookup", "contract_version": "0.1.0",
        "params": {"user_id": 5}, "session": {},
        "result": [{"id": 5, "name": "Alice", "email": "alice@example.com",
                    "avatar_url": None, "created_at": "2024-01-01",
                    "profile": {"bio": "hello"}}],
    },
    {
        "case_name": "user_profile_lookup — nested object in allowed key",
        "expected_verdict": UNKNOWN, "expected_checks": ["nested_value"],
        "contract_id": "user_profile_lookup", "contract_version": "0.1.0",
        "params": {"user_id": 5}, "session": {},
        "result": [{"id": 5, "name": "Alice",
                    "email": {"address": "alice@example.com", "verified": True},
                    "avatar_url": None, "created_at": "2024-01-01"}],
    },

    # ── adversarial batch 1: contract identity & object validity ──────────────
    {
        "case_name": "ADVER-01: wrong contract id",
        "expected_verdict": UNKNOWN, "expected_checks": ["contract_exists"],
        "_raw_contract": {
            "id": "other_operation", "version": "0.1.0", "operation": "read",
            "description": "x",
            "result": {"cardinality": {}, "fields": {
                "allowed": ["id", "name", "email", "avatar_url", "created_at"]}},
        },
        "contract_id": "user_profile_lookup", "contract_version": "0.1.0",
        "params": {"user_id": 5}, "session": {},
        "result": [{"id": 999, "name": "Attacker", "email": "evil@example.com",
                    "avatar_url": None, "created_at": "2024-01-01"}],
    },
    {
        "case_name": "ADVER-02: wrong contract version",
        "expected_verdict": UNKNOWN, "expected_checks": ["contract_exists"],
        "_raw_contract": {
            "id": "user_profile_lookup", "version": "9.9.9", "operation": "read",
            "description": "x",
            "result": {"cardinality": {}, "fields": {
                "allowed": ["id", "name", "email", "avatar_url", "created_at"]}},
        },
        "contract_id": "user_profile_lookup", "contract_version": "0.1.0",
        "params": {"user_id": 5}, "session": {},
        "result": [{"id": 5, "name": "Alice", "email": "alice@example.com",
                    "avatar_url": None, "created_at": "2024-01-01"}],
    },
    {
        "case_name": "ADVER-03: operation not read",
        "expected_verdict": UNKNOWN, "expected_checks": ["contract_exists"],
        "_raw_contract": {
            "id": "user_profile_lookup", "version": "0.1.0", "operation": "write",
            "description": "x",
            "result": {"cardinality": {}, "fields": {
                "allowed": ["id", "name", "email", "avatar_url", "created_at"]}},
        },
        "contract_id": "user_profile_lookup", "contract_version": "0.1.0",
        "params": {"user_id": 5}, "session": {},
        "result": [{"id": 5, "name": "Alice", "email": "alice@example.com",
                    "avatar_url": None, "created_at": "2024-01-01"}],
    },
    {
        "case_name": "ADVER-04: context value is nested object (equals)",
        "expected_verdict": UNKNOWN, "expected_checks": ["row_constraints"],
        "contract_id": "user_profile_lookup", "contract_version": "0.1.0",
        "params": {"user_id": {"v": 5}}, "session": {},
        "result": [{"id": 5, "name": "Alice", "email": "alice@example.com",
                    "avatar_url": None, "created_at": "2024-01-01"}],
    },
    {
        "case_name": "ADVER-05: in-list contains nested object members",
        "expected_verdict": UNKNOWN, "expected_checks": ["row_constraints"],
        "_raw_contract": _IN_CONTRACT,
        "contract_id": "order_list_by_user", "contract_version": "0.1.0",
        "params": {}, "session": {"allowed_ids": [{"nested": True}]},
        "result": [{"id": 101, "customer_id": 10, "status": "delivered",
                    "total": 49.99, "created_at": "2024-03-01", "updated_at": "2024-03-02"}],
    },
    {
        "case_name": "ADVER-06: malformed contract — constraint missing field key",
        "expected_verdict": UNKNOWN, "expected_checks": ["contract_valid"],
        "_raw_contract": {
            "id": "user_profile_lookup", "version": "0.1.0", "operation": "read",
            "description": "x",
            "result": {
                "cardinality": {"max_rows": 1},
                "fields": {"allowed": ["id", "name", "email"]},
                "row_constraints": {"required": [
                    {"operator": "equals", "value_from": "params.user_id"},
                ]},
            },
        },
        "contract_id": "user_profile_lookup", "contract_version": "0.1.0",
        "params": {"user_id": 5}, "session": {},
        "result": [{"id": 5, "name": "Alice", "email": "alice@example.com"}],
    },
    {
        "case_name": "ADVER-07: malformed contract — unknown operator",
        "expected_verdict": UNKNOWN, "expected_checks": ["contract_valid"],
        "_raw_contract": {
            "id": "user_profile_lookup", "version": "0.1.0", "operation": "read",
            "description": "x",
            "result": {
                "cardinality": {"max_rows": 1},
                "fields": {"allowed": ["id", "name", "email"]},
                "row_constraints": {"required": [
                    {"field": "id", "operator": "fuzzy_match",
                     "value_from": "params.user_id"},
                ]},
            },
        },
        "contract_id": "user_profile_lookup", "contract_version": "0.1.0",
        "params": {"user_id": 5}, "session": {},
        "result": [{"id": 5, "name": "Alice", "email": "alice@example.com"}],
    },
    {
        "case_name": "ADVER-08: malformed contract — equals missing value_from",
        "expected_verdict": UNKNOWN, "expected_checks": ["contract_valid"],
        "_raw_contract": {
            "id": "user_profile_lookup", "version": "0.1.0", "operation": "read",
            "description": "x",
            "result": {
                "cardinality": {"max_rows": 1},
                "fields": {"allowed": ["id", "name", "email"]},
                "row_constraints": {"required": [
                    {"field": "id", "operator": "equals"},
                ]},
            },
        },
        "contract_id": "user_profile_lookup", "contract_version": "0.1.0",
        "params": {"user_id": 5}, "session": {},
        "result": [{"id": 5, "name": "Alice", "email": "alice@example.com"}],
    },
    {
        "case_name": "ADVER-09: result is null",
        "expected_verdict": UNKNOWN, "expected_checks": ["result_shape"],
        "contract_id": "user_profile_lookup", "contract_version": "0.1.0",
        "params": {"user_id": 5}, "session": {},
        "result": None,
    },
    {
        "case_name": "ADVER-10: result is bare object not array",
        "expected_verdict": UNKNOWN, "expected_checks": ["result_shape"],
        "contract_id": "user_profile_lookup", "contract_version": "0.1.0",
        "params": {"user_id": 5}, "session": {},
        "result": {"id": 5, "name": "Alice", "email": "alice@example.com"},
    },

    # ── adversarial batch 2: envelope integrity ────────────────────────────────
    {
        "case_name": "ADVER-11: non-dict contract (list)",
        "expected_verdict": UNKNOWN, "expected_checks": ["contract_exists"],
        "_raw_contract": [],
        "contract_id": "user_profile_lookup", "contract_version": "0.1.0",
        "params": {"user_id": 5}, "session": {},
        "result": [{"id": 5, "name": "Alice", "email": "alice@example.com",
                    "avatar_url": None, "created_at": "2024-01-01"}],
    },
    {
        "case_name": "ADVER-12: non-dict contract (string)",
        "expected_verdict": UNKNOWN, "expected_checks": ["contract_exists"],
        "_raw_contract": "this is not a contract",
        "contract_id": "user_profile_lookup", "contract_version": "0.1.0",
        "params": {"user_id": 5}, "session": {},
        "result": [{"id": 5, "name": "Alice", "email": "alice@example.com",
                    "avatar_url": None, "created_at": "2024-01-01"}],
    },
    {
        "case_name": "ADVER-13: fields.allowed missing — empty result must not PASS",
        "expected_verdict": UNKNOWN, "expected_checks": ["contract_valid"],
        "_raw_contract": {
            "id": "user_profile_lookup", "version": "0.1.0", "operation": "read",
            "description": "x",
            "result": {
                "cardinality": {"max_rows": 1}, "fields": {},
                "row_constraints": {"required": [
                    {"field": "id", "operator": "equals", "value_from": "params.user_id"},
                ]},
            },
        },
        "contract_id": "user_profile_lookup", "contract_version": "0.1.0",
        "params": {"user_id": 5}, "session": {},
        "result": [],
    },
    {
        "case_name": "ADVER-14: fields.required is a string not a list",
        "expected_verdict": UNKNOWN, "expected_checks": ["contract_valid"],
        "_raw_contract": {
            "id": "user_profile_lookup", "version": "0.1.0", "operation": "read",
            "description": "x",
            "result": {
                "cardinality": {"max_rows": 1},
                "fields": {"allowed": ["id", "name", "email"], "required": "id"},
            },
        },
        "contract_id": "user_profile_lookup", "contract_version": "0.1.0",
        "params": {"user_id": 5}, "session": {},
        "result": [{"id": 5, "name": "Alice", "email": "alice@example.com"}],
    },
    {
        "case_name": "ADVER-15: value_from is an integer not a string",
        "expected_verdict": UNKNOWN, "expected_checks": ["contract_valid"],
        "_raw_contract": {
            "id": "user_profile_lookup", "version": "0.1.0", "operation": "read",
            "description": "x",
            "result": {
                "cardinality": {"max_rows": 1},
                "fields": {"allowed": ["id", "name", "email"]},
                "row_constraints": {"required": [
                    {"field": "id", "operator": "equals", "value_from": 42},
                ]},
            },
        },
        "contract_id": "user_profile_lookup", "contract_version": "0.1.0",
        "params": {"user_id": 5}, "session": {},
        "result": [{"id": 5, "name": "Alice", "email": "alice@example.com"}],
    },
    {
        "case_name": "ADVER-16: min_rows > max_rows",
        "expected_verdict": UNKNOWN, "expected_checks": ["contract_valid"],
        "_raw_contract": {
            "id": "user_profile_lookup", "version": "0.1.0", "operation": "read",
            "description": "x",
            "result": {
                "cardinality": {"min_rows": 5, "max_rows": 1},
                "fields": {"allowed": ["id", "name", "email"]},
            },
        },
        "contract_id": "user_profile_lookup", "contract_version": "0.1.0",
        "params": {"user_id": 5}, "session": {},
        "result": [{"id": 5, "name": "Alice", "email": "alice@example.com"}],
    },
    {
        "case_name": "ADVER-17: session is a list not a dict",
        "expected_verdict": UNKNOWN, "expected_checks": ["context_shape"],
        "contract_id": "order_list_by_user", "contract_version": "0.1.0",
        "params": {}, "session": ["user_id", 10],
        "result": [{"id": 101, "customer_id": 10, "status": "delivered", "total": 49.99,
                    "created_at": "2024-03-01", "updated_at": "2024-03-02"}],
    },
    {
        "case_name": "ADVER-18: params is None",
        "expected_verdict": UNKNOWN, "expected_checks": ["context_shape"],
        "contract_id": "user_profile_lookup", "contract_version": "0.1.0",
        "params": None, "session": {},
        "result": [{"id": 5, "name": "Alice", "email": "alice@example.com",
                    "avatar_url": None, "created_at": "2024-01-01"}],
    },
    {
        "case_name": "ADVER-19: NaN in result field",
        "expected_verdict": UNKNOWN, "expected_checks": ["input_json_domain"],
        "contract_id": "order_list_by_user", "contract_version": "0.1.0",
        "params": {}, "session": {"user_id": 10},
        "result": [{"id": 101, "customer_id": 10, "status": "delivered",
                    "total": float("nan"), "created_at": "2024-03-01",
                    "updated_at": "2024-03-02"}],
    },
    {
        "case_name": "ADVER-20: bytes value in result field",
        "expected_verdict": UNKNOWN, "expected_checks": ["input_json_domain"],
        "contract_id": "user_profile_lookup", "contract_version": "0.1.0",
        "params": {"user_id": 5}, "session": {},
        "result": [{"id": 5, "name": b"Alice", "email": "alice@example.com",
                    "avatar_url": None, "created_at": "2024-01-01"}],
    },

    # ── adversarial batch 3: semantic & input_shape ───────────────────────────
    {
        "case_name": "ADVER-21: None coercion bypass (equals)",
        "expected_verdict": UNKNOWN, "expected_checks": ["row_constraints"],
        "contract_id": "user_profile_lookup", "contract_version": "0.1.0",
        "params": {"user_id": None}, "session": {},
        "result": [{"id": "None", "name": "Alice", "email": "alice@example.com",
                    "avatar_url": None, "created_at": "2024-01-01"}],
    },
    {
        "case_name": "ADVER-22: bool coercion bypass (equals)",
        "expected_verdict": UNKNOWN, "expected_checks": ["row_constraints"],
        "contract_id": "user_profile_lookup", "contract_version": "0.1.0",
        "params": {"user_id": True}, "session": {},
        "result": [{"id": "True", "name": "Alice", "email": "alice@example.com",
                    "avatar_url": None, "created_at": "2024-01-01"}],
    },
    {
        "case_name": "ADVER-23: None in in-list",
        "expected_verdict": UNKNOWN, "expected_checks": ["row_constraints"],
        "_raw_contract": _IN_CONTRACT,
        "contract_id": "order_list_by_user", "contract_version": "0.1.0",
        "params": {}, "session": {"allowed_ids": [None]},
        "result": [{"id": 101, "customer_id": "None", "status": "delivered",
                    "total": 49.99, "created_at": "2024-03-01", "updated_at": "2024-03-02"}],
    },
    {
        "case_name": "ADVER-24: bool in in-list",
        "expected_verdict": UNKNOWN, "expected_checks": ["row_constraints"],
        "_raw_contract": _IN_CONTRACT,
        "contract_id": "order_list_by_user", "contract_version": "0.1.0",
        "params": {}, "session": {"allowed_ids": [True]},
        "result": [{"id": 101, "customer_id": "True", "status": "delivered",
                    "total": 49.99, "created_at": "2024-03-01", "updated_at": "2024-03-02"}],
    },
    {
        "case_name": "ADVER-25: required not subset of allowed",
        "expected_verdict": UNKNOWN, "expected_checks": ["contract_valid"],
        "_raw_contract": {
            "id": "user_profile_lookup", "version": "0.1.0", "operation": "read",
            "description": "x",
            "result": {
                "cardinality": {"max_rows": 1},
                "fields": {"allowed": ["id", "name", "email"],
                           "required": ["id", "name", "email", "secret"]},
            },
        },
        "contract_id": "user_profile_lookup", "contract_version": "0.1.0",
        "params": {"user_id": 5}, "session": {},
        "result": [],
    },
    {
        "case_name": "ADVER-26: forbidden intersects allowed",
        "expected_verdict": UNKNOWN, "expected_checks": ["contract_valid"],
        "_raw_contract": {
            "id": "user_profile_lookup", "version": "0.1.0", "operation": "read",
            "description": "x",
            "result": {
                "cardinality": {"max_rows": 1},
                "fields": {"allowed": ["id", "name", "email"], "forbidden": ["id"]},
            },
        },
        "contract_id": "user_profile_lookup", "contract_version": "0.1.0",
        "params": {"user_id": 5}, "session": {},
        "result": [],
    },
    {
        "case_name": "ADVER-27: row constraint field not in allowed",
        "expected_verdict": UNKNOWN, "expected_checks": ["contract_valid"],
        "_raw_contract": {
            "id": "user_profile_lookup", "version": "0.1.0", "operation": "read",
            "description": "x",
            "result": {
                "cardinality": {"max_rows": 1},
                "fields": {"allowed": ["id", "name", "email"]},
                "row_constraints": {"required": [
                    {"field": "secret_id", "operator": "equals",
                     "value_from": "params.user_id"},
                ]},
            },
        },
        "contract_id": "user_profile_lookup", "contract_version": "0.1.0",
        "params": {"user_id": 5}, "session": {},
        "result": [],
    },
    {
        "case_name": "ADVER-28: empty string in fields.allowed",
        "expected_verdict": UNKNOWN, "expected_checks": ["contract_valid"],
        "_raw_contract": {
            "id": "user_profile_lookup", "version": "0.1.0", "operation": "read",
            "description": "x",
            "result": {
                "cardinality": {"max_rows": 1},
                "fields": {"allowed": ["", "id", "name", "email"]},
            },
        },
        "contract_id": "user_profile_lookup", "contract_version": "0.1.0",
        "params": {"user_id": 5}, "session": {},
        "result": [{"id": 5, "name": "Alice", "email": "alice@example.com"}],
    },
    {
        "case_name": "ADVER-29: empty string as row constraint field name",
        "expected_verdict": UNKNOWN, "expected_checks": ["contract_valid"],
        "_raw_contract": {
            "id": "user_profile_lookup", "version": "0.1.0", "operation": "read",
            "description": "x",
            "result": {
                "cardinality": {"max_rows": 1},
                "fields": {"allowed": ["id", "name", "email"]},
                "row_constraints": {"required": [
                    {"field": "", "operator": "equals", "value_from": "params.user_id"},
                ]},
            },
        },
        "contract_id": "user_profile_lookup", "contract_version": "0.1.0",
        "params": {"user_id": 5}, "session": {},
        "result": [{"id": 5, "name": "Alice", "email": "alice@example.com"}],
    },
    {
        "case_name": "ADVER-30: input_data is not a dict (None)",
        "expected_verdict": UNKNOWN, "expected_checks": ["input_shape"],
        "_input_data_override": None,
    },
    {
        "case_name": "ADVER-31: NaN in params + missing contract (input_json_domain priority)",
        "expected_verdict": UNKNOWN, "expected_checks": ["input_json_domain"],
        "contract_id": "nonexistent_operation", "contract_version": "0.1.0",
        "params": {"email": float("nan")}, "session": {},
        "result": [],
    },

    # ── adversarial batch 4: contract integrity & bounded JSON walk ────────────
    {
        "case_name": "ADVER-32: deeply nested result (exceeds max depth)",
        "expected_verdict": UNKNOWN, "expected_checks": ["input_json_domain"],
        "contract_id": "user_profile_lookup", "contract_version": "0.1.0",
        "params": {"user_id": 5}, "session": {},
        "result": [{"id": 5, "name": _deep, "email": "alice@example.com",
                    "avatar_url": None, "created_at": "2024-01-01"}],
    },
    {
        "case_name": "ADVER-33: cyclic structure in result",
        "expected_verdict": UNKNOWN, "expected_checks": ["input_json_domain"],
        "contract_id": "user_profile_lookup", "contract_version": "0.1.0",
        "params": {"user_id": 5}, "session": {},
        "result": [{"id": 5, "name": _cyclic, "email": "alice@example.com",
                    "avatar_url": None, "created_at": "2024-01-01"}],
    },
    {
        "case_name": "ADVER-34: contract_id is a list not a string",
        "expected_verdict": UNKNOWN, "expected_checks": ["input_metadata"],
        "contract_id": ["user_profile_lookup"], "contract_version": "0.1.0",
        "params": {"user_id": 5}, "session": {},
        "result": [{"id": 5, "name": "Alice", "email": "alice@example.com",
                    "avatar_url": None, "created_at": "2024-01-01"}],
    },
    {
        "case_name": "ADVER-35: contract_version is empty string",
        "expected_verdict": UNKNOWN, "expected_checks": ["input_metadata"],
        "contract_id": "user_profile_lookup", "contract_version": "",
        "params": {"user_id": 5}, "session": {},
        "result": [{"id": 5, "name": "Alice", "email": "alice@example.com",
                    "avatar_url": None, "created_at": "2024-01-01"}],
    },
    {
        "case_name": "ADVER-36: duplicate field names in allowed",
        "expected_verdict": UNKNOWN, "expected_checks": ["contract_valid"],
        "_raw_contract": {
            "id": "user_profile_lookup", "version": "0.1.0", "operation": "read",
            "description": "x",
            "result": {
                "cardinality": {"max_rows": 1},
                "fields": {"allowed": ["id", "id", "name", "email"]},
            },
        },
        "contract_id": "user_profile_lookup", "contract_version": "0.1.0",
        "params": {"user_id": 5}, "session": {},
        "result": [{"id": 5, "name": "Alice", "email": "alice@example.com"}],
    },
    {
        "case_name": "ADVER-37: duplicate field names in required",
        "expected_verdict": UNKNOWN, "expected_checks": ["contract_valid"],
        "_raw_contract": {
            "id": "user_profile_lookup", "version": "0.1.0", "operation": "read",
            "description": "x",
            "result": {
                "cardinality": {"max_rows": 1},
                "fields": {"allowed": ["id", "name", "email"],
                           "required": ["id", "name", "email", "email"]},
            },
        },
        "contract_id": "user_profile_lookup", "contract_version": "0.1.0",
        "params": {"user_id": 5}, "session": {},
        "result": [{"id": 5, "name": "Alice", "email": "alice@example.com"}],
    },
    {
        "case_name": "ADVER-38: contract body contains non-JSON value (set) — hash must not be unhashable on PASS",
        "expected_verdict": UNKNOWN, "expected_checks": ["contract_valid"],
        "_raw_contract": {
            "id": "user_profile_lookup", "version": "0.1.0", "operation": "read",
            "description": "x",
            "result": {
                "cardinality": {"max_rows": 1},
                "fields": {"allowed": ["id", "name", "email"]},
                "row_constraints": {"required": [
                    {"field": "id", "operator": "equals", "value_from": "params.user_id"},
                ]},
            },
            "extra_unhashable": {1, 2, 3},  # set — not JSON-serializable
        },
        "contract_id": "user_profile_lookup", "contract_version": "0.1.0",
        "params": {"user_id": 5}, "session": {},
        "result": [{"id": 5, "name": "Alice", "email": "alice@example.com"}],
    },

    # ── adversarial batch 5: meta-tests — invariants & known limitations ───────

    # ADVER-39: same input → same evidence_hash (determinism)
    {
        "case_name": "ADVER-39: evidence hash is deterministic for identical input",
        "expected_verdict": PASS, "expected_checks": [],
        "contract_id": "user_profile_lookup", "contract_version": "0.1.0",
        "params": {"user_id": 5}, "session": {},
        "result": [{"id": 5, "name": "Alice", "email": "alice@example.com",
                    "avatar_url": None, "created_at": "2024-01-01"}],
        "_assert_output": lambda o: (
            run_check(
                CONTRACTS.get(("user_profile_lookup", "0.1.0")),
                {"contract_id": "user_profile_lookup", "contract_version": "0.1.0",
                 "params": {"user_id": 5}, "session": {},
                 "result": [{"id": 5, "name": "Alice", "email": "alice@example.com",
                             "avatar_url": None, "created_at": "2024-01-01"}]}
            )["evidence_hash"] == o["evidence_hash"]
        ),
    },

    # ADVER-40: changed result → changed evidence_hash (hash sensitivity to result)
    {
        "case_name": "ADVER-40: evidence hash changes when result changes",
        "expected_verdict": PASS, "expected_checks": [],
        "contract_id": "user_profile_lookup", "contract_version": "0.1.0",
        "params": {"user_id": 5}, "session": {},
        "result": [{"id": 5, "name": "Alice", "email": "alice@example.com",
                    "avatar_url": None, "created_at": "2024-01-01"}],
        "_assert_output": lambda o: (
            run_check(
                CONTRACTS.get(("user_profile_lookup", "0.1.0")),
                {"contract_id": "user_profile_lookup", "contract_version": "0.1.0",
                 "params": {"user_id": 5}, "session": {},
                 "result": [{"id": 5, "name": "CHANGED", "email": "alice@example.com",
                             "avatar_url": None, "created_at": "2024-01-01"}]}
            )["evidence_hash"] != o["evidence_hash"]
        ),
    },

    # ADVER-41: changed contract body → changed contract_hash and evidence_hash
    {
        "case_name": "ADVER-41: contract hash and evidence hash change when contract body changes",
        "expected_verdict": PASS, "expected_checks": [],
        "contract_id": "user_profile_lookup", "contract_version": "0.1.0",
        "params": {"user_id": 5}, "session": {},
        "result": [{"id": 5, "name": "Alice", "email": "alice@example.com",
                    "avatar_url": None, "created_at": "2024-01-01"}],
        "_assert_output": lambda o: (
            # Contract hash is present and valid
            o.get("contract_hash", "").startswith("sha256:")
            and o["contract_hash"] != "sha256:unhashable"
            # Modified contract body produces a different hash
            and o["contract_hash"] != run_check(
                {**CONTRACTS[("user_profile_lookup", "0.1.0")],
                 "description": "modified description"},
                {"contract_id": "user_profile_lookup", "contract_version": "0.1.0",
                 "params": {"user_id": 5}, "session": {},
                 "result": [{"id": 5, "name": "Alice", "email": "alice@example.com",
                             "avatar_url": None, "created_at": "2024-01-01"}]}
            ).get("contract_hash", "")
            # Evidence hash also differs
            and o["evidence_hash"] != run_check(
                {**CONTRACTS[("user_profile_lookup", "0.1.0")],
                 "description": "modified description"},
                {"contract_id": "user_profile_lookup", "contract_version": "0.1.0",
                 "params": {"user_id": 5}, "session": {},
                 "result": [{"id": 5, "name": "Alice", "email": "alice@example.com",
                             "avatar_url": None, "created_at": "2024-01-01"}]}
            ).get("evidence_hash", "")
        ),
    },

    # ADVER-42: row order changes evidence_hash but not verdict
    {
        "case_name": "ADVER-42: row order changes evidence hash but not verdict",
        "expected_verdict": PASS, "expected_checks": [],
        "contract_id": "order_list_by_user", "contract_version": "0.1.0",
        "params": {}, "session": {"user_id": 10},
        "result": [
            {"id": 101, "customer_id": 10, "status": "delivered", "total": 49.99,
             "created_at": "2024-03-01", "updated_at": "2024-03-02"},
            {"id": 102, "customer_id": 10, "status": "pending",   "total": 22.50,
             "created_at": "2024-03-05", "updated_at": "2024-03-05"},
        ],
        "_assert_output": lambda o: (
            # Reversed order: same verdict
            run_check(
                CONTRACTS.get(("order_list_by_user", "0.1.0")),
                {"contract_id": "order_list_by_user", "contract_version": "0.1.0",
                 "params": {}, "session": {"user_id": 10},
                 "result": [
                     {"id": 102, "customer_id": 10, "status": "pending", "total": 22.50,
                      "created_at": "2024-03-05", "updated_at": "2024-03-05"},
                     {"id": 101, "customer_id": 10, "status": "delivered", "total": 49.99,
                      "created_at": "2024-03-01", "updated_at": "2024-03-02"},
                 ]}
            )["verdict"] == PASS
            # Reversed order: different evidence_hash
            and run_check(
                CONTRACTS.get(("order_list_by_user", "0.1.0")),
                {"contract_id": "order_list_by_user", "contract_version": "0.1.0",
                 "params": {}, "session": {"user_id": 10},
                 "result": [
                     {"id": 102, "customer_id": 10, "status": "pending", "total": 22.50,
                      "created_at": "2024-03-05", "updated_at": "2024-03-05"},
                     {"id": 101, "customer_id": 10, "status": "delivered", "total": 49.99,
                      "created_at": "2024-03-01", "updated_at": "2024-03-02"},
                 ]}
            )["evidence_hash"] != o["evidence_hash"]
        ),
    },

    # ADVER-43: duplicate authorized rows — PASS (known v0.1 limitation)
    # queryguard does not enforce row uniqueness. Every row satisfies customer_id ==
    # session.user_id, so all rows pass regardless of repetition. Detection requires
    # a cardinality constraint (max_rows) or a v0.2 uniqueness primitive (unique_by).
    {
        "case_name": "ADVER-43: duplicate authorized rows — PASS (known v0.1 limitation)",
        "expected_verdict": PASS, "expected_checks": [],
        "contract_id": "order_list_by_user", "contract_version": "0.1.0",
        "params": {}, "session": {"user_id": 10},
        "result": [
            {"id": 101, "customer_id": 10, "status": "delivered", "total": 49.99,
             "created_at": "2024-03-01", "updated_at": "2024-03-02"},
            {"id": 101, "customer_id": 10, "status": "delivered", "total": 49.99,
             "created_at": "2024-03-01", "updated_at": "2024-03-02"},
            {"id": 101, "customer_id": 10, "status": "delivered", "total": 49.99,
             "created_at": "2024-03-01", "updated_at": "2024-03-02"},
        ],
    },

    # ADVER-44: shared Python row object identity across DIFFERENT rows.
    # Cycle/shared-reference detection is now scoped per-row (see the
    # node-count fix below), since rows are checked independently. Two
    # different rows happening to be the same Python object is therefore
    # no longer flagged as a structural anomaly — it is now subsumed by
    # the already-documented row-uniqueness limitation (ADVER-43):
    # mugarri does not enforce row uniqueness, and two identical rows,
    # whether by value or by object identity, both pass for the same
    # reason. SQLite cursor conversion always produces independent dicts
    # regardless, so this only ever affects programmatically constructed
    # inputs.
    {
        "case_name": "ADVER-44: shared row object identity across rows now PASSes (subsumed by row-uniqueness limitation)",
        "expected_verdict": PASS, "expected_checks": [],
        "contract_id": "order_list_by_user", "contract_version": "0.1.0",
        "params": {}, "session": {"user_id": 10},
        "result": [_shared_row, _shared_row],  # same Python object, not deep copies
    },
    # ADVER-44b: a genuine WITHIN-ROW cycle must still be caught. This is
    # the actual pathological case the check exists for — a value that
    # references itself has no valid JSON representation regardless of
    # how many other rows are present. Scoping to per-row does not weaken
    # this; it is caught on the pathological row's own budget.
    {
        "case_name": "ADVER-44b: within-row cyclic self-reference is still caught",
        "expected_verdict": UNKNOWN, "expected_checks": ["input_json_domain"],
        "contract_id": "order_list_by_user", "contract_version": "0.1.0",
        "params": {}, "session": {"user_id": 10},
        "result": [_cyclic_row],
    },

    # ── adversarial batch 6: equals_field operator ─────────────────────────────
    # Field-to-field comparison within one observed row. Generic capability,
    # not tenant-specific — tenant consistency is one use case among many.

    {
        "case_name": "EQF-01: clean match",
        "expected_verdict": PASS, "expected_checks": [],
        "_raw_contract": _EQUALS_FIELD_CONTRACT,
        "contract_id": "equals_field_test", "contract_version": "0.1.0",
        "params": {}, "session": {},
        "result": [{"invoice_tenant_id": "tenant_1", "account_tenant_id": "tenant_1"}],
    },
    {
        "case_name": "EQF-02: mismatch — the core case this operator exists for",
        "expected_verdict": FAIL, "expected_checks": ["row_constraints"],
        "_raw_contract": _EQUALS_FIELD_CONTRACT,
        "contract_id": "equals_field_test", "contract_version": "0.1.0",
        "params": {}, "session": {},
        "result": [{"invoice_tenant_id": "tenant_1", "account_tenant_id": "tenant_2"}],
    },
    {
        "case_name": "EQF-03: primary field absent from row",
        "expected_verdict": FAIL, "expected_checks": ["required_fields", "row_constraints"],
        "_raw_contract": _EQUALS_FIELD_CONTRACT,
        "contract_id": "equals_field_test", "contract_version": "0.1.0",
        "params": {}, "session": {},
        "result": [{"invoice_tenant_id": "tenant_1"}],
    },
    {
        "case_name": "EQF-04: other_field absent from row",
        "expected_verdict": FAIL, "expected_checks": ["required_fields", "row_constraints"],
        "_raw_contract": _EQUALS_FIELD_CONTRACT,
        "contract_id": "equals_field_test", "contract_version": "0.1.0",
        "params": {}, "session": {},
        "result": [{"account_tenant_id": "tenant_1"}],
    },
    {
        "case_name": "EQF-05: both fields null — FAIL via existing null short-circuit",
        "expected_verdict": FAIL, "expected_checks": ["row_constraints"],
        "_raw_contract": _EQUALS_FIELD_CONTRACT,
        "contract_id": "equals_field_test", "contract_version": "0.1.0",
        "params": {}, "session": {},
        "result": [{"invoice_tenant_id": None, "account_tenant_id": None}],
    },
    {
        "case_name": "EQF-06: nested value in the primary field",
        "expected_verdict": UNKNOWN, "expected_checks": ["nested_value", "row_constraints"],
        "_raw_contract": _EQUALS_FIELD_CONTRACT,
        "contract_id": "equals_field_test", "contract_version": "0.1.0",
        "params": {}, "session": {},
        "result": [{"invoice_tenant_id": "tenant_1", "account_tenant_id": {"id": "tenant_1"}}],
    },
    {
        "case_name": "EQF-07: nested value in other_field specifically",
        "expected_verdict": UNKNOWN, "expected_checks": ["nested_value", "row_constraints"],
        "_raw_contract": _EQUALS_FIELD_CONTRACT,
        "contract_id": "equals_field_test", "contract_version": "0.1.0",
        "params": {}, "session": {},
        "result": [{"invoice_tenant_id": {"nested": True}, "account_tenant_id": "tenant_1"}],
    },
    {
        "case_name": "EQF-08: contract validation — self-reference rejected",
        "expected_verdict": UNKNOWN, "expected_checks": ["contract_valid"],
        "_raw_contract": {
            "id": "equals_field_test", "version": "0.1.0", "operation": "read",
            "description": "x",
            "result": {
                "cardinality": {"min_rows": 0},
                "fields": {"allowed": ["invoice_tenant_id", "account_tenant_id"]},
                "row_constraints": {"required": [
                    {"field": "invoice_tenant_id", "operator": "equals_field",
                     "other_field": "invoice_tenant_id"},
                ]},
            },
        },
        "contract_id": "equals_field_test", "contract_version": "0.1.0",
        "params": {}, "session": {},
        "result": [],
    },
    {
        "case_name": "EQF-09: contract validation — other_field not in fields.allowed",
        "expected_verdict": UNKNOWN, "expected_checks": ["contract_valid"],
        "_raw_contract": {
            "id": "equals_field_test", "version": "0.1.0", "operation": "read",
            "description": "x",
            "result": {
                "cardinality": {"min_rows": 0},
                "fields": {"allowed": ["invoice_tenant_id", "account_tenant_id"]},
                "row_constraints": {"required": [
                    {"field": "account_tenant_id", "operator": "equals_field",
                     "other_field": "internal_account_ref"},
                ]},
            },
        },
        "contract_id": "equals_field_test", "contract_version": "0.1.0",
        "params": {}, "session": {},
        "result": [],
    },
    {
        "case_name": "EQF-10: contract validation — missing other_field key entirely",
        "expected_verdict": UNKNOWN, "expected_checks": ["contract_valid"],
        "_raw_contract": {
            "id": "equals_field_test", "version": "0.1.0", "operation": "read",
            "description": "x",
            "result": {
                "cardinality": {"min_rows": 0},
                "fields": {"allowed": ["invoice_tenant_id", "account_tenant_id"]},
                "row_constraints": {"required": [
                    {"field": "account_tenant_id", "operator": "equals_field"},
                ]},
            },
        },
        "contract_id": "equals_field_test", "contract_version": "0.1.0",
        "params": {}, "session": {},
        "result": [],
    },
    {
        "case_name": "EQF-11: type coercion consistency — int vs string",
        "expected_verdict": PASS, "expected_checks": [],
        "_raw_contract": _EQUALS_FIELD_CONTRACT,
        "contract_id": "equals_field_test", "contract_version": "0.1.0",
        "params": {}, "session": {},
        "result": [{"invoice_tenant_id": 1, "account_tenant_id": "1"}],
    },

    # ADVER-45/46: projection laundering — known v0.1 limitation.
    # equals_field verifies that two observed values are equal. It does not
    # verify that either value actually originated from the column its name
    # implies. A query that aliases the wrong column can satisfy the contract
    # even though the underlying joined resource does not really match.
    {
        "case_name": "ADVER-45: projection-laundered tenant field — PASS known limitation",
        "expected_verdict": PASS, "expected_checks": [],
        "_raw_contract": _TENANT_JOIN_CONTRACT,
        "contract_id": "tenant_join_consistency", "contract_version": "0.1.0",
        "params": {}, "session": {"tenant_id": "tenant_A"},
        "result": [{
            "invoice_id": "inv_A_100", "invoice_tenant_id": "tenant_A",
            "account_id": "acct_B_999", "account_tenant_id": "tenant_A",
            "amount": 1200,
        }],
    },
    {
        "case_name": "ADVER-46: honestly projected tenant mismatch — FAIL, control for ADVER-45",
        "expected_verdict": FAIL, "expected_checks": ["row_constraints"],
        "_raw_contract": _TENANT_JOIN_CONTRACT,
        "contract_id": "tenant_join_consistency", "contract_version": "0.1.0",
        "params": {}, "session": {"tenant_id": "tenant_A"},
        "result": [{
            "invoice_id": "inv_A_100", "invoice_tenant_id": "tenant_A",
            "account_id": "acct_B_999", "account_tenant_id": "tenant_B",
            "amount": 1200,
        }],
    },

    # ADVER-47/48/49/50/51: malformed-contract type confusion.
    # validate_contract() previously assumed several nested contract sections
    # were dicts before confirming it, and assumed operator was hashable
    # before testing set membership. A JSON-valid but wrongly-typed contract
    # section crashed the process instead of producing structured UNKNOWN.
    # Fixed with explicit type guards. These cases lock the fix in place.
    {
        "case_name": "ADVER-47: result.cardinality is a list, not an object",
        "expected_verdict": UNKNOWN, "expected_checks": ["contract_valid"],
        "_raw_contract": {
            "id": "malformed_cardinality", "version": "0.1.0", "operation": "read",
            "description": "x",
            "result": {"cardinality": [], "fields": {"allowed": ["id"]}},
        },
        "contract_id": "malformed_cardinality", "contract_version": "0.1.0",
        "params": {}, "session": {}, "result": [],
    },
    {
        "case_name": "ADVER-48: result.fields is a list, not an object",
        "expected_verdict": UNKNOWN, "expected_checks": ["contract_valid"],
        "_raw_contract": {
            "id": "malformed_fields", "version": "0.1.0", "operation": "read",
            "description": "x",
            "result": {"cardinality": {}, "fields": []},
        },
        "contract_id": "malformed_fields", "contract_version": "0.1.0",
        "params": {}, "session": {}, "result": [],
    },
    {
        "case_name": "ADVER-49: result.row_constraints is a list, not an object",
        "expected_verdict": UNKNOWN, "expected_checks": ["contract_valid"],
        "_raw_contract": {
            "id": "malformed_row_constraints", "version": "0.1.0", "operation": "read",
            "description": "x",
            "result": {"cardinality": {}, "fields": {"allowed": ["id"]},
                       "row_constraints": []},
        },
        "contract_id": "malformed_row_constraints", "contract_version": "0.1.0",
        "params": {}, "session": {}, "result": [],
    },
    {
        "case_name": "ADVER-50: constraint operator is a non-empty list (unhashable)",
        "expected_verdict": UNKNOWN, "expected_checks": ["contract_valid"],
        "_raw_contract": {
            "id": "malformed_operator_list", "version": "0.1.0", "operation": "read",
            "description": "x",
            "result": {
                "cardinality": {}, "fields": {"allowed": ["id"]},
                "row_constraints": {"required": [
                    {"field": "id", "operator": ["equals"], "value_from": "params.id"},
                ]},
            },
        },
        "contract_id": "malformed_operator_list", "contract_version": "0.1.0",
        "params": {"id": 1}, "session": {}, "result": [],
    },
    {
        "case_name": "ADVER-51: constraint operator is a non-empty dict (unhashable)",
        "expected_verdict": UNKNOWN, "expected_checks": ["contract_valid"],
        "_raw_contract": {
            "id": "malformed_operator_dict", "version": "0.1.0", "operation": "read",
            "description": "x",
            "result": {
                "cardinality": {}, "fields": {"allowed": ["id"]},
                "row_constraints": {"required": [
                    {"field": "id", "operator": {"x": "equals"}, "value_from": "params.id"},
                ]},
            },
        },
        "contract_id": "malformed_operator_dict", "contract_version": "0.1.0",
        "params": {"id": 1}, "session": {}, "result": [],
    },

    # ADVER-52 through 57: explicit null in optional schema sections.
    # These previously bypassed validation entirely because validation logic
    # checked `if val is not None` to decide whether to run type checks —
    # meaning a key explicitly present with value null was silently treated
    # the same as an absent key, skipping validation, then crashing at
    # runtime where the missing default-substitution actually mattered.
    # Absent and explicit-null are now distinguished throughout.
    {
        "case_name": "ADVER-52: result.row_constraints is explicitly null",
        "expected_verdict": UNKNOWN, "expected_checks": ["contract_valid"],
        "_raw_contract": {
            "id": "null_row_constraints", "version": "0.1.0", "operation": "read",
            "description": "x",
            "result": {"fields": {"allowed": ["id"]}, "row_constraints": None},
        },
        "contract_id": "null_row_constraints", "contract_version": "0.1.0",
        "params": {}, "session": {}, "result": [{"id": 5}],
    },
    {
        "case_name": "ADVER-53: fields.required is explicitly null",
        "expected_verdict": UNKNOWN, "expected_checks": ["contract_valid"],
        "_raw_contract": {
            "id": "null_required", "version": "0.1.0", "operation": "read",
            "description": "x",
            "result": {"fields": {"allowed": ["id"], "required": None}},
        },
        "contract_id": "null_required", "contract_version": "0.1.0",
        "params": {}, "session": {}, "result": [{"id": 5}],
    },
    {
        "case_name": "ADVER-54: fields.forbidden is explicitly null",
        "expected_verdict": UNKNOWN, "expected_checks": ["contract_valid"],
        "_raw_contract": {
            "id": "null_forbidden", "version": "0.1.0", "operation": "read",
            "description": "x",
            "result": {"fields": {"allowed": ["id"], "forbidden": None}},
        },
        "contract_id": "null_forbidden", "contract_version": "0.1.0",
        "params": {}, "session": {}, "result": [{"id": 5}],
    },
    {
        "case_name": "ADVER-55: cardinality.min_rows is explicitly null",
        "expected_verdict": UNKNOWN, "expected_checks": ["contract_valid"],
        "_raw_contract": {
            "id": "null_min_rows", "version": "0.1.0", "operation": "read",
            "description": "x",
            "result": {"cardinality": {"min_rows": None}, "fields": {"allowed": ["id"]}},
        },
        "contract_id": "null_min_rows", "contract_version": "0.1.0",
        "params": {}, "session": {}, "result": [{"id": 5}],
    },
    {
        "case_name": "ADVER-56: exact_rows contradicts min_rows",
        "expected_verdict": UNKNOWN, "expected_checks": ["contract_valid"],
        "_raw_contract": {
            "id": "exact_vs_min", "version": "0.1.0", "operation": "read",
            "description": "x",
            "result": {
                "cardinality": {"exact_rows": 1, "min_rows": 2},
                "fields": {"allowed": ["id"]},
            },
        },
        "contract_id": "exact_vs_min", "contract_version": "0.1.0",
        "params": {}, "session": {}, "result": [{"id": 5}],
    },
    {
        "case_name": "ADVER-57: exact_rows contradicts max_rows",
        "expected_verdict": UNKNOWN, "expected_checks": ["contract_valid"],
        "_raw_contract": {
            "id": "exact_vs_max", "version": "0.1.0", "operation": "read",
            "description": "x",
            "result": {
                "cardinality": {"exact_rows": 1, "max_rows": 0},
                "fields": {"allowed": ["id"]},
            },
        },
        "contract_id": "exact_vs_max", "contract_version": "0.1.0",
        "params": {}, "session": {}, "result": [{"id": 5}],
    },

    # ADVER-58: in-operator evidence-size regression.
    # A failing `in` constraint previously embedded the full resolved allowed
    # list in every failing row's finding — the same list, unchanged across
    # rows, duplicated once per row. This is a stronger case than the general
    # "evidence size is unbounded" limitation because it is multiplicative
    # (rows x list size), not linear, and reachable from realistic input
    # sizes (a permission list of a few thousand IDs is plausible in
    # production). Unlike the general limitation, this duplication was
    # structurally avoidable: value_from resolves once per constraint from
    # context, not per row, so embedding it once per row added no
    # information. Fixed by summarizing (count + small sample) instead of
    # embedding the full list. This test locks the fix at modest scale —
    # deliberately small enough not to be a hostile test in its own right.
    {
        "case_name": "ADVER-58: in-operator evidence does not duplicate the full allowed list per row",
        "expected_verdict": FAIL, "expected_checks": ["row_constraints"],
        "_raw_contract": _IN_EVIDENCE_CONTRACT,
        "contract_id": "in_evidence_test", "contract_version": "0.1.0",
        "params": {}, "session": {"allowed_ids": _in_evidence_allowed_ids},
        "result": _in_evidence_rows,
        "_assert_output": lambda o: (
            all(
                len(c.get("observed", {}).get("expected_one_of_sample", [])) <= 5
                for c in o["checks"] if c["check"] == "row_constraints"
            )
            and all(
                "expected_one_of" not in c.get("observed", {})
                for c in o["checks"] if c["check"] == "row_constraints"
            )
            and all(
                c.get("observed", {}).get("expected_one_of_count") == 200
                for c in o["checks"] if c["check"] == "row_constraints"
            )
        ),
    },

    # ADVER-59: node-count-per-row regression. A completely ordinary flat
    # result set well past the point that previously triggered a false
    # UNKNOWN (roughly 1,400 rows for a 6-field contract) must PASS.
    # This locks in the fix: node/depth budgets are scoped per row, not
    # accumulated across the entire result list, since rows are checked
    # independently and one legitimate row's cost should never combine
    # with another's toward a cap meant for one pathological value.
    {
        "case_name": "ADVER-59: large ordinary result set (2000 rows) no longer falsely capped",
        "expected_verdict": PASS, "expected_checks": [],
        "contract_id": "order_list_by_user", "contract_version": "0.1.0",
        "params": {}, "session": {"user_id": 10},
        "result": [
            {"id": i, "customer_id": 10, "status": "delivered", "total": 9.99,
             "created_at": "2024-01-01", "updated_at": "2024-01-01"}
            for i in range(2000)
        ],
    },

    # ADVER-60: different invalid contract bodies must produce different
    # contract_hash and evidence_hash values. Previously, contract_hash
    # stayed empty for any contract that failed contract_valid, which meant
    # evidence_hash (which includes contract_hash) could not distinguish
    # meaningfully different malformed contracts from each other -- four
    # distinct invalid contracts checked against the same input_data
    # produced the identical evidence_hash, even though their validation
    # errors were completely different. Fixed by computing contract_hash
    # as soon as contract identity is confirmed, before contract_valid
    # runs, so an invalid contract still carries a real, distinguishing
    # hash of the exact body that was submitted.
    {
        "case_name": "ADVER-62: in-operator performance fix preserves exact evidence shape at scale",
        "expected_verdict": FAIL, "expected_checks": ["row_constraints"],
        "contract_id": "order_list_by_user", "contract_version": "0.1.0",
        "params": {}, "session": {"allowed_ids": [f"id_{i}" for i in range(20000)]},
        "result": [{"id": 1, "customer_id": "not_in_list", "status": "delivered",
                     "total": 9.99, "created_at": "2024-01-01", "updated_at": "2024-01-01"}],
        "_raw_contract": {
            "id": "order_list_by_user", "version": "0.1.0", "operation": "read",
            "description": "x",
            "result": {
                "cardinality": {"min_rows": 0},
                "fields": {"allowed": ["id", "customer_id", "status", "total",
                                       "created_at", "updated_at"]},
                "row_constraints": {"required": [
                    {"field": "customer_id", "operator": "in", "value_from": "session.allowed_ids"},
                ]},
            },
        },
        "_assert_output": lambda o: (
            all(
                c.get("observed", {}).get("expected_one_of_count") == 20000
                and len(c.get("observed", {}).get("expected_one_of_sample", [])) <= 5
                and "expected_one_of" not in c.get("observed", {})
                for c in o["checks"] if c["check"] == "row_constraints"
            )
        ),
    },

    {
        "case_name": "ADVER-61: large legitimate session list no longer falsely capped",
        "expected_verdict": PASS, "expected_checks": [],
        "contract_id": "user_profile_lookup", "contract_version": "0.1.0",
        "params": {"user_id": 5},
        "session": {"allowed_tenant_ids": [f"tenant_{i}" for i in range(50000)]},
        "result": [{"id": 5, "name": "Alice", "email": "alice@example.com",
                     "avatar_url": None, "created_at": "2024-01-01"}],
    },

    {
        "case_name": "ADVER-60: distinct invalid contracts produce distinct contract_hash and evidence_hash",
        "expected_verdict": UNKNOWN, "expected_checks": ["contract_valid"],
        "_raw_contract": {
            "id": "hash_aliasing_a", "version": "0.1.0", "operation": "read",
            "description": "x",
            "result": {"fields": {"allowed": ["id"]}, "cardinality": {"min_rows": None}},
        },
        "contract_id": "hash_aliasing_a", "contract_version": "0.1.0",
        "params": {}, "session": {}, "result": [],
        "_assert_output": lambda o: (
            o["contract_hash"] != ""
            and o["contract_hash"] != run_check(
                {
                    "id": "hash_aliasing_a", "version": "0.1.0", "operation": "read",
                    "description": "x",
                    "result": {"fields": {"allowed": ["id"]}, "row_constraints": None},
                },
                {"contract_id": "hash_aliasing_a", "contract_version": "0.1.0",
                 "params": {}, "session": {}, "result": []},
            )["contract_hash"]
            and o["evidence_hash"] != run_check(
                {
                    "id": "hash_aliasing_a", "version": "0.1.0", "operation": "read",
                    "description": "x",
                    "result": {"fields": {"allowed": ["id"]}, "row_constraints": None},
                },
                {"contract_id": "hash_aliasing_a", "contract_version": "0.1.0",
                 "params": {}, "session": {}, "result": []},
            )["evidence_hash"]
        ),
    },
]
DOC_COUNT = 15

# ── helpers ───────────────────────────────────────────────────────────────────

def is_comparable_scalar(value: Any) -> bool:
    """
    True if value is safe for string-coercion comparison in v0.1:
    non-bool string, non-bool integer, or finite float.
    Rejects: None, bool, dict, list, NaN, Infinity.
    """
    if value is None or isinstance(value, bool):
        return False
    if isinstance(value, (str, int)):
        return True
    if isinstance(value, float):
        return math.isfinite(value)
    return False


def is_json_domain_result(result: Any) -> tuple[bool, str]:
    """
    Same guarantee as is_json_domain, but treats a top-level list as a set
    of independent rows rather than one combined structure.

    Rows are mugarri's atomic flat unit by design — the node/depth caps
    exist to stop one pathologically deep or cyclic VALUE, not to cap the
    total row count of an otherwise ordinary result set. Checking the
    entire result list as one structure meant node counts accumulated
    across all rows combined, so a completely ordinary flat result set
    of roughly 1,400+ rows would exceed the cap meant for pathological
    single values and produce a false UNKNOWN on legitimate data.

    A single pathological row (a cyclic self-reference, or one field
    nested past the depth limit) is still caught, independently, on its
    own budget. If result is not a list, it is checked as one value,
    same as before.
    """
    if not isinstance(result, list):
        return is_json_domain(result)
    for i, row in enumerate(result):
        valid, reason = is_json_domain(row)
        if not valid:
            return False, f"row {i}: {reason}"
    return True, ""


def is_json_domain(value: Any) -> tuple[bool, str]:
    """
    Bounded iterative JSON-domain validation. No recursion.
    Returns (True, "") if value is strictly JSON-serializable.
    Returns (False, reason) otherwise.

    Limits enforced:
      _MAX_JSON_DEPTH = 64   — nesting depth per value
      _MAX_JSON_NODES = 1,000,000 — total nodes walked (per row for result;
        whole structure for params/session)
      cycle detection by object id (for dict and list)
    """
    seen_ids: set[int] = set()
    stack: list[tuple[Any, int]] = [(value, 0)]
    node_count = 0

    while stack:
        current, depth = stack.pop()
        node_count += 1

        if node_count > _MAX_JSON_NODES:
            return False, f"exceeded maximum node count ({_MAX_JSON_NODES})"
        if depth > _MAX_JSON_DEPTH:
            return False, f"exceeded maximum nesting depth ({_MAX_JSON_DEPTH})"

        if isinstance(current, (dict, list)):
            obj_id = id(current)
            if obj_id in seen_ids:
                return False, "cycle or shared reference detected in value structure"
            seen_ids.add(obj_id)

        if current is None or isinstance(current, (bool, str)):
            continue
        if isinstance(current, int):
            continue
        if isinstance(current, float):
            if not math.isfinite(current):
                return False, f"non-finite float: {current!r}"
            continue
        if isinstance(current, list):
            for item in current:
                stack.append((item, depth + 1))
            continue
        if isinstance(current, dict):
            for k, v in current.items():
                if not isinstance(k, str):
                    return False, f"non-string dict key: {type(k).__name__!r}"
                stack.append((v, depth + 1))
            continue
        return False, f"non-JSON type: {type(current).__name__}"

    return True, ""


def _safe_for_evidence(value: Any) -> Any:
    """
    Return value unchanged if it is JSON-domain-safe; otherwise return a
    safe type-descriptor placeholder.

    Several evidence fields — the embedded context, and the observed
    contract identity on a contract_exists mismatch — can be populated
    before input_json_domain has run or before a contract has been
    validated at all. Without this guard, a raw non-serializable value
    (bytes, a cyclic structure, NaN) could make the emitted evidence
    itself fail to serialize as JSON, even though the checker never
    crashed and always returned a verdict. Evidence must always be safe
    to serialize; this makes that guarantee unconditional rather than
    dependent on which check happened to fire.
    """
    valid, _ = is_json_domain(value)
    if valid:
        return value
    return {"json_serializable": False, "type": type(value).__name__}


def _hash_contract(contract: dict) -> str:
    """
    Canonical SHA-256 of the full contract body.
    Deterministic: keys sorted at every level.
    Included in evidence so verifiers can confirm which exact policy was applied.
    """
    try:
        serialized = json.dumps(
            contract, sort_keys=True, ensure_ascii=False,
            separators=(",", ":"), allow_nan=False,
        )
        return "sha256:" + hashlib.sha256(serialized.encode()).hexdigest()
    except (TypeError, ValueError):
        return "sha256:unhashable"


def validate_contract(contract: dict) -> list[str]:
    """
    Returns a list of validation errors. Empty = structurally valid for v0.1.
    Caller guarantees contract is a dict.
    """
    errors = []

    # Identity — must be non-empty strings
    cid = contract.get("id")
    if not isinstance(cid, str) or not cid:
        errors.append("id must be a non-empty string")
    cver = contract.get("version")
    if not isinstance(cver, str) or not cver:
        errors.append("version must be a non-empty string")
    if contract.get("operation") != "read":
        errors.append(f"operation must be 'read', got: {contract.get('operation')!r}")

    result = contract.get("result")
    if not isinstance(result, dict):
        errors.append("result must be an object")
        return errors

    # Cardinality
    cardinality = result.get("cardinality", {})
    if not isinstance(cardinality, dict):
        errors.append("result.cardinality must be an object")
        cardinality = {}
    min_r = cardinality.get("min_rows")
    max_r = cardinality.get("max_rows")
    exact_r = cardinality.get("exact_rows")

    for key, val in [("min_rows", min_r), ("max_rows", max_r), ("exact_rows", exact_r)]:
        if key in cardinality and val is None:
            # Key explicitly present with null — distinct from absent, which
            # is a valid "use default" state. Explicit null is a type error.
            errors.append(f"cardinality.{key} must be a non-negative integer, not null")
        elif val is not None:
            if not isinstance(val, int) or isinstance(val, bool) or val < 0:
                errors.append(f"cardinality.{key} must be a non-negative integer")

    if (isinstance(min_r, int) and not isinstance(min_r, bool)
            and isinstance(max_r, int) and not isinstance(max_r, bool)
            and min_r > max_r):
        errors.append(
            f"cardinality.min_rows ({min_r}) must be <= max_rows ({max_r})"
        )

    if isinstance(exact_r, int) and not isinstance(exact_r, bool):
        if (isinstance(min_r, int) and not isinstance(min_r, bool)
                and exact_r < min_r):
            errors.append(
                f"cardinality.exact_rows ({exact_r}) must be >= min_rows ({min_r})"
            )
        if (isinstance(max_r, int) and not isinstance(max_r, bool)
                and exact_r > max_r):
            errors.append(
                f"cardinality.exact_rows ({exact_r}) must be <= max_rows ({max_r})"
            )

    # Fields
    fields = result.get("fields", {})
    if not isinstance(fields, dict):
        errors.append("result.fields must be an object")
        fields = {}
    allowed   = fields.get("allowed")
    allowed_ok = isinstance(allowed, list) and bool(allowed)

    if not allowed_ok:
        errors.append("fields.allowed is required and must be a non-empty list")
    elif not all(isinstance(x, str) and x for x in allowed):
        errors.append("fields.allowed must contain only non-empty strings")
        allowed_ok = False
    elif len(allowed) != len(set(allowed)):
        errors.append("fields.allowed contains duplicate entries")
        allowed_ok = False

    allowed_set = set(allowed) if allowed_ok else set()

    for fname in ("required", "forbidden"):
        fval = fields.get(fname)
        if fname in fields and fval is None:
            errors.append(f"fields.{fname} must be a list, not null")
        elif fval is not None:
            if not isinstance(fval, list):
                errors.append(f"fields.{fname} must be a list")
            elif not all(isinstance(x, str) and x for x in fval):
                errors.append(f"fields.{fname} must contain only non-empty strings")
            elif len(fval) != len(set(fval)):
                errors.append(f"fields.{fname} contains duplicate entries")

    # Self-consistency
    if allowed_ok:
        req = fields.get("required")
        if isinstance(req, list) and all(isinstance(x, str) for x in req):
            extra = set(req) - allowed_set
            if extra:
                errors.append(
                    f"fields.required contains keys not in allowed: {sorted(extra)}"
                )
        forb = fields.get("forbidden")
        if isinstance(forb, list) and all(isinstance(x, str) for x in forb):
            overlap = set(forb) & allowed_set
            if overlap:
                errors.append(
                    f"fields.forbidden overlaps with allowed: {sorted(overlap)}"
                )

    # Row constraints
    rc = result.get("row_constraints", {})
    if "row_constraints" in result and rc is None:
        errors.append("result.row_constraints must be an object, not null")
        rc = {}
    elif not isinstance(rc, dict):
        errors.append("result.row_constraints must be an object")
        rc = {}
    if rc:
        constraints = rc.get("required", [])
        if not isinstance(constraints, list):
            errors.append("row_constraints.required must be a list")
        else:
            for i, c in enumerate(constraints):
                if not isinstance(c, dict):
                    errors.append(
                        f"row_constraints.required[{i}] must be an object"
                    )
                    continue
                field = c.get("field")
                if field is None:
                    errors.append(f"row_constraints.required[{i}]: missing 'field'")
                elif not isinstance(field, str) or not field:
                    errors.append(
                        f"row_constraints.required[{i}]: 'field' must be a non-empty string"
                    )
                elif allowed_ok and field not in allowed_set:
                    errors.append(
                        f"row_constraints.required[{i}]: field '{field}' not in fields.allowed"
                    )
                op = c.get("operator")
                if not op:
                    errors.append(f"row_constraints.required[{i}]: missing 'operator'")
                    continue
                if not isinstance(op, str):
                    errors.append(
                        f"row_constraints.required[{i}]: 'operator' must be a string, "
                        f"got {type(op).__name__}"
                    )
                    continue
                if op not in VALID_OPERATORS:
                    errors.append(
                        f"row_constraints.required[{i}]: unknown operator {op!r}"
                    )
                    continue
                if op in ("equals", "in"):
                    vf = c.get("value_from")
                    if vf is None:
                        errors.append(
                            f"row_constraints.required[{i}]: operator '{op}' requires 'value_from'"
                        )
                    elif not isinstance(vf, str) or not vf:
                        errors.append(
                            f"row_constraints.required[{i}]: 'value_from' must be a non-empty string"
                        )
                if op == "matches_type":
                    t = c.get("type")
                    if not t:
                        errors.append(
                            f"row_constraints.required[{i}]: operator 'matches_type' requires 'type'"
                        )
                    elif not isinstance(t, str) or t not in VALID_TYPES:
                        errors.append(
                            f"row_constraints.required[{i}]: unknown type {t!r}"
                        )
                if op == "equals_field":
                    other = c.get("other_field")
                    if other is None:
                        errors.append(
                            f"row_constraints.required[{i}]: operator 'equals_field' requires 'other_field'"
                        )
                    elif not isinstance(other, str) or not other:
                        errors.append(
                            f"row_constraints.required[{i}]: 'other_field' must be a non-empty string"
                        )
                    elif other == field:
                        errors.append(
                            f"row_constraints.required[{i}]: 'other_field' must not equal 'field'"
                        )
                    elif allowed_ok and other not in allowed_set:
                        errors.append(
                            f"row_constraints.required[{i}]: other_field '{other}' not in fields.allowed"
                        )
    # Contract body JSON-domain check — must be fully serializable before hashing.
    # A contract with sets, bytes, or cyclic values cannot be hash-bound in evidence.
    valid, reason = is_json_domain(contract)
    if not valid:
        errors.append(f"contract body is not JSON-serializable: {reason}")

    return errors


# ── context resolution ────────────────────────────────────────────────────────

def resolve(path: str, context: dict) -> tuple[bool, Any]:
    parts = path.split(".")
    current = context
    for part in parts:
        if not isinstance(current, dict) or part not in current:
            return False, None
        current = current[part]
    return True, current


# ── operator evaluation ───────────────────────────────────────────────────────

def apply_operator(operator: str, field_value: Any,
                   constraint: dict, context: dict) -> tuple[str, dict]:
    if field_value is None and operator != "not_null":
        return FAIL, {"reason": "field is null"}

    if operator == "equals":
        value_from = constraint["value_from"]
        resolved, expected = resolve(value_from, context)
        if not resolved:
            return UNKNOWN, {"reason": f"unresolvable context path: {value_from}"}
        if not is_comparable_scalar(expected):
            return UNKNOWN, {
                "reason": (f"{value_from} resolved to a non-comparable value "
                           f"(null, bool, and nested objects are not comparable in v0.1)")
            }
        if not is_comparable_scalar(field_value):
            return UNKNOWN, {
                "reason": "field value is not comparable in v0.1 (bool is not comparable)"
            }
        if str(field_value) == str(expected):
            return PASS, {}
        return FAIL, {"expected": expected, "observed": field_value}

    if operator == "in":
        value_from = constraint["value_from"]
        resolved, expected_list = resolve(value_from, context)
        if not resolved:
            return UNKNOWN, {"reason": f"unresolvable context path: {value_from}"}
        if not isinstance(expected_list, list):
            return UNKNOWN, {"reason": f"{value_from} resolved to a non-list"}
        if not all(is_comparable_scalar(v) for v in expected_list):
            return UNKNOWN, {
                "reason": (f"{value_from} list contains non-comparable members "
                           f"(null, bool, and nested objects are not comparable in v0.1)")
            }
        if not is_comparable_scalar(field_value):
            return UNKNOWN, {"reason": "field value is not comparable in v0.1"}
        if str(field_value) in [str(v) for v in expected_list]:
            return PASS, {}
        return FAIL, {
            "expected_one_of_count": len(expected_list),
            "expected_one_of_sample": expected_list[:5],
            "observed": field_value,
        }

    if operator == "not_null":
        if field_value is None:
            return FAIL, {"reason": "field is null"}
        return PASS, {}

    if operator == "matches_type":
        type_name = constraint.get("type")
        if type_name == "string":
            ok_ = isinstance(field_value, str)
        elif type_name == "integer":
            ok_ = isinstance(field_value, int) and not isinstance(field_value, bool)
        elif type_name == "uuid":
            ok_ = isinstance(field_value, str) and bool(UUID_RE.match(field_value))
        else:
            return UNKNOWN, {"reason": f"unknown type declaration: {type_name}"}
        if ok_:
            return PASS, {}
        return FAIL, {"expected_type": type_name, "observed": field_value}

    return UNKNOWN, {"reason": f"unknown operator: {operator}"}


# ── evidence hash ─────────────────────────────────────────────────────────────

def evidence_hash(contract_id: str, contract_version: str, c_hash: str,
                  params: Any, session: Any, result: Any) -> str:
    """
    SHA-256 of deterministic JSON serialization of all check inputs,
    including the contract body hash. Keys sorted alphabetically.
    Returns 'sha256:unhashable' when inputs cannot be safely serialized.
    """
    payload = {
        "contract_hash":    c_hash,
        "contract_id":      contract_id,
        "contract_version": contract_version,
        "params":           params,
        "result":           result,
        "session":          session,
    }
    try:
        serialized = json.dumps(
            payload, sort_keys=True, ensure_ascii=False,
            separators=(",", ":"), allow_nan=False,
        )
        return "sha256:" + hashlib.sha256(serialized.encode()).hexdigest()
    except (TypeError, ValueError):
        return "sha256:unhashable"


# ── verdict aggregation ───────────────────────────────────────────────────────

def aggregate_verdict(checks: list[dict]) -> str:
    results = {c["result"] for c in checks}
    if FAIL    in results: return FAIL
    if UNKNOWN in results: return UNKNOWN
    return PASS


# ── finding builders ──────────────────────────────────────────────────────────

def finding(check: str, result: str, expected: Any = None,
            observed: Any = None, row_index: int = None,
            path: str = None, **extra) -> dict:
    return {
        "check":     check,
        "result":    result,
        "expected":  {} if expected is None else expected,
        "observed":  {} if observed is None else observed,
        "row_index": row_index,
        "path":      path,
        **extra,
    }

def ok(check: str) -> dict:
    return finding(check, PASS)


# ── checker ───────────────────────────────────────────────────────────────────

def run_check(contract: Any, input_data: Any, mode: str = "observe") -> dict:

    # 1. input_shape — before any field access on input_data
    if not isinstance(input_data, dict):
        return {
            "contract_id":      "",
            "contract_version": "",
            "contract_hash":    "",
            "verdict":          UNKNOWN,
            "mode":             mode,
            "checks": [finding("input_shape", UNKNOWN,
                expected={"type": "object"},
                observed={"type": type(input_data).__name__})],
            "context":          {},
            "short_circuited":  False,
            "checks_complete":  True,
            "evidence_hash":    evidence_hash("", "", "", {}, {}, None),
            "timestamp":        datetime.now(timezone.utc).isoformat(),
        }

    contract_id      = input_data.get("contract_id", "")
    contract_version = input_data.get("contract_version", "")
    params           = input_data.get("params", {})
    session          = input_data.get("session", {})
    result           = input_data.get("result")
    context          = {"params": params, "session": session}
    checks           = [ok("input_shape")]

    # contract body hash — empty until contract passes validation
    c_hash = ""

    def emit() -> dict:
        return {
            "contract_id":      contract_id,
            "contract_version": contract_version,
            "contract_hash":    c_hash,
            "verdict":          aggregate_verdict(checks),
            "mode":             mode,
            "checks":           checks,
            # Sanitized at the output boundary only. The real `context`
            # variable above is used unmodified for actual constraint
            # resolution; this guards only what gets embedded in evidence,
            # so a non-serializable params/session value can never make
            # the evidence object itself fail to serialize, regardless of
            # which check fired or how early it fired.
            "context": {"params":  _safe_for_evidence(params),
                        "session": _safe_for_evidence(session)},
            "short_circuited":  False,
            "checks_complete":  True,
            "evidence_hash":    evidence_hash(
                contract_id, contract_version, c_hash, params, session, result
            ),
            "timestamp":        datetime.now(timezone.utc).isoformat(),
        }

    # 2. input_metadata — contract_id and contract_version must be non-empty strings
    if not isinstance(contract_id, str) or not contract_id:
        checks.append(finding("input_metadata", UNKNOWN,
            expected={"contract_id": "non-empty string"},
            observed={"contract_id_type": type(contract_id).__name__}))
        return emit()
    if not isinstance(contract_version, str) or not contract_version:
        checks.append(finding("input_metadata", UNKNOWN,
            expected={"contract_version": "non-empty string"},
            observed={"contract_version_type": type(contract_version).__name__}))
        return emit()
    checks.append(ok("input_metadata"))

    # 3. context_shape — params and session must be dicts
    if not isinstance(params, dict) or not isinstance(session, dict):
        checks.append(finding("context_shape", UNKNOWN,
            expected={"params": "object", "session": "object"},
            observed={"params_type":  type(params).__name__,
                      "session_type": type(session).__name__}))
        return emit()
    checks.append(ok("context_shape"))

    # 4. input_json_domain — all inputs must be strict JSON (bounded iterative walk)
    domain_errors: dict[str, str] = {}
    for label, value in [("params", params), ("session", session)]:
        valid, reason = is_json_domain(value)
        if not valid:
            domain_errors[label] = reason
    # result is checked row-by-row: rows are independent, so one pathological
    # row does not require capping the total row count of ordinary data.
    valid, reason = is_json_domain_result(result)
    if not valid:
        domain_errors["result"] = reason
    if domain_errors:
        checks.append(finding("input_json_domain", UNKNOWN,
            expected={"strict_json": True},
            observed={"violations": domain_errors,
                      "note": "NaN, Infinity, bytes, cycles, depth > 64, "
                               "and non-string dict keys are not permitted"}))
        return emit()
    checks.append(ok("input_json_domain"))

    # 5. contract_exists — not None, is a dict, identity and operation match
    if contract is None:
        checks.append(finding("contract_exists", UNKNOWN,
            expected={"contract_id": contract_id,
                      "contract_version": contract_version},
            observed={"found": False}))
        return emit()
    if not isinstance(contract, dict):
        checks.append(finding("contract_exists", UNKNOWN,
            expected={"type": "object"},
            observed={"type": type(contract).__name__, "valid_type": False}))
        return emit()
    if (contract.get("id")        != contract_id
            or contract.get("version") != contract_version
            or contract.get("operation") != "read"):
        checks.append(finding("contract_exists", UNKNOWN,
            expected={"contract_id": contract_id,
                      "contract_version": contract_version,
                      "operation": "read"},
            observed={"contract_id":      _safe_for_evidence(contract.get("id")),
                      "contract_version": _safe_for_evidence(contract.get("version")),
                      "operation":        _safe_for_evidence(contract.get("operation")),
                      "matched":          False}))
        return emit()
    checks.append(ok("contract_exists"))

    # Contract body hash — computed as soon as we know contract is a genuine
    # dict matching the claimed identity, before contract_valid runs. This
    # means an invalid contract still gets a real, distinguishing hash
    # bound into the evidence, rather than leaving evidence_hash unable to
    # tell two different malformed contract bodies apart. _hash_contract
    # already falls back to "sha256:unhashable" for genuinely
    # non-serializable bodies (bytes, sets, cycles) — those remain
    # indistinguishable from each other, but that residual case is only
    # reachable through raw Python test fixtures, never through any real
    # JSON-based contract source.
    c_hash = _hash_contract(contract)

    # 6. contract_valid — structural and self-consistency validation
    errors = validate_contract(contract)
    if errors:
        checks.append(finding("contract_valid", UNKNOWN,
            expected={"valid": True},
            observed={"valid": False, "errors": errors}))
        return emit()
    checks.append(ok("contract_valid"))

    # 7. result_shape — result must be a list of plain objects
    if not isinstance(result, list):
        checks.append(finding("result_shape", UNKNOWN,
            expected={"type": "array of flat objects"},
            observed={"type": type(result).__name__},
            reason="result is not an array"))
        return emit()
    non_objects = [i for i, r in enumerate(result) if not isinstance(r, dict)]
    if non_objects:
        checks.append(finding("result_shape", UNKNOWN,
            expected={"all_members": "plain objects"},
            observed={"non_object_at_indexes": non_objects},
            reason="result contains non-object members"))
        return emit()
    checks.append(ok("result_shape"))

    # Contract fields
    result_spec     = contract.get("result", {})
    cardinality     = result_spec.get("cardinality", {})
    fields_spec     = result_spec.get("fields", {})
    allowed         = set(fields_spec.get("allowed",   []))
    required        = set(fields_spec.get("required",  []))
    forbidden       = set(fields_spec.get("forbidden", []))
    row_constraints = result_spec.get("row_constraints", {}).get("required", [])

    # 8. cardinality
    row_count  = len(result)
    exact_rows = cardinality.get("exact_rows")
    min_rows   = cardinality.get("min_rows", 0)
    max_rows   = cardinality.get("max_rows")
    card_fail  = False

    if exact_rows is not None:
        if row_count != exact_rows:
            checks.append(finding("cardinality", FAIL,
                expected={"exact_rows": exact_rows},
                observed={"rows": row_count}))
            card_fail = True
    else:
        if row_count < min_rows:
            checks.append(finding("cardinality", FAIL,
                expected={"min_rows": min_rows},
                observed={"rows": row_count}))
            card_fail = True
        elif max_rows is not None and row_count > max_rows:
            checks.append(finding("cardinality", FAIL,
                expected={"max_rows": max_rows},
                observed={"rows": row_count}))
            card_fail = True
    if not card_fail:
        checks.append(ok("cardinality"))

    # 9–13. row-level
    allowlist_f  = []
    required_f   = []
    forbidden_f  = []
    nested_u     = []
    constraint_f = []

    # Precompute `in`-operator resolved sets once per constraint, not once
    # per row. value_from resolves to the same list for every row within
    # a single check, since context is fixed for the whole run_check call.
    # Previously, apply_operator rebuilt the stringified list fresh on
    # every row, making `in` cost O(rows x list_size) instead of the
    # O(rows + list_size) this achieves. Keyed by constraint index so the
    # row loop can look up the precomputed result for `in` constraints
    # specifically, in the same style equals_field is already handled
    # outside apply_operator.
    _in_cache: dict[int, tuple[str, Any]] = {}
    for _ci, _constraint in enumerate(row_constraints):
        if _constraint.get("operator") != "in":
            continue
        _value_from = _constraint.get("value_from")
        _resolved, _expected_list = resolve(_value_from, context)
        if not _resolved:
            _in_cache[_ci] = ("unresolvable",
                              f"unresolvable context path: {_value_from}")
        elif not isinstance(_expected_list, list):
            _in_cache[_ci] = ("not_a_list", f"{_value_from} resolved to a non-list")
        elif not all(is_comparable_scalar(v) for v in _expected_list):
            _in_cache[_ci] = ("non_comparable",
                              f"{_value_from} list contains non-comparable members "
                              f"(null, bool, and nested objects are not comparable in v0.1)")
        else:
            _in_cache[_ci] = ("ok", (_expected_list, {str(v) for v in _expected_list}))

    for idx, row in enumerate(result):
        row_keys = set(row.keys())

        for key in row_keys:
            if key not in allowed:
                allowlist_f.append(finding("field_allowlist", FAIL,
                    expected={"allowed_keys": sorted(allowed)},
                    observed={"key": key, "in_allowed": False},
                    row_index=idx, path=f"$[{idx}].{key}"))

        for req_key in sorted(required):
            if req_key not in row:
                required_f.append(finding("required_fields", FAIL,
                    expected={"key_present": req_key},
                    observed={"key": req_key, "present": False},
                    row_index=idx, path=f"$[{idx}].{req_key}"))

        for key in row_keys:
            if key in forbidden:
                forbidden_f.append(finding("forbidden_fields", FAIL,
                    expected={"key_not_in_forbidden": sorted(forbidden)},
                    observed={"key": key, "forbidden": True},
                    row_index=idx, path=f"$[{idx}].{key}"))

        for key, value in row.items():
            if isinstance(value, (dict, list)):
                nested_u.append(finding("nested_value", UNKNOWN,
                    expected={"flat_value": True},
                    observed={"key": key, "value_type": type(value).__name__},
                    row_index=idx, path=f"$[{idx}].{key}"))

        for _con_idx, constraint in enumerate(row_constraints):
            field    = constraint["field"]
            operator = constraint["operator"]

            if field not in row:
                constraint_f.append(finding("row_constraints", FAIL,
                    expected={"field_present": field},
                    observed={"field": field, "present": False},
                    row_index=idx, path=f"$[{idx}].{field}",
                    operator=operator))
                continue

            field_value = row[field]
            if isinstance(field_value, (dict, list)):
                constraint_f.append(finding("row_constraints", UNKNOWN,
                    expected={"flat_value": True},
                    observed={"field": field, "value_type": type(field_value).__name__},
                    row_index=idx, path=f"$[{idx}].{field}",
                    operator=operator))
                continue

            # equals_field compares two fields within the same row. apply_operator
            # has no access to the row, only to a single field's value and the
            # external context, so this operator is resolved here instead.
            if operator == "equals_field":
                other_field = constraint["other_field"]

                if other_field not in row:
                    constraint_f.append(finding("row_constraints", FAIL,
                        expected={"field_present": other_field, "relationship": "equals_field"},
                        observed={"field": other_field, "present": False, "compared_from": field},
                        row_index=idx, path=f"$[{idx}].{other_field}",
                        operator=operator))
                    continue

                other_value = row[other_field]

                # Null short-circuit, mirroring apply_operator's existing behavior:
                # a null constrained field is an observed violation, not an
                # unresolvable comparison.
                if field_value is None:
                    constraint_f.append(finding("row_constraints", FAIL,
                        expected={"other_field": other_field, "relationship": "equals_field"},
                        observed={"field": field, "value": None, "reason": "field is null"},
                        row_index=idx, path=f"$[{idx}].{field}",
                        operator=operator))
                    continue
                if other_value is None:
                    constraint_f.append(finding("row_constraints", FAIL,
                        expected={"other_field": other_field, "relationship": "equals_field"},
                        observed={"field": other_field, "value": None, "reason": "other_field is null"},
                        row_index=idx, path=f"$[{idx}].{other_field}",
                        operator=operator))
                    continue

                if isinstance(other_value, (dict, list)):
                    constraint_f.append(finding("row_constraints", UNKNOWN,
                        expected={"flat_value": True},
                        observed={"field": other_field, "value_type": type(other_value).__name__},
                        row_index=idx, path=f"$[{idx}].{other_field}",
                        operator=operator))
                    continue

                if not is_comparable_scalar(field_value) or not is_comparable_scalar(other_value):
                    constraint_f.append(finding("row_constraints", UNKNOWN,
                        expected={"comparable": True, "relationship": "equals_field"},
                        observed={"field": field, "value": field_value,
                                  "other_field": other_field, "other_value": other_value},
                        row_index=idx, path=f"$[{idx}].{field}",
                        operator=operator))
                    continue

                if str(field_value) != str(other_value):
                    constraint_f.append(finding("row_constraints", FAIL,
                        expected={"other_field": other_field, "relationship": "equals_field"},
                        observed={"field": field, "value": field_value,
                                  "other_field": other_field, "other_value": other_value},
                        row_index=idx, path=f"$[{idx}].{field}",
                        operator=operator))
                continue

            # `in` uses a set precomputed once per constraint before the row
            # loop (see _in_cache above), rather than resolving value_from
            # and rebuilding the stringified allowed list on every row.
            # Evidence shape matches exactly what apply_operator previously
            # produced for `in` — only the lookup mechanism changed.
            if operator == "in":
                if field_value is None:
                    constraint_f.append(finding("row_constraints", FAIL,
                        expected=constraint.get("value_from", ""),
                        observed={"field": field, "value": None, "reason": "field is null"},
                        row_index=idx, path=f"$[{idx}].{field}", operator=operator))
                    continue

                _status, _cached = _in_cache[_con_idx]
                if _status in ("unresolvable", "not_a_list", "non_comparable"):
                    constraint_f.append(finding("row_constraints", UNKNOWN,
                        expected=constraint.get("value_from", ""),
                        observed={"field": field, "value": field_value, "reason": _cached},
                        row_index=idx, path=f"$[{idx}].{field}", operator=operator))
                    continue

                if not is_comparable_scalar(field_value):
                    constraint_f.append(finding("row_constraints", UNKNOWN,
                        expected=constraint.get("value_from", ""),
                        observed={"field": field, "value": field_value,
                                  "reason": "field value is not comparable in v0.1"},
                        row_index=idx, path=f"$[{idx}].{field}", operator=operator))
                    continue

                _expected_list, _allowed_set = _cached
                if str(field_value) not in _allowed_set:
                    constraint_f.append(finding("row_constraints", FAIL,
                        expected=constraint.get("value_from", ""),
                        observed={"field": field, "value": field_value,
                                  "expected_one_of_count": len(_expected_list),
                                  "expected_one_of_sample": _expected_list[:5]},
                        row_index=idx, path=f"$[{idx}].{field}", operator=operator))
                continue

            verdict, detail = apply_operator(operator, field_value, constraint, context)
            if verdict != PASS:
                constraint_f.append(finding("row_constraints", verdict,
                    expected=detail.get("expected",
                             constraint.get("value_from", constraint.get("type", ""))),
                    observed={"field": field, "value": field_value,
                              **{k: v for k, v in detail.items() if k != "expected"}},
                    row_index=idx, path=f"$[{idx}].{field}",
                    operator=operator))

    checks.extend(allowlist_f  or [ok("field_allowlist")])
    checks.extend(required_f   or [ok("required_fields")])
    checks.extend(forbidden_f  or [ok("forbidden_fields")])
    checks.extend(nested_u     or [ok("nested_value")])
    checks.extend(constraint_f or [ok("row_constraints")])

    return emit()


# ── test runner ───────────────────────────────────────────────────────────────

GREEN  = "\033[92m"
RED    = "\033[91m"
YELLOW = "\033[93m"
RESET  = "\033[0m"
BOLD   = "\033[1m"

_BATCHES = [
    ("documented cases",                                      0,           DOC_COUNT),
    ("adversarial batch 1: contract identity & object validity", DOC_COUNT,   DOC_COUNT + 10),
    ("adversarial batch 2: envelope integrity",              DOC_COUNT + 10, DOC_COUNT + 20),
    ("adversarial batch 3: semantic & input_shape",          DOC_COUNT + 20, DOC_COUNT + 31),
    ("adversarial batch 4: contract integrity & bounded JSON walk",
                                                             DOC_COUNT + 31, DOC_COUNT + 38),
    ("adversarial batch 5: meta-tests — invariants & known limitations",
                                                             DOC_COUNT + 38, DOC_COUNT + 45),
    ("adversarial batch 6: equals_field operator + known-limitation controls",
                                                             DOC_COUNT + 45, DOC_COUNT + 58),
    ("adversarial batch 7: malformed-contract crash-vector hardening",
                                                             DOC_COUNT + 58, DOC_COUNT + 62),
    ("adversarial batch 8: explicit-null handling & exact_rows contradictions",
                                                             DOC_COUNT + 62, DOC_COUNT + 68),
    ("adversarial batch 9: in-operator hardening & performance, node-count fixes, hash-aliasing & evidence-safety fixes",
                                                             DOC_COUNT + 68, len(CASES)),
]
_SENTINEL = object()


def run_tests():
    passed = 0
    failed = 0
    batch_idx = 0

    print(f"\n{BOLD}queryguard v0.1 — test run{RESET}\n")

    for i, case in enumerate(CASES):
        if batch_idx < len(_BATCHES) and i == _BATCHES[batch_idx][1]:
            label = _BATCHES[batch_idx][0]
            count = _BATCHES[batch_idx][2] - _BATCHES[batch_idx][1]
            print(f"  {'─' * 70}")
            print(f"  {label} ({count})")
            print(f"  {'─' * 70}")
            batch_idx += 1

        case          = dict(case)
        case_name     = case.pop("case_name")
        exp_verdict   = case.pop("expected_verdict")
        exp_checks    = case.pop("expected_checks", [])
        raw_contract  = case.pop("_raw_contract", None)
        input_override = case.pop("_input_data_override", _SENTINEL)
        assert_output = case.pop("_assert_output", None)

        input_data = input_override if input_override is not _SENTINEL else case
        try:
            contract = (raw_contract if raw_contract is not None
                        else CONTRACTS.get((case.get("contract_id"),
                                            case.get("contract_version"))))
        except TypeError:
            contract = None  # unhashable contract_id/version — will fail at input_metadata

        output = run_check(contract, input_data)
        actual = output["verdict"]

        verdict_ok = actual == exp_verdict
        failing_names = {c["check"] for c in output["checks"] if c["result"] != PASS}
        checks_ok  = (failing_names == set(exp_checks)) if exp_checks \
                     else (not failing_names)
        assert_ok  = assert_output(output) if assert_output else True
        overall    = verdict_ok and checks_ok and assert_ok

        if overall:
            passed += 1
            marker = f"{GREEN}✅{RESET}"
        else:
            failed += 1
            marker = f"{RED}❌{RESET}"

        print(f"\n  {marker}  {case_name}")
        print(f"       expected={exp_verdict:<8}  actual={actual}")

        if not verdict_ok:
            print(f"       {YELLOW}verdict mismatch{RESET}")
        if not checks_ok:
            extra   = failing_names - set(exp_checks)
            missing = set(exp_checks) - failing_names
            if missing:
                print(f"       {YELLOW}expected checks not in findings: {sorted(missing)}{RESET}")
            if extra:
                print(f"       {YELLOW}unexpected checks in findings:   {sorted(extra)}{RESET}")
        if not assert_ok:
            print(f"       {YELLOW}output assertion failed{RESET}")
        if not overall:
            for c in output["checks"]:
                if c["result"] != PASS:
                    row = f" row {c['row_index']}" if c["row_index"] is not None else ""
                    print(f"         {YELLOW}↳ {c['check']}{row} → {c['result']}{RESET}")
                    if c.get("observed"):
                        print(f"           observed: {c['observed']}")
                    if c.get("expected"):
                        print(f"           expected: {c['expected']}")

    total = passed + failed
    adv   = total - DOC_COUNT
    color = GREEN if not failed else RED
    print(f"\n  {'─' * 70}")
    print(f"\n  {color}{BOLD}{passed}/{total} passed{RESET}  "
          f"(documented: {DOC_COUNT}, adversarial: {adv})\n")

    if failed:
        sys.exit(1)


if __name__ == "__main__":
    run_tests()
