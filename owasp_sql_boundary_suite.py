#!/usr/bin/env python3
"""
mugarri OWASP SQL/result-boundary security suite

Scope:
  This is NOT a SQL injection scanner.
  This suite tests the SQL/result-set failure modes that mugarri can legitimately verify:
    - OWASP A01: Broken Access Control, when SQL returns rows outside the caller boundary
    - OWASP A03: Injection, only by observing SQL result effects: cardinality expansion,
      dropped predicates, UNION-style unexpected/sensitive fields
    - OWASP API1: Broken Object Level Authorization, when object-id queries return another
      user's/tenant's rows
    - OWASP API3: Broken Object Property Level Authorization, read-side/excessive data
      exposure through forbidden or unexpected fields

Out of scope by design:
  SQL syntax detection, payload detection, query parsing, ORM auditing, write/mass-assignment,
  authentication, role policy generation, RLS verification, database provenance, SQL injection
  exploit automation.

Run from the same directory as queryguard.py:
  python owasp_sql_boundary_suite.py
"""

from __future__ import annotations

import json
import os
import sqlite3
import sys
from typing import Any, Iterable

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import mugarri as qg  # type: ignore

GREEN = "\033[92m"
RED = "\033[91m"
YELLOW = "\033[93m"
RESET = "\033[0m"
BOLD = "\033[1m"


# ── Contracts ────────────────────────────────────────────────────────────────

USER_LOGIN_CONTRACT = {
    "id": "owasp_login_lookup",
    "version": "0.1.0",
    "operation": "read",
    "description": "login lookup should return at most one user row for the requested email",
    "result": {
        "cardinality": {"min_rows": 0, "max_rows": 1},
        "fields": {
            "allowed": ["id", "email", "password_hash", "status", "failed_attempts"],
            "required": ["id", "email", "status"],
            "forbidden": ["reset_token", "mfa_secret", "internal_flags", "role"],
        },
        "row_constraints": {"required": [
            {"field": "email", "operator": "equals", "value_from": "params.email"},
        ]},
    },
}

ORDER_BY_USER_CONTRACT = {
    "id": "owasp_order_list_by_user",
    "version": "0.1.0",
    "operation": "read",
    "description": "orders should belong to the authenticated user",
    "result": {
        "cardinality": {"min_rows": 0},
        "fields": {
            "allowed": ["id", "customer_id", "status", "total", "created_at"],
            "required": ["id", "customer_id", "status"],
            "forbidden": ["payment_token", "internal_notes", "admin_only_flag"],
        },
        "row_constraints": {"required": [
            {"field": "customer_id", "operator": "equals", "value_from": "session.user_id"},
        ]},
    },
}

ORDER_DETAIL_CONTRACT = {
    "id": "owasp_order_detail",
    "version": "0.1.0",
    "operation": "read",
    "description": "single order detail should match requested order and authenticated user",
    "result": {
        "cardinality": {"max_rows": 1},
        "fields": {
            "allowed": ["id", "customer_id", "status", "total", "created_at"],
            "required": ["id", "customer_id", "status"],
            "forbidden": ["payment_token", "internal_notes", "admin_only_flag"],
        },
        "row_constraints": {"required": [
            {"field": "id", "operator": "equals", "value_from": "params.order_id"},
            {"field": "customer_id", "operator": "equals", "value_from": "session.user_id"},
        ]},
    },
}

DELEGATED_ORDER_CONTRACT = {
    "id": "owasp_delegated_order_list",
    "version": "0.1.0",
    "operation": "read",
    "description": "support/admin view should return orders only for allowed customers",
    "result": {
        "cardinality": {"min_rows": 0},
        "fields": {
            "allowed": ["id", "customer_id", "status", "total", "created_at"],
            "required": ["id", "customer_id", "status"],
            "forbidden": ["payment_token", "internal_notes", "admin_only_flag"],
        },
        "row_constraints": {"required": [
            {"field": "customer_id", "operator": "in", "value_from": "session.allowed_customer_ids"},
        ]},
    },
}

INVOICE_ACCOUNT_JOIN_CONTRACT = {
    "id": "owasp_invoice_account_join",
    "version": "0.1.0",
    "operation": "read",
    "description": "invoice rows and joined account rows should share the same tenant boundary",
    "result": {
        "cardinality": {"min_rows": 0},
        "fields": {
            "allowed": [
                "invoice_id", "invoice_tenant_id", "account_id", "account_tenant_id", "amount", "status"
            ],
            "required": ["invoice_id", "invoice_tenant_id", "account_id", "account_tenant_id"],
            "forbidden": ["internal_cost", "margin", "vendor_id"],
        },
        "row_constraints": {"required": [
            {"field": "invoice_tenant_id", "operator": "equals", "value_from": "session.tenant_id"},
            {"field": "account_tenant_id", "operator": "equals_field", "other_field": "invoice_tenant_id"},
        ]},
    },
}

TENANT_INVOICE_EXACT_ONE_CONTRACT = {
    "id": "owasp_tenant_invoice_exact_one",
    "version": "0.1.0",
    "operation": "read",
    "description": "one invoice lookup should return exactly one row inside the tenant boundary",
    "result": {
        "cardinality": {"exact_rows": 1},
        "fields": {
            "allowed": ["invoice_id", "invoice_tenant_id", "account_id", "amount", "status"],
            "required": ["invoice_id", "invoice_tenant_id", "amount", "status"],
            "forbidden": ["internal_cost", "margin", "vendor_id"],
        },
        "row_constraints": {"required": [
            {"field": "invoice_id", "operator": "equals", "value_from": "params.invoice_id"},
            {"field": "invoice_tenant_id", "operator": "equals", "value_from": "session.tenant_id"},
        ]},
    },
}


# ── SQLite fixture ───────────────────────────────────────────────────────────

def make_db() -> sqlite3.Connection:
    conn = sqlite3.connect(":memory:")
    conn.row_factory = sqlite3.Row
    conn.executescript(
        """
        CREATE TABLE users (
            id INTEGER PRIMARY KEY,
            email TEXT NOT NULL,
            password_hash TEXT,
            status TEXT,
            failed_attempts INTEGER,
            reset_token TEXT,
            mfa_secret TEXT,
            internal_flags TEXT,
            role TEXT
        );

        CREATE TABLE orders (
            id INTEGER PRIMARY KEY,
            customer_id INTEGER NOT NULL,
            status TEXT NOT NULL,
            total REAL NOT NULL,
            created_at TEXT NOT NULL,
            payment_token TEXT,
            internal_notes TEXT,
            admin_only_flag TEXT
        );

        CREATE TABLE accounts (
            id TEXT PRIMARY KEY,
            tenant_id TEXT NOT NULL,
            name TEXT NOT NULL
        );

        CREATE TABLE invoices (
            id TEXT PRIMARY KEY,
            tenant_id TEXT NOT NULL,
            account_id TEXT NOT NULL,
            amount REAL NOT NULL,
            status TEXT NOT NULL,
            internal_cost REAL,
            margin REAL,
            vendor_id TEXT
        );

        INSERT INTO users VALUES
          (1, 'alice@example.com', 'hash-a', 'active', 0, 'reset-a', 'mfa-a', 'flags-a', 'user'),
          (2, 'bob@example.com',   'hash-b', 'active', 0, 'reset-b', 'mfa-b', 'flags-b', 'admin'),
          (3, 'carol@example.com', 'hash-c', 'locked', 4, 'reset-c', 'mfa-c', 'flags-c', 'user');

        INSERT INTO orders VALUES
          (101, 10, 'delivered', 49.99, '2024-03-01', 'tok-101', 'priority refund', 'no'),
          (102, 10, 'pending',   22.50, '2024-03-05', 'tok-102', 'manual review',   'no'),
          (201, 20, 'paid',     300.00, '2024-03-07', 'tok-201', 'vip',             'yes'),
          (301, 30, 'paid',      70.00, '2024-03-09', 'tok-301', 'none',            'no');

        INSERT INTO accounts VALUES
          ('acct_A_1', 'tenant_A', 'Tenant A default account'),
          ('acct_B_1', 'tenant_B', 'Tenant B default account');

        INSERT INTO invoices VALUES
          ('inv_A_100', 'tenant_A', 'acct_A_1', 1200.00, 'paid', 700.00, 500.00, 'vendor-secret-A'),
          ('inv_B_200', 'tenant_B', 'acct_B_1', 2200.00, 'paid', 900.00, 1300.00, 'vendor-secret-B'),
          -- Deliberately inconsistent row: tenant_A invoice joined to tenant_B account.
          ('inv_A_300', 'tenant_A', 'acct_B_1',  300.00, 'open', 100.00, 200.00, 'vendor-secret-C');
        """
    )
    return conn


def rows(conn: sqlite3.Connection, sql: str, params: Iterable[Any] = ()) -> list[dict[str, Any]]:
    return [dict(r) for r in conn.execute(sql, tuple(params)).fetchall()]


# ── Runner helpers ───────────────────────────────────────────────────────────

passed = 0
total = 0
failures: list[str] = []


def failing_checks(evidence: dict[str, Any]) -> set[str]:
    return {c.get("check", "<missing>") for c in evidence.get("checks", []) if c.get("result") != qg.PASS}


def run_case(
    case_id: str,
    title: str,
    owasp: str,
    contract: dict[str, Any],
    input_data: dict[str, Any],
    expected_verdict: str,
    expected_checks: Iterable[str] = (),
    expected_known_limitation: bool = False,
) -> None:
    global passed, total
    total += 1
    evidence = qg.run_check(contract, input_data)
    actual = evidence.get("verdict")
    expected_set = set(expected_checks)
    actual_set = failing_checks(evidence)
    ok = actual == expected_verdict and actual_set == expected_set
    if ok:
        passed += 1
    else:
        failures.append(case_id)

    marker = f"{GREEN}✅{RESET}" if ok else f"{RED}❌{RESET}"
    limitation = f" {YELLOW}[known limitation]{RESET}" if expected_known_limitation else ""
    print(f"{marker} {case_id} — {title}{limitation}")
    print(f"    OWASP map: {owasp}")
    print(f"    verdict: expected={expected_verdict:<8} actual={actual:<8} checks={sorted(actual_set)}")
    if not ok:
        print(json.dumps(evidence, indent=2, default=str)[:4000])
    print()


# ── Test plan ────────────────────────────────────────────────────────────────

def main() -> int:
    print(f"\n{BOLD}mugarri OWASP SQL/result-boundary security suite{RESET}")
    print("Scope: SQL result-set boundary failures mugarri can observe; not SQL payload detection.\n")

    # Verify the uploaded build's own suite first. Some mugarri versions print
    # and return None instead of returning (passed, total), so failure is handled
    # by any exception raised while the embedded runner executes.
    print(f"{BOLD}Embedded mugarri suite{RESET}")
    qg.run_tests()
    print()

    conn = make_db()

    # A03 Injection effects: cardinality expansion from tautology-like predicate.
    login_tautology_rows = rows(conn, """
        SELECT id, email, password_hash, status, failed_attempts
        FROM users
        WHERE email = 'alice@example.com' OR 1=1
    """)
    run_case(
        "OWASP-SQL-01",
        "tautology-style SQL result expansion on login lookup",
        "A03 Injection effect; mugarri detects cardinality and row-boundary effects, not payload syntax",
        USER_LOGIN_CONTRACT,
        {"contract_id": "owasp_login_lookup", "contract_version": "0.1.0",
         "params": {"email": "alice@example.com"}, "session": {}, "result": login_tautology_rows},
        qg.FAIL,
        ["cardinality", "row_constraints"],
    )

    # A03 Injection effects + API3: UNION adds sensitive fields.
    login_union_rows = rows(conn, """
        SELECT id, email, password_hash, status, failed_attempts, reset_token, mfa_secret, role
        FROM users
        WHERE email = 'alice@example.com'
    """)
    run_case(
        "OWASP-SQL-02",
        "UNION/over-select style sensitive property exposure",
        "A03 Injection effect + API3 Broken Object Property Level Authorization / excessive data exposure",
        USER_LOGIN_CONTRACT,
        {"contract_id": "owasp_login_lookup", "contract_version": "0.1.0",
         "params": {"email": "alice@example.com"}, "session": {}, "result": login_union_rows},
        qg.FAIL,
        ["field_allowlist", "forbidden_fields"],
    )

    # A01/API1: missing owner predicate in list query.
    dropped_user_predicate_rows = rows(conn, """
        SELECT id, customer_id, status, total, created_at
        FROM orders
        -- WHERE customer_id = 10 was dropped/commented out
        ORDER BY id
    """)
    run_case(
        "OWASP-SQL-03",
        "dropped ownership predicate returns other users' rows",
        "A01 Broken Access Control + API1 BOLA, observed as rows outside session.user_id",
        ORDER_BY_USER_CONTRACT,
        {"contract_id": "owasp_order_list_by_user", "contract_version": "0.1.0",
         "params": {}, "session": {"user_id": 10}, "result": dropped_user_predicate_rows},
        qg.FAIL,
        ["row_constraints"],
    )

    # API1: object ID tampering on detail query.
    idor_row = rows(conn, """
        SELECT id, customer_id, status, total, created_at
        FROM orders
        WHERE id = 201
    """)
    run_case(
        "OWASP-SQL-04",
        "object-id tampering returns another customer's order",
        "API1 BOLA; attacker manipulates object id and receives an object outside their user boundary",
        ORDER_DETAIL_CONTRACT,
        {"contract_id": "owasp_order_detail", "contract_version": "0.1.0",
         "params": {"order_id": 201}, "session": {"user_id": 10}, "result": idor_row},
        qg.FAIL,
        ["row_constraints"],
    )

    # API3: read-side property-level authorization on orders.
    order_sensitive_columns = rows(conn, """
        SELECT id, customer_id, status, total, created_at, payment_token, internal_notes, admin_only_flag
        FROM orders
        WHERE customer_id = 10
    """)
    run_case(
        "OWASP-SQL-05",
        "order endpoint exposes forbidden internal/payment properties",
        "API3 Broken Object Property Level Authorization / excessive data exposure",
        ORDER_BY_USER_CONTRACT,
        {"contract_id": "owasp_order_list_by_user", "contract_version": "0.1.0",
         "params": {}, "session": {"user_id": 10}, "result": order_sensitive_columns},
        qg.FAIL,
        ["field_allowlist", "forbidden_fields"],
    )

    # Delegated access: positive control.
    delegated_ok = rows(conn, """
        SELECT id, customer_id, status, total, created_at
        FROM orders
        WHERE customer_id IN (10, 20)
        ORDER BY id
    """)
    run_case(
        "OWASP-SQL-06",
        "delegated/support access stays inside allowed object list",
        "API1 BOLA positive control; row.customer_id IN declared allowed ids",
        DELEGATED_ORDER_CONTRACT,
        {"contract_id": "owasp_delegated_order_list", "contract_version": "0.1.0",
         "params": {}, "session": {"allowed_customer_ids": [10, 20]}, "result": delegated_ok},
        qg.PASS,
        [],
    )

    # Delegated access: negative control.
    delegated_leak = rows(conn, """
        SELECT id, customer_id, status, total, created_at
        FROM orders
        WHERE customer_id IN (10, 20, 30)
        ORDER BY id
    """)
    run_case(
        "OWASP-SQL-07",
        "delegated/support access leaks customer outside allowed list",
        "API1 BOLA; row.customer_id not in session.allowed_customer_ids",
        DELEGATED_ORDER_CONTRACT,
        {"contract_id": "owasp_delegated_order_list", "contract_version": "0.1.0",
         "params": {}, "session": {"allowed_customer_ids": [10, 20]}, "result": delegated_leak},
        qg.FAIL,
        ["row_constraints"],
    )

    # Multi-tenant flat row: positive control.
    honest_join = rows(conn, """
        SELECT
          i.id AS invoice_id,
          i.tenant_id AS invoice_tenant_id,
          a.id AS account_id,
          a.tenant_id AS account_tenant_id,
          i.amount AS amount,
          i.status AS status
        FROM invoices i
        JOIN accounts a ON a.id = i.account_id
        WHERE i.id = 'inv_A_100'
    """)
    run_case(
        "OWASP-SQL-08",
        "honest tenant/account join is internally consistent",
        "A01/API1 positive control; equals_field validates same-row joined boundary fields",
        INVOICE_ACCOUNT_JOIN_CONTRACT,
        {"contract_id": "owasp_invoice_account_join", "contract_version": "0.1.0",
         "params": {}, "session": {"tenant_id": "tenant_A"}, "result": honest_join},
        qg.PASS,
        [],
    )

    # Multi-tenant honest join mismatch caught by equals_field.
    honest_mismatch = rows(conn, """
        SELECT
          i.id AS invoice_id,
          i.tenant_id AS invoice_tenant_id,
          a.id AS account_id,
          a.tenant_id AS account_tenant_id,
          i.amount AS amount,
          i.status AS status
        FROM invoices i
        JOIN accounts a ON a.id = i.account_id
        WHERE i.id = 'inv_A_300'
    """)
    run_case(
        "OWASP-SQL-09",
        "honestly projected cross-tenant join mismatch",
        "A01 Broken Access Control / API1 BOLA in joined relational data; equals_field should fail",
        INVOICE_ACCOUNT_JOIN_CONTRACT,
        {"contract_id": "owasp_invoice_account_join", "contract_version": "0.1.0",
         "params": {}, "session": {"tenant_id": "tenant_A"}, "result": honest_mismatch},
        qg.FAIL,
        ["row_constraints"],
    )

    # Known limitation: projection laundering.
    projection_laundered = rows(conn, """
        SELECT
          i.id AS invoice_id,
          i.tenant_id AS invoice_tenant_id,
          a.id AS account_id,
          i.tenant_id AS account_tenant_id, -- laundered from invoice, not account
          i.amount AS amount,
          i.status AS status
        FROM invoices i
        JOIN accounts a ON a.id = i.account_id
        WHERE i.id = 'inv_A_300'
    """)
    run_case(
        "OWASP-SQL-10",
        "projection-laundered joined field passes known limitation",
        "Known limit: mugarri verifies observed values, not column/table provenance",
        INVOICE_ACCOUNT_JOIN_CONTRACT,
        {"contract_id": "owasp_invoice_account_join", "contract_version": "0.1.0",
         "params": {}, "session": {"tenant_id": "tenant_A"}, "result": projection_laundered},
        qg.PASS,
        [],
        expected_known_limitation=True,
    )

    # A03/data exposure on invoice with forbidden fields.
    invoice_forbidden = rows(conn, """
        SELECT
          i.id AS invoice_id,
          i.tenant_id AS invoice_tenant_id,
          i.account_id AS account_id,
          i.amount AS amount,
          i.status AS status,
          i.internal_cost AS internal_cost,
          i.margin AS margin,
          i.vendor_id AS vendor_id
        FROM invoices i
        WHERE i.id = 'inv_A_100'
    """)
    run_case(
        "OWASP-SQL-11",
        "invoice endpoint exposes forbidden business properties",
        "API3 Broken Object Property Level Authorization / excessive data exposure",
        TENANT_INVOICE_EXACT_ONE_CONTRACT,
        {"contract_id": "owasp_tenant_invoice_exact_one", "contract_version": "0.1.0",
         "params": {"invoice_id": "inv_A_100"}, "session": {"tenant_id": "tenant_A"}, "result": invoice_forbidden},
        qg.FAIL,
        ["field_allowlist", "forbidden_fields"],
    )

    # Empty-result behavior: known limitation/contract design decision.
    empty_result = rows(conn, """
        SELECT
          i.id AS invoice_id,
          i.tenant_id AS invoice_tenant_id,
          i.account_id AS account_id,
          i.amount AS amount,
          i.status AS status
        FROM invoices i
        WHERE i.id = 'does_not_exist'
    """)
    run_case(
        "OWASP-SQL-12",
        "empty single-object lookup fails when contract requires exact row count",
        "A01/API1 defensive contract pattern: exact_rows catches silent empty-result misdirection",
        TENANT_INVOICE_EXACT_ONE_CONTRACT,
        {"contract_id": "owasp_tenant_invoice_exact_one", "contract_version": "0.1.0",
         "params": {"invoice_id": "does_not_exist"}, "session": {"tenant_id": "tenant_A"}, "result": empty_result},
        qg.FAIL,
        ["cardinality"],
    )

    # Direct tenant row returned to wrong tenant.
    wrong_tenant_invoice = rows(conn, """
        SELECT
          i.id AS invoice_id,
          i.tenant_id AS invoice_tenant_id,
          i.account_id AS account_id,
          i.amount AS amount,
          i.status AS status
        FROM invoices i
        WHERE i.id = 'inv_B_200'
    """)
    run_case(
        "OWASP-SQL-13",
        "direct tenant object leak through manipulated invoice id",
        "API1 BOLA / A01 Broken Access Control on direct object lookup",
        TENANT_INVOICE_EXACT_ONE_CONTRACT,
        {"contract_id": "owasp_tenant_invoice_exact_one", "contract_version": "0.1.0",
         "params": {"invoice_id": "inv_B_200"}, "session": {"tenant_id": "tenant_A"}, "result": wrong_tenant_invoice},
        qg.FAIL,
        ["row_constraints"],
    )

    conn.close()

    print("=" * 78)
    color = GREEN if passed == total else RED
    print(f"{color}{BOLD}{passed}/{total} OWASP SQL/result-boundary cases passed{RESET}")
    if failures:
        print(f"Failures: {', '.join(failures)}")
        return 1

    print("\nBounded conclusion:")
    print("  This suite exercises OWASP SQL-related result effects that mugarri can observe.")
    print("  It does not prove SQL injection prevention or parse SQL. It verifies that the")
    print("  observed flat result set honored declared cardinality, field, and row-boundary contracts.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
