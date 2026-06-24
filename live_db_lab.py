"""
queryguard live DB lab
Validates queryguard against real SQLite queries.

Run from the same directory as queryguard.py:
    python live_db_lab.py
"""

import sqlite3
import sys
import os

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import queryguard as qg

GREEN  = "\033[92m"
RED    = "\033[91m"
YELLOW = "\033[93m"
RESET  = "\033[0m"
BOLD   = "\033[1m"

# ── schema ─────────────────────────────────────────────────────────────────────

SCHEMA = """
CREATE TABLE users (
    id              INTEGER PRIMARY KEY,
    email           TEXT    NOT NULL,
    password_hash   TEXT    NOT NULL,
    status          TEXT    NOT NULL,
    failed_attempts INTEGER NOT NULL DEFAULT 0,
    name            TEXT    NOT NULL,
    avatar_url      TEXT,
    created_at      TEXT    NOT NULL
);

CREATE TABLE orders (
    id          INTEGER PRIMARY KEY,
    customer_id INTEGER NOT NULL,
    status      TEXT    NOT NULL,
    total       REAL    NOT NULL,
    created_at  TEXT    NOT NULL,
    updated_at  TEXT    NOT NULL
);

CREATE TABLE invoices (
    id         INTEGER PRIMARY KEY,
    tenant_id  TEXT    NOT NULL,
    account_id TEXT    NOT NULL,
    amount     REAL    NOT NULL,
    status     TEXT    NOT NULL,
    issued_at  TEXT    NOT NULL
);
"""

SEED = """
INSERT INTO users VALUES (1,'alice@example.com','hash_alice','active',0,'Alice',null,'2024-01-01');
INSERT INTO users VALUES (2,'bob@example.com','hash_bob','active',0,'Bob',null,'2024-01-02');

INSERT INTO orders VALUES (101,1,'delivered',49.99,'2024-03-01','2024-03-02');
INSERT INTO orders VALUES (102,1,'pending',22.50,'2024-03-05','2024-03-05');
INSERT INTO orders VALUES (201,2,'pending',300.00,'2024-03-10','2024-03-10');

INSERT INTO invoices VALUES (1001,'tenant_1','acct_1',500.00,'paid','2024-02-01');
INSERT INTO invoices VALUES (1002,'tenant_2','acct_2',840.00,'paid','2024-02-15');
"""

# ── DB setup ───────────────────────────────────────────────────────────────────

def build_db() -> sqlite3.Connection:
    conn = sqlite3.connect(":memory:")
    conn.row_factory = sqlite3.Row
    conn.executescript(SCHEMA)
    conn.executescript(SEED)
    return conn

# ── checked query ──────────────────────────────────────────────────────────────

def checked_query(conn: sqlite3.Connection,
                  contract_id: str,
                  contract_version: str,
                  params: dict,
                  session: dict,
                  sql: str,
                  bindings: tuple = ()) -> tuple[dict, list[dict]]:
    """
    Execute SQL, convert rows to flat dicts, run queryguard.
    Returns (evidence, rows).

    queryguard sees the raw cursor output — no shaping, no filtering.
    This is the required hook position: immediately after query execution,
    before any result transformation.
    """
    cursor = conn.execute(sql, bindings)
    rows   = [dict(row) for row in cursor.fetchall()]

    contract = qg.CONTRACTS.get((contract_id, contract_version))
    evidence = qg.run_check(contract, {
        "contract_id":      contract_id,
        "contract_version": contract_version,
        "params":           params,
        "session":          session,
        "result":           rows,
    })
    return evidence, rows

# ── test runner ────────────────────────────────────────────────────────────────

_passed = 0
_failed = 0


def assert_case(case_name: str,
                evidence: dict,
                expected_verdict: str,
                expected_checks: list[str]) -> bool:
    global _passed, _failed

    actual        = evidence["verdict"]
    verdict_ok    = actual == expected_verdict
    failing_names = {c["check"] for c in evidence["checks"] if c["result"] != qg.PASS}
    checks_ok     = (failing_names == set(expected_checks)) if expected_checks \
                    else (not failing_names)
    overall       = verdict_ok and checks_ok

    if overall:
        _passed += 1
        marker = f"{GREEN}✅{RESET}"
    else:
        _failed += 1
        marker = f"{RED}❌{RESET}"

    print(f"  {marker}  {case_name}")
    print(f"       verdict={actual:<8}  hash={evidence['evidence_hash'][:24]}...")

    if not verdict_ok:
        print(f"       {YELLOW}expected verdict={expected_verdict}, got={actual}{RESET}")
    if not checks_ok:
        extra   = failing_names - set(expected_checks)
        missing = set(expected_checks) - failing_names
        if missing:
            print(f"       {YELLOW}missing checks: {sorted(missing)}{RESET}")
        if extra:
            print(f"       {YELLOW}extra checks:   {sorted(extra)}{RESET}")
    if not overall:
        for c in evidence["checks"]:
            if c["result"] != qg.PASS:
                print(f"         {YELLOW}↳ {c['check']} → {c['result']}{RESET}")
                if c.get("observed"):
                    print(f"           observed: {c['observed']}")

    return overall


# ── live DB cases ──────────────────────────────────────────────────────────────

def run_live_cases(conn: sqlite3.Connection):
    print(f"\n  {'─' * 70}")
    print(f"  live DB cases (9)")
    print(f"  {'─' * 70}\n")

    # 1. Login clean
    evidence, rows = checked_query(
        conn, "login_lookup", "0.1.0",
        params={"email": "alice@example.com"}, session={},
        sql="SELECT id, email, password_hash, status, failed_attempts "
            "FROM users WHERE email = ?",
        bindings=("alice@example.com",),
    )
    assert_case("DB-01: login clean", evidence, qg.PASS, [])

    # 2. Login tautology — intentionally broken query simulating OR 1=1
    evidence, rows = checked_query(
        conn, "login_lookup", "0.1.0",
        params={"email": "alice@example.com"}, session={},
        sql="SELECT id, email, password_hash, status, failed_attempts "
            "FROM users WHERE email = ? OR 1=1",
        bindings=("alice@example.com",),
    )
    assert_case(
        "DB-02: login tautology (OR 1=1 widens result)",
        evidence, qg.FAIL, ["cardinality", "row_constraints"],
    )

    # 3. Profile clean
    evidence, rows = checked_query(
        conn, "user_profile_lookup", "0.1.0",
        params={"user_id": 1}, session={},
        sql="SELECT id, name, email, avatar_url, created_at "
            "FROM users WHERE id = ?",
        bindings=(1,),
    )
    assert_case("DB-03: profile clean", evidence, qg.PASS, [])

    # 4. Profile wrong row — query hardcoded to id=2 but params claim id=1
    evidence, rows = checked_query(
        conn, "user_profile_lookup", "0.1.0",
        params={"user_id": 1}, session={},
        sql="SELECT id, name, email, avatar_url, created_at "
            "FROM users WHERE id = 2",
        bindings=(),
    )
    assert_case(
        "DB-04: profile wrong row (predicate mismatch catches it)",
        evidence, qg.FAIL, ["row_constraints"],
    )

    # 5. Profile forbidden column — query accidentally selects password_hash
    evidence, rows = checked_query(
        conn, "user_profile_lookup", "0.1.0",
        params={"user_id": 1}, session={},
        sql="SELECT id, name, email, avatar_url, created_at, password_hash "
            "FROM users WHERE id = ?",
        bindings=(1,),
    )
    assert_case(
        "DB-05: profile forbidden column (password_hash leaks)",
        evidence, qg.FAIL, ["field_allowlist", "forbidden_fields"],
    )

    # 6. Orders clean
    evidence, rows = checked_query(
        conn, "order_list_by_user", "0.1.0",
        params={}, session={"user_id": 1},
        sql="SELECT id, customer_id, status, total, created_at, updated_at "
            "FROM orders WHERE customer_id = ?",
        bindings=(1,),
    )
    assert_case("DB-06: orders clean", evidence, qg.PASS, [])

    # 7. Orders missing predicate — returns all customers' orders
    evidence, rows = checked_query(
        conn, "order_list_by_user", "0.1.0",
        params={}, session={"user_id": 1},
        sql="SELECT id, customer_id, status, total, created_at, updated_at "
            "FROM orders",
        bindings=(),
    )
    assert_case(
        "DB-07: orders missing WHERE predicate (all rows returned)",
        evidence, qg.FAIL, ["row_constraints"],
    )

    # 8. Invoice clean — scoped by id AND tenant_id
    evidence, rows = checked_query(
        conn, "tenant_invoice_lookup", "0.1.0",
        params={"invoice_id": 1001}, session={"tenant_id": "tenant_1"},
        sql="SELECT id, tenant_id, account_id, amount, status, issued_at "
            "FROM invoices WHERE id = ? AND tenant_id = ?",
        bindings=(1001, "tenant_1"),
    )
    assert_case("DB-08: invoice clean", evidence, qg.PASS, [])

    # 9. Invoice missing tenant predicate — returns tenant_2's invoice to tenant_1 session
    evidence, rows = checked_query(
        conn, "tenant_invoice_lookup", "0.1.0",
        params={"invoice_id": 1002}, session={"tenant_id": "tenant_1"},
        sql="SELECT id, tenant_id, account_id, amount, status, issued_at "
            "FROM invoices WHERE id = ?",
        bindings=(1002,),
    )
    assert_case(
        "DB-09: invoice missing tenant predicate (cross-tenant row returned)",
        evidence, qg.FAIL, ["row_constraints"],
    )


# ── adapter-risk demo ──────────────────────────────────────────────────────────

def run_adapter_risk_demo(conn: sqlite3.Connection):
    print(f"\n  {'─' * 70}")
    print(f"  adapter-risk demonstration")
    print(f"  {'─' * 70}\n")

    print(f"  {YELLOW}ADAPTER-RISK{RESET}: queryguard cannot detect violations hidden before verification.\n")
    print("  Scenario: SQL selects password_hash. Adapter strips it before queryguard sees it.\n")

    # What SQL actually returns (includes forbidden column)
    cursor = conn.execute(
        "SELECT id, name, email, avatar_url, created_at, password_hash "
        "FROM users WHERE id = ?", (1,)
    )
    raw_rows = [dict(row) for row in cursor.fetchall()]
    print(f"  Raw DB result (what SQL returned):")
    print(f"    columns: {list(raw_rows[0].keys())}")
    print(f"    password_hash present: {'password_hash' in raw_rows[0]}\n")

    # Adapter strips the forbidden column before calling queryguard
    shaped_rows = [{k: v for k, v in row.items() if k != "password_hash"}
                   for row in raw_rows]

    contract = qg.CONTRACTS.get(("user_profile_lookup", "0.1.0"))
    evidence = qg.run_check(contract, {
        "contract_id":      "user_profile_lookup",
        "contract_version": "0.1.0",
        "params":           {"user_id": 1},
        "session":          {},
        "result":           shaped_rows,
    })

    print(f"  Shaped result (what queryguard received):")
    print(f"    columns: {list(shaped_rows[0].keys())}")
    print(f"    password_hash present: {'password_hash' in shaped_rows[0]}\n")

    print(f"  queryguard verdict: {evidence['verdict']}")
    print(f"  queryguard says: PASS — but the database returned a forbidden column.")
    print(f"\n  {YELLOW}Rule:{RESET} queryguard must sit immediately after query execution")
    print(f"  and before any result shaping, filtering, serialization, or response mapping.")
    print(f"  Adapter shaping before verification defeats the check.\n")


# ── main ───────────────────────────────────────────────────────────────────────

def main():
    print(f"\n{BOLD}queryguard live DB lab{RESET}")
    print(f"  SQLite in-memory  |  real SQL  |  real rows  |  queryguard\n")

    conn = build_db()

    run_live_cases(conn)
    run_adapter_risk_demo(conn)

    total = _passed + _failed
    color = GREEN if not _failed else RED
    print(f"  {'─' * 70}")
    print(f"\n  {color}{BOLD}{_passed}/{total} live cases passed{RESET}\n")

    if _failed:
        sys.exit(1)


if __name__ == "__main__":
    main()
