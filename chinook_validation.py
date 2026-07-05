"""
mugarri external validation — Chinook sample database

Target: lerocha/chinook-database (github.com/lerocha/chinook-database)
  The canonical, widely-used public sample database. Not a security
  training target — no disclosed vulnerabilities. This validation answers
  a different question than the railsgoat validation:

    railsgoat_validation.py asks: does mugarri catch a real, documented,
      disclosed vulnerability class in an external target?

    this script asks: does mugarri's engine — cardinality, field rules,
      equals_field — hold up against real, organically messy relational
      data it was never designed around, with real names, real Unicode,
      real nulls, and a real multi-hop join chain?

Both questions matter. They are not the same question, and this script
does not claim to be the first kind of validation.

Real schema, queried directly from the actual Chinook_Sqlite.sqlite file
shipped in the cited repository:

    Customer.SupportRepId  -> Employee.EmployeeId
    Invoice.CustomerId     -> Customer.CustomerId

This is a genuine three-table relational chain already present in the
real schema — not an invented tenant_id. It expresses a real business
rule that a real CRM would enforce: a support rep should only see
invoices for customers assigned to them. Chinook itself enforces
nothing; the boundary is real, the enforcement is what mugarri checks.

All customer names, countries, invoice totals, and employee assignments
in this script are the actual seeded values in the real database file,
queried live — not fabricated.
"""

import sqlite3
import sys
import os

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import mugarri as qg

GREEN  = "\033[92m"
RED    = "\033[91m"
YELLOW = "\033[93m"
RESET  = "\033[0m"
BOLD   = "\033[1m"

CHINOOK_PATH = os.path.join(
    os.path.dirname(os.path.abspath(__file__)),
    "..", "chinook-database", "ChinookDatabase", "DataSources",
    "Chinook_Sqlite.sqlite",
)


def connect():
    conn = sqlite3.connect(CHINOOK_PATH)
    conn.row_factory = sqlite3.Row
    return conn


# Contract: a support rep requesting a customer's invoices should only
# receive invoices belonging to customers assigned to that rep.
REP_INVOICE_CONTRACT = {
    "id": "rep_invoice_lookup",
    "version": "0.1.0",
    "operation": "read",
    "description": "invoices for a customer, scoped to the requesting support rep",
    "result": {
        "cardinality": {"min_rows": 0},
        "fields": {
            "allowed": ["invoice_id", "customer_id", "customer_rep_id",
                        "billing_country", "total"],
            "required": ["invoice_id", "customer_id", "total"],
        },
        "row_constraints": {"required": [
            {"field": "customer_rep_id", "operator": "equals",
             "value_from": "session.requesting_rep_id"},
        ]},
    },
}

passed = 0
total = 0


def check(name, evidence, expected_verdict, expected_checks=None):
    global passed, total
    total += 1
    actual = evidence["verdict"]
    failing = {c["check"] for c in evidence["checks"] if c["result"] != qg.PASS}
    checks_ok = (failing == set(expected_checks)) if expected_checks is not None \
                else (not failing)
    ok = actual == expected_verdict and checks_ok
    if ok:
        passed += 1
    marker = f"{GREEN}✅{RESET}" if ok else f"{RED}❌{RESET}"
    print(f"  {marker}  {name}")
    print(f"       verdict={actual:<8} expected={expected_verdict}")
    for c in evidence["checks"]:
        if c["result"] != qg.PASS:
            print(f"         -> {c['check']}: {c['result']}  {c.get('observed')}")
    print()
    return ok


def main():
    print(f"\n{BOLD}mugarri external validation — Chinook sample database{RESET}")
    print(f"Target: github.com/lerocha/chinook-database (real data, queried live)")
    print(f"Boundary tested: Invoice -> Customer -> Employee (real FK chain,")
    print(f"not an invented tenant_id)\n")

    conn = connect()

    print(f"{BOLD}Case 1 — honest, correctly scoped join{RESET}")
    print(f"Jane Peacock (EmployeeId=3) requests invoices for CustomerId=1")
    print(f"(Luís Gonçalves), who is genuinely assigned to her.\n")

    rows = [dict(r) for r in conn.execute("""
        SELECT
            i.InvoiceId    AS invoice_id,
            i.CustomerId   AS customer_id,
            c.SupportRepId AS customer_rep_id,
            i.BillingCountry AS billing_country,
            i.Total        AS total
        FROM Invoice i
        JOIN Customer c ON c.CustomerId = i.CustomerId
        WHERE i.CustomerId = 1
    """).fetchall()]
    print(f"  {len(rows)} real invoice rows returned. First row: {rows[0]}\n")

    ev = qg.run_check(REP_INVOICE_CONTRACT, {
        "contract_id": "rep_invoice_lookup", "contract_version": "0.1.0",
        "params": {}, "session": {"requesting_rep_id": 3},
        "result": rows,
    })
    check("mugarri verdict — Jane requesting her own customer's invoices", ev, qg.PASS)

    print(f"{BOLD}Case 2 — cross-rep boundary violation, real data{RESET}")
    print(f"Margaret Park (EmployeeId=4) requests the SAME invoices for")
    print(f"CustomerId=1 — but Luís is genuinely assigned to Jane, not Margaret.\n")

    ev2 = qg.run_check(REP_INVOICE_CONTRACT, {
        "contract_id": "rep_invoice_lookup", "contract_version": "0.1.0",
        "params": {}, "session": {"requesting_rep_id": 4},
        "result": rows,  # same real rows, different requesting rep
    })
    check("mugarri verdict — Margaret requesting Jane's customer's invoices",
          ev2, qg.FAIL, ["row_constraints"])

    print(f"{BOLD}Case 3 — dropped join predicate (real multi-customer mix){RESET}")
    print(f"Query drops the CustomerId filter entirely, returning one real invoice")
    print(f"per customer across three different customers assigned to three")
    print(f"different real reps in one result set.\n")

    mixed_rows = [dict(r) for r in conn.execute("""
        SELECT
            i.InvoiceId      AS invoice_id,
            i.CustomerId     AS customer_id,
            c.SupportRepId   AS customer_rep_id,
            i.BillingCountry AS billing_country,
            i.Total          AS total
        FROM Invoice i
        JOIN Customer c ON c.CustomerId = i.CustomerId
        WHERE i.InvoiceId IN (
            SELECT MIN(InvoiceId) FROM Invoice WHERE CustomerId IN (1, 2, 4)
            GROUP BY CustomerId
        )
    """).fetchall()]
    print(f"  Real mixed-customer rows (one per customer, three different reps): {mixed_rows}\n")

    ev3 = qg.run_check(REP_INVOICE_CONTRACT, {
        "contract_id": "rep_invoice_lookup", "contract_version": "0.1.0",
        "params": {}, "session": {"requesting_rep_id": 3},  # Jane
        "result": mixed_rows,
    })
    check("mugarri verdict — dropped predicate returns other reps' customers",
          ev3, qg.FAIL, ["row_constraints"])

    print(f"{BOLD}Case 4 — honest three-table join, equals_field on real data{RESET}")
    print(f"Extended contract: verify the joined Employee row's own EmployeeId")
    print(f"actually matches the Customer's SupportRepId — a real cross-table")
    print(f"consistency check on genuine joined data, not synthetic rows.\n")

    three_way_contract = {
        **REP_INVOICE_CONTRACT,
        "id": "rep_invoice_three_way",
        "result": {
            **REP_INVOICE_CONTRACT["result"],
            "fields": {
                "allowed": ["invoice_id", "customer_id", "customer_rep_id",
                            "employee_id", "total"],
                "required": ["invoice_id", "customer_id", "total"],
            },
            "row_constraints": {"required": [
                {"field": "customer_rep_id", "operator": "equals",
                 "value_from": "session.requesting_rep_id"},
                {"field": "employee_id", "operator": "equals_field",
                 "other_field": "customer_rep_id"},
            ]},
        },
    }

    honest_rows = [dict(r) for r in conn.execute("""
        SELECT
            i.InvoiceId    AS invoice_id,
            i.CustomerId   AS customer_id,
            c.SupportRepId AS customer_rep_id,
            e.EmployeeId   AS employee_id,
            i.Total        AS total
        FROM Invoice i
        JOIN Customer c ON c.CustomerId = i.CustomerId
        JOIN Employee e ON e.EmployeeId = c.SupportRepId
        WHERE i.CustomerId = 1
        LIMIT 1
    """).fetchall()]
    print(f"  Real three-table joined row: {honest_rows[0]}\n")

    ev4 = qg.run_check(three_way_contract, {
        "contract_id": "rep_invoice_three_way", "contract_version": "0.1.0",
        "params": {}, "session": {"requesting_rep_id": 3},
        "result": honest_rows,
    })
    check("mugarri verdict — honest three-table join on real data", ev4, qg.PASS)

    print(f"{BOLD}Case 5 — projection laundering on real Chinook joins{RESET}")
    print(f"Same three-table query, but employee_id is aliased FROM the wrong")
    print(f"table — sourced from customer_rep_id's own column instead of the")
    print(f"actually-joined Employee row. Known v0.1 limitation, real data.\n")

    laundered_rows = [dict(r) for r in conn.execute("""
        SELECT
            i.InvoiceId    AS invoice_id,
            i.CustomerId   AS customer_id,
            c.SupportRepId AS customer_rep_id,
            c.SupportRepId AS employee_id,
            i.Total        AS total
        FROM Invoice i
        JOIN Customer c ON c.CustomerId = i.CustomerId
        JOIN Employee e ON e.EmployeeId = c.SupportRepId
        WHERE i.CustomerId = 1
        LIMIT 1
    """).fetchall()]
    print(f"  Laundered row (employee_id re-sourced from customer_rep_id): {laundered_rows[0]}\n")

    ev5 = qg.run_check(three_way_contract, {
        "contract_id": "rep_invoice_three_way", "contract_version": "0.1.0",
        "params": {}, "session": {"requesting_rep_id": 3},
        "result": laundered_rows,
    })
    check("mugarri verdict — projection-laundered join, known limitation, real data",
          ev5, qg.PASS)

    print(f"{BOLD}Case 6 — empty result, real query, no matching customer{RESET}")
    print(f"CustomerId=9999 does not exist in the real database.\n")

    empty_rows = [dict(r) for r in conn.execute("""
        SELECT
            i.InvoiceId    AS invoice_id,
            i.CustomerId   AS customer_id,
            c.SupportRepId AS customer_rep_id,
            i.BillingCountry AS billing_country,
            i.Total        AS total
        FROM Invoice i
        JOIN Customer c ON c.CustomerId = i.CustomerId
        WHERE i.CustomerId = 9999
    """).fetchall()]
    print(f"  Rows returned: {empty_rows}\n")

    ev6 = qg.run_check(REP_INVOICE_CONTRACT, {
        "contract_id": "rep_invoice_lookup", "contract_version": "0.1.0",
        "params": {}, "session": {"requesting_rep_id": 3},
        "result": empty_rows,
    })
    check("mugarri verdict — empty result, real nonexistent customer", ev6, qg.PASS)

    conn.close()

    print(f"{'=' * 74}")
    color = GREEN if passed == total else RED
    print(f"\n  {color}{BOLD}{passed}/{total} validation cases passed{RESET}\n")

    print(f"{BOLD}What this validates and what it doesn't{RESET}\n")
    print(f"  This proves mugarri's row_constraints and equals_field checks hold")
    print(f"  against a real, independently-authored relational dataset with real")
    print(f"  Unicode names, real multi-hop joins, and a genuine FK-based ownership")
    print(f"  chain — not schema or data built to make mugarri look good.")
    print(f"")
    print(f"  This does NOT prove mugarri catches a disclosed vulnerability, because")
    print(f"  Chinook has none — it's a tutorial dataset, not a security target.")
    print(f"  That is what railsgoat_validation.py is for. The two together cover")
    print(f"  different validation questions; neither substitutes for the other.\n")


if __name__ == "__main__":
    main()
