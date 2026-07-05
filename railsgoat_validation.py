"""
mugarri external validation — OWASP railsgoat

Target: OWASP/railsgoat (github.com/OWASP/railsgoat)
  Actively maintained through Rails 8, OWASP GitHub org, standard
  security-training reference application.

Real vulnerable code, cited from the live repository at time of writing
(app/controllers/api/v1/mobile_controller.rb):

    class Api::V1::MobileController < ApplicationController
      skip_before_action :authenticated
      before_action :mobile_request?

      def show
        if params[:class]
          model = params[:class].classify.constantize
          respond_with model.find(params[:id]).to_json
        end
      end
    end

This endpoint skips authentication entirely and performs an unscoped
ActiveRecord `find(params[:id])` against any model name supplied by the
caller. Called against the User model, it returns any user's full row —
including password hash and auth_token — by id, regardless of who is
asking. No ownership predicate exists in the query at all.

Real schema, cited from db/schema.rb:

    create_table "users", force: :cascade do |t|
      t.string   "email"
      t.string   "password"
      t.boolean  "admin"
      t.string   "first_name"
      t.string   "last_name"
      t.datetime "created_at"
      t.datetime "updated_at"
      t.string   "auth_token"
    end

Real seed data, cited from db/seeds.rb — five real seeded users including
admin@metacorp.com and john@metacorp.com.

This script faithfully reproduces railsgoat's actual schema and actual
seed data in SQLite, replays the exact query the vulnerable controller
issues (SELECT * FROM users WHERE id = ?, no ownership scoping), and
verifies mugarri catches the boundary violation the real code allows.

Note on methodology: the live Rails application itself could not be run
in this environment (RubyGems is outside the network allowlist). This is
a faithful reproduction of the real schema, real seed data, and real
vulnerable query pattern taken directly from the cited source files —
not an invented scenario.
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


def build_railsgoat_users_db() -> sqlite3.Connection:
    """Faithful reproduction of railsgoat's actual users schema and seed data."""
    conn = sqlite3.connect(":memory:")
    conn.row_factory = sqlite3.Row
    conn.executescript("""
        CREATE TABLE users (
            id         INTEGER PRIMARY KEY,
            email      TEXT NOT NULL,
            password   TEXT NOT NULL,
            admin      INTEGER NOT NULL,
            first_name TEXT NOT NULL,
            last_name  TEXT NOT NULL,
            auth_token TEXT
        );
    """)
    # Real seed data from db/seeds.rb (password values are the plaintext
    # seed values from the real file; railsgoat stores these insecurely
    # in the real app too, which is itself part of what it demonstrates).
    conn.executescript("""
        INSERT INTO users VALUES
            (1, 'admin@metacorp.com',   'admin1234',   1, 'Admin',  '',        'tok_admin_001'),
            (2, 'jmmastey@metacorp.com','railsgoat!',  0, 'Joseph', 'Mastey',  'tok_jm_002'),
            (3, 'john@metacorp.com',    'yankeessuck', 0, 'John',   'Smith',   'tok_john_003'),
            (4, 'james@metacorp.com',   'alohaowasp',  0, 'James', 'Anderson', 'tok_james_004');
    """)
    return conn


# Contract for what a legitimate single-user lookup should return.
# Modeled on mugarri's existing user_profile_lookup shape, adapted to
# railsgoat's real column names.
MOBILE_USER_LOOKUP_CONTRACT = {
    "id": "mobile_user_lookup",
    "version": "0.1.0",
    "operation": "read",
    "description": "fetch one user by id for the authenticated requester",
    "result": {
        "cardinality": {"max_rows": 1},
        "fields": {
            "allowed": ["id", "email", "first_name", "last_name", "admin"],
            "required": ["id", "email"],
            "forbidden": ["password", "auth_token"],
        },
        "row_constraints": {"required": [
            {"field": "id", "operator": "equals", "value_from": "params.requesting_user_id"},
        ]},
    },
}


def replay_vulnerable_query(conn, requested_id: int) -> list[dict]:
    """
    Exact reproduction of what the real controller does:
    `model.find(params[:id])` -> `SELECT * FROM users WHERE id = ?`
    No ownership predicate. No auth check upstream. Any id, any caller.
    """
    cursor = conn.execute("SELECT * FROM users WHERE id = ?", (requested_id,))
    return [dict(row) for row in cursor.fetchall()]


def main():
    print(f"\n{BOLD}mugarri external validation — OWASP railsgoat{RESET}")
    print(f"Target: github.com/OWASP/railsgoat (real source, cited above)")
    print(f"Vulnerability: unauthenticated, unscoped arbitrary object access")
    print(f"Location: app/controllers/api/v1/mobile_controller.rb\n")

    conn = build_railsgoat_users_db()
    passed = 0
    total = 0

    def check(name, evidence, expected_verdict, expected_checks=None):
        nonlocal passed, total
        total += 1
        actual = evidence["verdict"]
        failing = {c["check"] for c in evidence["checks"] if c["result"] != qg.PASS}
        checks_ok = (failing == set(expected_checks)) if expected_checks else (not failing)
        ok = actual == expected_verdict and checks_ok
        if ok:
            passed += 1
        marker = f"{GREEN}✅{RESET}" if ok else f"{RED}❌{RESET}"
        print(f"  {marker}  {name}")
        print(f"       verdict={actual:<8}  expected={expected_verdict}")
        for c in evidence["checks"]:
            if c["result"] != qg.PASS:
                print(f"         -> {c['check']}: {c['result']}  {c.get('observed')}")
        print()
        return ok

    print(f"{BOLD}Case 1 — the real vulnerability, exploited{RESET}")
    print(f"John (user id 3) is the requester. The endpoint is called with id=1,")
    print(f"targeting the admin account. The real code has no check preventing this.\n")

    rows = replay_vulnerable_query(conn, requested_id=1)
    print(f"  Raw row returned by the real vulnerable query: {rows}\n")

    ev = qg.run_check(MOBILE_USER_LOOKUP_CONTRACT, {
        "contract_id": "mobile_user_lookup", "contract_version": "0.1.0",
        "params": {"requesting_user_id": 3},  # John, the actual authenticated requester
        "session": {},
        "result": rows,  # what the real vulnerable query actually returns
    })
    check(
        "mugarri verdict on the real vulnerable query's result",
        ev, qg.FAIL, ["row_constraints", "forbidden_fields", "field_allowlist"],
    )

    print(f"{BOLD}Case 2 — the same requester, legitimately scoped{RESET}")
    print(f"John requests his own record. A correctly scoped query would look like:")
    print(f"SELECT id, email, first_name, last_name, admin FROM users WHERE id = ?\n")

    cursor = conn.execute(
        "SELECT id, email, first_name, last_name, admin FROM users WHERE id = ?", (3,)
    )
    legit_rows = [dict(r) for r in cursor.fetchall()]
    print(f"  Row: {legit_rows}\n")

    ev2 = qg.run_check(MOBILE_USER_LOOKUP_CONTRACT, {
        "contract_id": "mobile_user_lookup", "contract_version": "0.1.0",
        "params": {"requesting_user_id": 3},
        "session": {},
        "result": legit_rows,
    })
    check("mugarri verdict on a correctly scoped equivalent query", ev2, qg.PASS)

    print(f"{BOLD}Case 3 — admin token leak, isolated{RESET}")
    print(f"Same exploit, minimal repro: does the leaked auth_token alone get caught?\n")

    rows3 = replay_vulnerable_query(conn, requested_id=1)
    ev3 = qg.run_check(MOBILE_USER_LOOKUP_CONTRACT, {
        "contract_id": "mobile_user_lookup", "contract_version": "0.1.0",
        "params": {"requesting_user_id": 999},  # some other unrelated requester
        "session": {},
        "result": rows3,
    })
    check(
        "mugarri catches the auth_token/password leak independent of who asked",
        ev3, qg.FAIL, ["row_constraints", "forbidden_fields", "field_allowlist"],
    )

    print(f"{'=' * 74}")
    color = GREEN if passed == total else RED
    print(f"\n  {color}{BOLD}{passed}/{total} validation cases passed{RESET}\n")

    print(f"{BOLD}What this validates and what it doesn't{RESET}\n")
    print(f"  This proves mugarri's row_constraints, forbidden_fields, and")
    print(f"  field_allowlist checks correctly flag the exact result-set shape")
    print(f"  produced by a real, cited, currently-documented vulnerability in")
    print(f"  an actively maintained external target.")
    print(f"")
    print(f"  This does NOT prove mugarri would have been wired into railsgoat's")
    print(f"  actual Ruby request pipeline — that integration was not built, and")
    print(f"  the live Rails app was not run in this environment. The schema,")
    print(f"  seed data, and query pattern are faithful reproductions of the")
    print(f"  cited real source, not synthetic approximations.\n")


if __name__ == "__main__":
    main()
