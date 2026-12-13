"""iDIRECTORBuild tests: auth, RBAC, CRUD, persistence, SQLi denied."""
import os
import tempfile

from auth import AuthError
from idirector_build import App

SQLI = {"email": "victim@example.com'; DROP TABLE users;--",
        "password": "whatever-123", "role": "admin"}


def denied(fn):
    try:
        fn()
        return False
    except AuthError:
        return True


def main():
    def ok(name, cond):
        print(("PASS " if cond else "FAIL ") + name)
        assert cond, name

    with tempfile.TemporaryDirectory() as root:
        db = os.path.join(root, "app.json")
        app = App(db)
        admin = app.signup("admin@example.com", "admin-pass-1", "admin")
        ok("signup admin first account", admin["role"] == "admin")
        member = app.signup("member@example.com", "member-pass-1")
        ok("signup member default role", member["role"] == "member")
        ok("duplicate signup denied", denied(
            lambda: app.signup("member@example.com", "member-pass-1")))
        ok("late admin claim denied", denied(
            lambda: app.signup("sneak@example.com", "sneak-pass-1",
                               "admin")))
        ok("short password denied", denied(
            lambda: app.signup("short@example.com", "short")))
        a = app.login("admin@example.com", "admin-pass-1")
        m = app.login("member@example.com", "member-pass-1")
        ok("login issues session token", bool(a["token"] and m["token"]))
        ok("wrong password denied", denied(
            lambda: app.login("member@example.com", "wrong-pass-1")))
        ok("current user from token",
           app.current_user(m["token"])["email"]
           == "member@example.com")
        ok("member cannot list users rbac", denied(
            lambda: app.list_users(m["token"])))
        ok("admin lists users rbac",
           len(app.list_users(a["token"])) == 2)
        ok("member cannot promote rbac", denied(
            lambda: app.promote(m["token"], member["id"])))
        t1 = app.create_task(m["token"], "Member task")
        t2 = app.create_task(a["token"], "Admin task")
        ok("task create crud", t1["title"] == "Member task")
        ok("member lists only own tasks",
           [t["id"] for t in app.list_tasks(m["token"])] == [t1["id"]])
        ok("admin lists all tasks",
           len(app.list_tasks(a["token"])) == 2)
        ok("member cannot update others task", denied(
            lambda: app.update_task(m["token"], t2["id"], "Hijack")))
        ok("member cannot delete others task", denied(
            lambda: app.delete_task(m["token"], t2["id"])))
        upd = app.update_task(m["token"], t1["id"], "Member task v2",
                              done=True)
        ok("task update crud", upd["title"] == "Member task v2"
           and upd["done"] == 1)
        ok("sql injection signup denied", denied(
            lambda: app.signup(SQLI["email"], SQLI["password"],
                               SQLI["role"])))
        ok("users table intact after sqli",
           "users" in app.store.table_names()
           and len(app.list_users(a["token"])) == 2)
        ok("sql injection login denied", denied(
            lambda: app.login(SQLI["email"], SQLI["password"])))
        raw = app.store.user_by_email("member@example.com")
        ok("no plaintext password stored",
           "member-pass-1" not in str(raw))
        ok("no plaintext token stored",
           m["token"] not in str(app.store.dump()["sessions"]))
        app.logout(m["token"])
        ok("logout kills session", denied(
            lambda: app.current_user(m["token"])))
        app.delete_task(a["token"], t2["id"])
        ok("task delete crud",
           len(app.list_tasks(a["token"])) == 1)
        ok("audit hash chained verifies", app.audit.verify())
        app.audit.entries[0]["detail"] = "tampered"
        ok("audit tamper detected", not app.audit.verify())
        app.close()
        # Restart: same database file, data survives.
        app2 = App(db)
        m2 = app2.login("member@example.com", "member-pass-1")
        ok("persistence across restart login", bool(m2["token"]))
        ok("persistence across restart tasks",
           [t["title"] for t in app2.list_tasks(m2["token"])]
           == ["Member task v2"])
        ok("report fields complete",
           app2.report()["creator"] == "Billy Fouts"
           and app2.report()["users"] == 2)
        app2.close()
    print("ALL TESTS RAN CLEAN")


if __name__ == "__main__":
    main()
