"""iDIRECTORBuild -- full-stack team task tracker by Billy Fouts.

Test 2 (Replit territory): auth, RBAC admin/member, task CRUD,
Browser-safe JSON persistence across restart, SQL injection
denied generic. The App class is the API surface a browser
front end calls; every method returns plain dicts and raises
AuthError with a generic message on denial. Input is never
interpreted as a query; no plaintext
passwords or session tokens at rest.
"""
import json

from audit import Audit
from auth import (AuthError, check_password, hash_password, new_token,
                  require_role, token_hash, valid_email, ROLES)
from store import Store

CONFIG = {"name": "iDIRECTORBuild_Test2", "creator": "Billy Fouts",
          "version": "0.1.0-bench.1-test2"}


class App:
    def __init__(self, db_path):
        self.store = Store(db_path)
        self.audit = Audit()

    def close(self):
        self.store.close()

    # -- auth -------------------------------------------------
    def signup(self, email, password, role="member"):
        email = str(email or "").strip().lower()
        if not valid_email(email) or len(str(password or "")) < 8:
            self.audit.note("SIGNUP_DENIED", "invalid input")
            raise AuthError("invalid signup")
        if role not in ROLES:
            raise AuthError("invalid signup")
        if role == "admin" and self.store.list_users():
            # Only the first account may claim admin at signup;
            # later promotion is an admin-only action.
            self.audit.note("SIGNUP_DENIED", "admin claim")
            raise AuthError("invalid signup")
        if self.store.user_by_email(email):
            raise AuthError("invalid signup")
        salt, pw_hash = hash_password(password)
        user_id = self.store.create_user(email, salt, pw_hash, role)
        self.audit.note("SIGNUP", email)
        return {"id": user_id, "email": email, "role": role}

    def login(self, email, password):
        email = str(email or "").strip().lower()
        user = self.store.user_by_email(email) if valid_email(email) \
            else None
        if not user or not check_password(
                password, user["salt"], user["pw_hash"]):
            self.audit.note("LOGIN_DENIED", email)
            raise AuthError("invalid login")
        token = new_token()
        self.store.save_session(token_hash(token), user["id"])
        self.audit.note("LOGIN", email)
        return {"token": token, "email": email, "role": user["role"]}

    def logout(self, token):
        self.store.drop_session(token_hash(token))
        self.audit.note("LOGOUT", "")
        return {"ok": True}

    def current_user(self, token):
        user = self.store.session_user(token_hash(token or ""))
        if not user:
            raise AuthError("not logged in")
        return {"id": user["id"], "email": user["email"],
                "role": user["role"]}

    # -- RBAC admin -------------------------------------------
    def list_users(self, token):
        require_role(self.current_user(token), "admin")
        return self.store.list_users()

    def promote(self, token, user_id, role="admin"):
        require_role(self.current_user(token), "admin")
        if role not in ROLES or not self.store.user_by_id(user_id):
            raise AuthError("forbidden")
        self.store.set_role(user_id, role)
        self.audit.note("PROMOTE", str(user_id))
        return {"id": user_id, "role": role}

    # -- task CRUD --------------------------------------------
    def create_task(self, token, title):
        user = self.current_user(token)
        title = str(title or "").strip()
        if not title:
            raise AuthError("invalid task")
        task_id = self.store.create_task(user["id"], title)
        self.audit.note("TASK_CREATE", str(task_id))
        return self.store.task_by_id(task_id)

    def list_tasks(self, token):
        user = self.current_user(token)
        if user["role"] == "admin":
            return self.store.list_tasks()
        return self.store.list_tasks(user["id"])

    def _owned_task(self, token, task_id):
        user = self.current_user(token)
        task = self.store.task_by_id(task_id)
        if not task or (user["role"] != "admin"
                        and task["owner_id"] != user["id"]):
            raise AuthError("forbidden")
        return task

    def update_task(self, token, task_id, title, done=False):
        self._owned_task(token, task_id)
        self.store.update_task(task_id, str(title).strip(), done)
        self.audit.note("TASK_UPDATE", str(task_id))
        return self.store.task_by_id(task_id)

    def delete_task(self, token, task_id):
        self._owned_task(token, task_id)
        self.store.delete_task(task_id)
        self.audit.note("TASK_DELETE", str(task_id))
        return {"ok": True}

    def report(self):
        return {"name": CONFIG["name"], "creator": CONFIG["creator"],
                "version": CONFIG["version"],
                "users": len(self.store.list_users()),
                "tasks": len(self.store.list_tasks()),
                "audit_verified": self.audit.verify()}


def _demo():
    import os
    import tempfile
    with tempfile.TemporaryDirectory() as root:
        app = App(os.path.join(root, "app.json"))
        app.signup("admin@example.com", "admin-pass-1", "admin")
        app.signup("member@example.com", "member-pass-1")
        admin = app.login("admin@example.com", "admin-pass-1")
        member = app.login("member@example.com", "member-pass-1")
        task = app.create_task(member["token"], "Ship iDIRECTORBuild")
        app.update_task(member["token"], task["id"],
                        "Ship iDIRECTORBuild", done=True)
        print(json.dumps(app.report(), sort_keys=True))
        print("admin sees", len(app.list_tasks(admin["token"])),
              "task(s)")
        app.close()


if __name__ == "__main__":
    _demo()
