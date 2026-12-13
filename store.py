"""Browser-safe JSON store for iDIRECTORBuild by Billy Fouts.

Pyodide-safe persistence: no native database module (unavailable in the browser
exec gate). State is one JSON document written atomically
(temp file + os.replace); reopening the same path is the restart
proof. Lookups are exact-match on parsed data -- user input is
never interpreted as a query, so injection strings are inert.
"""
import copy
import json
import os

TABLES = ("users", "sessions", "tasks")
EMPTY = {"users": [], "sessions": [], "tasks": [],
         "next_user_id": 1, "next_task_id": 1}


class Store:
    def __init__(self, path):
        self.path = str(path)
        parent = os.path.dirname(os.path.abspath(self.path))
        os.makedirs(parent, exist_ok=True)
        if os.path.exists(self.path) and os.path.getsize(self.path):
            with open(self.path, "r", encoding="utf-8") as fh:
                data = json.load(fh)
            self.data = {**copy.deepcopy(EMPTY), **data}
        else:
            self.data = copy.deepcopy(EMPTY)
            self._save()

    def _save(self):
        tmp = self.path + ".tmp"
        with open(tmp, "w", encoding="utf-8") as fh:
            json.dump(self.data, fh, sort_keys=True)
            fh.flush()
            os.fsync(fh.fileno())
        os.replace(tmp, self.path)

    def close(self):
        self._save()

    def dump(self):
        return copy.deepcopy(self.data)

    def table_names(self):
        return sorted(TABLES)

    # -- users -------------------------------------------------
    def create_user(self, email, salt, pw_hash, role):
        user_id = self.data["next_user_id"]
        self.data["next_user_id"] = user_id + 1
        self.data["users"].append(
            {"id": user_id, "email": email, "salt": salt,
             "pw_hash": pw_hash, "role": role})
        self._save()
        return user_id

    def user_by_email(self, email):
        for user in self.data["users"]:
            if user["email"] == email:
                return dict(user)
        return None

    def user_by_id(self, user_id):
        for user in self.data["users"]:
            if user["id"] == user_id:
                return dict(user)
        return None

    def list_users(self):
        return [{"id": u["id"], "email": u["email"],
                 "role": u["role"]}
                for u in sorted(self.data["users"],
                                key=lambda u: u["id"])]

    def set_role(self, user_id, role):
        for user in self.data["users"]:
            if user["id"] == user_id:
                user["role"] = role
        self._save()

    # -- sessions ----------------------------------------------
    def save_session(self, token_hash, user_id):
        self.data["sessions"] = [
            s for s in self.data["sessions"]
            if s["token_hash"] != token_hash]
        self.data["sessions"].append(
            {"token_hash": token_hash, "user_id": user_id})
        self._save()

    def session_user(self, token_hash):
        for session in self.data["sessions"]:
            if session["token_hash"] == token_hash:
                return self.user_by_id(session["user_id"])
        return None

    def drop_session(self, token_hash):
        self.data["sessions"] = [
            s for s in self.data["sessions"]
            if s["token_hash"] != token_hash]
        self._save()

    # -- tasks ---------------------------------------------------
    def create_task(self, owner_id, title):
        task_id = self.data["next_task_id"]
        self.data["next_task_id"] = task_id + 1
        self.data["tasks"].append(
            {"id": task_id, "owner_id": owner_id,
             "title": title, "done": 0})
        self._save()
        return task_id

    def task_by_id(self, task_id):
        for task in self.data["tasks"]:
            if task["id"] == task_id:
                return dict(task)
        return None

    def list_tasks(self, owner_id=None):
        tasks = sorted(self.data["tasks"], key=lambda t: t["id"])
        if owner_id is not None:
            tasks = [t for t in tasks if t["owner_id"] == owner_id]
        return [dict(t) for t in tasks]

    def update_task(self, task_id, title, done):
        for task in self.data["tasks"]:
            if task["id"] == task_id:
                task["title"] = title
                task["done"] = 1 if done else 0
        self._save()

    def delete_task(self, task_id):
        self.data["tasks"] = [
            t for t in self.data["tasks"] if t["id"] != task_id]
        self._save()
