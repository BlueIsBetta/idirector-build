# iDIRECTORBuild -- browser full-stack app builder by Billy Fouts

iDIRECTORBuild is Test 2 of Billy Fouts' competitor tests: a
full-stack team task tracker built with iDIRECTOR, benchmarked
head-to-head on the same briefs, budgets, and gates as the
Replit-territory original. No better-than claim is made until
the pre-registered head-to-head criteria all pass.

Entry: `idirector_build.py`. Auth in `auth.py` (salted iterated HMAC-SHA256 (browser-safe)
password hashes, hashed session tokens), persistence and CRUD
in `store.py` (browser-safe atomic JSON persistence,
exact-match lookups; no native DB module, Pyodide-safe), hash-chained
audit in `audit.py`.

Proves: signup/login/logout, wrong password denied, duplicate
signup denied, RBAC admin/member (member cannot promote, list
users, or touch another member's tasks; admin can), task CRUD,
persistence across restart (reopen the same store file),
SQL injection signup denied with a generic error and the users
table intact, no plaintext password or session token stored,
audit chain verifies and tamper is detected.

Run: `python3 test_idirector_build.py` -- PASS lines plus
`ALL TESTS RAN CLEAN`. Creator: Billy Fouts.

## Canonical iDIRECTOR

**DIRECT THE TEAM. BUILD THE THING.** The canonical iDIRECTOR app is https://blueisbetta.github.io/idirector/ — free demo 5 dispatches a day, Studio & Command Edition $14.99 one time, license key emailed automatically after checkout. Creator: Billy Fouts.
