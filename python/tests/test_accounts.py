"""Tests for accounts.py and audit.py (rules SI-4, SI-7, SI-8, SI-16, SI-19, SI-21 to SI-24).
Run: python3 -m unittest test_accounts -v   (needs argon2-cffi)."""

from __future__ import annotations

import json
import os
import shutil
import stat
import tempfile
import threading
import unittest
from pathlib import Path

import _paths  # noqa: F401
from accounts import Accounts, KEY_PREFIX
from app_gate import Refused
from audit import AuditLog

PW = "correct horse battery staple"
PW2 = "another long enough passphrase"


class Clock:
    def __init__(self) -> None:
        self.now = 1_800_000_000.0

    def __call__(self) -> float:
        return self.now


class Base(unittest.TestCase):
    def setUp(self) -> None:
        self.dir = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.dir, True)
        self.clock = Clock()
        self.audit = AuditLog(self.dir / "audit.log", clock=self.clock)
        self.acc = Accounts(self.dir / "state" / "accounts.db", self.audit, clock=self.clock)

    def cookie(self, session: str) -> str:
        return f"other=1; session={session}"

    def admin(self):
        session, codes = self.acc.set_up(self.acc.open_setup(), "ada", PW)
        return self.acc.who(self.cookie(session)), session, codes

    def person(self, admin, name: str, role: str):
        session, codes = self.acc.accept_invite(self.acc.invite(admin, role), name, PW)
        return self.acc.who(self.cookie(session)), session, codes

    def status(self, fn, *args) -> int:
        with self.assertRaises(Refused) as caught:
            fn(*args)
        return caught.exception.status


class SetupAndSignIn(Base):
    def test_setup_once_makes_an_admin(self) -> None:
        code = self.acc.open_setup()
        session, codes = self.acc.set_up(code, "ada", PW)
        who = self.acc.who(self.cookie(session))
        self.assertEqual((who.name, who.role, who.via), ("ada", "admin", "session"))
        self.assertEqual(len(codes), 10)
        self.assertEqual(self.status(self.acc.set_up, code, "bob", PW), 409)
        self.assertEqual(self.status(self.acc.open_setup), 409)

    def test_setup_code_is_one_time_and_counted(self) -> None:
        self.acc.open_setup()
        for _ in range(5):
            self.assertEqual(self.status(self.acc.set_up, "0" * 32, "ada", PW), 403)
        self.assertEqual(self.status(self.acc.set_up, "0" * 32, "ada", PW), 429)

    def test_files_are_private(self) -> None:
        self.admin()
        mode = stat.S_IMODE(os.stat(self.dir / "state" / "accounts.db").st_mode)
        self.assertEqual(mode & 0o077, 0)
        self.assertEqual(stat.S_IMODE(os.stat(self.dir / "audit.log").st_mode) & 0o077, 0)

    def test_password_rules_and_names(self) -> None:
        code = self.acc.open_setup()
        self.assertEqual(self.status(self.acc.set_up, code, "ada", "short"), 400)
        self.assertEqual(self.status(self.acc.set_up, code, "Ada Lovelace", PW), 400)

    def test_wrong_name_and_wrong_password_look_the_same(self) -> None:
        self.admin()
        with self.assertRaises(Refused) as a:
            self.acc.sign_in("ada", "not the password at all")
        with self.assertRaises(Refused) as b:
            self.acc.sign_in("nobody", "not the password at all")
        self.assertEqual((a.exception.status, a.exception.reason), (b.exception.status, b.exception.reason))
        self.assertTrue(self.acc.sign_in("ada", PW))

    def test_guess_limit_covers_the_product(self) -> None:
        self.admin()
        for i in range(5):
            self.assertEqual(self.status(self.acc.sign_in, f"user{i}", "wrong wrong wrong wrong"), 401)
        self.assertEqual(self.status(self.acc.sign_in, "ada", PW), 429)
        self.assertEqual(self.status(self.acc.sign_in_backup, "ada", "x"), 429)
        self.clock.now += 61
        self.assertTrue(self.acc.sign_in("ada", PW))

    def test_parallel_guesses_are_counted(self) -> None:
        self.admin()
        results: list[int] = []

        def guess() -> None:
            try:
                self.acc.sign_in("ada", "wrong wrong wrong wrong")
            except Refused as exc:
                results.append(exc.status)

        threads = [threading.Thread(target=guess) for _ in range(12)]
        for t in threads:
            t.start()
        for t in threads:
            t.join()
        self.assertEqual(results.count(401), 5)
        self.assertEqual(results.count(429), 7)

    def test_sign_out_ends_the_session(self) -> None:
        _, session, _ = self.admin()
        self.acc.sign_out(self.cookie(session))
        self.assertIsNone(self.acc.who(self.cookie(session)))

    def test_session_expires(self) -> None:
        _, session, _ = self.admin()
        self.clock.now += 7 * 24 * 3600 + 1
        self.assertIsNone(self.acc.who(self.cookie(session)))


class Recovery(Base):
    def test_backup_code_works_once(self) -> None:
        _, _, codes = self.admin()
        typed = codes[0][:4] + "-" + codes[0][4:].upper()
        self.assertTrue(self.acc.sign_in_backup("ada", typed))
        self.assertEqual(self.status(self.acc.sign_in_backup, "ada", codes[0]), 401)
        self.assertTrue(self.acc.sign_in_backup("ada", codes[1]))

    def test_new_backup_codes_replace_the_old(self) -> None:
        admin, _, codes = self.admin()
        fresh = self.acc.new_backup_codes(admin)
        self.assertEqual(self.status(self.acc.sign_in_backup, "ada", codes[2]), 401)
        self.assertTrue(self.acc.sign_in_backup("ada", fresh[0]))

    def test_reset_link_ends_sessions_and_old_password(self) -> None:
        admin, _, _ = self.admin()
        bob, bob_session, bob_codes = self.person(admin, "bob", "editor")
        code = self.acc.reset_link(admin, bob.id)
        session, codes = self.acc.use_reset(code, PW2)
        self.assertIsNone(self.acc.who(self.cookie(bob_session)))
        self.assertEqual(self.acc.who(self.cookie(session)).name, "bob")
        self.assertEqual(self.status(self.acc.sign_in, "bob", PW), 401)
        self.assertEqual(self.status(self.acc.sign_in_backup, "bob", bob_codes[0]), 401)
        self.assertTrue(self.acc.sign_in_backup("bob", codes[0]))
        self.assertEqual(self.status(self.acc.use_reset, code, PW2), 403)

    def test_owner_locked_out_path(self) -> None:
        self.admin()
        session, _ = self.acc.use_reset(self.acc.offline_reset("ada"), PW2)
        self.assertEqual(self.acc.who(self.cookie(session)).role, "admin")

    def test_links_expire(self) -> None:
        admin, _, _ = self.admin()
        code = self.acc.invite(admin, "viewer")
        self.clock.now += 7 * 24 * 3600 + 1
        self.assertEqual(self.status(self.acc.accept_invite, code, "bob", PW), 403)

    def test_change_password_ends_other_sessions(self) -> None:
        admin, first, _ = self.admin()
        second = self.acc.sign_in("ada", PW)
        new, _ = self.acc.change_password(self.acc.who(self.cookie(second)), PW, PW2)
        self.assertIsNone(self.acc.who(self.cookie(first)))
        self.assertIsNone(self.acc.who(self.cookie(second)))
        self.assertIsNotNone(self.acc.who(self.cookie(new)))


class Roles(Base):
    def test_roles_gate_actions(self) -> None:
        admin, _, _ = self.admin()
        viewer, _, _ = self.person(admin, "vic", "viewer")
        editor, _, _ = self.person(admin, "eve", "editor")
        self.assertEqual(self.status(self.acc.require, viewer, "editor"), 403)
        self.assertEqual(self.acc.require(editor, "editor"), editor)
        self.assertEqual(self.status(self.acc.require, None, "viewer"), 401)
        self.assertEqual(self.status(self.acc.invite, editor, "viewer"), 403)
        self.assertEqual(self.status(self.acc.set_role, editor, viewer.id, "admin"), 403)

    def test_role_change_applies_at_once(self) -> None:
        admin, _, _ = self.admin()
        vic, session, _ = self.person(admin, "vic", "viewer")
        self.acc.set_role(admin, vic.id, "editor")
        self.assertEqual(self.acc.who(self.cookie(session)).role, "editor")

    def test_last_admin_stays(self) -> None:
        admin, _, _ = self.admin()
        self.assertEqual(self.status(self.acc.set_role, admin, admin.id, "viewer"), 409)
        self.assertEqual(self.status(self.acc.delete, admin, admin.id), 409)

    def test_too_few_roles_refused(self) -> None:
        with self.assertRaises(ValueError):
            Accounts(self.dir / "x.db", self.audit, roles=("user", "admin"))


class Agents(Base):
    def test_agent_key_signs_in_with_the_lower_role(self) -> None:
        admin, _, _ = self.admin()
        bot = self.acc.add_agent(admin, "ci-bot", "editor")
        key_id, key = self.acc.issue_key(admin, bot, "viewer", "ci")
        self.assertTrue(key.startswith(KEY_PREFIX) and len(key) >= len(KEY_PREFIX) + 43)
        who = self.acc.who_by_key(f"Bearer {key}")
        self.assertEqual((who.name, who.kind, who.role, who.via, who.on_behalf), ("ci-bot", "agent", "viewer", "key",
                                                                                  admin.id))
        self.acc.set_role(admin, bot, "viewer")
        self.assertEqual(self.status(self.acc.issue_key, admin, bot, "editor", "x"), 400)

    def test_agents_have_no_password(self) -> None:
        admin, _, _ = self.admin()
        self.acc.add_agent(admin, "ci-bot", "editor")
        self.assertEqual(self.status(self.acc.sign_in, "ci-bot", ""), 401)
        self.assertEqual(self.status(self.acc.sign_in_backup, "ci-bot", "abcd"), 401)

    def test_revoked_expired_and_deleted_keys_stop(self) -> None:
        admin, _, _ = self.admin()
        bot = self.acc.add_agent(admin, "ci-bot", "editor")
        key_id, key = self.acc.issue_key(admin, bot, "editor", "a")
        self.acc.revoke_key(admin, key_id)
        self.assertIsNone(self.acc.who_by_key(f"Bearer {key}"))
        _, key2 = self.acc.issue_key(admin, bot, "editor", "b", days=1)
        self.clock.now += 86401
        self.assertIsNone(self.acc.who_by_key(f"Bearer {key2}"))
        admin = self.acc.who(self.cookie(self.acc.sign_in("ada", PW)))  # a fresh sign-in issues keys
        _, key3 = self.acc.issue_key(admin, bot, "editor", "c")
        self.acc.delete(admin, bot)
        self.assertIsNone(self.acc.who_by_key(f"Bearer {key3}"))

    def test_a_key_cannot_issue_keys_or_renew_codes(self) -> None:
        admin, _, _ = self.admin()
        _, key = self.acc.issue_key(admin, admin.id, "admin", "mine")
        as_key = self.acc.who_by_key(f"bearer {key}")
        self.assertEqual(as_key.via, "key")
        self.assertEqual(self.status(self.acc.issue_key, as_key, admin.id, "admin", "x"), 403)
        self.assertEqual(self.status(self.acc.new_backup_codes, as_key), 403)

    def test_garbage_authorization(self) -> None:
        for value in (None, "", "Bearer", "Basic abc", "Bearer agk_nope", f"Bearer {KEY_PREFIX}" + "a" * 43):
            self.assertIsNone(self.acc.who_by_key(value))


class DeleteExportAudit(Base):
    def test_delete_ends_sessions_and_export_holds_no_secrets(self) -> None:
        admin, _, _ = self.admin()
        bob, bob_session, _ = self.person(admin, "bob", "editor")
        _, key = self.acc.issue_key(bob, bob.id, "viewer", "laptop")
        exported = self.acc.export(bob, bob.id)
        text = json.dumps(exported)
        self.assertEqual(exported["account"]["name"], "bob")
        self.assertNotIn(key, text)
        self.assertNotIn("argon2", text)
        self.assertEqual(self.status(self.acc.export, bob, admin.id), 403)
        self.acc.delete(admin, bob.id)
        self.assertIsNone(self.acc.who(self.cookie(bob_session)))
        self.assertIsNone(self.acc.who_by_key(f"Bearer {key}"))
        self.assertEqual(self.status(self.acc.sign_in, "bob", PW), 401)

    def test_audit_lines_name_no_one_and_hold_no_secret(self) -> None:
        admin, session, codes = self.admin()
        bob, bob_session, _ = self.person(admin, "bob", "editor")
        _, key = self.acc.issue_key(bob, bob.id, "viewer", "k")
        self.status(self.acc.sign_in, "bob", "wrong wrong wrong wrong")
        self.acc.delete(admin, bob.id)
        text = (self.dir / "audit.log").read_text()
        for secret in (PW, key, session, codes[0], "bob", "ada"):
            self.assertNotIn(secret, text)
        lines = [json.loads(line) for line in text.splitlines()]
        self.assertTrue(all({"time", "actor", "action", "target", "result"} <= set(line) for line in lines))
        actions = [line["action"] for line in lines]
        for action in ("account.create", "invite.create", "key.issue", "signin", "account.delete"):
            self.assertIn(action, actions)
        self.assertIn("wrong", [line["result"] for line in lines if line["action"] == "signin"])

    def test_audit_refuses_secret_fields_and_short_keeping(self) -> None:
        with self.assertRaises(ValueError):
            self.audit.record("x", "a", password="p")
        with self.assertRaises(ValueError):
            AuditLog(self.dir / "a2.log", keep_days=30)

    def test_audit_prunes_after_keep_days(self) -> None:
        self.audit.record("x", "old")
        self.clock.now += 91 * 86400
        self.audit.record("x", "new")
        self.assertEqual([line["action"] for line in self.audit.lines()], ["new"])

    def test_agents_do_not_manage_accounts(self) -> None:
        admin, _, _ = self.admin()
        bot = self.acc.add_agent(admin, "ci-bot", "admin")
        _, key = self.acc.issue_key(admin, bot, "admin", "ops")
        as_bot = self.acc.who_by_key(f"Bearer {key}")
        self.assertEqual(as_bot.role, "admin")
        for call in ((self.acc.invite, as_bot, "viewer"), (self.acc.add_agent, as_bot, "bot2", "viewer"),
                     (self.acc.reset_link, as_bot, admin.id), (self.acc.set_role, as_bot, bot, "viewer"),
                     (self.acc.delete, as_bot, bot)):
            self.assertEqual(self.status(*call), 403, call[0].__name__)


class OverHttp(unittest.TestCase):
    """The example product end to end, as a stranger (a Host that is not 127.0.0.1, so never the local user)."""

    def setUp(self) -> None:
        import http.client
        import example_accounts_server as ex
        self.http = http.client
        self.dir = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.dir, True)
        self.server = ex.AppServer("127.0.0.1", 0, self.dir)
        self.port = self.server.server_port
        threading.Thread(target=self.server.serve_forever, daemon=True).start()
        self.addCleanup(self.server.server_close)
        self.addCleanup(self.server.shutdown)
        self.code = (self.dir / "setup-link").read_text().strip().rsplit("=", 1)[1]

    def call(self, method: str, path: str, body: dict | None = None, cookie: str | None = None,
             key: str | None = None) -> tuple[int, dict, str | None]:
        conn = self.http.HTTPConnection("127.0.0.1", self.port, timeout=10)
        headers = {"Host": "product.test"}
        data = None
        if body is not None:
            data = json.dumps(body).encode()
            headers.update({"Content-Type": "application/json", "Content-Length": str(len(data))})
        if cookie:
            headers["Cookie"] = cookie
        if key:
            headers["Authorization"] = f"Bearer {key}"
        conn.request(method, path, body=data, headers=headers)
        reply = conn.getresponse()
        payload = json.loads(reply.read() or b"null")
        set_cookie = reply.getheader("Set-Cookie")
        conn.close()
        return reply.status, payload, set_cookie.split(";", 1)[0] if set_cookie else None

    def test_setup_roles_and_an_agent(self) -> None:
        self.assertEqual(self.call("GET", "/api/notes")[0], 401)
        self.assertTrue(self.call("GET", "/api/signin")[1]["setup"])
        status, body, admin = self.call("POST", "/api/setup", {"code": self.code, "name": "ada", "password": PW})
        self.assertEqual((status, len(body["backup_codes"])), (200, 10))
        _, body, _ = self.call("POST", "/api/admin/invite", {"role": "viewer"}, cookie=admin)
        invite = body["link"].rsplit("=", 1)[1]
        _, _, viewer = self.call("POST", "/api/accept", {"code": invite, "name": "vic", "password": PW})
        self.assertEqual(self.call("GET", "/api/notes", cookie=viewer)[0], 200)
        self.assertEqual(self.call("POST", "/api/notes", {"text": "hi"}, cookie=viewer)[0], 403)
        self.assertEqual(self.call("POST", "/api/notes", {"text": "hi"}, cookie=admin)[0], 200)
        _, body, _ = self.call("POST", "/api/admin/agent", {"name": "ci-bot", "role": "editor"}, cookie=admin)
        _, body, _ = self.call("POST", "/api/keys", {"account": body["account"], "role": "editor", "label": "ci"},
                               cookie=admin)
        key = body["key"]
        self.assertEqual(self.call("POST", "/api/notes", {"text": "from ci"}, key=key)[0], 200)
        self.assertEqual(self.call("POST", "/api/admin/invite", {"role": "viewer"}, key=key)[0], 403)
        self.assertEqual(self.call("GET", "/api/notes", key="agk_" + "x" * 43, cookie=admin)[0], 401)
        self.assertEqual(self.call("POST", "/api/signout", {}, cookie=viewer)[0], 200)
        self.assertEqual(self.call("GET", "/api/notes", cookie=viewer)[0], 401)


class FreshAndWipe(Base):
    """A stolen session must not plant a way in that outlives recovery (review of the second version)."""

    def test_keys_and_backup_codes_need_a_fresh_sign_in(self) -> None:
        ada, _, _ = self.admin()
        self.clock.now += 601
        self.assertEqual(self.status(self.acc.issue_key, ada, ada.id, "admin", "x"), 401)
        self.assertEqual(self.status(self.acc.new_backup_codes, ada), 401)

    def test_password_change_and_reset_revoke_what_a_thief_added(self) -> None:
        ada, session, _ = self.admin()
        _, thief_key = self.acc.issue_key(ada, ada.id, "admin", "thief")
        thief_codes = self.acc.new_backup_codes(ada)
        new_session, codes = self.acc.change_password(ada, PW, PW2)
        self.assertIsNone(self.acc.who_by_key(f"Bearer {thief_key}"))
        self.assertEqual(self.status(self.acc.sign_in_backup, "ada", thief_codes[0]), 401)
        self.assertTrue(self.acc.sign_in_backup("ada", codes[0]))
        ada = self.acc.who(self.cookie(new_session))
        _, thief_key = self.acc.issue_key(ada, ada.id, "admin", "thief again")
        self.acc.use_reset(self.acc.offline_reset("ada"), PW)
        self.assertIsNone(self.acc.who_by_key(f"Bearer {thief_key}"))
        del session


class ConcurrentOpen(unittest.TestCase):
    def test_several_processes_open_a_new_file_at_once(self) -> None:
        import subprocess
        import sys
        folder = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, folder, True)
        here = str(_paths.MODULE)
        script = ("import sys; sys.path.insert(0, sys.argv[2]); from pathlib import Path; from accounts import Accounts; "
                  "from audit import AuditLog; Accounts(Path(sys.argv[1]) / 'a.db', AuditLog(Path(sys.argv[1]) / 'l'))")
        procs = [subprocess.Popen([sys.executable, "-c", script, str(folder), here], stderr=subprocess.PIPE)
                 for _ in range(16)]
        for proc in procs:
            _, err = proc.communicate(timeout=60)
            self.assertEqual(proc.returncode, 0, err.decode())


class ReviewFindings(Base):
    """Faults an independent review found in the first version; each test failed then."""

    def test_removed_admin_leaves_nothing_working(self) -> None:
        ada, ada_session, _ = self.admin()
        mallory, _, _ = self.person(ada, "mallory", "admin")
        bot = self.acc.add_agent(mallory, "m-bot", "admin")
        _, bot_key = self.acc.issue_key(mallory, bot, "admin", "x")
        invite = self.acc.invite(mallory, "admin")
        reset = self.acc.reset_link(mallory, ada.id)
        self.acc.delete(ada, mallory.id)
        self.assertIsNone(self.acc.who_by_key(f"Bearer {bot_key}"))
        self.assertEqual(self.status(self.acc.accept_invite, invite, "eve", PW), 403)
        self.assertEqual(self.status(self.acc.use_reset, reset, PW), 403)
        self.assertIsNotNone(self.acc.who(self.cookie(ada_session)))

    def test_demoted_admin_and_their_agents_lose_admin(self) -> None:
        ada, _, _ = self.admin()
        mallory, _, _ = self.person(ada, "mallory", "admin")
        bot = self.acc.add_agent(mallory, "m-bot", "admin")
        _, bot_key = self.acc.issue_key(mallory, bot, "admin", "x")
        invite = self.acc.invite(mallory, "admin")
        self.acc.set_role(ada, mallory.id, "viewer")
        self.assertEqual(self.acc.who_by_key(f"Bearer {bot_key}").role, "viewer")
        self.assertEqual(self.status(self.acc.accept_invite, invite, "eve", PW), 403)

    def test_no_key_for_another_person(self) -> None:
        ada, _, _ = self.admin()
        bob, _, _ = self.person(ada, "bob", "editor")
        self.assertEqual(self.status(self.acc.issue_key, ada, bob.id, "viewer", "x"), 403)

    def test_invite_does_not_tell_which_names_exist(self) -> None:
        self.admin()
        for _ in range(5):
            self.assertEqual(self.status(self.acc.accept_invite, "0" * 32, "ada", PW), 403)
        self.assertEqual(self.status(self.acc.accept_invite, "0" * 32, "ada", PW), 429)

    def test_taken_name_keeps_the_invite(self) -> None:
        ada, _, _ = self.admin()
        code = self.acc.invite(ada, "viewer")
        self.assertEqual(self.status(self.acc.accept_invite, code, "ada", PW), 409)
        self.assertTrue(self.acc.accept_invite(code, "bob", PW))

    def test_one_account_cannot_sign_everyone_out(self) -> None:
        ada, ada_session, _ = self.admin()
        self.person(ada, "vic", "viewer")
        for _ in range(300):
            self.acc._new_session(self.acc._one("SELECT id FROM accounts WHERE name = 'vic'")[0], 0, self.clock())
        self.assertIsNotNone(self.acc.who(self.cookie(ada_session)))

    def test_torn_audit_line_does_not_break_export(self) -> None:
        ada, _, _ = self.admin()
        with open(self.dir / "audit.log", "a", encoding="utf-8") as f:
            f.write('{"time": "2026-\n')
        self.assertTrue(self.acc.export(ada, ada.id)["audit"])
        self.audit.prune()

    def test_agent_revoke_and_export_name_the_person(self) -> None:
        ada, _, _ = self.admin()
        bot = self.acc.add_agent(ada, "ops", "admin")
        _, key = self.acc.issue_key(ada, bot, "admin", "ops")
        key2_id, _ = self.acc.issue_key(ada, bot, "admin", "two")
        as_bot = self.acc.who_by_key(f"Bearer {key}")
        self.acc.revoke_key(as_bot, key2_id)
        self.acc.export(as_bot, ada.id)
        for action in ("key.revoke", "account.export"):
            line = [x for x in self.audit.lines() if x["action"] == action][-1]
            self.assertEqual(line.get("for"), ada.id, action)

    def test_key_for_anothers_agent_dies_with_its_issuer(self) -> None:
        ada, _, _ = self.admin()
        mallory, _, _ = self.person(ada, "mallory", "admin")
        bot = self.acc.add_agent(ada, "ada-bot", "admin")
        _, key = self.acc.issue_key(mallory, bot, "admin", "x")
        self.acc.set_role(ada, mallory.id, "viewer")
        self.assertEqual(self.acc.who_by_key(f"Bearer {key}").role, "viewer")
        self.acc.delete(ada, mallory.id)
        self.assertIsNone(self.acc.who_by_key(f"Bearer {key}"))

    def test_no_session_for_an_agent(self) -> None:
        ada, _, _ = self.admin()
        bot = self.acc.add_agent(ada, "bot", "admin")
        self.assertEqual(self.status(self.acc.session_for, bot, "passkey"), 401)

    def test_audit_extras_cannot_overwrite_fixed_fields(self) -> None:
        for extra in ({"time": "1970-01-01T00:00:00Z"}, {"for": "someone"}):
            with self.assertRaises(ValueError):
                self.audit.record("x", "a", **extra)

    def test_prune_in_one_process_keeps_lines_another_writes(self) -> None:
        import subprocess
        import sys
        import time
        now = time.time()  # the writer's own clock is the real one
        writer = subprocess.Popen([sys.executable, "-c", (
            "import sys; sys.path.insert(0, sys.argv[2]); from audit import AuditLog; from pathlib import Path\n"
            "log = AuditLog(Path(sys.argv[1]))\n"
            "for i in range(300): log.record('w', 'line', str(i))"), str(self.dir / "audit.log"),
            str(_paths.MODULE)])
        prunes = 0
        while writer.poll() is None:
            self.clock.now = now - 200 * 86400
            self.audit.record("x", "old")  # an old line, so each prune rewrites the file
            self.clock.now = now
            self.audit.prune()
            prunes += 1
        self.assertGreater(prunes, 3)
        self.assertEqual(writer.returncode, 0)
        written = [x["target"] for x in self.audit.lines() if x["action"] == "line"]
        self.assertEqual(sorted(written, key=int), [str(i) for i in range(300)])


if __name__ == "__main__":
    unittest.main()
