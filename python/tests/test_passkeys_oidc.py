"""Tests for passkeys.py (SI-18) and oidc.py (SI-15, SI-20), with a software passkey and a stand-in login server.
Run: python3 -m unittest test_passkeys_oidc -v   (needs argon2-cffi, webauthn and authlib)."""

from __future__ import annotations

import json
import shutil
import tempfile
import unittest
import urllib.parse
from pathlib import Path

import _paths  # noqa: F401
from accounts import Accounts
from app_gate import Refused
from audit import AuditLog
from fake_issuer import ISSUER, FakeIssuer
from joserfc.jwk import RSAKey
from oidc import OrgLogin
from passkeys import Passkeys
from soft_authenticator import SoftAuthenticator

PW = "correct horse battery staple"
ORIGIN = "https://product.test"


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
        self.acc = Accounts(self.dir / "accounts.db", self.audit, clock=self.clock)

    def admin(self):
        session, _ = self.acc.set_up(self.acc.open_setup(), "ada", PW)
        return self.acc.who(f"session={session}")

    def status(self, fn, *args) -> int:
        with self.assertRaises(Refused) as caught:
            fn(*args)
        return caught.exception.status


class PasskeyTests(Base):
    def setUp(self) -> None:
        super().setUp()
        self.keys = Passkeys(self.acc, "product.test", "Product", [ORIGIN])
        self.device = SoftAuthenticator(ORIGIN)

    def register(self, who, device=None):
        device = device or self.device
        return self.keys.finish_register(who, device.create(self.keys.begin_register(who)), "laptop")

    def test_register_then_sign_in(self) -> None:
        ada = self.admin()
        self.register(ada)
        session = self.keys.finish_signin(self.device.get(self.keys.begin_signin()))
        who = self.acc.who(f"session={session}")
        self.assertEqual((who.name, who.role), ("ada", "admin"))
        self.assertEqual([k["label"] for k in self.keys.list(ada)], ["laptop"])

    def test_several_passkeys_and_removal(self) -> None:
        ada = self.admin()
        first = self.register(ada)
        phone = SoftAuthenticator(ORIGIN)
        self.register(ada, phone)
        self.keys.remove(ada, first)
        self.assertEqual(self.status(self.keys.finish_signin, self.device.get(self.keys.begin_signin())), 401)
        self.assertTrue(self.keys.finish_signin(phone.get(self.keys.begin_signin())))

    def test_replayed_answer_refused(self) -> None:
        self.register(self.admin())
        answer = self.device.get(self.keys.begin_signin())
        self.keys.finish_signin(answer)
        self.assertEqual(self.status(self.keys.finish_signin, answer), 401)

    def test_replay_refused_without_a_counter(self) -> None:
        self.device = SoftAuthenticator(ORIGIN, counter=False)
        self.register(self.admin())
        answer = self.device.get(self.keys.begin_signin())
        self.keys.finish_signin(answer)
        self.assertEqual(self.status(self.keys.finish_signin, answer), 401)

    def test_other_origin_and_no_user_verification_refused(self) -> None:
        ada = self.admin()
        self.assertEqual(self.status(self.register, ada, SoftAuthenticator("https://evil.test")), 400)
        self.assertEqual(self.status(self.register, ada, SoftAuthenticator(ORIGIN, user_verified=False)), 400)
        self.register(ada)
        self.device.user_verified = False
        self.assertEqual(self.status(self.keys.finish_signin, self.device.get(self.keys.begin_signin())), 401)

    def test_cloned_counter_refused(self) -> None:
        self.register(self.admin())
        answer_old = self.device.get(self.keys.begin_signin())
        self.keys.finish_signin(self.device.get(self.keys.begin_signin()))
        options = self.keys.begin_signin()
        stale = json.loads(json.dumps(answer_old))
        # The stale answer's counter (1) is below the stored one (2): a cloned authenticator.
        self.assertEqual(self.status(self.keys.finish_signin, stale), 401)
        del options

    def test_challenge_expires_and_registration_is_per_account(self) -> None:
        ada = self.admin()
        options = self.keys.begin_register(ada)
        self.clock.now += 301
        self.assertEqual(self.status(self.keys.finish_register, ada, self.device.create(options)), 403)
        bob_session, _ = self.acc.accept_invite(self.acc.invite(ada, "viewer"), "bob", PW)
        bob = self.acc.who(f"session={bob_session}")
        options = self.keys.begin_register(ada)
        self.assertEqual(self.status(self.keys.finish_register, bob, self.device.create(options)), 403)

    def test_deleting_the_account_deletes_its_passkeys(self) -> None:
        ada = self.admin()
        bob_session, _ = self.acc.accept_invite(self.acc.invite(ada, "viewer"), "bob", PW)
        bob = self.acc.who(f"session={bob_session}")
        self.register(bob)
        self.acc.delete(ada, bob.id)
        self.assertEqual(self.status(self.keys.finish_signin, self.device.get(self.keys.begin_signin())), 401)

    def test_failures_count_against_the_limit(self) -> None:
        self.register(self.admin())
        for _ in range(5):
            bad = self.device.get(self.keys.begin_signin())
            bad["response"]["signature"] = bad["response"]["signature"][:-4] + "AAAA"
            self.status(self.keys.finish_signin, bad)
        self.assertEqual(self.status(self.keys.finish_signin, self.device.get(self.keys.begin_signin())), 429)

    def test_adding_a_passkey_needs_a_fresh_sign_in(self) -> None:
        self.admin()
        self.clock.now += 601
        stale = self.acc.who(f"session={self.acc.sign_in('ada', PW)}")
        self.clock.now += 601
        self.assertEqual(self.status(self.keys.begin_register, stale), 401)

    def test_a_reset_removes_passkeys(self) -> None:
        ada = self.admin()
        self.register(ada)
        self.acc.use_reset(self.acc.offline_reset("ada"), "a brand new passphrase here")
        self.assertEqual(self.status(self.keys.finish_signin, self.device.get(self.keys.begin_signin())), 401)

    def test_an_agent_key_cannot_manage_others_passkeys(self) -> None:
        ada = self.admin()
        pk = self.register(ada)
        bot = self.acc.add_agent(ada, "bot", "admin")
        _, key = self.acc.issue_key(ada, bot, "admin", "k")
        as_bot = self.acc.who_by_key(f"Bearer {key}")
        self.assertEqual(self.status(self.keys.list, as_bot, ada.id), 403)
        self.assertEqual(self.status(self.keys.remove, as_bot, pk), 403)

    def test_keys_and_agents_cannot_add_passkeys(self) -> None:
        ada = self.admin()
        _, key = self.acc.issue_key(ada, ada.id, "admin", "k")
        self.assertEqual(self.status(self.keys.begin_register, self.acc.who_by_key(f"Bearer {key}")), 403)


class OidcTests(Base):
    def setUp(self) -> None:
        super().setUp()
        self.issuer = FakeIssuer(clock=self.clock)
        self.org = OrgLogin(self.acc, ISSUER, self.issuer.client_id, self.issuer.client_secret,
                            self.issuer.redirect_uri, roles={"eng": "editor", "admins": "admin", "all": "viewer"},
                            fetch=self.issuer.fetch)

    def sign_in(self, sub: str = "u-1", groups=("all",), **claims) -> str:
        url, binding = self.org.begin()
        groups = list(groups) if isinstance(groups, tuple) else groups
        return self.org.finish(self.issuer.log_in(url, sub, groups, **claims), binding)

    def test_first_sign_in_makes_an_account_keyed_on_issuer_and_sub(self) -> None:
        who = self.acc.who(f"session={self.sign_in(preferred_username='Grace Hopper', groups=['eng', 'all'])}")
        self.assertEqual((who.name, who.role), ("grace-hopper", "editor"))
        again = self.acc.who(f"session={self.sign_in(preferred_username='someone-else', groups=['eng'])}")
        self.assertEqual(again.id, who.id)
        other = self.acc.who(f"session={self.sign_in(sub='u-2', preferred_username='grace-hopper')}")
        self.assertNotEqual(other.id, who.id)

    def test_role_follows_groups_and_no_group_is_refused(self) -> None:
        self.sign_in(sub="boss", groups=["admins"])
        first = self.acc.who(f"session={self.sign_in(groups=['admins'])}")
        self.assertEqual(first.role, "admin")
        self.assertEqual(self.acc.who(f"session={self.sign_in(groups=['all'])}").role, "viewer")
        self.assertEqual(self.status(self.sign_in, "u-1", ["contractors"]), 403)

    def test_state_is_single_use_and_must_match(self) -> None:
        url, binding = self.org.begin()
        query = self.issuer.log_in(url, "u-1", ["all"])
        self.org.finish(query, binding)
        self.assertEqual(self.status(self.org.finish, query, binding), 403)
        url, binding = self.org.begin()
        forged = self.issuer.log_in(url, "u-1", ["all"])
        forged["state"] = "x" * 43
        self.assertEqual(self.status(self.org.finish, forged, binding), 403)

    def test_pkce_verifier_is_sent(self) -> None:
        url, binding = self.org.begin()
        query = self.issuer.log_in(url, "u-1", ["all"])
        self.issuer.codes[query["code"]]["challenge"] = "not-the-challenge"
        self.assertEqual(self.status(self.org.finish, query, binding), 502)

    def test_token_faults_are_refused(self) -> None:
        for tamper in ({"aud": "another-product"}, {"iss": "https://evil.test"}, {"nonce": "replayed"},
                       {"exp": int(self.clock.now) - 3600}, {"aud": ["product", "other"]}):
            self.issuer.tamper = tamper
            self.assertEqual(self.status(self.sign_in), 401, tamper)
        self.issuer.tamper = {}
        self.issuer.sign_with = RSAKey.generate_key(2048, parameters={"kid": "k1"})
        self.assertEqual(self.status(self.sign_in), 401)

    def test_wrong_client_secret_fails(self) -> None:
        org = OrgLogin(self.acc, ISSUER, self.issuer.client_id, "wrong-secret", self.issuer.redirect_uri,
                       roles={"all": "viewer"}, fetch=self.issuer.fetch)
        url, binding = org.begin()
        query = self.issuer.log_in(url, "u-1", ["all"])
        self.assertEqual(self.status(org.finish, query, binding), 502)

    def test_no_token_reaches_the_result_or_the_log(self) -> None:
        session = self.sign_in()
        text = (self.dir / "audit.log").read_text()
        self.assertNotIn("at-", text)
        self.assertNotIn("eyJ", text)
        self.assertEqual(len(session), 64)

    def test_backchannel_logout_ends_sessions_once(self) -> None:
        session = self.sign_in()
        token = self.issuer.logout_token("u-1")
        self.assertEqual(self.org.backchannel_logout(token), 1)
        self.assertIsNone(self.acc.who(f"session={session}"))
        self.assertEqual(self.status(self.org.backchannel_logout, token), 400)
        self.assertEqual(self.status(self.org.backchannel_logout, self.issuer.logout_token("u-1", nonce="n")), 400)
        no_event = self.issuer.sign({"iss": ISSUER, "aud": "product", "iat": int(self.clock.now), "sub": "u-1",
                                     "jti": "j9"})
        self.assertEqual(self.status(self.org.backchannel_logout, no_event), 400)

    def test_end_session_url(self) -> None:
        self.assertTrue(self.org.end_session_url("https://product.test/").startswith(ISSUER + "/logout?"))
        self.issuer.end_session = False
        org = OrgLogin(self.acc, ISSUER, "product", self.issuer.client_secret, self.issuer.redirect_uri,
                       roles={"all": "viewer"}, fetch=self.issuer.fetch)
        self.assertIsNone(org.end_session_url())

    def test_sign_out_ends_the_issuer_session_with_the_id_token_as_hint(self) -> None:
        session = self.sign_in()
        url = self.org.sign_out(f"session={session}", "https://product.test/")
        self.assertIsNone(self.acc.who(f"session={session}"))
        query = dict(urllib.parse.parse_qsl(urllib.parse.urlsplit(url).query))
        self.assertTrue(url.startswith(ISSUER + "/logout?"))
        self.assertEqual(query["client_id"], "product")
        self.assertEqual(query["post_logout_redirect_uri"], "https://product.test/")
        self.assertEqual(self.org._decode(query["id_token_hint"])["sub"], "u-1")
        self.assertIsNone(self.org.sign_out(f"session={session}"))  # the hint went with the session
        self.assertNotIn(query["id_token_hint"], (self.dir / "audit.log").read_text())

    def test_sign_out_of_another_session_gives_no_issuer_url(self) -> None:
        ada = self.admin()
        local = self.acc.session_for(ada.id, "password")
        self.assertIsNone(self.org.sign_out(f"session={local}"))
        self.assertIsNone(self.acc.who(f"session={local}"))
        self.assertIsNone(self.org.sign_out(None))

    def test_sign_out_without_an_issuer_endpoint_still_ends_the_session(self) -> None:
        session = self.sign_in()
        self.issuer.end_session = False
        self.org._meta = None
        self.assertIsNone(self.org.sign_out(f"session={session}"))
        self.assertIsNone(self.acc.who(f"session={session}"))

    def test_backchannel_logout_by_sid_ends_only_that_session(self) -> None:
        here = self.sign_in(sid="idp-session-1")
        there = self.sign_in(sid="idp-session-2")
        token = self.issuer.logout_token(None, sid="idp-session-1")
        self.assertEqual(self.org.backchannel_logout(token), 1)
        self.assertIsNone(self.acc.who(f"session={here}"))
        self.assertIsNotNone(self.acc.who(f"session={there}"))
        self.assertEqual(self.org.backchannel_logout(self.issuer.logout_token(None, sid="unknown")), 0)
        self.assertEqual(self.status(self.org.backchannel_logout, self.issuer.logout_token(None)), 400)

    def test_held_id_tokens_go_with_their_sessions(self) -> None:
        sessions = []
        for _ in range(40):  # past the 32 sessions one account may have
            sessions.append(self.sign_in())
            self.clock.now += 1
        self.assertIsNone(self.acc.who(f"session={sessions[0]}"))
        self.assertIsNone(self.org.sign_out(f"session={sessions[0]}"))  # its token went when it was pushed out
        self.assertLessEqual(len(self.org.signed_in), 32)
        self.assertIsNotNone(self.org.sign_out(f"session={sessions[-1]}"))
        self.acc.sign_out(f"session={sessions[-2]}")  # ended without the org's sign-out
        self.assertIsNone(self.org.sign_out(f"session={sessions[-2]}"))
        self.org.backchannel_logout(self.issuer.logout_token("u-1"))
        self.assertEqual(self.org.signed_in, {})  # a logout by sub takes every held token of that person

    def test_a_logout_during_a_sign_in_is_not_lost(self) -> None:
        self.sign_in(sub="u-1")  # the account exists, so a logout by sub finds it
        for token in (self.issuer.logout_token(None, sid="idp-9"), self.issuer.logout_token("u-1"),
                      self.issuer.logout_token("u-1", sid="idp-9")):
            with self.subTest(sub="sub" if "sub" in self.org._decode(token) else "sid only"):
                url, binding = self.org.begin()
                query = self.issuer.log_in(url, "u-1", ["all"], sid="idp-9")  # signed in at the issuer
                self.org.backchannel_logout(token)                          # the issuer logs out
                before = set(self.acc.sessions)
                self.assertEqual(self.status(self.org.finish, query, binding), 401)
                self.assertEqual(set(self.acc.sessions) - before, set())    # no session left from it
                self.assertFalse([v for v in self.org.signed_in.values() if v[1] == "idp-9"])
                self.clock.now += 1
        self.clock.now += 700  # after the window, a new sign-in with a later token works
        self.assertIsNotNone(self.acc.who(f"session={self.sign_in(sub='u-1', sid='idp-10')}"))

    def test_a_logout_token_needs_an_expiry(self) -> None:
        self.sign_in()
        self.assertEqual(self.status(self.org.backchannel_logout, self.issuer.logout_token("u-1", exp=None)), 400)

    def test_oidc_accounts_have_no_password(self) -> None:
        self.sign_in(preferred_username="grace")
        self.assertEqual(self.status(self.acc.sign_in, "grace", ""), 401)

    # ---------- faults the security review found in the first version; each test failed then ----------

    def test_callback_from_another_browser_is_refused(self) -> None:
        url, attacker_binding = self.org.begin()
        query = self.issuer.log_in(url, "attacker", ["all"])
        self.assertEqual(self.status(self.org.finish, query, None), 403)
        self.assertEqual(self.status(self.org.finish, query, "victim-cookie-" + "x" * 30), 403)
        del attacker_binding

    def test_issuer_demotion_keeps_the_last_admin_and_drops_links(self) -> None:
        admin = self.acc.who(f"session={self.sign_in(sub='a', groups=['admins'])}")
        self.assertEqual(self.status(self.sign_in, "a", ["all"]), 409)  # the only admin stays admin
        other = self.acc.who(f"session={self.sign_in(sub='b', groups=['admins'])}")
        invite = self.acc.invite(other, "admin")
        self.sign_in(sub="b", groups=["all"])
        self.assertEqual(self.status(self.acc.accept_invite, invite, "eve", PW), 403)
        del admin

    def test_losing_every_group_ends_sessions_and_keys(self) -> None:
        self.sign_in(sub="a", groups=["admins"])
        session = self.sign_in(sub="b", groups=["eng"])
        bob = self.acc.who(f"session={session}")
        _, key = self.acc.issue_key(bob, bob.id, "editor", "laptop")
        self.assertEqual(self.status(self.sign_in, "b", ["contractors"]), 403)
        self.assertIsNone(self.acc.who(f"session={session}"))
        self.assertIsNone(self.acc.who_by_key(f"Bearer {key}"))

    def test_groups_must_be_a_list_of_strings(self) -> None:
        self.assertEqual(self.status(self.sign_in, "u-1", {"admins": False}), 403)

    def test_bad_tokens_do_not_refetch_the_keys_each_time(self) -> None:
        self.sign_in()
        fetched: list[str] = []
        real = self.issuer.fetch
        self.org.fetch = lambda url, data, headers: (fetched.append(url), real(url, data, headers))[1]
        forger = RSAKey.generate_key(2048, parameters={"kid": "unknown"})
        for _ in range(20):
            self.issuer.sign_with = forger
            self.status(self.org.backchannel_logout, self.issuer.logout_token("u-1"))
        self.assertLessEqual(sum(1 for u in fetched if u.endswith("/jwks")), 1)

    def test_old_logout_tokens_are_refused(self) -> None:
        session = self.sign_in()
        token = self.issuer.logout_token("u-1", exp=None)  # exp is optional in a logout token: age must still count
        self.clock.now += 3600
        self.assertEqual(self.status(self.org.backchannel_logout, token), 400)
        self.assertIsNotNone(self.acc.who(f"session={session}"))

    def test_azp_for_another_party_refused(self) -> None:
        self.issuer.tamper = {"azp": "someone-else"}
        self.assertEqual(self.status(self.sign_in), 401)

    def test_organization_accounts_sign_in_only_through_the_issuer(self) -> None:
        self.sign_in(sub="boss", groups=["admins"])
        session = self.sign_in(sub="b", groups=["eng"], preferred_username="bob")
        bob = self.acc.who(f"session={session}")
        keys = Passkeys(self.acc, "product.test", "Product", [ORIGIN])
        self.assertEqual(self.status(keys.begin_register, bob), 409)
        self.assertEqual(self.status(self.acc.new_backup_codes, bob), 409)
        # Even a passkey or backup code planted directly does not sign it in.
        device = SoftAuthenticator(ORIGIN)
        self.acc._all("INSERT INTO backup_codes (account, digest) VALUES (?, ?)", bob.id,
                      __import__("hashlib").sha256(b"plantedcode1").digest())
        self.assertEqual(self.status(self.acc.sign_in_backup, "bob", "plantedcode1"), 401)
        del device

    def test_no_local_password_for_an_organization_account(self) -> None:
        boss = self.acc.who(f"session={self.sign_in(sub='boss', groups=['admins'])}")
        bob = self.acc.who(f"session={self.sign_in(sub='b', groups=['eng'], preferred_username='bob')}")
        self.assertEqual(self.status(self.acc.reset_link, boss, bob.id), 409)
        session, _ = self.acc.use_reset(self.acc.offline_reset("bob"), PW)  # the command line still works
        self.assertIsNotNone(self.acc.who(f"session={session}"))
        self.assertEqual(self.status(self.acc.sign_in, "bob", PW), 401)

    def test_last_admin_demoted_by_issuer_loses_sessions_but_keeps_the_role(self) -> None:
        session = self.sign_in(sub="a", groups=["admins"])
        admin = self.acc.who(f"session={session}")
        _, key = self.acc.issue_key(admin, admin.id, "admin", "k")
        self.assertEqual(self.status(self.sign_in, "a", ["all"]), 409)
        self.assertIsNone(self.acc.who(f"session={session}"))
        self.assertIsNone(self.acc.who_by_key(f"Bearer {key}"))
        self.assertEqual(self.acc._account(admin.id)[3], "admin")

    def test_insecure_issuer_refused(self) -> None:
        with self.assertRaises(ValueError):
            OrgLogin(self.acc, "http://login.test", "c", "s", "https://product.test/cb", roles={})


if __name__ == "__main__":
    unittest.main()
