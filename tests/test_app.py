"""Runs the real web server with Stripe, Brevo and R2 faked. No network, no keys."""
import base64
import datetime as dt
import hashlib
import hmac
import json
import os
import sys
import tempfile
import threading
import time
import unittest
import urllib.error
import urllib.parse
import urllib.request

sys.dont_write_bytecode = True
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
import app  # noqa: E402

SECRET = "whsec_unit"


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):
        return None


OPENER = urllib.request.build_opener(NoRedirect)


class Shop(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        os.environ.update(DB_PATH=self.tmp.name + "/shop.db", STRIPE_SECRET_KEY="sk_test_unit",
                          STRIPE_WEBHOOK_SECRET=SECRET, BREVO_API_KEY="unit", R2_ACCOUNT_ID="acc",
                          R2_ACCESS_KEY_ID="id", R2_SECRET_ACCESS_KEY="secret", R2_BUCKET="bucket",
                          ADMIN_PASSWORD="unit-test-password", SHOP_BASE_URL="http://shop.test/shop")
        app.HITS.clear()
        app.init_db()
        self.sessions, self.mail, self.mail_fails = {}, [], False
        app.stripe_api, app.send_mail = self.fake_stripe, self.fake_mail
        self.server = app.ThreadingHTTPServer(("127.0.0.1", 0), app.Handler)
        threading.Thread(target=self.server.serve_forever, daemon=True).start()
        self.root = "http://127.0.0.1:%d" % self.server.server_port

    def tearDown(self):
        self.server.shutdown()
        self.server.server_close()
        self.tmp.cleanup()

    # fakes
    def fake_stripe(self, method, path, params=None):
        if method == "POST":
            sid = "cs_test_%d" % len(self.sessions)
            self.sessions[sid] = {
                "id": sid, "url": "https://checkout.stripe.test/" + sid, "payment_status": "unpaid",
                "amount_total": int(params["line_items[0][price_data][unit_amount]"]),
                "currency": "gbp", "payment_intent": None, "params": params,
                "metadata": {k[9:-1]: v for k, v in params.items() if k.startswith("metadata[")},
                "customer_details": None}
            return self.sessions[sid]
        return self.sessions[path.split("/")[-1]]

    def fake_mail(self, to, subject, text):
        if self.mail_fails:
            raise RuntimeError("mail down")
        self.mail.append((to, subject, text))

    # helpers
    def call(self, path, data=None, headers=None):
        if isinstance(data, dict):
            data = urllib.parse.urlencode(data).encode()
        request = urllib.request.Request(self.root + path, data=data, headers=headers or {})
        try:
            with OPENER.open(request) as response:
                return response.status, response.headers, response.read().decode()
        except urllib.error.HTTPError as error:
            return error.code, error.headers, error.read().decode()

    def event(self, kind, obj, secret=SECRET, age=0, live=False):
        payload = json.dumps({"type": kind, "livemode": live, "data": {"object": obj}}).encode()
        stamp = str(int(time.time()) - age)
        sig = hmac.new(secret.encode(), stamp.encode() + b"." + payload, hashlib.sha256).hexdigest()
        return self.call("/shop/webhook", payload, {"Stripe-Signature": "t=%s,v1=%s" % (stamp, sig)})[0]

    def buy(self):
        status, headers, _ = self.call("/shop/checkout", {"consent": "yes"})
        self.assertEqual(status, 303)
        return self.sessions[headers["Location"].rsplit("/", 1)[1]]

    def pay(self, session, refunded=False):
        n = session["id"]
        session.update(payment_status="paid", customer_details={"email": "buyer@example.test"},
                       payment_intent={"id": "pi_" + n,
                                       "latest_charge": {"refunded": refunded, "disputed": False}})

    def bought(self):
        session = self.buy()
        self.pay(session)
        self.assertEqual(self.event("checkout.session.completed", session), 200)
        return session, self.order(session)

    def order(self, session):
        return app.order_by("session_id", session["id"])

    def link(self, order):
        return "/shop/d/" + order["token"]

    def free(self, name="Jo <Reader>", to="", **files):
        auth = {"Authorization": "Basic " + base64.b64encode(b"a:unit-test-password").decode()}
        form = {"csrf": app.csrf(), "action": "free", "name": name, "to": to}
        form.update(files or {"audio": "yes"})
        status, _, body = self.call("/shop/admin", form, auth)
        self.assertEqual(status, 200)
        rows = app.query("SELECT * FROM orders WHERE free=1 ORDER BY rowid DESC")
        return (rows[0] if rows else None), body

    def test_free_copy_for_whatsapp(self):
        order, body = self.free()
        self.assertEqual(self.mail, [])
        self.assertIn("https://wa.me/?text=", body)
        self.assertNotIn("<Reader>", body)
        self.assertGreater(order["expires_at"], time.time() + 29 * 86400)
        status, _, page = self.call(self.link(order))
        self.assertEqual(status, 200)
        self.assertIn('id="player"', page)
        self.assertNotIn("Download the ebook", page)
        self.assertEqual(self.call(self.link(order), {"file": "ebook"})[0], 404)

    def test_free_copy_needs_a_name_and_a_file(self):
        self.assertIsNone(self.free(name=" ")[0])
        self.assertIsNone(self.free(audio="no")[0])
        self.assertEqual(self.call("/shop/admin", {"action": "free", "name": "x", "audio": "yes"})[0], 401)

    def test_free_copy_by_email_with_ebook(self):
        order, _ = self.free(to="friend@example.test", audio="yes", ebook="yes")
        self.assertEqual(self.mail[0][0], "friend@example.test")
        self.assertIn("free copy", self.mail[0][2])
        self.assertNotIn("GBP", self.mail[0][2])
        status, headers, _ = self.call(self.link(order), {"file": "ebook"})
        self.assertEqual(status, 303)
        self.assertIn("First_Contact_Ebook.epub", headers["Location"])
        fresh = app.order_by("id", order["id"])
        self.assertEqual((fresh["ebook_used"], fresh["downloads_used"]), (1, 0))

    def test_listening_does_not_count_and_stops_when_switched_off(self):
        session, order = self.bought()
        for _ in range(8):
            status, headers, _ = self.call("/shop/a/" + order["token"])
            self.assertEqual(status, 302)
        self.assertIn("response-content-disposition=inline", headers["Location"])
        self.assertIn("X-Amz-Expires=21600", headers["Location"])
        self.assertEqual(self.order(session)["downloads_used"], 0)
        app.revoke(order["id"], "test")
        self.assertEqual(self.call("/shop/a/" + order["token"])[0], 404)

    def test_no_listening_on_an_ebook_only_copy(self):
        order, _ = self.free(ebook="yes")
        self.assertEqual(self.call("/shop/a/" + order["token"])[0], 404)
        self.assertNotIn('id="player"', self.call(self.link(order))[2])

    def test_old_records_are_kept_when_columns_are_added(self):
        os.environ["DB_PATH"] = self.tmp.name + "/old.db"
        app.execute("""CREATE TABLE orders (id TEXT PRIMARY KEY, created_at INTEGER NOT NULL,
            status TEXT NOT NULL DEFAULT 'pending', consent_at INTEGER, consent_version TEXT, session_id TEXT,
            payment_intent TEXT, email TEXT, paid_at INTEGER, token TEXT UNIQUE, expires_at INTEGER,
            downloads_used INTEGER NOT NULL DEFAULT 0, last_download_at INTEGER, emailed_at INTEGER, note TEXT)""")
        app.execute("INSERT INTO orders (id, created_at, status, paid_at, token, expires_at) VALUES "
                    "('old', 1, 'paid', 1, 'oldtoken', ?)", (int(time.time()) + 100,))
        app.init_db()
        app.init_db()
        self.assertEqual(self.call("/shop/d/oldtoken", {})[0], 303)
        self.assertEqual(app.order_by("id", "old")["items"], "audio")

    # tests
    def test_consent_is_required(self):
        self.assertEqual(self.call("/shop/checkout", {})[0], 400)
        self.assertEqual(self.sessions, {})

    def test_checkout_details(self):
        params = self.buy()["params"]
        self.assertEqual(params["line_items[0][price_data][unit_amount]"], "499")
        self.assertEqual(params["adaptive_pricing[enabled]"], "false")
        self.assertIn("payment_intent_data[metadata][consent_at]", params)

    def test_success_address_alone_gives_nothing(self):
        session = self.buy()
        status, _, body = self.call("/shop/thanks?session_id=" + session["id"])
        self.assertEqual(status, 200)
        self.assertNotIn("/shop/d/", body)
        self.assertEqual(self.mail, [])
        self.assertIsNone(self.order(session)["token"])

    def test_unpaid_completed_then_delayed_success(self):
        session = self.buy()
        self.event("checkout.session.completed", session)
        self.assertEqual(self.mail, [])
        self.pay(session)
        self.event("checkout.session.async_payment_succeeded", session)
        self.assertEqual(len(self.mail), 1)

    def test_failed_payment(self):
        session = self.buy()
        self.event("checkout.session.async_payment_failed", session)
        self.assertEqual(self.order(session)["status"], "failed")
        self.assertEqual(self.mail, [])

    def test_wrong_amount(self):
        session = self.buy()
        self.pay(session)
        session["amount_total"] = 1
        self.event("checkout.session.completed", session)
        self.assertIsNone(self.order(session)["token"])

    def test_bad_old_or_other_mode_webhooks(self):
        session = self.buy()
        self.pay(session)
        self.assertEqual(self.event("checkout.session.completed", session, secret="wrong"), 400)
        self.assertEqual(self.event("checkout.session.completed", session, age=900), 400)
        self.assertEqual(self.event("checkout.session.completed", session, live=True), 200)
        self.assertEqual(self.mail, [])

    def test_other_sales_on_the_account_are_ignored(self):
        other = {"id": "cs_other", "metadata": {}}
        self.assertEqual(self.event("checkout.session.completed", other), 200)
        self.assertEqual(self.event("charge.refunded", {"payment_intent": "pi_x", "refunded": True}), 200)
        self.assertEqual(self.mail, [])

    def test_duplicates_send_one_email(self):
        session, order = self.bought()
        self.event("checkout.session.completed", session)
        self.call("/shop/thanks?session_id=" + session["id"])
        self.assertEqual(len(self.mail), 1)
        self.assertEqual(self.order(session)["token"], order["token"])
        self.assertIn(order["token"], self.mail[0][2])

    def test_email_failure_is_retried(self):
        session = self.buy()
        self.pay(session)
        self.mail_fails = True
        self.assertEqual(self.event("checkout.session.completed", session), 500)
        self.mail_fails = False
        self.assertEqual(self.event("checkout.session.completed", session), 200)
        self.assertEqual(len(self.mail), 1)

    def test_download_limit_and_looking_does_not_count(self):
        _, order = self.bought()
        for _ in range(3):
            self.assertEqual(self.call(self.link(order))[0], 200)
        for n in range(5):
            status, headers, _ = self.call(self.link(order), {})
            self.assertEqual(status, 303, n)
            self.assertIn("X-Amz-Signature=", headers["Location"])
            app.execute("UPDATE orders SET last_download_at=last_download_at-120")
        self.assertEqual(self.call(self.link(order), {})[0], 410)

    def test_double_click_counts_once(self):
        session, order = self.bought()
        self.call(self.link(order), {})
        self.call(self.link(order), {})
        self.assertEqual(self.order(session)["downloads_used"], 1)

    def test_expired_and_altered_links(self):
        _, order = self.bought()
        self.assertEqual(self.call(self.link(order) + "x", {})[0], 404)
        app.execute("UPDATE orders SET expires_at=?", (int(time.time()) - 1,))
        self.assertEqual(self.call(self.link(order))[0], 410)
        self.assertEqual(self.call(self.link(order), {})[0], 410)

    def test_refunds(self):
        session, order = self.bought()
        intent = session["payment_intent"]["id"]
        self.event("charge.refunded", {"payment_intent": intent, "refunded": False})
        self.assertEqual(self.call(self.link(order))[0], 200)
        self.event("charge.refunded", {"payment_intent": intent, "refunded": True})
        self.assertEqual(self.call(self.link(order), {})[0], 404)
        session["payment_intent"]["latest_charge"]["refunded"] = True
        self.event("checkout.session.completed", session)  # a late repeat must not restore access
        self.assertEqual(self.order(session)["status"], "revoked")

    def test_refunded_before_delivery(self):
        session = self.buy()
        self.pay(session, refunded=True)
        self.event("checkout.session.completed", session)
        self.assertEqual(self.mail, [])
        self.assertEqual(self.order(session)["status"], "revoked")

    def test_dispute(self):
        session, order = self.bought()
        self.event("charge.dispute.created", {"payment_intent": session["payment_intent"]["id"]})
        self.assertEqual(self.call(self.link(order))[0], 404)

    def test_lost_records_are_rebuilt(self):
        session = self.buy()
        self.pay(session)
        app.execute("DELETE FROM orders")
        self.event("checkout.session.completed", session)
        self.assertEqual(len(self.mail), 1)

    def test_admin(self):
        session, order = self.bought()
        auth = {"Authorization": "Basic " + base64.b64encode(b"a:unit-test-password").decode()}
        self.assertEqual(self.call("/shop/admin")[0], 401)
        self.assertEqual(self.call("/shop/admin", {"email": "buyer@example.test"}, auth)[0], 403)
        form = {"csrf": app.csrf(), "email": "buyer@example.test", "id": order["id"], "action": "resend"}
        self.assertEqual(self.call("/shop/admin", form, auth)[0], 200)
        fresh = self.order(session)
        self.assertNotEqual(fresh["token"], order["token"])
        self.assertEqual(self.call(self.link(order))[0], 404)
        self.assertEqual(self.call(self.link(fresh))[0], 200)
        self.assertEqual(len(self.mail), 2)
        form["action"] = "revoke"
        self.call("/shop/admin", form, auth)
        self.assertEqual(self.call(self.link(fresh))[0], 404)

    def test_admin_off_without_a_long_password(self):
        os.environ["ADMIN_PASSWORD"] = "short"
        self.assertEqual(self.call("/shop/admin")[0], 404)

    def test_health_and_missing_settings(self):
        self.assertIn('"mode": "test"', self.call("/shop/health")[2])
        os.environ["R2_BUCKET"] = ""
        self.assertEqual(self.call("/shop/checkout", {"consent": "yes"})[0], 503)

    def test_signing_matches_the_published_aws_example(self):
        url = app.presign("examplebucket.s3.amazonaws.com", "/test.txt", "AKIAIOSFODNN7EXAMPLE",
                          "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY", "us-east-1", 86400,
                          dt.datetime(2013, 5, 24, tzinfo=dt.timezone.utc))
        self.assertTrue(url.endswith(
            "X-Amz-Signature=aeeed9bbccd4d02ee5c0109b86d86835f995330da4c265957d157751f604d404"), url)


if __name__ == "__main__":
    unittest.main()
