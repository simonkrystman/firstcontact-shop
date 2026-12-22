"""Audiobook shop for firstcontact.12ronnies.com, served under /shop.

Standard library only. All secrets come from environment variables.
Never log tokens, email addresses or keys.
"""
import base64
import datetime as dt
import hashlib
import hmac
import html
import json
import os
import secrets
import sqlite3
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

PRODUCT = "fc-audiobook"
TITLE = "First Contact: We Built the Aliens (audiobook)"
PRICE_PENCE = 499
CURRENCY = "gbp"
MAX_DOWNLOADS = 5
LINK_DAYS = 7
REPEAT_CLICK_SECONDS = 60
SIGNED_URL_SECONDS = 3600
THANKS_LINK_SECONDS = 3600
STRIPE_VERSION = "2025-09-30.clover"
FILE_NAME = "First_Contact_Audiobook.mp3"
CONTACT = "skrystman@12ronnies.com"
SELLER = ("Twelve Ronnies Ltd, registered in England and Wales, company number 10908275. "
          "Registered office: Chimney Cottage, The Platt, Bucks, HP7 0HX.")
# Change the version whenever the wording changes. It is stored with each order.
CONSENT_VERSION = "2026-12-18"
CONSENT_TEXT = ("I want the download straight away and understand that I then lose "
                "my 14-day right to cancel.")

REQUIRED = ["STRIPE_SECRET_KEY", "STRIPE_WEBHOOK_SECRET", "BREVO_API_KEY",
            "R2_ACCOUNT_ID", "R2_ACCESS_KEY_ID", "R2_SECRET_ACCESS_KEY", "R2_BUCKET"]

LOCK = threading.RLock()


def env(name, default=""):
    return os.environ.get(name, default).strip()


def base_url():
    return env("SHOP_BASE_URL", "https://firstcontact.12ronnies.com/shop").rstrip("/")


def site_url():
    return base_url().rsplit("/", 1)[0] + "/"


def mode():
    key = env("STRIPE_SECRET_KEY")
    if "_test_" in key:
        return "test"
    if "_live_" in key:
        return "live"
    return "unset"


def missing():
    return [n for n in REQUIRED if not env(n)]


def now():
    return int(time.time())


def when(ts):
    moment = dt.datetime.fromtimestamp(ts, dt.timezone.utc)
    return "%d %s" % (moment.day, moment.strftime("%B %Y at %H:%M UTC"))


def log(message):
    print(time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()), message, flush=True)


# ---------------------------------------------------------------- storage

def db():
    con = sqlite3.connect(env("DB_PATH", "/data/shop.db"), timeout=10)
    con.row_factory = sqlite3.Row
    return con


def query(sql, args=()):
    with LOCK:
        con = db()
        try:
            with con:
                return con.execute(sql, args).fetchall()
        finally:
            con.close()


def execute(sql, args=()):
    with LOCK:
        con = db()
        try:
            with con:
                return con.execute(sql, args).rowcount
        finally:
            con.close()


def init_db():
    execute("""CREATE TABLE IF NOT EXISTS orders (
        id TEXT PRIMARY KEY,
        created_at INTEGER NOT NULL,
        status TEXT NOT NULL DEFAULT 'pending',
        consent_at INTEGER,
        consent_version TEXT,
        session_id TEXT,
        payment_intent TEXT,
        email TEXT,
        paid_at INTEGER,
        token TEXT UNIQUE,
        expires_at INTEGER,
        downloads_used INTEGER NOT NULL DEFAULT 0,
        last_download_at INTEGER,
        emailed_at INTEGER,
        note TEXT)""")


def order_by(column, value):
    assert column in ("id", "token", "session_id", "payment_intent")
    rows = query("SELECT * FROM orders WHERE %s = ?" % column, (value,))
    return rows[0] if rows else None


# ---------------------------------------------------------------- outside services

def http_json(method, url, headers, body=None):
    request = urllib.request.Request(url, data=body, headers=headers, method=method)
    try:
        with urllib.request.urlopen(request, timeout=20) as response:
            return json.loads(response.read() or b"{}")
    except urllib.error.HTTPError as error:
        try:
            detail = json.loads(error.read()).get("error", {})
            detail = "%s %s" % (detail.get("code"), detail.get("param"))
        except Exception:
            detail = ""
        raise RuntimeError("%s answered %s %s" % (urllib.parse.urlsplit(url).netloc, error.code, detail))


def stripe_api(method, path, params=None):
    url = "https://api.stripe.com/v1/" + path
    headers = {"Authorization": "Bearer " + env("STRIPE_SECRET_KEY"),
               "Stripe-Version": STRIPE_VERSION}
    body = None
    if params and method == "GET":
        url += "?" + urllib.parse.urlencode(params)
    elif params:
        body = urllib.parse.urlencode(params).encode()
        headers["Content-Type"] = "application/x-www-form-urlencoded"
    return http_json(method, url, headers, body)


def send_mail(to, subject, text):
    payload = {
        "sender": {"name": "Final Horizon Press", "email": env("MAIL_FROM", CONTACT)},
        "replyTo": {"email": CONTACT},
        "to": [{"email": to}],
        "subject": subject,
        "textContent": text,
    }
    http_json("POST", "https://api.brevo.com/v3/smtp/email",
              {"api-key": env("BREVO_API_KEY"), "Content-Type": "application/json"},
              json.dumps(payload).encode())


def presign(host, path, access_key, secret_key, region, expires, moment, extra=None):
    """AWS Signature Version 4 query-string signing, as used by Cloudflare R2."""
    stamp = moment.strftime("%Y%m%dT%H%M%SZ")
    day = stamp[:8]
    scope = "%s/%s/s3/aws4_request" % (day, region)
    params = {
        "X-Amz-Algorithm": "AWS4-HMAC-SHA256",
        "X-Amz-Credential": "%s/%s" % (access_key, scope),
        "X-Amz-Date": stamp,
        "X-Amz-Expires": str(expires),
        "X-Amz-SignedHeaders": "host",
    }
    params.update(extra or {})
    quote = lambda v: urllib.parse.quote(v, safe="-_.~")
    canonical_query = "&".join("%s=%s" % (quote(k), quote(params[k])) for k in sorted(params))
    canonical_path = urllib.parse.quote(path, safe="/-_.~")
    canonical = "\n".join(["GET", canonical_path, canonical_query, "host:" + host, "",
                           "host", "UNSIGNED-PAYLOAD"])
    to_sign = "\n".join(["AWS4-HMAC-SHA256", stamp, scope,
                         hashlib.sha256(canonical.encode()).hexdigest()])
    key = ("AWS4" + secret_key).encode()
    for part in (day, region, "s3", "aws4_request"):
        key = hmac.new(key, part.encode(), hashlib.sha256).digest()
    signature = hmac.new(key, to_sign.encode(), hashlib.sha256).hexdigest()
    return "https://%s%s?%s&X-Amz-Signature=%s" % (host, canonical_path, canonical_query, signature)


def file_url():
    return presign(
        "%s.r2.cloudflarestorage.com" % env("R2_ACCOUNT_ID"),
        "/%s/%s" % (env("R2_BUCKET"), env("R2_OBJECT_KEY", FILE_NAME)),
        env("R2_ACCESS_KEY_ID"), env("R2_SECRET_ACCESS_KEY"), "auto", SIGNED_URL_SECONDS,
        dt.datetime.now(dt.timezone.utc),
        {"response-content-disposition": 'attachment; filename="%s"' % FILE_NAME,
         "response-content-type": "audio/mpeg"})


# ---------------------------------------------------------------- orders

def start_checkout():
    order_id = secrets.token_hex(12)
    consented = now()
    execute("INSERT INTO orders (id, created_at, consent_at, consent_version) VALUES (?,?,?,?)",
            (order_id, consented, consented, CONSENT_VERSION))
    params = {
        "mode": "payment",
        "payment_method_types[0]": "card",
        "line_items[0][quantity]": "1",
        "line_items[0][price_data][currency]": CURRENCY,
        "line_items[0][price_data][unit_amount]": str(PRICE_PENCE),
        "line_items[0][price_data][product_data][name]": TITLE,
        "line_items[0][price_data][product_data][description]":
            "Single MP3 download, about 243 MB. For personal use only.",
        "adaptive_pricing[enabled]": "false",
        "branding_settings[display_name]": "Final Horizon Press",
        "client_reference_id": order_id,
        "success_url": base_url() + "/thanks?session_id={CHECKOUT_SESSION_ID}",
        "cancel_url": site_url() + "#audiobook",
    }
    for prefix in ("metadata", "payment_intent_data[metadata]"):
        params[prefix + "[product]"] = PRODUCT
        params[prefix + "[order_id]"] = order_id
        params[prefix + "[consent_at]"] = str(consented)
        params[prefix + "[consent_version]"] = CONSENT_VERSION
    session = stripe_api("POST", "checkout/sessions", params)
    execute("UPDATE orders SET session_id=? WHERE id=?", (session["id"], order_id))
    return session["url"]


def ours(session):
    return (session.get("metadata") or {}).get("product") == PRODUCT


def fulfil(session_id):
    """Ask Stripe what really happened, then issue and email the link once.

    Safe to call any number of times. Returns the order, or None if the
    session is not an audiobook sale.
    """
    session = stripe_api("GET", "checkout/sessions/" + urllib.parse.quote(session_id, safe=""),
                         {"expand[]": "payment_intent.latest_charge"})
    if not ours(session):
        return None
    meta = session["metadata"]
    order_id = meta.get("order_id", "")
    intent = session.get("payment_intent") or {}
    charge = intent.get("latest_charge") or {}
    with LOCK:
        if not order_by("id", order_id):
            # The records were lost or restored from backup: rebuild from Stripe.
            execute("INSERT INTO orders (id, created_at, consent_at, consent_version) VALUES (?,?,?,?)",
                    (order_id, now(), int(meta.get("consent_at") or 0), meta.get("consent_version")))
        execute("UPDATE orders SET session_id=?, payment_intent=? WHERE id=?",
                (session["id"], intent.get("id"), order_id))
        order = order_by("id", order_id)
        if (session.get("payment_status") != "paid" or session.get("amount_total") != PRICE_PENCE
                or session.get("currency") != CURRENCY):
            return order
        if charge.get("refunded") or charge.get("disputed"):
            if order["status"] != "revoked":
                revoke(order_id, "refunded or disputed")
            return order_by("id", order_id)
        if order["status"] in ("pending", "failed"):
            email = (session.get("customer_details") or {}).get("email")
            paid = now()
            execute("UPDATE orders SET status='paid', email=?, paid_at=?, token=?, expires_at=? WHERE id=?",
                    (email, paid, secrets.token_urlsafe(32), paid + LINK_DAYS * 86400, order_id))
            log("order %s paid" % order_id)
        order = order_by("id", order_id)
        if order["status"] == "paid" and not order["emailed_at"]:
            deliver(order)
        return order_by("id", order_id)


def link_for(order):
    return "%s/d/%s" % (base_url(), order["token"])


def email_text(order):
    consent = when(order["consent_at"]) if order["consent_at"] else "the time of your order"
    return """Thank you for buying the audiobook of First Contact: We Built the Aliens, by Simon Krystman.

Your download page:
%(link)s

The link works until %(expires)s, for up to %(max)d downloads.
The file is one MP3 of about 2 hours 48 minutes, about 243 MB, so use Wi-Fi. You can download it on a computer and copy it to a phone, or download it straight to a phone.

Your order
Reference: %(ref)s
Price: GBP 4.99, one-off payment
On %(consent)s you ticked: "%(consent_text)s"

Terms in brief
The audiobook is for your personal use. Please do not share or resell it.
It is narrated by an AI voice clone of Simon Krystman.
If the file is faulty we will replace it or refund you. Otherwise there is no refund once downloading has started. Your legal rights are not affected.
Full terms: %(site)saudiobook-terms.html

Questions, a new link or a refund: %(contact)s

Sold by %(seller)s Final Horizon Press is an imprint of Twelve Ronnies Ltd.
""" % {"link": link_for(order), "expires": when(order["expires_at"]), "max": MAX_DOWNLOADS,
       "ref": order["id"], "consent": consent, "consent_text": CONSENT_TEXT,
       "site": site_url(), "contact": CONTACT, "seller": SELLER}


def deliver(order):
    if not order["email"]:
        raise RuntimeError("order %s has no email address" % order["id"])
    send_mail(order["email"], "Your audiobook: First Contact: We Built the Aliens", email_text(order))
    execute("UPDATE orders SET emailed_at=? WHERE id=?", (now(), order["id"]))
    log("order %s emailed" % order["id"])


def revoke(order_id, reason):
    execute("UPDATE orders SET status='revoked', note=? WHERE id=?", (reason, order_id))
    log("order %s revoked (%s)" % (order_id, reason))


def resend(order_id):
    """New link, fresh days and downloads. The old link stops working."""
    with LOCK:
        execute("""UPDATE orders SET status='paid', note=NULL, token=?, expires_at=?,
                   downloads_used=0, last_download_at=NULL, emailed_at=NULL WHERE id=?""",
                (secrets.token_urlsafe(32), now() + LINK_DAYS * 86400, order_id))
        deliver(order_by("id", order_id))


def link_problem(order):
    if not order or order["status"] != "paid":
        return (404, "This link is not active. It may have been replaced by a newer one.")
    if order["expires_at"] <= now():
        return (410, "This link has expired.")
    recent = order["last_download_at"] and now() - order["last_download_at"] < REPEAT_CLICK_SECONDS
    if order["downloads_used"] >= MAX_DOWNLOADS and not recent:
        return (410, "All %d downloads for this link have been used." % MAX_DOWNLOADS)
    return None


def use_download(token):
    with LOCK:
        order = order_by("token", token)
        problem = link_problem(order)
        if problem:
            return problem, None
        recent = order["last_download_at"] and now() - order["last_download_at"] < REPEAT_CLICK_SECONDS
        if not recent:
            execute("UPDATE orders SET downloads_used=downloads_used+1, last_download_at=? WHERE id=?",
                    (now(), order["id"]))
        return None, file_url()


# ---------------------------------------------------------------- webhook

def signature_ok(payload, header, secret, tolerance=300):
    parts = [p.split("=", 1) for p in (header or "").split(",") if "=" in p]
    stamp = next((v for k, v in parts if k == "t"), "")
    if not secret or not stamp.isdigit() or abs(now() - int(stamp)) > tolerance:
        return False
    expected = hmac.new(secret.encode(), stamp.encode() + b"." + payload, hashlib.sha256).hexdigest()
    return any(k == "v1" and hmac.compare_digest(v, expected) for k, v in parts)


def handle_event(event):
    kind = event.get("type", "")
    obj = (event.get("data") or {}).get("object") or {}
    if event.get("livemode") is not (mode() == "live"):
        log("ignored %s from the other Stripe mode" % kind)
        return
    # The Stripe account also sells other things, so ignore anything not marked as ours.
    if kind in ("checkout.session.completed", "checkout.session.async_payment_succeeded"):
        if ours(obj):
            fulfil(obj["id"])
    elif kind == "checkout.session.async_payment_failed":
        if ours(obj):
            execute("UPDATE orders SET status='failed' WHERE id=? AND status='pending'",
                    (obj["metadata"].get("order_id"),))
    elif kind in ("charge.refunded", "charge.dispute.created"):
        intent = obj.get("payment_intent")
        order = order_by("payment_intent", intent) if intent else None
        # charge.refunded also fires for part refunds; only a full refund ends access.
        if order and (kind == "charge.dispute.created" or obj.get("refunded")):
            revoke(order["id"], "refunded" if kind == "charge.refunded" else "disputed")


# ---------------------------------------------------------------- pages

def page(title, body):
    banner = ('<p class="test-banner">Test mode. No real money is taken.</p>'
              if mode() == "test" else "")
    return """<!doctype html><html lang="en-GB"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1"><meta name="robots" content="noindex,nofollow">
<title>%s | First Contact</title><link rel="stylesheet" href="/styles.css"><link rel="icon" href="/assets/favicon.svg"></head>
<body><header class="site-header"><a class="brand" href="/">FIRST CONTACT<span>SIMON KRYSTMAN</span></a><a href="/">Back to the book</a></header>
<main class="privacy-page shop-page">%s<h1>%s</h1>%s
<p class="small-note">Help with an order: <a href="mailto:%s">%s</a></p></main></body></html>""" % (
        html.escape(title), banner, html.escape(title), body, CONTACT, CONTACT)


def button(action, label, extra=""):
    return ('<form method="post" action="%s">%s<button class="button primary" type="submit">%s</button></form>'
            % (html.escape(action), extra, html.escape(label)))


def buy_body():
    check = ('<label class="consent"><input type="checkbox" name="consent" value="yes" required> '
             '<span>%s <a href="/audiobook-terms.html">Terms</a></span></label>' % html.escape(CONSENT_TEXT))
    return "<p>Audiobook, MP3 download, £4.99.</p>" + button("/shop/checkout", "Buy the audiobook · £4.99", check)


def download_body(order):
    left = MAX_DOWNLOADS - order["downloads_used"]
    return ("<p><strong>First Contact: We Built the Aliens</strong>, audiobook. One MP3 of about 2 hours 48 minutes, about 243 MB.</p>"
            "<p>%d of %d downloads left. The link works until %s.</p>%s"
            "<p>It is a large file, so use Wi-Fi. You can download it on a computer and copy it to a phone, or download it straight to a phone. For personal use only.</p>"
            % (left, MAX_DOWNLOADS, when(order["expires_at"]),
               button("/shop/d/" + order["token"], "Download")))


def csrf():
    return hmac.new(env("ADMIN_PASSWORD").encode(), b"csrf", hashlib.sha256).hexdigest()


def admin_body(email="", message=""):
    out = []
    if message:
        out.append("<p><strong>%s</strong></p>" % html.escape(message))
    hidden = '<input type="hidden" name="csrf" value="%s">' % csrf()
    out.append(button("/shop/admin", "Find orders", hidden +
                      '<label>Buyer email or order reference <input name="email" value="%s" required></label> '
                      % html.escape(email)))
    if email:
        rows = query("""SELECT * FROM orders WHERE (lower(email)=lower(?) OR id=?) AND status!='pending'
                        ORDER BY created_at DESC""", (email, email))
        if not rows:
            out.append("<p>No paid orders found.</p>")
        for row in rows:
            fields = hidden + ('<input type="hidden" name="email" value="%s">'
                               '<input type="hidden" name="id" value="%s">'
                               % (html.escape(email), row["id"]))
            out.append("<h2>%s</h2><p>%s. Paid %s. %d of %d downloads used. Link ends %s. %s</p>" % (
                row["id"], html.escape(row["status"]),
                when(row["paid_at"]) if row["paid_at"] else "no",
                row["downloads_used"], MAX_DOWNLOADS,
                when(row["expires_at"]) if row["expires_at"] else "n/a",
                html.escape(row["note"] or "")))
            if row["paid_at"]:
                out.append(button("/shop/admin", "Send a new link",
                                  fields + '<input type="hidden" name="action" value="resend">'))
            if row["status"] == "paid":
                out.append(button("/shop/admin", "Switch link off",
                                  fields + '<input type="hidden" name="action" value="revoke">'))
    return "".join(out)


# ---------------------------------------------------------------- web server

HITS = {}


def limited(key, limit, window):
    with LOCK:
        if len(HITS) > 5000:
            HITS.clear()
        recent = [t for t in HITS.get(key, []) if now() - t < window]
        HITS[key] = recent + [now()]
        return len(recent) >= limit


class Handler(BaseHTTPRequestHandler):
    server_version = "shop"
    sys_version = ""
    timeout = 30

    def log_message(self, *args):
        pass  # request lines contain private link tokens

    def client(self):
        return (self.headers.get("CF-Connecting-IP")
                or self.headers.get("X-Forwarded-For", "").split(",")[-1].strip()
                or self.client_address[0])

    def reply(self, status, content, kind="text/html; charset=utf-8", headers=()):
        data = content.encode()
        self.send_response(status)
        self.send_header("Content-Type", kind)
        self.send_header("Content-Length", str(len(data)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("Referrer-Policy", "no-referrer" if "/d/" in self.path or "thanks" in self.path
                         else "same-origin")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("X-Frame-Options", "DENY")
        self.send_header("X-Robots-Tag", "noindex, nofollow")
        for name, value in headers:
            self.send_header(name, value)
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(data)

    def redirect(self, url):
        self.reply(303, "", headers=[("Location", url)])

    def message(self, status, title, text):
        self.reply(status, page(title, "<p>%s</p>" % html.escape(text)))

    def body(self, limit):
        length = self.headers.get("Content-Length", "0")
        if not length.isdigit() or int(length) > limit:
            raise ValueError("body too large")
        return self.rfile.read(int(length))

    def admin_allowed(self):
        password = env("ADMIN_PASSWORD")
        if len(password) < 12:
            self.message(404, "Not found", "That page does not exist.")
            return False
        header = self.headers.get("Authorization", "")
        if header.startswith("Basic "):
            try:
                given = base64.b64decode(header[6:]).decode().split(":", 1)[1]
            except Exception:
                given = ""
            if hmac.compare_digest(given.encode(), password.encode()):
                return True
            if limited("admin:" + self.client(), 10, 900):
                self.message(429, "Too many tries", "Wait 15 minutes and try again.")
                return False
        self.reply(401, "Sign in", headers=[("WWW-Authenticate", 'Basic realm="Shop admin"')])
        return False

    def do_HEAD(self):
        self.do_GET()

    def do_GET(self):
        self.run(self.get)

    def do_POST(self):
        self.run(self.post)

    def run(self, handler):
        parts = urllib.parse.urlsplit(self.path)
        try:
            handler(parts.path.rstrip("/"), urllib.parse.parse_qs(parts.query))
        except ValueError:
            self.message(400, "That did not work", "The request could not be read.")
        except Exception as error:
            log("error: %s: %s" % (type(error).__name__, error))
            self.message(500, "Something went wrong",
                         "Please try again. If you have paid and no email arrives, contact us.")

    def get(self, path, params):
        if path == "/shop/health":
            self.reply(200, json.dumps({"ok": not missing(), "mode": mode(), "missing": missing()}),
                       "application/json")
        elif path in ("/shop", "/shop/buy", "/shop/checkout"):
            self.reply(200, page("Buy the audiobook", buy_body()))
        elif path == "/shop/thanks":
            self.thanks(params.get("session_id", [""])[0])
        elif path.startswith("/shop/d/"):
            order = order_by("token", path[len("/shop/d/"):])
            problem = link_problem(order)
            if problem:
                self.message(problem[0], "Download link", problem[1] + " Contact us for a new one.")
            else:
                self.reply(200, page("Your download", download_body(order)))
        elif path == "/shop/admin":
            if self.admin_allowed():
                self.reply(200, page("Orders", admin_body()))
        else:
            self.message(404, "Not found", "That page does not exist.")

    def thanks(self, session_id):
        if not session_id.startswith("cs_") or len(session_id) > 100:
            return self.message(404, "Not found", "That page does not exist.")
        if limited("thanks:" + self.client(), 30, 600):
            return self.message(429, "One moment", "Please wait a few minutes and reload.")
        order = fulfil(session_id)
        if not order:
            return self.message(404, "Not found", "That order could not be found.")
        if order["status"] == "paid":
            body = "<p>Thank you. We have emailed your download link. Check your junk folder if you cannot see it.</p>"
            if now() - order["paid_at"] < THANKS_LINK_SECONDS and not link_problem(order):
                body += '<p><a class="button primary" href="/shop/d/%s">Go to your download</a></p>' % order["token"]
        elif order["status"] == "revoked":
            body = "<p>This order has been refunded, so its download is no longer available.</p>"
        else:
            body = ("<p>Your payment has not been confirmed yet. We will email your link when it is. "
                    "You have not been given access yet.</p>")
        self.reply(200, page("Your order", body))

    def post(self, path, params):
        if path == "/shop/webhook":
            payload = self.body(1000000)
            if not signature_ok(payload, self.headers.get("Stripe-Signature"), env("STRIPE_WEBHOOK_SECRET")):
                return self.reply(400, "bad signature", "text/plain")
            handle_event(json.loads(payload))  # an error gives 500, so Stripe tries again
            return self.reply(200, "ok", "text/plain")
        if path == "/shop/admin":
            if not self.admin_allowed():
                return
        form = {k: v[0] for k, v in urllib.parse.parse_qs(self.body(4000).decode()).items()}
        if path == "/shop/checkout":
            if form.get("consent") != "yes":
                return self.message(400, "Please tick the box",
                                    "To buy the download, go back and tick the box beside the button.")
            if missing():
                return self.message(503, "Not available yet", "The audiobook cannot be bought just now.")
            if limited("buy:" + self.client(), 10, 600):
                return self.message(429, "One moment", "Please wait a few minutes and try again.")
            return self.redirect(start_checkout())
        if path.startswith("/shop/d/"):
            problem, url = use_download(path[len("/shop/d/"):])
            if problem:
                return self.message(problem[0], "Download link", problem[1] + " Contact us for a new one.")
            return self.redirect(url)
        if path == "/shop/admin":
            if not hmac.compare_digest(form.get("csrf", "").encode(), csrf().encode()):
                return self.message(403, "Not allowed", "Reload the page and try again.")
            note = ""
            order = order_by("id", form.get("id", ""))
            if form.get("action") == "resend" and order and order["paid_at"]:
                resend(order["id"])
                note = "A new link has been emailed."
            elif form.get("action") == "revoke" and order:
                revoke(order["id"], "switched off by you")
                note = "The link is switched off."
            return self.reply(200, page("Orders", admin_body(form.get("email", ""), note)))
        self.message(404, "Not found", "That page does not exist.")


def main():
    init_db()
    log("shop starting, Stripe mode %s, missing: %s" % (mode(), ", ".join(missing()) or "nothing"))
    ThreadingHTTPServer(("0.0.0.0", int(env("PORT", "8000"))), Handler).serve_forever()


if __name__ == "__main__":
    main()
