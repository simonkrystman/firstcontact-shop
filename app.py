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
FREE_LINK_DAYS = 30
LISTEN_URL_SECONDS = 6 * 3600
REPEAT_CLICK_SECONDS = 60
SIGNED_URL_SECONDS = 3600
THANKS_LINK_SECONDS = 3600
STRIPE_VERSION = "2025-09-30.clover"
FILE_NAME = "First_Contact_Audiobook.mp3"
EBOOK_NAME = "First_Contact_Ebook.epub"
BOOK = "First Contact: We Built the Aliens"
ITEM_NAMES = {"audio": "audiobook", "ebook": "ebook", "audio,ebook": "audiobook and ebook"}
# Start of each chapter in seconds, matching the chapter marks in the MP3.
CHAPTERS = [
    (0, "Author's Note"), (619, "We Were Looking in the Wrong Direction"),
    (1853, "What Makes an Intelligence Alien?"), (3212, "The Alien Arrived as a Service"),
    (4153, "We Built It. That Doesn't Mean We Control It"), (5093, "Does It Need to Be Conscious?"),
    (6003, "The Alien Moves In"), (6937, "What Happens to Us?"),
    (7909, "Living With Another Kind of Mind"), (8861, "First Contact Is Only the Beginning"),
    (9764, "The Conversation Continues"), (9854, "About the Human Author"),
    (9907, "About the Alien Collaborators"), (9953, "Acknowledgments")]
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
    have = {row["name"] for row in query("PRAGMA table_info(orders)")}
    for column, kind in (("free", "INTEGER NOT NULL DEFAULT 0"), ("name", "TEXT"),
                         ("items", "TEXT NOT NULL DEFAULT 'audio'"),
                         ("ebook_used", "INTEGER NOT NULL DEFAULT 0"), ("ebook_last_at", "INTEGER")):
        if column not in have:
            execute("ALTER TABLE orders ADD COLUMN %s %s" % (column, kind))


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


def file_url(item="audio", listen=False):
    name, kind, key = FILE_NAME, "audio/mpeg", env("R2_OBJECT_KEY", FILE_NAME)
    if item == "ebook":
        name, kind, key = EBOOK_NAME, "application/epub+zip", env("R2_EBOOK_KEY", EBOOK_NAME)
    how = "inline" if listen else 'attachment; filename="%s"' % name
    return presign(
        "%s.r2.cloudflarestorage.com" % env("R2_ACCOUNT_ID"),
        "/%s/%s" % (env("R2_BUCKET"), key),
        env("R2_ACCESS_KEY_ID"), env("R2_SECRET_ACCESS_KEY"), "auto",
        LISTEN_URL_SECONDS if listen else SIGNED_URL_SECONDS,
        dt.datetime.now(dt.timezone.utc),
        {"response-content-disposition": how, "response-content-type": kind})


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


def items_of(order):
    return (order["items"] or "audio").split(",")


def days_for(order):
    return FREE_LINK_DAYS if order["free"] else LINK_DAYS


def share_text(order):
    return ("Here is your free copy of %s: %s It works until %s. If you have time I would value "
            "an honest review, and please mention it was a free copy."
            % (BOOK, link_for(order), when(order["expires_at"])))


def free_email_text(order):
    return """Hello %s,

Here is your free copy of %s (%s). Your link works until %s:
%s

If you have time to read or listen, I would value an honest review. There is no obligation. If you post one, please say you received a free copy.

The copy is for your own use, so please do not pass the link on.

Simon
%s
""" % (order["name"], BOOK, ITEM_NAMES[order["items"]], when(order["expires_at"]), link_for(order), CONTACT)


def create_free(name, email, items):
    order_id, moment = secrets.token_hex(12), now()
    execute("""INSERT INTO orders (id, created_at, status, email, paid_at, token, expires_at, free, name, items)
               VALUES (?,?,'paid',?,?,?,?,1,?,?)""",
            (order_id, moment, email or None, moment, secrets.token_urlsafe(32),
             moment + FREE_LINK_DAYS * 86400, name, items))
    log("free copy %s created" % order_id)
    return order_id


def deliver(order):
    if not order["email"]:
        raise RuntimeError("order %s has no email address" % order["id"])
    if order["free"]:
        send_mail(order["email"], "Your free copy of " + BOOK, free_email_text(order))
    else:
        send_mail(order["email"], "Your audiobook: " + BOOK, email_text(order))
    execute("UPDATE orders SET emailed_at=? WHERE id=?", (now(), order["id"]))
    log("order %s emailed" % order["id"])


def revoke(order_id, reason):
    execute("UPDATE orders SET status='revoked', note=? WHERE id=?", (reason, order_id))
    log("order %s revoked (%s)" % (order_id, reason))


def resend(order_id):
    """New link, fresh days and downloads. The old link stops working."""
    with LOCK:
        execute("""UPDATE orders SET status='paid', note=NULL, token=?, expires_at=?,
                   downloads_used=0, last_download_at=NULL, ebook_used=0, ebook_last_at=NULL,
                   emailed_at=NULL WHERE id=?""",
                (secrets.token_urlsafe(32), now() + days_for(order_by("id", order_id)) * 86400, order_id))
        order = order_by("id", order_id)
        if order["email"] or not order["free"]:
            deliver(order)


def link_problem(order):
    if not order or order["status"] != "paid":
        return (404, "This link is not active. It may have been replaced by a newer one.")
    if order["expires_at"] <= now():
        return (410, "This link has expired.")
    return None


COUNTERS = {"audio": ("downloads_used", "last_download_at"), "ebook": ("ebook_used", "ebook_last_at")}


def clicked_recently(order, item):
    last = order[COUNTERS[item][1]]
    return bool(last) and now() - last < REPEAT_CLICK_SECONDS


def use_download(token, item="audio"):
    with LOCK:
        order = order_by("token", token)
        problem = link_problem(order)
        if not problem and item not in items_of(order):
            problem = (404, "That file is not part of this link.")
        if problem:
            return problem, None
        used, last = COUNTERS[item]
        if not clicked_recently(order, item):
            if order[used] >= MAX_DOWNLOADS:
                return (410, "All %d downloads of this file have been used." % MAX_DOWNLOADS), None
            execute("UPDATE orders SET %s=%s+1, %s=? WHERE id=?" % (used, used, last), (now(), order["id"]))
        return None, file_url(item)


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

PAGE_STYLE = """.shop-page .button{display:inline-block;width:100%;max-width:420px;min-height:52px;text-align:center}
.shop-page audio{display:block;width:100%;margin:12px 0}
.player-row{display:flex;gap:10px;max-width:420px}
.player-row button,.chapters button,.copy-link{font:inherit;cursor:pointer;background:#fff;color:#132a3a;border:1px solid #dbe3e8;padding:12px;min-height:48px}
.player-row button{flex:1}
.chapters{list-style:none;padding:0}.chapters li{margin:0 0 6px}.chapters button{width:100%;text-align:left}
.chapters button[aria-current=true]{border-color:#e6bf75;background:#fdf0d5}
.shop-page h2{margin:32px 0 10px}
.shop-page fieldset{border:0;padding:0;margin:0 0 12px}.shop-page label{display:block;margin:0 0 10px}
.shop-page input[type=text],.shop-page input[type=email]{font:inherit;padding:10px;width:100%;max-width:420px}
.shop-page input[type=checkbox]{width:20px;height:20px;margin-right:8px;vertical-align:middle}
.link-text{word-break:break-all;font-size:.85rem}"""

PLAYER_SCRIPT = """(function(){
var a=document.getElementById('player'),key='fc-position',saved=0,last=0,tried=0;
var chapters=[].slice.call(document.querySelectorAll('[data-start]'));
try{saved=parseFloat(localStorage.getItem(key))||0}catch(e){}
function store(){try{localStorage.setItem(key,a.currentTime)}catch(e){}}
function go(t){
 if(a.readyState<1){saved=t;a.load()}else{a.currentTime=t}
 a.play();
}
a.addEventListener('loadedmetadata',function(){if(saved>0&&saved<a.duration-5)a.currentTime=saved});
a.addEventListener('timeupdate',function(){
 var t=a.currentTime;if(!t)return;saved=t;
 if(Math.abs(t-last)>4){last=t;store()}
 var now=null;chapters.forEach(function(b){if(t>=+b.dataset.start-0.5)now=b});
 chapters.forEach(function(b){b.setAttribute('aria-current',b===now?'true':'false')});
});
a.addEventListener('pause',function(){if(a.currentTime)store()});
window.addEventListener('pagehide',function(){if(a.currentTime)store()});
a.addEventListener('error',function(){if(tried++<2){a.load()}});
a.addEventListener('playing',function(){tried=0});
chapters.forEach(function(b){b.addEventListener('click',function(){go(+b.dataset.start)})});
document.getElementById('back').addEventListener('click',function(){a.currentTime=Math.max(0,a.currentTime-30)});
document.getElementById('forward').addEventListener('click',function(){a.currentTime=a.currentTime+30});
})();"""

def page(title, body):
    banner = ('<p class="test-banner">Test mode. No real money is taken.</p>'
              if mode() == "test" else "")
    return """<!doctype html><html lang="en-GB"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1"><meta name="robots" content="noindex,nofollow">
<title>%s | First Contact</title><link rel="stylesheet" href="/styles.css"><link rel="icon" href="/assets/favicon.svg"><style>%s</style></head>
<body><header class="site-header"><a class="brand" href="/">FIRST CONTACT<span>SIMON KRYSTMAN</span></a><a href="/">Back to the book</a></header>
<main class="privacy-page shop-page">%s<h1>%s</h1>%s
<p class="small-note">Help with an order: <a href="mailto:%s">%s</a></p></main></body></html>""" % (
        html.escape(title), PAGE_STYLE, banner, html.escape(title), body, CONTACT, CONTACT)


def button(action, label, extra=""):
    return ('<form method="post" action="%s">%s<button class="button primary" type="submit">%s</button></form>'
            % (html.escape(action), extra, html.escape(label)))


def buy_body():
    check = ('<label class="consent"><input type="checkbox" name="consent" value="yes" required> '
             '<span>%s <a href="/audiobook-terms.html">Terms</a></span></label>' % html.escape(CONSENT_TEXT))
    return "<p>Audiobook, MP3 download, £4.99.</p>" + button("/shop/checkout", "Buy the audiobook · £4.99", check)


def clock(seconds):
    hours, rest = divmod(seconds, 3600)
    return "%d:%02d:%02d" % (hours, rest // 60, rest % 60)


def download_button(order, item, label):
    used = order[COUNTERS[item][0]]
    if used >= MAX_DOWNLOADS and not clicked_recently(order, item):
        return "<p>All %d downloads of the %s have been used.</p>" % (MAX_DOWNLOADS, ITEM_NAMES[item])
    return (button("/shop/d/" + order["token"], label, '<input type="hidden" name="file" value="%s">' % item)
            + "<p class=\"small-note\">%d of %d downloads left.</p>" % (MAX_DOWNLOADS - used, MAX_DOWNLOADS))


def download_body(order):
    items = items_of(order)
    out = ["<p><strong>%s</strong>, by Simon Krystman. %s This link works until %s.</p>"
           % (BOOK, "A free copy for %s." % html.escape(order["name"]) if order["free"] else "",
              when(order["expires_at"]))]
    if "audio" in items:
        chapters = "".join('<li><button type="button" data-start="%d">%s <span class="small-note">%s</span></button></li>'
                           % (start, html.escape(title), clock(start)) for start, title in CHAPTERS)
        out.append(
            "<h2>Listen now</h2><p>Press play. About 2 hours 48 minutes. When you come back on the same phone "
            "and browser, it carries on where you stopped. You need an internet connection.</p>"
            '<audio id="player" controls preload="metadata" src="/shop/a/%s"></audio>'
            '<div class="player-row"><button type="button" id="back">Back 30 seconds</button>'
            '<button type="button" id="forward">Forward 30 seconds</button></div>'
            "<h2>Chapters</h2><ol class=\"chapters\">%s</ol>" % (order["token"], chapters))
        out.append("<h2>Or download the audiobook</h2><p>One MP3, about 243 MB, so use Wi-Fi.</p>")
        out.append(download_button(order, "audio", "Download the audiobook"))
    if "ebook" in items:
        out.append("<h2>Ebook</h2><p>An EPUB file, about 7 MB.</p>")
        out.append(download_button(order, "ebook", "Download the ebook"))
    out.append("<h2>On a phone</h2>"
               "<p><strong>iPhone:</strong> downloads go to the Files app, in Downloads. To listen offline and keep "
               "your place, open the MP3 in an audiobook app such as BookPlayer. Open the ebook with Apple Books.</p>"
               "<p><strong>Android:</strong> downloads go to your Downloads folder. Open the ebook with a reading "
               "app such as Google Play Books.</p>"
               "<p>If nothing saves and you opened this from WhatsApp, open the page in Safari or Chrome.</p>"
               "<p>For your personal use only.</p>")
    if "audio" in items:
        out.append("<script>%s</script>" % PLAYER_SCRIPT)
    return "".join(out)


def csrf():
    return hmac.new(env("ADMIN_PASSWORD").encode(), b"csrf", hashlib.sha256).hexdigest()


def order_block(row, hidden, email):
    fields = hidden + ('<input type="hidden" name="email" value="%s"><input type="hidden" name="id" value="%s">'
                       % (html.escape(email), row["id"]))
    title = "Free copy: %s" % row["name"] if row["free"] else row["id"]
    counts = []
    if "audio" in items_of(row):
        counts.append("audiobook %d of %d" % (row["downloads_used"], MAX_DOWNLOADS))
    if "ebook" in items_of(row):
        counts.append("ebook %d of %d" % (row["ebook_used"], MAX_DOWNLOADS))
    out = ["<h2>%s</h2><p>%s. %s %s. Downloads used: %s. Link ends %s. %s</p>" % (
        html.escape(title), "active" if row["free"] and row["status"] == "paid" else html.escape(row["status"]), "Created" if row["free"] else "Paid",
        when(row["paid_at"]) if row["paid_at"] else "no", ", ".join(counts),
        when(row["expires_at"]) if row["expires_at"] else "n/a", html.escape(row["note"] or ""))]
    if row["free"] and row["status"] == "paid":
        link = link_for(row)
        out.append('<p class="link-text">%s</p>' % html.escape(link))
        out.append('<p><a class="button primary" rel="noopener noreferrer" target="_blank" href="%s">'
                   'Share on WhatsApp</a></p>'
                   % html.escape("https://wa.me/?text=" + urllib.parse.quote(share_text(row), safe="")))
        out.append('<p><button type="button" class="copy-link" data-link="%s">Copy link</button></p>'
                   % html.escape(link))
    if row["paid_at"]:
        label = "Send a new link" if not row["free"] else ("Email a new link" if row["email"] else "Make a new link")
        out.append(button("/shop/admin", label, fields + '<input type="hidden" name="action" value="resend">'))
    if row["status"] == "paid":
        out.append(button("/shop/admin", "Switch link off",
                          fields + '<input type="hidden" name="action" value="revoke">'))
    return "".join(out)


COPY_SCRIPT = """document.querySelectorAll('.copy-link').forEach(function(b){b.addEventListener('click',function(){
navigator.clipboard.writeText(b.dataset.link).then(function(){b.textContent='Copied'})})});"""


def admin_body(email="", message="", created=None):
    out = []
    if message:
        out.append("<p><strong>%s</strong></p>" % html.escape(message))
    hidden = '<input type="hidden" name="csrf" value="%s">' % csrf()
    if created:
        out.append(order_block(order_by("id", created), hidden, email))
    out.append("<h2>Send a free copy</h2>")
    out.append(button("/shop/admin", "Create free link", hidden +
                      '<input type="hidden" name="action" value="free">'
                      '<label>Their name <input type="text" name="name" maxlength="80" required></label>'
                      '<label>Their email, only if you want it emailed '
                      '<input type="email" name="to" maxlength="200"></label>'
                      '<fieldset><label><input type="checkbox" name="audio" value="yes" checked>Audiobook</label>'
                      '<label><input type="checkbox" name="ebook" value="yes">Ebook</label></fieldset>'))
    out.append("<h2>Find orders</h2>")
    out.append(button("/shop/admin", "Find orders", hidden +
                      '<label>Buyer email, name or order reference <input type="text" name="email" value="%s" required></label>'
                      % html.escape(email)))
    if email:
        rows = query("""SELECT * FROM orders WHERE (lower(email)=lower(?) OR lower(name)=lower(?) OR id=?)
                        AND status!='pending' ORDER BY created_at DESC""", (email, email, email))
        if not rows:
            out.append("<p>No orders found.</p>")
    else:
        rows = query("SELECT * FROM orders WHERE free=1 ORDER BY created_at DESC LIMIT 100")
        if rows:
            out.append("<h2>Free copies so far</h2>")
    out.extend(order_block(row, hidden, email) for row in rows if row["id"] != created)
    out.append("<script>%s</script>" % COPY_SCRIPT)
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
        self.send_header("Referrer-Policy", "no-referrer" if any(p in self.path for p in ("/d/", "/a/", "thanks"))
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

    def free_copy(self, form):
        name = " ".join(form.get("name", "").split())[:80]
        email = form.get("to", "").strip()
        items = ",".join(i for i in ("audio", "ebook") if form.get(i) == "yes")
        if not name or not items:
            note, order_id = "Enter a name and tick at least one of audiobook or ebook.", None
        elif email and (len(email) > 200 or "@" not in email or " " in email):
            note, order_id = "That email address does not look right.", None
        else:
            order_id = create_free(name, email, items)
            note = "Link ready for %s." % name
            if email:
                try:
                    deliver(order_by("id", order_id))
                    note = "Link ready and emailed to %s." % name
                except Exception as error:
                    log("error: free copy email: %s" % error)
                    note = "Link ready, but the email could not be sent. Share it by WhatsApp instead."
        self.reply(200, page("Orders", admin_body("", note, order_id)))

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
                self.reply(200, page("Your copy", download_body(order)))
        elif path.startswith("/shop/a/"):
            self.listen(path[len("/shop/a/"):])
        elif path == "/shop/admin":
            if self.admin_allowed():
                self.reply(200, page("Orders", admin_body()))
        else:
            self.message(404, "Not found", "That page does not exist.")

    def listen(self, token):
        """Play in the browser. This does not use up a download."""
        order = order_by("token", token)
        problem = link_problem(order)
        if not problem and "audio" not in items_of(order):
            problem = (404, "That file is not part of this link.")
        if problem:
            return self.message(problem[0], "Download link", problem[1] + " Contact us for a new one.")
        self.reply(302, "", headers=[("Location", file_url("audio", listen=True))])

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
            item = form.get("file", "audio")
            if item not in COUNTERS:
                raise ValueError("unknown file")
            problem, url = use_download(path[len("/shop/d/"):], item)
            if problem:
                return self.message(problem[0], "Download link", problem[1] + " Contact us for a new one.")
            return self.redirect(url)
        if path == "/shop/admin":
            if not hmac.compare_digest(form.get("csrf", "").encode(), csrf().encode()):
                return self.message(403, "Not allowed", "Reload the page and try again.")
            if form.get("action") == "free":
                return self.free_copy(form)
            note = ""
            order = order_by("id", form.get("id", ""))
            if form.get("action") == "resend" and order and order["paid_at"]:
                resend(order["id"])
                fresh = order_by("id", order["id"])
                note = "A new link has been emailed." if fresh["emailed_at"] else "A new link is ready below."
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
