import os, re, time, secrets, sqlite3
from functools import wraps
from flask import Flask, g, request, session, redirect, abort, flash, jsonify, render_template_string
from werkzeug.security import generate_password_hash, check_password_hash

DB = os.environ.get("DB_PATH", "wrox.db")
ADMIN = os.environ.get("ADMIN_USER", "owner").lower()
app = Flask(__name__)
app.secret_key = os.environ.get("SECRET_KEY") or secrets.token_hex(32)
app.config.update(SESSION_COOKIE_SAMESITE="Lax", SESSION_COOKIE_SECURE=bool(os.environ.get("RENDER")))
PLANS = {"gunluk": ("Günlük", 1, 20), "haftalik": ("Haftalık", 7, 80), "aylik": ("Aylık", 30, 200),
         "yillik": ("Yıllık", 365, 1200), "sinirsiz": ("Sınırsız", 0, 2500)}
fails = {}

def connect():
    c = sqlite3.connect(DB, timeout=10); c.row_factory = sqlite3.Row
    return c

def init():
    c = connect()
    c.executescript("""
    CREATE TABLE IF NOT EXISTS users(id INTEGER PRIMARY KEY, name TEXT UNIQUE, pw TEXT, bal INTEGER DEFAULT 0, banned INTEGER DEFAULT 0);
    CREATE TABLE IF NOT EXISTS keys(id INTEGER PRIMARY KEY, code TEXT UNIQUE, owner INTEGER, plan TEXT, maxdev INTEGER, expires INTEGER, paused INTEGER DEFAULT 0, resets INTEGER DEFAULT 0, note TEXT);
    CREATE TABLE IF NOT EXISTS devices(key_id INTEGER, hwid TEXT, seen INTEGER, UNIQUE(key_id, hwid));
    CREATE TABLE IF NOT EXISTS redeem(code TEXT PRIMARY KEY, amount INTEGER, uses INTEGER);
    CREATE TABLE IF NOT EXISTS used(code TEXT, user_id INTEGER, UNIQUE(code, user_id));
    CREATE TABLE IF NOT EXISTS ledger(user_id INTEGER, amount INTEGER, what TEXT, at INTEGER);
    CREATE TABLE IF NOT EXISTS plans(id TEXT PRIMARY KEY, name TEXT, days INTEGER, price INTEGER, active INTEGER DEFAULT 1);
    CREATE TABLE IF NOT EXISTS settings(k TEXT PRIMARY KEY, v TEXT);""")
    for i, (n, d, p) in PLANS.items():
        old = c.execute("SELECT v FROM settings WHERE k=?", ("price_" + i,)).fetchone()
        c.execute("INSERT OR IGNORE INTO plans(id,name,days,price) VALUES(?,?,?,?)", (i, n, d, int(old[0]) if old else p))
    pw = os.environ.get("ADMIN_PASS")
    if not pw: raise SystemExit("ADMIN_PASS ortam değişkenini ayarla")
    h = generate_password_hash(pw)
    c.execute("INSERT INTO users(name,pw) VALUES(?,?) ON CONFLICT(name) DO UPDATE SET pw=?", (ADMIN, h, h))
    c.commit(); c.close()
init()

def db():
    if "db" not in g: g.db = connect()
    return g.db

@app.teardown_appcontext
def close(_):
    if "db" in g: g.db.close()

def q(sql, *a): return db().execute(sql, a).fetchall()
def one(sql, *a): return db().execute(sql, a).fetchone()
def run(sql, *a):
    with db(): return db().execute(sql, a).rowcount

def setting(k, d=""):
    r = one("SELECT v FROM settings WHERE k=?", k)
    return r["v"] if r else d

def plans(): return {r["id"]: (r["name"], r["days"], r["price"], r["active"]) for r in q("SELECT * FROM plans ORDER BY days=0, days")}
def number(name, lo, hi):
    try: return max(lo, min(hi, int(request.form[name])))
    except (KeyError, ValueError): abort(400)

@app.before_request
def guard():
    g.user = one("SELECT * FROM users WHERE id=?", session.get("uid"))
    if g.user and g.user["banned"]:
        session.clear(); g.user = None
    if request.method == "POST" and request.path not in ("/connect", "/api/verify"):
        if not secrets.compare_digest(request.form.get("csrf", "").encode(), session.get("csrf", "-").encode()): abort(400)

def login_required(f):
    @wraps(f)
    def w(*a, **k): return f(*a, **k) if g.user else redirect("/giris")
    return w

def admin_required(f):
    @wraps(f)
    def w(*a, **k):
        if not g.user or g.user["name"] != ADMIN: abort(403)
        return f(*a, **k)
    return w

def page(body, **ctx):
    session.setdefault("csrf", secrets.token_hex(16))
    return render_template_string(TOP + body + "</main></body></html>", admin=bool(g.user and g.user["name"] == ADMIN),
        plans=plans(), now=int(time.time()), duyuru=setting("duyuru"), **ctx)

@app.route("/giris", methods=["GET", "POST"])
@app.route("/kayit", methods=["GET", "POST"])
def auth():
    reg = request.path == "/kayit"
    if request.method == "POST":
        n, p = request.form.get("name", "").strip().lower(), request.form.get("pw", "")
        f = [t for t in fails.get(n, []) if t > time.time() - 300]
        if reg:
            if not re.fullmatch(r"[a-z0-9_]{3,20}", n) or len(p) < 8:
                flash("Ad 3-20 harf/rakam, şifre en az 8 karakter olmalı.")
            elif not run("INSERT OR IGNORE INTO users(name,pw) VALUES(?,?)", n, generate_password_hash(p)):
                flash("Bu ad alınmış.")
            else:
                flash("Kayıt tamam, giriş yap."); return redirect("/giris")
        elif len(f) >= 5:
            flash("Çok fazla deneme. 5 dakika bekle.")
        else:
            u = one("SELECT * FROM users WHERE name=?", n)
            if u and not u["banned"] and check_password_hash(u["pw"], p):
                session.clear(); session["uid"] = u["id"]; return redirect("/")
            fails[n] = f + [time.time()]; flash("Giriş başarısız.")
    return page(AUTH, reg=reg)

@app.post("/cikis")
def logout():
    session.clear(); return redirect("/giris")

@app.route("/")
@login_required
def home():
    sql = "SELECT k.*, u.name owner_name, (SELECT COUNT(*) FROM devices d WHERE d.key_id=k.id) used FROM keys k JOIN users u ON u.id=k.owner"
    s = "%" + request.args.get("ara", "") + "%"
    if g.user["name"] == ADMIN: rows = q(sql + " WHERE k.code LIKE ? OR u.name LIKE ? ORDER BY k.id DESC LIMIT 200", s, s)
    else: rows = q(sql + " WHERE k.owner=? AND k.code LIKE ? ORDER BY k.id DESC", g.user["id"], s)
    return page(HOME, rows=rows, ledger=q("SELECT * FROM ledger WHERE user_id=? ORDER BY at DESC LIMIT 10", g.user["id"]))

@app.post("/key/yeni")
@login_required
def new_key():
    plan = request.form.get("plan")
    P = plans()
    if plan not in P or not P[plan][3]: abort(400)
    dev, count = number("dev", 1, 100), number("count", 1, 50)
    word = request.form.get("word", "").strip()
    if word and (not re.fullmatch(r"[A-Za-z0-9_-]{4,32}", word) or count > 1):
        flash("Özel key 4-32 karakter olmalı ve adet 1 seçilmeli."); return redirect("/")
    free = g.user["name"] == ADMIN
    cost = 0 if free else P[plan][2] * dev * count
    try:
        with db() as c:
            if cost and not c.execute("UPDATE users SET bal=bal-? WHERE id=? AND bal>=?", (cost, g.user["id"], cost)).rowcount:
                flash(f"Bakiye yetersiz. Gereken: {cost} TL"); return redirect("/")
            made = []
            for _ in range(count):
                code = word or "WROX-" + "-".join(secrets.token_hex(3).upper() for _ in range(3))
                c.execute("INSERT INTO keys(code,owner,plan,maxdev,note) VALUES(?,?,?,?,?)",
                          (code, g.user["id"], plan, dev, request.form.get("note", "")[:60]))
                made.append(code)
            c.execute("INSERT INTO ledger VALUES(?,?,?,?)", (g.user["id"], -cost, f"{count} adet {P[plan][0]} key", int(time.time())))
        flash("Oluşturuldu: " + "  ".join(made))
    except sqlite3.IntegrityError:
        flash("Bu key zaten var. Bakiyen düşmedi.")
    return redirect("/")

@app.post("/key/<int:i>/<act>")
@login_required
def key_action(i, act):
    k = one("SELECT * FROM keys WHERE id=?", i)
    boss = g.user["name"] == ADMIN
    if not k or (not boss and k["owner"] != g.user["id"]): abort(404)
    if act == "sifirla":
        if not boss and k["resets"] >= 3: flash("Sıfırlama hakkın bitti (3).")
        else:
            run("DELETE FROM devices WHERE key_id=?", i)
            run("UPDATE keys SET resets=resets+1 WHERE id=?", i)
    elif act == "durdur" and boss: run("UPDATE keys SET paused=1-paused WHERE id=?", i)
    elif act == "sil" and boss:
        run("DELETE FROM devices WHERE key_id=?", i); run("DELETE FROM keys WHERE id=?", i)
    else: abort(403)
    return redirect("/")

@app.post("/kod")
@login_required
def use_code():
    code = request.form.get("code", "").strip().upper()
    try:
        with db() as c:
            c.execute("INSERT INTO used VALUES(?,?)", (code, g.user["id"]))
            if not c.execute("UPDATE redeem SET uses=uses-1 WHERE code=? AND uses>0", (code,)).rowcount: raise sqlite3.IntegrityError
            amt = c.execute("SELECT amount FROM redeem WHERE code=?", (code,)).fetchone()[0]
            c.execute("UPDATE users SET bal=bal+? WHERE id=?", (amt, g.user["id"]))
            c.execute("INSERT INTO ledger VALUES(?,?,?,?)", (g.user["id"], amt, "Yükleme kodu", int(time.time())))
        flash(f"{amt} TL yüklendi.")
    except sqlite3.IntegrityError:
        flash("Kod geçersiz veya zaten kullanılmış.")
    return redirect("/")

@app.route("/yonetim", methods=["GET", "POST"])
@admin_required
def panel():
    if request.method == "POST":
        a = request.form.get("act")
        if a == "kod":
            code = "WROX-" + secrets.token_hex(5).upper()
            run("INSERT INTO redeem VALUES(?,?,?)", code, number("amount", 1, 1000000), number("uses", 1, 1000))
            flash("Yükleme kodu: " + code)
        elif a == "bakiye":
            uid, amt = number("uid", 1, 10**9), number("amount", -1000000, 1000000)
            run("UPDATE users SET bal=MAX(0,bal+?) WHERE id=?", amt, uid)
            run("INSERT INTO ledger VALUES(?,?,?,?)", uid, amt, "Yönetici işlemi", int(time.time()))
        elif a == "ban": run("UPDATE users SET banned=1-banned WHERE id=? AND name!=?", number("uid", 1, 10**9), ADMIN)
        elif a == "ayar":
            run("INSERT OR REPLACE INTO settings VALUES('duyuru',?)", request.form.get("duyuru", "")[:300])
            flash("Kaydedildi.")
        elif a == "paket":
            pid, name = request.form.get("pid") or "p" + secrets.token_hex(4), request.form.get("name", "").strip()[:30]
            if not name: abort(400)
            old = one("SELECT days FROM plans WHERE id=?", pid)
            days = old["days"] if old else number("days", 0, 3650)
            run("INSERT OR REPLACE INTO plans VALUES(?,?,?,?,?)", pid, name, days, number("price", 0, 1000000), 1 if request.form.get("active") == "1" else 0)
            flash("Paket kaydedildi.")
        elif a == "sifre":
            p = request.form.get("pw", "")
            if len(p) < 8: flash("Şifre en az 8 karakter olmalı.")
            else:
                run("UPDATE users SET pw=? WHERE id=? AND name!=?", generate_password_hash(p), number("uid", 1, 10**9), ADMIN)
                flash("Şifre değişti.")
        return redirect("/yonetim")
    stats = one("SELECT (SELECT COUNT(*) FROM users) u, (SELECT COUNT(*) FROM keys) k, (SELECT COUNT(*) FROM devices) d, (SELECT -COALESCE(SUM(amount),0) FROM ledger WHERE what LIKE '%key') s")
    return page(PANEL, users=q("SELECT u.*, (SELECT COUNT(*) FROM keys k WHERE k.owner=u.id) n FROM users u WHERE name LIKE ? ORDER BY id DESC", "%" + request.args.get("uye", "") + "%"), codes=q("SELECT * FROM redeem WHERE uses>0"), st=stats)

@app.route("/yonetim/uye/<int:i>")
@admin_required
def member(i):
    u = one("SELECT * FROM users WHERE id=?", i)
    if not u: abort(404)
    return page(MEMBER, u=u, keys=q("SELECT * FROM keys WHERE owner=? ORDER BY id DESC", i),
        devs=q("SELECT d.* FROM devices d JOIN keys k ON k.id=d.key_id WHERE k.owner=?", i),
        ledger=q("SELECT * FROM ledger WHERE user_id=? ORDER BY at DESC", i))

@app.post("/connect")
@app.post("/api/verify")
def verify():
    d = request.get_json(silent=True) or request.form
    if not hasattr(d, "get"): d = {}
    code, hwid = str(d.get("key", ""))[:64], str(d.get("hwid", ""))[:128]
    def no(m): return jsonify(ok=False, message=m), 403
    c = db(); c.execute("BEGIN IMMEDIATE")
    try:
        k = c.execute("SELECT k.* FROM keys k JOIN users u ON u.id=k.owner WHERE k.code=? AND u.banned=0", (code,)).fetchone()
        now = int(time.time())
        if not k or not hwid: return no("Geçersiz key")
        if k["paused"]: return no("Key durdurulmuş")
        exp, days = k["expires"], plans()[k["plan"]][1]
        if exp and exp < now: return no("Süresi dolmuş")
        have = [r[0] for r in c.execute("SELECT hwid FROM devices WHERE key_id=?", (k["id"],))]
        if hwid not in have and len(have) >= k["maxdev"]: return no("Cihaz sınırı dolu")
        if not exp and days:
            exp = now + days * 86400
            c.execute("UPDATE keys SET expires=? WHERE id=?", (exp, k["id"]))
        c.execute("INSERT OR REPLACE INTO devices VALUES(?,?,?)", (k["id"], hwid, now))
        return jsonify(ok=True, expires=exp, plan=k["plan"])
    finally:
        c.commit()

@app.route("/ping")
def ping(): return "ok"

@app.template_filter("tarih")
def tarih(t): return time.strftime("%d.%m.%Y %H:%M", time.gmtime(t + 10800))

TOP = """<!doctype html><html lang=tr><meta charset=utf-8><meta name=viewport content="width=device-width,initial-scale=1"><title>WROX</title>
<link href="https://fonts.googleapis.com/css2?family=Unbounded:wght@700&family=Manrope:wght@400;700&display=swap" rel=stylesheet>
<style>:root{--bg:#e9eef2;--card:#fff;--ink:#14283a;--line:#c5d1da;--brass:#e0a526}
@media(prefers-color-scheme:dark){:root{--bg:#10222f;--card:#183141;--ink:#e6eef3;--line:#2e4c61}}
*{box-sizing:border-box}body{margin:0;background:var(--bg);color:var(--ink);font:15px Manrope,sans-serif}
header{display:flex;gap:14px;align-items:center;flex-wrap:wrap;padding:14px;border-bottom:3px solid var(--brass)}
h1{font:700 26px Unbounded,sans-serif;margin:0 auto 0 0}h2{font-size:18px;margin:26px 0 10px}a{color:inherit}
main{max-width:720px;margin:auto;padding:14px}form{display:flex;flex-wrap:wrap;gap:8px}header form{margin:0}
input,select,button{font:inherit;padding:10px;border:1px solid var(--line);border-radius:6px;background:var(--card);color:var(--ink);min-width:0;flex:1}
button{background:var(--brass);border-color:var(--brass);color:#14283a;font-weight:700;cursor:pointer}
.k{background:var(--card);border-left:8px dashed var(--brass);padding:12px;margin:10px 0;overflow-wrap:anywhere}
.k b{font-size:16px}.k form{margin-top:8px}label{width:100%}.msg{border:2px solid var(--brass);padding:10px;overflow-wrap:anywhere}
@media(max-width:520px){main input,main select,main button{flex:1 1 100%;min-height:46px;font-size:16px}header{gap:10px}h1{width:100%;flex:none}}</style>
<header><h1>WROX</h1>{% if g.user %}<a href="/">Keylerim</a>{% if admin %}<a href="/yonetim">Yönetim</a>{% else %}<b>{{g.user.bal}} TL</b>{% endif %}
<form method=post action="/cikis"><input type=hidden name=csrf value="{{session.csrf}}"><button>Çıkış</button></form>{% endif %}</header><main>
{% if duyuru %}<p class=msg>{{duyuru}}</p>{% endif %}{% for m in get_flashed_messages() %}<p class=msg>{{m}}</p>{% endfor %}"""

AUTH = """<h2>{{'Kayıt ol' if reg else 'Giriş yap'}}</h2><form method=post><input type=hidden name=csrf value="{{session.csrf}}">
<input name=name placeholder="Kullanıcı adı" required><input name=pw type=password placeholder="Şifre" required><button>{{'Kayıt ol' if reg else 'Giriş yap'}}</button></form>
<p><a href="{{'/giris' if reg else '/kayit'}}">{{'Hesabım var' if reg else 'Hesap oluştur'}}</a></p>"""

HOME = """<h2>{{'Ücretsiz key oluştur' if admin else 'Key satın al'}}</h2><form method=post action="/key/yeni"><input type=hidden name=csrf value="{{session.csrf}}">
<select name=plan>{% for p,v in plans.items() if v[3] %}<option value="{{p}}">{{v[0]}}{% if not admin %}, {{v[2]}} TL/cihaz{% endif %}</option>{% endfor %}</select>
<label>Cihaz sınırı</label><input name=dev type=number value=1 min=1 max=100><label>Adet</label><input name=count type=number value=1 min=1 max=50>
<input name=word placeholder="Özel key (boşsa rastgele)"><input name=note placeholder="Not"><button>{{'Oluştur' if admin else 'Satın al'}}</button></form>
{% if not admin %}<h2>Bakiye yükle</h2><form method=post action="/kod"><input type=hidden name=csrf value="{{session.csrf}}"><input name=code placeholder="Yükleme kodu" required><button>Yükle</button></form>{% endif %}
<h2>Keyler</h2><form><input name=ara placeholder="Ara" value="{{request.args.get('ara','')}}"><button>Ara</button></form>
{% for k in rows %}<div class=k><b>{{k.code}}</b><br>{{plans[k.plan][0]}}, cihaz {{k.used}}/{{k.maxdev}}{% if admin %}, sahibi {{k.owner_name}}{% endif %}<br>
{% if k.paused %}Durduruldu{% elif k.expires and k.expires<now %}Süresi doldu{% elif k.expires %}Bitiş: {{k.expires|tarih}}{% elif plans[k.plan][1] %}İlk girişte başlar{% else %}Süresiz{% endif %} {{k.note}}
<form method=post><input type=hidden name=csrf value="{{session.csrf}}"><button type=button onclick="navigator.clipboard.writeText({{k.code|tojson|forceescape}})">Kopyala</button><button formaction="/key/{{k.id}}/sifirla">Cihaz sıfırla</button>
{% if admin %}<button formaction="/key/{{k.id}}/durdur">{{'Devam' if k.paused else 'Durdur'}}</button><button formaction="/key/{{k.id}}/sil">Sil</button>{% endif %}</form></div>{% else %}<p>Henüz key yok. Yukarıdan oluştur.</p>{% endfor %}
<h2>Son işlemler</h2>{% for l in ledger %}<p>{{l.at|tarih}}: {{l.what}} ({{l.amount}} TL)</p>{% endfor %}"""

PANEL = """<p class=k>{{st.u}} üye, {{st.k}} key, {{st.d}} cihaz, {{st.s}} TL satış</p>
<h2>Yükleme kodu oluştur</h2><form method=post><input type=hidden name=csrf value="{{session.csrf}}"><input type=hidden name=act value=kod><input name=amount type=number placeholder="TL" required><input name=uses type=number placeholder="Kaç kişi" required><button>Oluştur</button></form>
{% for c in codes %}<p>{{c.code}}: {{c.amount}} TL, {{c.uses}} hak</p>{% endfor %}
<h2>Paketler ve fiyatlar</h2>{% for p,v in plans.items() %}<form method=post class=k><input type=hidden name=csrf value="{{session.csrf}}"><input type=hidden name=act value=paket><input type=hidden name=pid value="{{p}}">
<label>{{v[1] ~ ' gün' if v[1] else 'Süresiz'}}</label><input name=name value="{{v[0]}}" aria-label="Paket adı"><input name=price type=number value="{{v[2]}}" aria-label="Fiyat TL"><select name=active><option value=1>Satışta</option><option value=0 {{'selected' if not v[3]}}>Kapalı</option></select><button>Kaydet</button></form>{% endfor %}
<h2>Yeni paket</h2><form method=post><input type=hidden name=csrf value="{{session.csrf}}"><input type=hidden name=act value=paket><input type=hidden name=active value=1><input name=name placeholder="Paket adı" required><input name=days type=number placeholder="Gün (0 = süresiz)" required><input name=price type=number placeholder="Fiyat TL" required><button>Paket ekle</button></form>
<h2>Duyuru</h2><form method=post><input type=hidden name=csrf value="{{session.csrf}}"><input type=hidden name=act value=ayar><input name=duyuru value="{{duyuru}}"><button>Kaydet</button></form>
<h2>Üyeler</h2><form><input name=uye placeholder="Üye ara" value="{{request.args.get('uye','')}}"><button>Ara</button></form>{% for u in users %}<div class=k><b><a href="/yonetim/uye/{{u.id}}">{{u.name}}</a></b>: {{u.bal}} TL, {{u.n}} key {{'(banlı)' if u.banned}}<form method=post><input type=hidden name=csrf value="{{session.csrf}}"><input type=hidden name=uid value="{{u.id}}"><input name=amount type=number value=0><button name=act value=bakiye>Bakiye ekle</button><button name=act value=ban>{{'Banı aç' if u.banned else 'Banla'}}</button></form></div>{% endfor %}"""

MEMBER = """<h2>{{u.name}}</h2><p class=k>Bakiye {{u.bal}} TL{{', banlı' if u.banned}}</p>
<form method=post action="/yonetim"><input type=hidden name=csrf value="{{session.csrf}}"><input type=hidden name=uid value="{{u.id}}"><input type=hidden name=act value=sifre><input name=pw placeholder="Yeni şifre" required><button>Şifre değiştir</button></form>
<h2>Keyleri</h2>{% for k in keys %}<div class=k><b>{{k.code}}</b><br>{{plans[k.plan][0]}}, {{'durduruldu' if k.paused else (k.expires|tarih if k.expires else 'bitiş yok')}}
{% for d in devs if d.key_id==k.id %}<br>Cihaz: {{d.hwid}}, son giriş {{d.seen|tarih}}{% endfor %}</div>{% else %}<p>Key yok.</p>{% endfor %}
<h2>İşlemleri</h2>{% for l in ledger %}<p>{{l.at|tarih}}: {{l.what}} ({{l.amount}} TL)</p>{% endfor %}"""

if __name__ == "__main__":
    app.run(host="0.0.0.0", port=int(os.environ.get("PORT", 5000)))
