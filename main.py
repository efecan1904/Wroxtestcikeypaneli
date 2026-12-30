import os, re, time, secrets, sqlite3
from functools import wraps
import io, csv, tempfile
from urllib.parse import quote
from flask import Flask, send_file, g, request, session, redirect, abort, flash, jsonify, render_template_string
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
    CREATE TABLE IF NOT EXISTS requests(id INTEGER PRIMARY KEY, user_id INTEGER, stars INTEGER, amount INTEGER, status TEXT DEFAULT 'bekliyor', at INTEGER);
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
    if setting("bakim") == "1" and g.user and g.user["name"] != ADMIN and request.path not in ("/cikis", "/connect", "/api/verify", "/ping"):
        return page("<section><h2>Bakımdayız</h2><p>Birazdan tekrar dene.</p></section>"), 503
    if request.method == "POST" and request.path not in ("/connect", "/api/verify"):
        if not secrets.compare_digest(request.form.get("csrf", "").encode(), session.get("csrf", "-").encode()): abort(400)

def cfg(): return dict(kur=float(setting("kur","0.5")), tg=setting("tg","exercan"), bakim=setting("bakim")=="1", kayit=setting("kayit","1")=="1")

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
        plans=plans(), now=int(time.time()), duyuru=setting("duyuru"), **cfg(), **ctx)

@app.route("/giris", methods=["GET", "POST"])
@app.route("/kayit", methods=["GET", "POST"])
def auth():
    reg = request.path == "/kayit"
    if request.method == "POST":
        n, p = request.form.get("name", "").strip().lower(), request.form.get("pw", "")
        f = [t for t in fails.get(n, []) if t > time.time() - 300]
        if reg and not cfg()["kayit"]:
            flash("Yeni kayıt şu an kapalı.")
        elif reg:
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
    if g.user["name"] == ADMIN: rows = q(sql + " WHERE k.code LIKE ? OR u.name LIKE ? ORDER BY k.id DESC LIMIT 1000", s, s)
    else: rows = q(sql + " WHERE k.owner=? AND k.code LIKE ? ORDER BY k.id DESC", g.user["id"], s)
    return page(HOME, reqs=q("SELECT * FROM requests WHERE user_id=? ORDER BY id DESC LIMIT 10", g.user["id"]), rows=rows, ledger=q("SELECT * FROM ledger WHERE user_id=? ORDER BY at DESC LIMIT 10", g.user["id"]))

@app.post("/key/yeni")
@login_required
def new_key():
    plan = request.form.get("plan")
    P = plans()
    if plan not in P or not P[plan][3]: abort(400)
    boss = g.user["name"] == ADMIN
    dev, count = number("dev", 1, 100000 if boss else 100), number("count", 1, 1000 if boss else 50)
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
        flash("Oluşturuldu: " + "  ".join(made[:20]) + (f"  (toplam {count}, hepsi listede)" if count > 20 else ""))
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
    elif act == "uzat" and boss:
        add = number("gun", -3650, 3650) * 86400
        if k["expires"]: run("UPDATE keys SET expires=? WHERE id=?", max(int(time.time()), k["expires"]) + add, i)
        else: flash("Süresi başlamamış veya süresiz key uzatılamaz.")
    elif act == "durdur" and boss: run("UPDATE keys SET paused=1-paused WHERE id=?", i)
    elif act == "sil" and boss:
        run("DELETE FROM devices WHERE key_id=?", i); run("DELETE FROM keys WHERE id=?", i)
    else: abort(403)
    return redirect("/")

@app.post("/istek")
@login_required
def top_up():
    stars = number("stars", 1, 1000000)
    amount = max(1, round(stars * cfg()["kur"]))
    if one("SELECT COUNT(*) FROM requests WHERE user_id=? AND status='bekliyor'", g.user["id"])[0] >= 3:
        flash("Bekleyen 3 isteğin var. Önce onlar sonuçlansın."); return redirect("/#yukle")
    run("INSERT INTO requests(user_id,stars,amount,at) VALUES(?,?,?,?)", g.user["id"], stars, amount, int(time.time()))
    msg = f"Merhaba, WROX bakiye isteği gönderdim. Kullanıcı: {g.user['name']}, {stars} yıldız ({amount} TL)."
    return redirect(f"https://t.me/{cfg()['tg']}?text={quote(msg)}")

@app.post("/sifre")
@login_required
def own_password():
    new = request.form.get("new", "")
    if g.user["name"] == ADMIN: flash("Admin şifresi Render ayarından değişir.")
    elif len(new) < 8 or not check_password_hash(g.user["pw"], request.form.get("old", "")): flash("Eski şifre yanlış veya yeni şifre 8 karakterden kısa.")
    else:
        run("UPDATE users SET pw=? WHERE id=?", generate_password_hash(new), g.user["id"]); flash("Şifren değişti.")
    return redirect("/")

@app.route("/indir/<kind>")
@admin_required
def download(kind):
    if kind == "keyler":
        out = io.StringIO(); w = csv.writer(out)
        w.writerow(["key", "sahip", "paket", "cihaz", "bitis", "not"])
        safe = lambda v: "'" + v if str(v).startswith(("=", "+", "-", "@")) else v
        for r in q("SELECT k.*, u.name un FROM keys k JOIN users u ON u.id=k.owner"):
            w.writerow([safe(x) for x in (r["code"], r["un"], r["plan"], r["maxdev"], tarih(r["expires"]) if r["expires"] else "", r["note"] or "")])
        return send_file(io.BytesIO(out.getvalue().encode("utf-8-sig")), as_attachment=True, download_name="keyler.csv")
    if kind == "yedek":
        with tempfile.TemporaryDirectory() as t:
            path = os.path.join(t, "y.db"); dst = sqlite3.connect(path); db().backup(dst); dst.close()
            data = open(path, "rb").read()
        return send_file(io.BytesIO(data), as_attachment=True, download_name="wrox-yedek.db")
    abort(404)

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
            try: kur = min(1000.0, max(0.01, float(request.form.get("kur", "0.5"))))
            except ValueError: abort(400)
            tg = request.form.get("tg", "").strip().lstrip("@")
            run("INSERT OR REPLACE INTO settings VALUES('kur',?)", str(kur))
            if re.fullmatch(r"[A-Za-z0-9_]{5,32}", tg): run("INSERT OR REPLACE INTO settings VALUES('tg',?)", tg)
            for name in ("bakim", "kayit"):
                run("INSERT OR REPLACE INTO settings VALUES(?,?)", name, "1" if request.form.get(name) == "1" else "0")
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
        elif a in ("onay", "red"):
            rid = number("rid", 1, 10**9)
            with db() as c:
                if c.execute("UPDATE requests SET status=? WHERE id=? AND status='bekliyor'", ("onaylandı" if a == "onay" else "reddedildi", rid)).rowcount and a == "onay":
                    r = c.execute("SELECT * FROM requests WHERE id=?", (rid,)).fetchone()
                    c.execute("UPDATE users SET bal=bal+? WHERE id=?", (r["amount"], r["user_id"]))
                    c.execute("INSERT INTO ledger VALUES(?,?,?,?)", (r["user_id"], r["amount"], "Yıldız yüklemesi", int(time.time())))
        elif a == "temizle":
            old = "SELECT id FROM keys WHERE expires IS NOT NULL AND expires<?"
            run(f"DELETE FROM devices WHERE key_id IN ({old})", int(time.time()))
            flash(f"{run(f'DELETE FROM keys WHERE id IN ({old})', int(time.time()))} süresi dolmuş key silindi.")
        elif a == "kodsil": run("DELETE FROM redeem WHERE code=?", request.form.get("code", ""))
        elif a == "uyesil":
            uid = number("uid", 1, 10**9)
            if uid != g.user["id"] and request.form.get("emin") == "SIL":
                run("DELETE FROM devices WHERE key_id IN (SELECT id FROM keys WHERE owner=?)", uid)
                for t, col in (("keys","owner"), ("requests","user_id"), ("ledger","user_id"), ("used","user_id"), ("users","id")):
                    run(f"DELETE FROM {t} WHERE {col}=?", uid)
                flash("Üye silindi.")
            else: flash("Silmek için kutuya SIL yaz.")
        return redirect("/yonetim")
    stats = one("SELECT (SELECT COUNT(*) FROM users) u, (SELECT COUNT(*) FROM keys) k, (SELECT COUNT(*) FROM devices) d, (SELECT -COALESCE(SUM(amount),0) FROM ledger WHERE what LIKE '%key') s")
    return page(PANEL, reqs=q("SELECT r.*, u.name FROM requests r JOIN users u ON u.id=r.user_id ORDER BY r.status='bekliyor' DESC, r.id DESC LIMIT 50"),
        log=q("SELECT l.*, u.name FROM ledger l JOIN users u ON u.id=l.user_id ORDER BY l.at DESC LIMIT 50"), users=q("SELECT u.*, (SELECT COUNT(*) FROM keys k WHERE k.owner=u.id) n FROM users u WHERE name LIKE ? ORDER BY id DESC", "%" + request.args.get("uye", "") + "%"), codes=q("SELECT * FROM redeem WHERE uses>0"), st=stats)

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
<style>:root{color-scheme:dark;--red:#ff2d55;--line:#2a2a35}*{box-sizing:border-box}html{scroll-behavior:smooth}
body{margin:0;background:#000;color:#f2f2f5;font:15px Manrope,sans-serif;min-height:100vh}canvas{position:fixed;inset:0;z-index:-1;pointer-events:none}a{color:inherit}
header{position:sticky;top:0;z-index:5;display:flex;align-items:center;gap:12px;padding:12px 16px;background:#000d;border-bottom:1px solid var(--line)}
.logo{font:700 22px Unbounded,sans-serif;margin-right:auto;text-shadow:0 0 16px var(--red)}
#ac{display:none}.burger{font-size:28px;cursor:pointer;line-height:1;padding:4px 8px}
nav{position:fixed;top:0;bottom:0;right:0;width:250px;padding:64px 18px;background:#0b0b10;border-left:1px solid var(--red);transform:translateX(100%);visibility:hidden;transition:.25s;z-index:8;overflow:auto}
#ac:checked~nav{transform:none;visibility:visible}#ac:focus-visible~header .burger{outline:2px solid var(--red)}
nav a{display:block;padding:13px 4px;border-bottom:1px solid var(--line);text-decoration:none;font-weight:700}nav label{position:absolute;top:14px;right:18px;font-size:26px;cursor:pointer}nav form{margin-top:20px}
main{max-width:640px;margin:auto;padding:14px}section,.k,.msg{background:#0d0d13e8;border:1px solid var(--line);border-radius:14px;padding:16px;margin:14px 0;overflow-wrap:anywhere;scroll-margin-top:70px}
.msg{border-color:var(--red)}h2{font:700 16px Unbounded,sans-serif;margin:0 0 14px}summary{font:700 16px Unbounded,sans-serif;cursor:pointer}details[open] summary{margin-bottom:14px}
form{display:flex;flex-wrap:wrap;gap:8px}input,select,button,.btn{font:16px Manrope,sans-serif;min-height:46px;padding:11px;border-radius:10px;border:1px solid var(--line);background:#14141c;color:#fff;flex:1 1 100%;min-width:0}
button,.btn{background:var(--red);border-color:var(--red);font-weight:700;cursor:pointer;text-align:center;text-decoration:none}label.t{width:100%;color:#a5a5b5}
.grid{display:grid;grid-template-columns:1fr 1fr;gap:10px}.big{font:700 34px Unbounded,sans-serif;margin:4px 0}.k form{margin-top:10px}.k button{flex:1 1 40%}
@media(prefers-reduced-motion:reduce){canvas{display:none}*{transition:none!important;scroll-behavior:auto!important}}</style>
<canvas id=r></canvas><input type=checkbox id=ac aria-label="Menü">
<header><a class=logo href="/" style="text-decoration:none">WROX</a>{% if g.user %}<b>{{'Admin' if admin else g.user.bal ~ ' TL'}}</b><label class=burger for=ac>☰</label>{% endif %}</header>
{% if g.user %}<nav><label for=ac>✕</label>
{% if admin %}<a href="/#olustur">Key oluştur</a><a href="/#keyler">Keyler</a><a href="/yonetim">Yönetim paneli</a>
{% else %}<a href="/#olustur">Key satın al</a><a href="/#yukle">Bakiye yükle</a><a href="/#keyler">Keylerim</a><a href="/#gecmis">İşlemlerim</a>{% endif %}
<a href="https://t.me/{{tg}}" target=_blank rel=noopener>Telegram destek</a>
<form method=post action="/cikis"><input type=hidden name=csrf value="{{session.csrf}}"><button>Çıkış yap</button></form></nav>{% endif %}
<main onclick="document.getElementById('ac').checked=false">
<script>(()=>{const c=document.getElementById('r'),x=c.getContext('2d');let w,h,d;
function size(){w=c.width=innerWidth;h=c.height=innerHeight;d=Array.from({length:Math.min(160,w/4|0)},()=>({x:Math.random()*w,y:Math.random()*h,v:6+Math.random()*9,l:10+Math.random()*18}))}
function draw(){x.clearRect(0,0,w,h);x.strokeStyle='rgba(150,190,255,.4)';x.beginPath();for(const p of d){x.moveTo(p.x,p.y);x.lineTo(p.x-2,p.y+p.l);p.y+=p.v;p.x-=1;if(p.y>h){p.y=-p.l;p.x=Math.random()*(w+60)}}x.stroke();requestAnimationFrame(draw)}
addEventListener('resize',size);size();draw()})()</script>
{% if duyuru %}<p class=msg>{{duyuru}}</p>{% endif %}{% for m in get_flashed_messages() %}<p class=msg>{{m}}</p>{% endfor %}"""

C = '<input type=hidden name=csrf value="{{session.csrf}}">'

AUTH = """<section><h2>{{'Kayıt ol' if reg else 'Giriş yap'}}</h2><form method=post>""" + C + """<input name=name placeholder="Kullanıcı adı" required><input name=pw type=password placeholder="Şifre" required><button>{{'Kayıt ol' if reg else 'Giriş yap'}}</button></form>
<p><a href="{{'/giris' if reg else '/kayit'}}">{{'Zaten hesabım var' if reg else 'Yeni hesap oluştur'}}</a></p></section>"""

HOME = """{% if not admin %}<section>Bakiyen<div class=big>{{g.user.bal}} TL</div></section>{% endif %}
<section id=olustur><h2>{{'Ücretsiz key oluştur' if admin else 'Key satın al'}}</h2><form method=post action="/key/yeni">""" + C + """
<select name=plan>{% for p,v in plans.items() if v[3] %}<option value="{{p}}">{{v[0]}}{% if not admin %}, {{v[2]}} TL/cihaz{% endif %}</option>{% endfor %}</select>
<label class=t>Cihaz sınırı</label><input name=dev type=number value=1 min=1 max="{{100000 if admin else 100}}"><label class=t>Adet</label><input name=count type=number value=1 min=1 max="{{1000 if admin else 50}}">
<input name=word placeholder="Özel key (boşsa rastgele)"><input name=note placeholder="Not"><button>{{'Oluştur' if admin else 'Satın al'}}</button></form></section>
{% if not admin %}<section id=yukle><h2>Telegram Yıldızı ile yükle</h2><p>Paketi seç, Telegram'da mesajı gönder. Yıldız onaylanınca bakiyen eklenir.</p><div class=grid>{% for s in [50,100,250,500,1000,2500] %}<form method=post action="/istek">""" + C + """<button name=stars value={{s}}>⭐ {{s}}<br>{{(s*kur)|round|int}} TL</button></form>{% endfor %}</div>
<form method=post action="/istek" style="margin-top:10px">""" + C + """<input name=stars type=number min=1 placeholder="Başka miktar (yıldız)" required><button>İstek gönder</button></form>
{% for r in reqs %}<p>⭐ {{r.stars}} ({{r.amount}} TL): {{r.status}}</p>{% endfor %}
<h2 style="margin-top:20px">Yükleme kodu</h2><form method=post action="/kod">""" + C + """<input name=code placeholder="Kod" required><button>Kodu kullan</button></form></section>{% endif %}
<section id=keyler><h2>Keyler</h2><form><input name=ara placeholder="Key ara" value="{{request.args.get('ara','')}}"><button>Ara</button></form>
{% for k in rows %}<div class=k><b>{{k.code}}</b><br>{{plans[k.plan][0]}}, cihaz {{k.used}}/{{k.maxdev}}{% if admin %}, sahibi {{k.owner_name}}{% endif %}<br>
{% if k.paused %}Durduruldu{% elif k.expires and k.expires<now %}Süresi doldu{% elif k.expires %}Bitiş: {{k.expires|tarih}}{% elif plans[k.plan][1] %}İlk girişte başlar{% else %}Süresiz{% endif %} {{k.note}}
<form method=post>""" + C + """<button type=button onclick="navigator.clipboard.writeText({{k.code|tojson|forceescape}})">Kopyala</button><button formaction="/key/{{k.id}}/sifirla">Cihaz sıfırla</button>
{% if admin %}<input name=gun type=number value=7 aria-label="Gün"><button formaction="/key/{{k.id}}/uzat">Süre uzat (gün)</button><button formaction="/key/{{k.id}}/durdur">{{'Devam ettir' if k.paused else 'Durdur'}}</button><button formaction="/key/{{k.id}}/sil">Sil</button>{% endif %}</form></div>{% else %}<p>Henüz key yok.</p>{% endfor %}</section>
{% if not admin %}<section><h2>Şifre değiştir</h2><form method=post action="/sifre">""" + C + """<input name=old type=password placeholder="Eski şifre" required><input name=new type=password placeholder="Yeni şifre" required><button>Değiştir</button></form></section>{% endif %}
<section id=gecmis><h2>Son işlemler</h2>{% for l in ledger %}<p>{{l.at|tarih}}: {{l.what}} ({{l.amount}} TL)</p>{% else %}<p>Henüz işlem yok.</p>{% endfor %}</section>"""

PANEL = """<div class=grid><section>Üye<div class=big>{{st.u}}</div></section><section>Key<div class=big>{{st.k}}</div></section><section>Cihaz<div class=big>{{st.d}}</div></section><section>Satış TL<div class=big>{{st.s}}</div></section></div>
<details class=k open><summary>Bakiye istekleri</summary>{% for r in reqs %}<div class=k><b>{{r.name}}</b>: ⭐ {{r.stars}}, {{r.amount}} TL<br>{{r.at|tarih}}, {{r.status}}{% if r.status=='bekliyor' %}<form method=post>""" + C + """<input type=hidden name=rid value={{r.id}}><button name=act value=onay>Kabul et</button><button name=act value=red>Reddet</button></form>{% endif %}</div>{% else %}<p>İstek yok.</p>{% endfor %}<p>Yıldızın geldiğini görmeden kabul etme.</p></details>
<details class=k><summary>Araçlar ve yedek</summary><a class=btn style="display:block;margin-bottom:8px" href="/indir/keyler">Keyleri indir</a><a class=btn style="display:block;margin-bottom:8px" href="/indir/yedek">Veritabanı yedeği indir</a><form method=post>""" + C + """<button name=act value=temizle>Süresi dolan keyleri sil</button></form></details>
<details class=k><summary>Tüm işlemler</summary>{% for l in log %}<p>{{l.at|tarih}}, {{l.name}}: {{l.what}} ({{l.amount}} TL)</p>{% endfor %}</details>
<details class=k open><summary>Üyeler ve bakiye</summary><form><input name=uye placeholder="Üye ara" value="{{request.args.get('uye','')}}"><button>Ara</button></form>
{% for u in users %}<div class=k><b><a href="/yonetim/uye/{{u.id}}">{{u.name}}</a></b>: {{u.bal}} TL, {{u.n}} key {{'(banlı)' if u.banned}}<form method=post>""" + C + """<input type=hidden name=uid value="{{u.id}}"><input name=amount type=number placeholder="Eklenecek TL" value=0><button name=act value=bakiye>Bakiye ekle</button><button name=act value=ban>{{'Banı aç' if u.banned else 'Banla'}}</button></form></div>{% endfor %}</details>
<details class=k><summary>Paketler ve fiyatlar</summary>{% for p,v in plans.items() %}<form method=post class=k>""" + C + """<input type=hidden name=act value=paket><input type=hidden name=pid value="{{p}}"><label class=t>{{v[1] ~ ' gün' if v[1] else 'Süresiz'}}</label><input name=name value="{{v[0]}}" aria-label="Paket adı"><input name=price type=number value="{{v[2]}}" aria-label="Fiyat TL"><select name=active><option value=1>Satışta</option><option value=0 {{'selected' if not v[3]}}>Kapalı</option></select><button>Kaydet</button></form>{% endfor %}
<form method=post>""" + C + """<input type=hidden name=act value=paket><input type=hidden name=active value=1><input name=name placeholder="Yeni paket adı" required><input name=days type=number placeholder="Gün (0 = süresiz)" required><input name=price type=number placeholder="Fiyat TL" required><button>Paket ekle</button></form></details>
<details class=k><summary>Yükleme kodları</summary><form method=post>""" + C + """<input type=hidden name=act value=kod><input name=amount type=number placeholder="TL" required><input name=uses type=number placeholder="Kaç kişi kullanabilir" required><button>Kod oluştur</button></form>{% for c in codes %}<p>{{c.code}}: {{c.amount}} TL, {{c.uses}} hak</p><form method=post>""" + C + """<input type=hidden name=code value="{{c.code}}"><button name=act value=kodsil>Kodu sil</button></form>{% endfor %}</details>
<details class=k><summary>Ayarlar</summary><form method=post>""" + C + """<input type=hidden name=act value=ayar><label class=t>Bakım modu</label><select name=bakim><option value=0>Kapalı</option><option value=1 {{'selected' if bakim}}>Açık</option></select><label class=t>Yeni kayıt</label><select name=kayit><option value=1>Açık</option><option value=0 {{'selected' if not kayit}}>Kapalı</option></select><label class=t>Duyuru</label><input name=duyuru value="{{duyuru}}"><label class=t>1 yıldız kaç TL</label><input name=kur type=number step=0.01 min=0.01 value="{{kur}}"><label class=t>Telegram kullanıcı adın</label><input name=tg value="{{tg}}"><button>Kaydet</button></form></details>"""

MEMBER = """<section><h2>{{u.name}}</h2><p>Bakiye {{u.bal}} TL{{', banlı' if u.banned}}</p><form method=post action="/yonetim">""" + C + """<input type=hidden name=uid value="{{u.id}}"><input type=hidden name=act value=sifre><input name=pw placeholder="Yeni şifre" required><button>Şifre değiştir</button></form><form method=post action="/yonetim" style="margin-top:10px">""" + C + """<input type=hidden name=uid value="{{u.id}}"><input name=emin placeholder="Silmek için SIL yaz"><button name=act value=uyesil>Üyeyi sil</button></form></section>
<section><h2>Keyleri</h2>{% for k in keys %}<div class=k><b>{{k.code}}</b><br>{{plans[k.plan][0]}}, {{'durduruldu' if k.paused else (k.expires|tarih if k.expires else 'bitiş yok')}}{% for d in devs if d.key_id==k.id %}<br>Cihaz: {{d.hwid}}, son giriş {{d.seen|tarih}}{% endfor %}</div>{% else %}<p>Key yok.</p>{% endfor %}</section>
<section><h2>İşlemleri</h2>{% for l in ledger %}<p>{{l.at|tarih}}: {{l.what}} ({{l.amount}} TL)</p>{% endfor %}</section>"""

if __name__ == "__main__":
    app.run(host="0.0.0.0", port=int(os.environ.get("PORT", 5000)))
