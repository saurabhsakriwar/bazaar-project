import os, sqlite3, secrets, datetime as dt
from functools import wraps
import bcrypt, jwt
from flask import Flask, request, jsonify, g

app = Flask(__name__, static_folder="static")
SECRET = os.environ.get("JWT_SECRET") or secrets.token_hex(32)
DB = os.environ.get("DB_PATH", "bazaar.db")
STATUSES = ["Processing", "Shipped", "Delivered"]

def db():
    if "db" not in g:
        g.db = sqlite3.connect(DB, isolation_level=None)
        g.db.row_factory = sqlite3.Row
        g.db.execute("PRAGMA foreign_keys=ON")
    return g.db

@app.teardown_appcontext
def close(_):
    if "db" in g: g.db.close()

def rows(sql, *a): return [dict(r) for r in db().execute(sql, a)]
def err(msg, code=400): return jsonify(error=msg), code
def body(): return request.get_json(silent=True) or {}
def hashpw(p): return bcrypt.hashpw(p.encode(), bcrypt.gensalt()).decode()

def auth(role=None):
    def wrap(f):
        @wraps(f)
        def inner(*a, **k):
            try:
                t = request.headers.get("Authorization", "").removeprefix("Bearer ")
                uid = jwt.decode(t, SECRET, algorithms=["HS256"])["sub"]
            except jwt.PyJWTError:
                return err("Please log in", 401)
            u = rows("SELECT id,name,role FROM users WHERE id=?", int(uid))
            if not u: return err("Please log in", 401)
            if role and u[0]["role"] != role: return err("Not allowed", 403)
            g.user = u[0]
            return f(*a, **k)
        return inner
    return wrap

def token(u):
    exp = dt.datetime.now(dt.timezone.utc) + dt.timedelta(hours=8)
    t = jwt.encode({"sub": str(u["id"]), "exp": exp}, SECRET, algorithm="HS256")
    return jsonify(token=t, user={k: u[k] for k in ("id", "name", "role")})

@app.post("/api/auth/register")
def register():
    d = body()
    name, email, pw = (str(d.get(k, "")).strip() for k in ("name", "email", "password"))
    if not name or "@" not in email or not 8 <= len(pw.encode()) <= 72:
        return err("Enter name, valid email and a password of 8 to 72 characters")
    try:
        cur = db().execute("INSERT INTO users(name,email,password,role) VALUES(?,?,?,'customer')",
                           (name, email.lower(), hashpw(pw)))
    except sqlite3.IntegrityError:
        return err("Email already registered", 409)
    return token({"id": cur.lastrowid, "name": name, "role": "customer"}), 201

@app.post("/api/auth/login")
def login():
    d = body()
    u = rows("SELECT * FROM users WHERE email=?", str(d.get("email", "")).lower())
    pw = str(d.get("password", "")).encode()
    if not u or len(pw) > 72 or not bcrypt.checkpw(pw, u[0]["password"].encode()):
        return err("Wrong email or password", 401)
    return token(u[0])

def product_data(d):
    try:
        p = [str(d["name"]).strip(), str(d.get("description", "")), int(d["price"]),
             str(d["category"]).strip(), int(d["stock"]), str(d.get("image_url", ""))]
    except (KeyError, ValueError, TypeError):
        return None
    return p if p[0] and p[3] and p[2] > 0 and p[4] >= 0 else None

@app.get("/api/products")
def products():
    a, sql, args = request.args, "SELECT * FROM products WHERE active=1", []
    if a.get("q"):
        sql += " AND (name LIKE ? OR description LIKE ?)"; args += [f"%{a['q']}%"] * 2
    if a.get("category"):
        sql += " AND category=?"; args.append(a["category"])
    for key, op in (("min", ">="), ("max", "<=")):
        v = a.get(key, type=int)
        if v is not None:
            sql += f" AND price{op}?"; args.append(v)
    return jsonify(rows(sql, *args))

@app.get("/api/products/<int:pid>")
def product(pid):
    r = rows("SELECT * FROM products WHERE id=? AND active=1", pid)
    return jsonify(r[0]) if r else err("Product not found", 404)

@app.post("/api/products")
@auth("admin")
def add_product():
    p = product_data(body())
    if not p: return err("Check name, category, price and stock")
    cur = db().execute("INSERT INTO products(name,description,price,category,stock,image_url) VALUES(?,?,?,?,?,?)", p)
    return jsonify(id=cur.lastrowid), 201

@app.put("/api/products/<int:pid>")
@auth("admin")
def edit_product(pid):
    p = product_data(body())
    if not p: return err("Check name, category, price and stock")
    n = db().execute("UPDATE products SET name=?,description=?,price=?,category=?,stock=?,image_url=? WHERE id=? AND active=1", p + [pid]).rowcount
    return jsonify(ok=True) if n else err("Product not found", 404)

@app.delete("/api/products/<int:pid>")
@auth("admin")
def delete_product(pid):
    db().execute("UPDATE products SET active=0 WHERE id=?", (pid,))
    db().execute("DELETE FROM cart WHERE product_id=?", (pid,))
    return jsonify(ok=True)

def cart_view():
    items = rows("SELECT p.id product_id,p.name,p.price,p.stock,p.image_url,c.quantity FROM cart c JOIN products p ON p.id=c.product_id WHERE c.user_id=?", g.user["id"])
    return {"items": items, "total": sum(i["price"] * i["quantity"] for i in items)}

@app.get("/api/cart")
@auth("customer")
def get_cart(): return jsonify(cart_view())

@app.post("/api/cart")
@app.patch("/api/cart/<int:pid>")
@auth("customer")
def set_cart(pid=None):
    d = body()
    try: pid, qty = int(pid or d["product_id"]), int(d.get("quantity", 1))
    except (KeyError, ValueError, TypeError): return err("Invalid product or quantity")
    p = rows("SELECT stock FROM products WHERE id=? AND active=1", pid)
    if not p: return err("Product not found", 404)
    if request.method == "POST":
        old = rows("SELECT quantity FROM cart WHERE user_id=? AND product_id=?", g.user["id"], pid)
        if qty < 1: return err("Quantity must be at least 1")
        qty += old[0]["quantity"] if old else 0
    if qty < 1: return err("Quantity must be at least 1")
    if qty > p[0]["stock"]: return err(f"Only {p[0]['stock']} in stock", 409)
    db().execute("INSERT OR REPLACE INTO cart VALUES(?,?,?)", (g.user["id"], pid, qty))
    return jsonify(cart_view())

@app.delete("/api/cart/<int:pid>")
@auth("customer")
def remove_cart(pid):
    db().execute("DELETE FROM cart WHERE user_id=? AND product_id=?", (g.user["id"], pid))
    return jsonify(cart_view())

@app.post("/api/orders")
@auth("customer")
def place_order():
    c = db()
    c.execute("BEGIN IMMEDIATE")  # lock: two buyers cannot take the same stock
    try:
        cart = cart_view()
        if not cart["items"]:
            c.execute("ROLLBACK"); return err("Your cart is empty")
        for i in cart["items"]:
            n = c.execute("UPDATE products SET stock=stock-? WHERE id=? AND stock>=?",
                          (i["quantity"], i["product_id"], i["quantity"])).rowcount
            if not n:
                c.execute("ROLLBACK"); return err(f"Not enough stock for {i['name']}", 409)
        oid = c.execute("INSERT INTO orders(customer_id,total,status) VALUES(?,?,'Processing')",
                        (g.user["id"], cart["total"])).lastrowid
        for i in cart["items"]:
            c.execute("INSERT INTO order_items VALUES(?,?,?,?,?)", (oid, i["product_id"], i["name"], i["price"], i["quantity"]))
        c.execute("DELETE FROM cart WHERE user_id=?", (g.user["id"],))
        c.execute("COMMIT")
    except Exception:
        c.execute("ROLLBACK"); raise
    return jsonify(id=oid, total=cart["total"], status="Processing"), 201

def with_items(orders):
    for o in orders: o["items"] = rows("SELECT * FROM order_items WHERE order_id=?", o["id"])
    return jsonify(orders)

@app.get("/api/orders/my-orders")
@auth("customer")
def my_orders():
    return with_items(rows("SELECT * FROM orders WHERE customer_id=? ORDER BY id DESC", g.user["id"]))

@app.get("/api/orders")
@auth("admin")
def all_orders():
    return with_items(rows("SELECT * FROM orders ORDER BY id DESC"))

@app.patch("/api/orders/<int:oid>/status")
@auth("admin")
def set_status(oid):
    s = body().get("status")
    if s not in STATUSES: return err("Status must be Processing, Shipped or Delivered")
    n = db().execute("UPDATE orders SET status=? WHERE id=?", (s, oid)).rowcount
    return jsonify(ok=True) if n else err("Order not found", 404)

SEED = """Electronics|phone|Smartphone 5G|14999
Electronics|laptop|Laptop 15 inch|45999
Electronics|earbuds|Wireless earbuds|1299
Clothes|tshirt|Cotton T-shirt|499
Clothes|jeans|Slim jeans|1199
Clothes|dress|Summer dress|999
Shoes|running|Running shoes|1899
Shoes|sneakers|Casual sneakers|2299
Shoes|sandals|Heeled sandals|899
Watches|smartwatch|Smart watch|2499
Watches|menwatch|Men's watch|1999
Watches|womenwatch|Women's watch|1799
Beauty|lipstick|Matte lipstick|399
Beauty|sunscreen|Sunscreen SPF 50|449
Beauty|perfume|Perfume|899
Toys|teddy|Teddy bear|599
Toys|puzzle|Puzzle set|349
Toys|car|Remote car|1099
Sports|bat|Cricket bat|1499
Sports|football|Football|699
Sports|yogamat|Yoga mat|599
Home|pan|Non-stick pan|799
Home|bulb|LED bulb pack|299
Grocery|rice|Basmati rice 5 kg|649
Grocery|soap|Bath soap pack|199
Grocery|toothbrush|Toothbrush set|149
Furniture|chair|Office chair|3499
Furniture|table|Side table|1999
Furniture|shelf|Wooden shelf|2999
Books|novel|Novel collection|499
Bags|backpack|Backpack|999
Bags|handbag|Handbag|1299
Bags|duffel|Duffel bag|1599
Bags|suitcase|Trolley suitcase|2799"""

@app.get("/api/health")
def health():
    return jsonify(status="ok", service="bazaar", time=dt.datetime.now(dt.timezone.utc).isoformat(timespec="seconds"))

@app.get("/")
def home(): return app.send_static_file("index.html")

def init():
    with app.app_context():
        db().executescript("""
        CREATE TABLE IF NOT EXISTS users(id INTEGER PRIMARY KEY,name TEXT,email TEXT UNIQUE,password TEXT,role TEXT);
        CREATE TABLE IF NOT EXISTS products(id INTEGER PRIMARY KEY,name TEXT,description TEXT,price INTEGER,category TEXT,stock INTEGER CHECK(stock>=0),image_url TEXT,active INTEGER DEFAULT 1);
        CREATE TABLE IF NOT EXISTS cart(user_id INTEGER,product_id INTEGER,quantity INTEGER,PRIMARY KEY(user_id,product_id));
        CREATE TABLE IF NOT EXISTS orders(id INTEGER PRIMARY KEY,customer_id INTEGER,total INTEGER,status TEXT,created TEXT DEFAULT CURRENT_TIMESTAMP);
        CREATE TABLE IF NOT EXISTS order_items(order_id INTEGER,product_id INTEGER,name TEXT,price INTEGER,quantity INTEGER);""")
        if not rows("SELECT 1 FROM products LIMIT 1"):
            for line in SEED.split("\n"):
                cat, f, name, price = line.split("|")
                db().execute("INSERT INTO products(name,description,price,category,stock,image_url) VALUES(?,?,?,?,25,?)",
                             (name, f"{name} from our {cat.lower()} range.", int(price), cat, f"/static/p/{f}.jpg"))
        demo = [
            ("Admin", os.environ.get("ADMIN_EMAIL", "admin@bazaar.com"), os.environ.get("ADMIN_PASSWORD", "Admin@123"), "admin"),
            ("Demo Customer", os.environ.get("DEMO_EMAIL", "customer@bazaar.com"), os.environ.get("DEMO_PASSWORD", "Customer@123"), "customer"),
        ]
        for name, email, pw, role in demo:
            if email and pw and not rows("SELECT 1 FROM users WHERE email=?", email.lower()):
                db().execute("INSERT INTO users(name,email,password,role) VALUES(?,?,?,?)", (name, email.lower(), hashpw(pw), role))

init()
if __name__ == "__main__": app.run(host="0.0.0.0", port=int(os.environ.get("PORT", 5000)))
