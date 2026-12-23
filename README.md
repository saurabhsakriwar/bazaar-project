# Bazaar: e-commerce backend + UI
    pip install -r requirements.txt
    # Windows PowerShell:  $env:ADMIN_EMAIL="admin@example.com"; $env:ADMIN_PASSWORD="choose-a-strong-one"
    # Mac/Linux:           export ADMIN_EMAIL=admin@example.com ADMIN_PASSWORD=choose-a-strong-one
    python app.py          # open http://localhost:5000
Optional: set JWT_SECRET so logins survive a restart.

API: POST /api/auth/register, /api/auth/login · GET/POST /api/products · GET/PUT/DELETE /api/products/:id
(filters: q, category, min, max) · GET/POST /api/cart · PATCH/DELETE /api/cart/:productId
POST/GET /api/orders · GET /api/orders/my-orders · PATCH /api/orders/:id/status

## Run it

`pip install -r requirements.txt` then `python app.py`, and open http://localhost:5000.
Set `JWT_SECRET` to keep logins valid across restarts.

## Deploy

Runs on Render's free tier with the Procfile (`gunicorn app:app`). Data is SQLite,
so on the free instance the demo data and accounts are re-seeded whenever the
service restarts.
