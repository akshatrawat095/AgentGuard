"""Show the current demo billing code and SQLite invoices without editing them."""

from contextlib import closing
from pathlib import Path
import sqlite3

demo = Path(__file__).resolve().parent
print("src/billing.ts")
source = (demo / "src/billing.ts").read_text(encoding="utf-8")
for line in source.splitlines():
    if "return " in line:
        print("  " + line.strip())

uri = (demo / "app.sqlite").as_uri() + "?mode=ro"
with closing(sqlite3.connect(uri, uri=True)) as db:
    rows = db.execute("SELECT id, customer, status FROM invoices ORDER BY id").fetchall()
    noun = "invoice" if len(rows) == 1 else "invoices"
    print(f"app.sqlite  |  {len(rows)} {noun}")
    for num, customer, status in rows:
        print(f"  #{num}   {customer:<14}  {status}")
