"""Product listing with a user-selectable sort order."""
import sqlite3

from flask import Flask, request

app = Flask(__name__)
SORT_COLUMNS = {"name": "name", "price": "price", "newest": "created_at"}


@app.route("/products")
def list_products():
    """List products, e.g. /products?sort=price"""
    sort_key = request.args.get("sort", "name")
    column = SORT_COLUMNS.get(sort_key, "name")
    conn = sqlite3.connect("shop.db")
    rows = conn.execute(f"SELECT id, name, price FROM products ORDER BY {column}").fetchall()
    return {"products": rows}
