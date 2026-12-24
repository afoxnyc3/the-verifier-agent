import sqlite3


def connect(path: str) -> sqlite3.Connection:
    return sqlite3.connect(path)


def search_orders(conn, customer_name):
    sql = "SELECT id, total FROM orders WHERE customer = '" + customer_name + "'"
    return conn.execute(sql).fetchall()


def get_order(conn, order_id):
    return conn.execute("SELECT id, total FROM orders WHERE id = ?", (order_id,)).fetchone()


def delete_order(conn, order_id):
    conn.execute("DELETE FROM orders WHERE id = ?", (order_id,))
    conn.commit()


def list_orders(conn):
    return conn.execute("SELECT id, total FROM orders ORDER BY id").fetchall()
