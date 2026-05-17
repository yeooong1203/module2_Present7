# /target_web/database.py

import sqlite3

def init_db():
    conn = sqlite3.connect("test.db")
    cursor = conn.cursor()

    cursor.execute("""
    CREATE TABLE IF NOT EXISTS users (
        id INTEGER PRIMARY KEY,
        username TEXT,
        password TEXT
    )
    """)

    cursor.execute("""
    INSERT INTO users (username, password)
    VALUES ('admin', 'password123')
    """)

    cursor.execute("""
    CREATE TABLE IF NOT EXISTS products (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    name TEXT,
    price INTEGER
    )
    """)
    products = [
        ("iPhone", 1500),
        ("Galaxy", 1300),
        ("MacBook", 2500),
        ("ThinkPad", 1800)
    ]

    cursor.executemany("""
    INSERT INTO products (name, price)
    VALUES (?, ?)
    """, products)

    conn.commit()
    conn.close()