# present7/target_web/database.py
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

    conn.commit()
    conn.close()