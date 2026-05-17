# /target_web/database.py

import sqlite3
import os # [추가]

def init_db():
    # [수정] 현재 파일 위치 기준으로 루트 폴더의 test.db를 가리키도록 설정
    current_dir = os.path.dirname(os.path.abspath(__file__))
    db_path = os.path.join(current_dir, "..", "test.db")
    
    # conn = sqlite3.connect("test.db")
    conn = sqlite3.connect(db_path)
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