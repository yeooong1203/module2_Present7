# /target_web/routes.py
import sqlite3
import os # [추가] 절대 경로 설정

from flask import Blueprint, request

target_bp = Blueprint("target", __name__)

# -----------------------------
# Vulnerable Login
# -----------------------------
@target_bp.route("/login", methods=["GET", "POST"])
def vulnerable_login():

    username = request.values.get("username", "")
    password = request.values.get("password", "")

    # [수정] 절대 경로 기반 연결
    current_dir = os.path.dirname(os.path.abspath(__file__))
    db_path = os.path.join(current_dir, "..", "test.db")

    # conn = sqlite3.connect("test.db")
    conn = sqlite3.connect(db_path)
    cursor = conn.cursor()

    query = f"SELECT * FROM users WHERE username = '{username}' AND password = '{password}'"

    try:

        cursor.execute(query)
        result = cursor.fetchall()

        # -----------------------------
        # Login Success
        # -----------------------------
        if len(result) > 0:

            evidence = "Normal authentication success"

            suspicious_keywords = [
                "or 1=1",
                "--",
                "/*",
                "' or '1'='1"
            ]

            lowered = username.lower()

            if any(keyword in lowered for keyword in suspicious_keywords):
                evidence = "Authentication bypass via SQL Injection"

            return {
                "endpoint": "/login",
                "status": "success",
                "payload": username,
                "query": query,
                "vulnerable": True,
                "message": f"{result[0][1]}님 환영합니다",
                "evidence": evidence
            }

        # -----------------------------
        # Login Fail
        # -----------------------------
        else:

            return {
                "endpoint": "/login",
                "status": "fail",
                "payload": username,
                "query": query,
                "vulnerable": True,
                "message": "아이디 또는 비밀번호 오류"
            }

    except Exception as e:

        return {
            "endpoint": "/login",
            "status": "error",
            "payload": username,
            "query": query,
            "vulnerable": True,
            "message": "SQL Error Occurred",
            "error_detail": str(e)
        }, 500

# -----------------------------
# Safe Login
# -----------------------------
@target_bp.route("/login_safe", methods=["GET", "POST"])
def safe_login():

    username = request.values.get("username", "")
    password = request.values.get("password", "")

    conn = sqlite3.connect("test.db")
    cursor = conn.cursor()

    query = """
    SELECT * FROM users
    WHERE username = ?
    AND password = ?
    """

    try:

        cursor.execute(query, (username, password))
        result = cursor.fetchall()

        # -----------------------------
        # Login Success
        # -----------------------------
        if len(result) > 0:

            return {
                "endpoint": "/login_safe",
                "status": "success",
                "payload": username,
                "vulnerable": False,
                "message": f"{result[0][1]}님 환영합니다",
                "evidence": "Parameterized query prevented injection"
            }

        # -----------------------------
        # Login Fail
        # -----------------------------
        else:

            return {
                "endpoint": "/login_safe",
                "status": "fail",
                "payload": username,
                "vulnerable": False,
                "message": "아이디 또는 비밀번호 오류"
            }

    except Exception as e:

        return {
            "endpoint": "/login_safe",
            "status": "error",
            "payload": username,
            "vulnerable": False,
            "message": "Safe query execution failed",
            "error_detail": str(e)
        }, 500
    
# -----------------------------
# Vulnerable Search
# -----------------------------
@target_bp.route("/search", methods=["GET", "POST"])
def vulnerable_search():

    keyword = request.values.get("keyword", "")

    conn = sqlite3.connect("test.db")
    cursor = conn.cursor()

    query = f"SELECT * FROM products WHERE name LIKE '%{keyword}%'"

    try:

        cursor.execute(query)
        result = cursor.fetchall()

        return {
            "endpoint": "/search",
            "status": "success",
            "payload": keyword,
            "query": query,
            "result": result,
            "warning": "SQL Injection Vulnerable"
        }

    except Exception as e:

        return {
            "endpoint": "/search",
            "status": "error",
            "payload": keyword,
            "query": query,
            "error": str(e)
        }, 500
    
# -----------------------------
# Safe Search
# -----------------------------
@target_bp.route("/search_safe", methods=["GET", "POST"])
def safe_search():

    keyword = request.values.get("keyword", "")

    conn = sqlite3.connect("test.db")
    cursor = conn.cursor()

    query = "SELECT * FROM products WHERE name LIKE ?"

    try:

        cursor.execute(query, (f"%{keyword}%",))
        result = cursor.fetchall()

        return {
            "endpoint": "/search_safe",
            "status": "success",
            "payload": keyword,
            "result": result,
            "message": "Parameterized Query Used"
        }

    except Exception as e:

        return {
            "endpoint": "/search_safe",
            "status": "error",
            "payload": keyword,
            "error": str(e)
        }, 500