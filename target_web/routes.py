# present7/target_web/routes.py
import sqlite3

from flask import Blueprint, request

target_bp = Blueprint("target", __name__)

# -----------------------------
# Vulnerable Login
# -----------------------------
@target_bp.route("/login")
def vulnerable_login():

    username = request.args.get("username", "")
    password = request.args.get("password", "")

    conn = sqlite3.connect("test.db")
    cursor = conn.cursor()

    query = f"SELECT * FROM users WHERE username = '{username}' AND password = '{password}'"

    try:
        cursor.execute(query)
        result = cursor.fetchall()

        return {
            "endpoint": "/login",
            "status": "success",
            "query": query,
            "result": str(result),
            "warning": "SQL Injection Vulnerable"
        }

    except Exception as e:
        return {
            "endpoint": "/login",
            "status": "error",
            "query": query,
            "error": str(e)
        }, 500


# -----------------------------
# Safe Login
# -----------------------------
@target_bp.route("/login_safe")
def safe_login():

    username = request.args.get("username", "")
    password = request.args.get("password", "")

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

        return {
            "endpoint": "/login_safe",
            "status": "success",
            "result": str(result),
            "message": "Parameterized Query Used"
        }

    except Exception as e:
        return {
            "endpoint": "/login_safe",
            "status": "error",
            "error": str(e)
        }, 500