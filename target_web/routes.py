# /target_web/routes.py

import sqlite3
import os # [추가] 절대 경로 설정

from flask import Blueprint, request

target_bp = Blueprint("target", __name__)

# -----------------------------
# Vulnerable Login
# -----------------------------
@target_bp.route("/login", methods=["GET", "POST"]) # [추가] POST 방식 허용 추가
def vulnerable_login():
    # request.args.get -> request.values.get (GET/POST 모두 수용)
    # username = request.args.get("username", "")
    # password = request.args.get("password", "")
    # [수정 후] 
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
# @target_bp.route("/login_safe")
@target_bp.route("/login_safe", methods=["GET", "POST"])    # [추가] POST 방식 허용 추가
def safe_login():

    # username = request.args.get("username", "")
    # password = request.args.get("password", "")
    # [수정] request.args => request.values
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