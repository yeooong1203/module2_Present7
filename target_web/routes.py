from flask import Blueprint, request

target_bp = Blueprint("target", __name__)

@target_bp.route("/login")
def vulnerable_login():

    username = request.args.get("username", "")

    query = f"""
    SELECT * FROM users
    WHERE username = '{username}'
    """

    return {
        "status": "query executed",
        "query": query,
        "warning": "This endpoint is intentionally vulnerable"
    }