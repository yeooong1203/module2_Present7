# /app.py

from flask import Flask
from target_web.routes import target_bp
from target_web.database import init_db

init_db()
app = Flask(__name__)
app.register_blueprint(target_bp)

@app.route("/")
def home():
    # [추가] 크롤러가 수집할 수 있도록 간단한 HTML 폼과 링크 제공
    return """
    <html>
        <body>
            <h1>Target Web Server</h1>
            <form action="/login" method="POST">
                <input type="text" name="username" placeholder="ID">
                <input type="password" name="password" placeholder="PW">
                <input type="submit" value="Login">
            </form>
            
            <hr>
            <a href="/login_safe?username=test&password=123">Safe Login Test</a>
        </body>
    </html>
    """

    

if __name__ == "__main__":
    app.run(host="127.0.0.1", port=5000, debug=True)