# present7/app.py
from flask import Flask
from target_web.routes import target_bp
from target_web.database import init_db

init_db()
app = Flask(__name__)
app.register_blueprint(target_bp)

@app.route("/")
def home():
    return {"message": "Backend Running"}

if __name__ == "__main__":
    app.run(host="127.0.0.1", port=5000, debug=True)