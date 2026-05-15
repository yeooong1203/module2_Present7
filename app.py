print("1. Script started")
from flask import Flask
print("2. Flask imported")
from target_web.routes import target_bp
print("3. Blueprint imported")

app = Flask(__name__)
app.register_blueprint(target_bp)

@app.route("/")
def home():
    return {"message": "Backend Running"}

if __name__ == "__main__":
    print("4. About to run server on 5051...")
    app.run(host="127.0.0.1", port=5000, debug=True)
