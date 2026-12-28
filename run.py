import os
from dotenv import load_dotenv
from app import create_app, socketio

load_dotenv()

app = create_app()

if __name__ == "__main__":
    debug = os.environ.get("FLASK_DEBUG", "0") == "1"
    socketio.run(app, host="127.0.0.1", port=5000, debug=debug, allow_unsafe_werkzeug=debug)
