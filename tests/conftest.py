import base64
import os
import pytest
from app import create_app
from app.config import TestingConfig
from app.extensions import db, socketio


def make_encrypted_payload(plaintext_sim: bytes = b"secret-ciphertext-bytes-with-tag") -> dict:
    """Create a valid base64url AES-GCM-shaped payload for backend tests."""
    ct = base64.urlsafe_b64encode(plaintext_sim + os.urandom(16)).decode("ascii").rstrip("=")
    iv = base64.urlsafe_b64encode(os.urandom(12)).decode("ascii").rstrip("=")
    salt = base64.urlsafe_b64encode(os.urandom(16)).decode("ascii").rstrip("=")
    return {"ciphertext": ct, "iv": iv, "salt": salt}


@pytest.fixture(scope="session")
def app():
    app = create_app(TestingConfig)
    with app.app_context():
        db.create_all()
        yield app
        db.session.remove()
        db.drop_all()


@pytest.fixture(autouse=True)
def clean_db(app):
    with app.app_context():
        for table in reversed(db.metadata.sorted_tables):
            db.session.execute(table.delete())
        db.session.commit()
    yield


@pytest.fixture()
def client(app):
    return app.test_client()


@pytest.fixture()
def socketio_client(app, client):
    return socketio.test_client(app, flask_test_client=client)
