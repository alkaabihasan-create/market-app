"""Shared fixtures.

app.py configures itself from environment variables at import time, so the
test database and upload folder are set here, before `app` is imported.
"""
import io
import os
import shutil
import sys
import tempfile

import pytest

_TMP = tempfile.mkdtemp(prefix="market-app-tests-")
os.environ["DATABASE_URL"] = "sqlite:///" + os.path.join(_TMP, "test.db")
os.environ["UPLOAD_FOLDER"] = os.path.join(_TMP, "uploads")
os.environ["SECRET_KEY"] = "test-secret"
os.environ["ADMIN_EMAIL"] = "admin@example.com"
os.environ["MAIL_SUPPRESS_SEND"] = "true"
os.environ["MAIL_DEFAULT_SENDER"] = "noreply@example.com"

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import app as app_module  # noqa: E402

CSRF = "test-csrf-token"
STRONG_PW = "Passw0rdOK"


@pytest.fixture
def app():
    flask_app = app_module.app
    flask_app.config.update(TESTING=True, MAIL_SUPPRESS_SEND=True, CSRF_ENABLED=True)
    with flask_app.app_context():
        app_module.db.drop_all()
        app_module.db.create_all()
    upload = flask_app.config["UPLOAD_FOLDER"]
    shutil.rmtree(upload, ignore_errors=True)
    os.makedirs(upload)
    yield flask_app
    with flask_app.app_context():
        app_module.db.session.remove()
        app_module.db.engine.dispose()


class Client:
    """Test client that adds the CSRF token to every POST automatically."""

    def __init__(self, flask_app):
        self.c = flask_app.test_client()
        with self.c.session_transaction() as s:
            s["_csrf_token"] = CSRF

    def get(self, *a, **kw):
        return self.c.get(*a, **kw)

    def post(self, url, data=None, csrf=True, **kw):
        data = dict(data or {})
        if csrf:
            data.setdefault("csrf_token", CSRF)
        return self.c.post(url, data=data, **kw)

    def register(self, username="alice", email="alice@example.com",
                 phone="971501234567", password=STRONG_PW):
        return self.post("/register", dict(username=username, email=email,
                                           phone=phone, password=password))

    def login(self, email="alice@example.com", password=STRONG_PW, **kw):
        return self.post("/login", dict(email=email, password=password), **kw)

    def signup_and_login(self, **kw):
        self.register(**kw)
        login_kw = {k: v for k, v in kw.items() if k in ("email", "password")}
        return self.login(**login_kw)

    def sell(self, images=None, **fields):
        data = dict(name="Toyota Camry", price="55000", category="Cars",
                    condition="Used", tags="sedan, white",
                    description="Clean car, one owner.")
        data.update(fields)
        if images is None:
            images = [("photo.jpg", b"fake-jpeg-bytes")]
        data["images"] = [(io.BytesIO(content), name) for name, content in images]
        return self.post("/sell", data, content_type="multipart/form-data")


@pytest.fixture
def client(app):
    return Client(app)


@pytest.fixture
def make_client(app):
    return lambda: Client(app)


@pytest.fixture
def models():
    return app_module
