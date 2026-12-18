from datetime import datetime, timedelta

from tests.conftest import STRONG_PW


def test_public_pages_load(client):
    for path in ["/", "/login", "/register", "/forgot_password"]:
        assert client.get(path).status_code == 200, path


def test_register_and_login(client, models, app):
    r = client.register()
    assert r.status_code == 302 and r.location.endswith("/login")
    with app.app_context():
        user = models.User.query.one()
        assert user.username == "alice"
        assert user.password != STRONG_PW  # stored hashed
    r = client.login()
    assert r.status_code == 302 and r.location.endswith("/")
    assert client.get("/dashboard").status_code == 200


def test_login_wrong_password(client):
    client.register()
    r = client.login(password="WrongPass1")
    assert r.status_code == 200
    assert b"Login Failed." in r.data
    assert client.get("/dashboard").status_code == 302


def test_login_email_is_case_insensitive(client):
    client.register(email="Alice@Example.com")
    r = client.login(email="ALICE@example.COM")
    assert r.status_code == 302


def test_register_rejects_weak_password(client, models, app):
    r = client.register(password="weak")
    assert r.status_code == 200
    assert b"Password must be 8+ characters" in r.data
    with app.app_context():
        assert models.User.query.count() == 0


def test_register_validates_username(client):
    assert b"Username format invalid." in client.register(username="bad name!").data
    assert b"Username length invalid." in client.register(username="ab").data


def test_register_validates_email_and_phone(client):
    assert b"valid email" in client.register(email="not-an-email").data
    assert b"valid mobile number" in client.register(phone="abc").data


def test_register_normalizes_phone(client, models, app):
    client.register(phone="+971 50-123 4567")
    with app.app_context():
        assert models.User.query.one().phone == "971501234567"


def test_register_duplicates(client):
    client.register()
    assert b"Username taken." in client.register(email="other@example.com").data
    r = client.register(username="bob", email="ALICE@example.com")
    assert r.status_code == 302 and "/login" in r.location


def test_logout(client):
    client.signup_and_login()
    client.get("/logout")
    assert client.get("/dashboard").status_code == 302


def test_login_redirects_to_safe_next_only(client):
    client.register()
    r = client.login(query_string={"next": "/wishlist"})
    assert r.location.endswith("/wishlist")
    client.get("/logout")
    r = client.login(query_string={"next": "https://evil.example/phish"})
    assert r.location.endswith("/") and "evil" not in r.location


def test_protected_pages_redirect_to_login(client):
    for path in ["/sell", "/dashboard", "/wishlist", "/admin"]:
        r = client.get(path)
        assert r.status_code == 302 and "/login" in r.location, path


def test_forgot_password_sends_email_and_resets(client, models, app):
    from app import mail
    client.register()
    with mail.record_messages() as outbox:
        r = client.post("/forgot_password", dict(email="alice@example.com"))
    assert r.status_code == 302
    assert len(outbox) == 1
    with app.app_context():
        token = models.User.query.one().reset_token
    assert token and token in outbox[0].body

    assert client.get(f"/reset_password/{token}").status_code == 200
    r = client.post(f"/reset_password/{token}", dict(password="weak"))
    assert r.status_code == 302 and f"/reset_password/{token}" in r.location

    r = client.post(f"/reset_password/{token}", dict(password="NewPassw0rd"))
    assert r.status_code == 302 and r.location.endswith("/login")
    assert client.login(password="NewPassw0rd").status_code == 302
    with app.app_context():
        assert models.User.query.one().reset_token is None


def test_forgot_password_unknown_email(client):
    r = client.post("/forgot_password", dict(email="nobody@example.com"))
    assert r.status_code == 200 and b"Email not found." in r.data


def test_reset_password_invalid_and_expired_token(client, models, app):
    r = client.get("/reset_password/nope")
    assert r.status_code == 302 and "/forgot_password" in r.location

    client.register()
    with app.app_context():
        user = models.User.query.one()
        user.reset_token = "expired"
        user.token_expiry = datetime.now() - timedelta(minutes=1)
        models.db.session.commit()
    r = client.get("/reset_password/expired")
    assert r.status_code == 302 and "/forgot_password" in r.location
