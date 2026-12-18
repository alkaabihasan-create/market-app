from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent


@pytest.mark.parametrize("url", ["/login", "/register", "/forgot_password", "/sell",
                                 "/favorite/1", "/delete/1"])
def test_post_without_csrf_token_is_rejected(client, url):
    client.signup_and_login()
    assert client.post(url, {"x": "1"}, csrf=False).status_code == 400


def test_post_with_wrong_csrf_token_is_rejected(client):
    r = client.post("/login", dict(email="a@b.co", password="x", csrf_token="wrong"))
    assert r.status_code == 400


def test_forms_include_csrf_token(client, models, app):
    for path in ["/login", "/register", "/forgot_password"]:
        assert b'name="csrf_token"' in client.get(path).data, path
    client.signup_and_login()
    client.sell()
    assert b'name="csrf_token"' in client.get("/sell").data
    for path in ["/", "/dashboard", "/item/1"]:
        assert b'name="csrf_token"' in client.get(path).data, path


@pytest.mark.parametrize("url", ["/favorite/1", "/delete/1"])
def test_state_changing_routes_reject_get(client, url):
    client.signup_and_login()
    client.sell()
    assert client.get(url).status_code == 405


def test_live_search_escapes_api_data():
    html = (ROOT / "templates" / "home.html").read_text()
    assert "encodeURIComponent(query)" in html
    assert "${item.name}" not in html and "${esc(item.name)}" in html


def test_item_name_is_escaped_on_pages(client):
    client.signup_and_login()
    client.sell(name="<script>alert(1)</script>")
    for path in ["/", "/item/1", "/dashboard"]:
        assert b"<script>alert(1)</script>" not in client.get(path).data, path


def test_no_hardcoded_mail_password():
    src = (ROOT / "app.py").read_text()
    assert "MAIL_PASSWORD'] = os.environ.get('MAIL_PASSWORD')" in src
    assert "nlbk" not in src
