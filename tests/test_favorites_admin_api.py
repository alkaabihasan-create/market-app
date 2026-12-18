def _first_item_id(app, models):
    with app.app_context():
        return models.Item.query.first().id


def test_toggle_favorite_and_wishlist(client, models, app):
    client.signup_and_login()
    client.sell(name="Lamp")
    item_id = _first_item_id(app, models)

    r = client.post(f"/favorite/{item_id}", headers={"Referer": "http://localhost/item/%d" % item_id})
    assert r.status_code == 302 and r.location.endswith(f"/item/{item_id}")
    assert b"Lamp" in client.get("/wishlist").data

    client.post(f"/favorite/{item_id}")
    assert b"Lamp" not in client.get("/wishlist").data
    assert client.post("/favorite/9999").status_code == 404


def test_favorite_does_not_redirect_offsite(client, models, app):
    client.signup_and_login()
    client.sell()
    item_id = _first_item_id(app, models)
    r = client.post(f"/favorite/{item_id}", headers={"Referer": "https://evil.example/"})
    assert "evil" not in r.location


def test_guest_favorite_goes_to_login_then_back(client, make_client, models, app):
    client.signup_and_login()
    client.sell()
    item_id = _first_item_id(app, models)
    guest = make_client()
    r = guest.post(f"/favorite/{item_id}", headers={"Referer": "http://localhost/?q=car"})
    assert r.status_code == 302 and "/login" in r.location
    assert "next=" in r.location and "favorite" not in r.location


def test_admin_access(client, make_client):
    client.signup_and_login()
    r = client.get("/admin")
    assert r.status_code == 302 and r.location.endswith("/")

    admin = make_client()
    admin.signup_and_login(username="boss", email="Admin@Example.com")
    admin.sell(price="100")
    admin.sell(price="250")
    r = admin.get("/admin")
    assert r.status_code == 200
    assert b"350" in r.data


def test_search_api(client):
    client.signup_and_login()
    client.sell(name="Gaming Laptop", tags="rtx")
    client.sell(name="Chair", description="Wooden")
    data = client.get("/api/search").get_json()
    assert {d["name"] for d in data} == {"Gaming Laptop", "Chair"}
    data = client.get("/api/search?q=rtx").get_json()
    assert [d["name"] for d in data] == ["Gaming Laptop"]
    assert set(data[0]) == {"id", "name", "price", "image", "category", "condition"}
