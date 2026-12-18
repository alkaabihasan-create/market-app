import os


def _items(app, models):
    with app.app_context():
        return models.Item.query.all()


def test_sell_creates_item_with_gallery(client, models, app):
    client.signup_and_login()
    r = client.sell(images=[("a.jpg", b"1"), ("b.PNG", b"2")])
    assert r.status_code == 302 and r.location.endswith("/dashboard")
    with app.app_context():
        item = models.Item.query.one()
        assert item.price == 55000
        assert item.image == item.gallery[0].image_file
        assert len(item.gallery) == 2
        for img in item.gallery:
            assert img.image_file.startswith("static/uploads/")
            assert len(img.image_file) <= 100
            name = os.path.basename(img.image_file)
            assert os.path.exists(os.path.join(app.config["UPLOAD_FOLDER"], name))
    assert b"Item listed successfully!" in client.get("/dashboard").data


def test_sell_requires_image(client, models, app):
    client.signup_and_login()
    r = client.sell(images=[("", b"")])
    assert r.status_code == 400 and b"at least one photo" in r.data
    assert _items(app, models) == []


def test_sell_skips_empty_first_file(client, models, app):
    client.signup_and_login()
    client.sell(images=[("", b""), ("b.jpg", b"2")])
    with app.app_context():
        item = models.Item.query.one()
        assert item.image and item.image == item.gallery[0].image_file


def test_sell_rejects_non_images(client, models, app):
    client.signup_and_login()
    r = client.sell(images=[("evil.html", b"<script>alert(1)</script>")])
    assert r.status_code == 400 and b"Only image files" in r.data
    assert _items(app, models) == []
    assert os.listdir(app.config["UPLOAD_FOLDER"]) == []


def test_sell_rejects_bad_price(client, models, app):
    client.signup_and_login()
    for bad in ["abc", "-5", "", "12.5"]:
        r = client.sell(price=bad)
        assert r.status_code == 400, bad
        assert b"Price must be" in r.data
    assert _items(app, models) == []


def test_sell_requires_fields(client, models, app):
    client.signup_and_login()
    r = client.sell(name="   ")
    assert r.status_code == 400 and b"required fields" in r.data
    assert _items(app, models) == []


def test_sell_long_filename_fits_column(client, models, app):
    client.signup_and_login()
    client.sell(images=[("x" * 200 + ".jpg", b"1")])
    with app.app_context():
        assert len(models.Item.query.one().image) <= 100


def test_upload_too_large(client, models, app):
    client.signup_and_login()
    app.config["MAX_CONTENT_LENGTH"] = 1024
    try:
        r = client.sell(images=[("big.jpg", b"x" * 4096)])
    finally:
        app.config["MAX_CONTENT_LENGTH"] = 32 * 1024 * 1024
    assert r.status_code == 302 and r.location.endswith("/sell")
    assert _items(app, models) == []


def test_home_detail_and_search(client, models, app):
    client.signup_and_login()
    client.sell(name="Red Bicycle", description="Fast bike", tags="cycling")
    client.sell(name="Sofa", description="Comfy couch", tags="furniture")
    item_id = _items(app, models)[0].id

    r = client.get("/")
    assert b"Red Bicycle" in r.data and b"Sofa" in r.data
    r = client.get("/?q=bike")
    assert b"Red Bicycle" in r.data and b"Sofa" not in r.data

    r = client.get(f"/item/{item_id}")
    assert r.status_code == 200 and b"Red Bicycle" in r.data
    assert b"wa.me/971501234567?text=Hello%2C%20I%20am%20interested" in r.data
    assert client.get("/item/9999").status_code == 404


def test_dashboard_lists_only_own_items(client, make_client):
    client.signup_and_login()
    client.sell(name="Alice Item")
    bob = make_client()
    bob.signup_and_login(username="bob", email="bob@example.com")
    bob.sell(name="Bob Item")
    page = client.get("/dashboard").data
    assert b"Alice Item" in page and b"Bob Item" not in page


def test_delete_own_item_removes_files(client, models, app):
    client.signup_and_login()
    client.sell(images=[("a.jpg", b"1"), ("b.jpg", b"2")])
    item_id = _items(app, models)[0].id
    assert len(os.listdir(app.config["UPLOAD_FOLDER"])) == 2
    r = client.post(f"/delete/{item_id}")
    assert r.status_code == 302
    with app.app_context():
        assert models.Item.query.count() == 0
        assert models.ItemImage.query.count() == 0
    assert os.listdir(app.config["UPLOAD_FOLDER"]) == []


def test_cannot_delete_someone_elses_item(client, make_client, models, app):
    client.signup_and_login()
    client.sell()
    item_id = _items(app, models)[0].id
    bob = make_client()
    bob.signup_and_login(username="bob", email="bob@example.com")
    bob.post(f"/delete/{item_id}")
    assert len(_items(app, models)) == 1


def test_delete_favorited_item(client, make_client, models, app):
    client.signup_and_login()
    client.sell()
    item_id = _items(app, models)[0].id
    bob = make_client()
    bob.signup_and_login(username="bob", email="bob@example.com")
    bob.post(f"/favorite/{item_id}")
    client.post(f"/delete/{item_id}")
    assert _items(app, models) == []
    assert bob.get("/wishlist").status_code == 200
