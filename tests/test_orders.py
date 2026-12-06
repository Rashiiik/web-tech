from helpers import admin_headers, verified_patient

SLOT = "2026-12-20T09:00:00"


def create(client, headers, test_ids=(1, 2), slot=SLOT):
    return client.post("/orders", headers=headers, json={"testIds": list(test_ids), "slot": slot})


def test_full_lifecycle_create_get_update_cancel(client, mail):
    pat = verified_patient(client, mail, "pat@example.com")

    res = create(client, pat)
    assert res.status_code == 201
    order = res.json()
    assert order["status"] == "booked"
    assert order["total"] == 400 + 1200

    res = client.get(f"/orders/{order['id']}", headers=pat)
    assert res.status_code == 200
    assert res.json()["testIds"] == [1, 2]

    res = client.patch(f"/orders/{order['id']}", headers=pat,
                       json={"testIds": [3], "slot": "2026-12-21T10:00:00"})
    assert res.status_code == 200
    assert res.json()["total"] == 800
    assert res.json()["slot"].startswith("2026-12-21T10:00")

    res = client.delete(f"/orders/{order['id']}", headers=pat)
    assert res.status_code == 200
    assert res.json()["status"] == "cancelled"


def test_unknown_test_id_is_rejected(client, mail):
    pat = verified_patient(client, mail, "pat@example.com")
    res = create(client, pat, test_ids=(1, 999))
    assert res.status_code == 400


def test_another_patients_order_is_forbidden(client, mail):
    alice = verified_patient(client, mail, "alice@example.com")
    bob = verified_patient(client, mail, "bob@example.com")
    order_id = create(client, alice).json()["id"]

    assert client.get(f"/orders/{order_id}", headers=bob).status_code == 403
    assert client.patch(f"/orders/{order_id}", headers=bob, json={"slot": SLOT}).status_code == 403
    assert client.delete(f"/orders/{order_id}", headers=bob).status_code == 403


def test_update_or_cancel_non_booked_order_conflicts(client, mail):
    pat = verified_patient(client, mail, "pat@example.com")
    order_id = create(client, pat).json()["id"]
    client.delete(f"/orders/{order_id}", headers=pat)

    assert client.patch(f"/orders/{order_id}", headers=pat, json={"slot": SLOT}).status_code == 409
    assert client.delete(f"/orders/{order_id}", headers=pat).status_code == 409


def test_admin_sees_all_orders_patient_sees_own(client, mail):
    alice = verified_patient(client, mail, "alice@example.com")
    bob = verified_patient(client, mail, "bob@example.com")
    create(client, alice)
    create(client, bob)

    assert len(client.get("/orders", headers=alice).json()) == 1
    assert len(client.get("/orders", headers=bob).json()) == 1
    admin = admin_headers(client)
    assert len(client.get("/orders", headers=admin).json()) == 2
    # admin can open any single order too
    assert client.get("/orders/1", headers=admin).status_code == 200


def test_unknown_order_is_404(client, mail):
    pat = verified_patient(client, mail, "pat@example.com")
    assert client.get("/orders/999", headers=pat).status_code == 404
