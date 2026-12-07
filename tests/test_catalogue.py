"""Test catalogue CRUD tests."""
import pytest

from tests.conftest import admin_token, bearer, patient_token

CBC = {"name": "Complete Blood Count (CBC)", "category": "Haematology", "price": 400, "turnaroundHours": 6}
UNKNOWN_ID = 9999


@pytest.fixture
def admin(client):
    return bearer(admin_token(client))


@pytest.fixture
def patient(client, mail):
    return bearer(patient_token(client, mail))


def test_full_lifecycle_create_list_get_update_delete(client, admin, patient):
    # create (admin)
    r = client.post("/tests", json={**CBC, "fasting": {"required": False}}, headers=admin)
    assert r.status_code == 201
    test_id = r.json()["id"]
    assert r.json()["fasting"] == {"required": False, "hours": 0, "instructions": None}

    # list (any verified user)
    r = client.get("/tests", headers=patient)
    assert r.status_code == 200
    assert len(r.json()["data"]) == 1
    assert r.json()["meta"] == {"total": 1, "page": 1, "limit": 10, "totalPages": 1}

    # get one
    r = client.get(f"/tests/{test_id}", headers=patient)
    assert r.status_code == 200 and r.json()["name"] == CBC["name"]

    # update (admin)
    r = client.patch(f"/tests/{test_id}", json={"price": 450, "fasting": {"required": True, "hours": 8}}, headers=admin)
    assert r.status_code == 200
    assert r.json()["price"] == 450 and r.json()["name"] == CBC["name"]
    assert r.json()["fasting"]["required"] is True and r.json()["fasting"]["hours"] == 8

    # delete (admin)
    assert client.delete(f"/tests/{test_id}", headers=admin).status_code == 204
    assert client.get(f"/tests/{test_id}", headers=patient).status_code == 404


def test_list_with_category_filter_price_sort_and_pagination(client, admin, patient):
    for t in [
        {"name": "Lipid Profile", "category": "Biochemistry", "price": 900, "turnaroundHours": 24},
        {"name": "Fasting Blood Sugar", "category": "Biochemistry", "price": 150, "turnaroundHours": 4},
        {"name": "Liver Function Test", "category": "Biochemistry", "price": 1200, "turnaroundHours": 24},
        {"name": "Serum Creatinine", "category": "Biochemistry", "price": 350, "turnaroundHours": 6},
        CBC,
    ]:
        assert client.post("/tests", json=t, headers=admin).status_code == 201

    p1 = client.get("/tests?category=biochemistry&sort=price&page=1&limit=3", headers=patient).json()
    assert [t["price"] for t in p1["data"]] == [150, 350, 900]
    assert p1["meta"] == {"total": 4, "page": 1, "limit": 3, "totalPages": 2}

    p2 = client.get("/tests?category=Biochemistry&sort=price&page=2&limit=3", headers=patient).json()
    assert [t["price"] for t in p2["data"]] == [1200]

    desc = client.get("/tests?sort=-price&limit=2", headers=patient).json()
    assert [t["price"] for t in desc["data"]] == [1200, 900]
    assert desc["meta"]["total"] == 5

    # bad query values -> 422
    assert client.get("/tests?sort=colour", headers=patient).status_code == 422
    assert client.get("/tests?page=0", headers=patient).status_code == 422


def test_patient_calls_post_tests_403(client, admin, patient):
    assert client.post("/tests", json=CBC, headers=patient).status_code == 403
    test_id = client.post("/tests", json=CBC, headers=admin).json()["id"]
    assert client.patch(f"/tests/{test_id}", json={"price": 1}, headers=patient).status_code == 403
    assert client.delete(f"/tests/{test_id}", headers=patient).status_code == 403


def test_unknown_test_id_404(client, patient):
    assert client.get(f"/tests/{UNKNOWN_ID}", headers=patient).status_code == 404


def test_update_or_delete_unknown_test_404(client, admin):
    assert client.patch(f"/tests/{UNKNOWN_ID}", json={"price": 100}, headers=admin).status_code == 404
    assert client.delete(f"/tests/{UNKNOWN_ID}", headers=admin).status_code == 404


def test_invalid_body_422(client, admin):
    assert client.post("/tests", json={**CBC, "price": -5}, headers=admin).status_code == 422
    assert client.post("/tests", json={"name": "No category"}, headers=admin).status_code == 422
    assert client.post("/tests", json={**CBC, "isAdmin": True}, headers=admin).status_code == 422
