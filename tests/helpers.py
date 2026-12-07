from app.core import config

PASSWORD = "secret123"


def register(client, email, password=PASSWORD, name="Test Patient"):
    return client.post("/auth/register", json={"name": name, "email": email, "password": password})


def login(client, email, password=PASSWORD):
    return client.post("/auth/login", json={"email": email, "password": password})


def verified_patient(client, mail, email, password=PASSWORD):
    """Register, verify and log in a patient; returns auth headers."""
    register(client, email, password)
    client.post("/auth/verify-email", json={"email": email, "otp": mail.last_code(email)})
    token = login(client, email, password).json()["accessToken"]
    return {"Authorization": f"Bearer {token}"}


def admin_headers(client):
    token = login(client, config.ADMIN_EMAIL, config.ADMIN_PASSWORD).json()["accessToken"]
    return {"Authorization": f"Bearer {token}"}
