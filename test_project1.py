from fastapi.testclient import TestClient
from project1 import app, keys_database

client = TestClient(app)

def test_get_jwks():
    response = client.get("/.well-known/jwks.json")
    assert response.status_code == 200
    data = response.json()
    assert "keys" in data
    # Should only contain the unexpired key (1 key)
    assert len(data["keys"]) == 1
    assert data["keys"][0]["alg"] == "RS256"

def test_auth_valid():
    response = client.post("/auth")
    assert response.status_code == 200
    data = response.json()
    assert "token" in data
    assert isinstance(data["token"], str)

def test_auth_expired():
    response = client.post("/auth?expired=true")
    assert response.status_code == 200
    data = response.json()
    assert "token" in data
    assert isinstance(data["token"], str)