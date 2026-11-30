import urllib.error
import urllib.request

for path, body in [
    ("/register", b'{"username":"u1","email":"u1@test.com"}'),
    ("/auth", b'{"username":"u1"}'),
]:
    req = urllib.request.Request(
        "http://127.0.0.1:8080" + path,
        data=body,
        headers={"Content-Type": "application/json"},
        method="POST",
    )
    try:
        with urllib.request.urlopen(req) as resp:
            print(path, resp.status, resp.read().decode())
    except urllib.error.HTTPError as e:
        print(path, e.code, e.read().decode())
