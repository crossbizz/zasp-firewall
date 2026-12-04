# Python FastAPI Example

Minimal FastAPI + SQLite app using `zasp_firewall.protect()`, `set_user()`, an optional `on_block()` handler, and a local `zasp-firewall.toml` rate limit.

## Run

From a repository checkout:

```bash
.venv/bin/uvicorn app:app --app-dir examples/python-fastapi --port 8000
```

With installed packages (`pip install zasp-firewall fastapi uvicorn`):

```bash
cd examples/python-fastapi
uvicorn app:app --port 8000
```

Set `CUSTOM_BLOCK_RESPONSE=1` before starting to see custom `on_block()` output.

## Try it

```bash
# 1. Benign query -> 200 OK
curl -i "http://127.0.0.1:8000/users?name=alice"

# 2. Benign parameterized query with apostrophe -> 200 OK
curl -i "http://127.0.0.1:8000/users/safe?name=O%27Reilly"

# 3. SQL injection -> 403 Forbidden
curl -i "http://127.0.0.1:8000/users?name=alice%27%20OR%201%3D1--"

# 4. Benign file read -> 200 OK
curl -i "http://127.0.0.1:8000/files?name=welcome.txt"

# 5. Path traversal -> 403 Forbidden
curl -i "http://127.0.0.1:8000/files?name=../../etc/passwd"

# 6. Rate limit on POST /login (first 3 return 200, 4th returns 429 with Retry-After)
for i in 1 2 3 4; do
  curl -i -X POST "http://127.0.0.1:8000/login"
done
```
