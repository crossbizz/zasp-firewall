# Node.js Express Example

Minimal Express + `better-sqlite3` ESM app with zero firewall imports in `app.mjs`. Protection is attached at startup through Node's `--import` flag and configured with `zasp-firewall.toml`.

## Run

From a repository checkout:

```bash
cd examples/node-express
NODE_PATH="$PWD/../../packages/node/node_modules" \
  node --import ../../packages/node/dist/register.js app.mjs
```

With installed packages (`npm install @zasp/firewall express better-sqlite3`):

```bash
cd examples/node-express
node --import @zasp/firewall/register app.mjs
```

## Try it

```bash
# 1. Benign query -> 200 OK
curl -i "http://127.0.0.1:3000/users?name=alice"

# 2. Benign parameterized query with apostrophe -> 200 OK
curl -i "http://127.0.0.1:3000/users/safe?name=O%27Reilly"

# 3. SQL injection -> 403 Forbidden
curl -i "http://127.0.0.1:3000/users?name=alice%27%20OR%201%3D1--"

# 4. Prototype pollution -> 403 Forbidden
curl -i -X POST "http://127.0.0.1:3000/profile" \
  -H "Content-Type: application/json" \
  -d '{"__proto__":{"admin":true}}'

# 5. Rate limit on POST /login (first 3 return 200, 4th returns 429 with Retry-After)
for i in 1 2 3 4; do
  curl -i -X POST "http://127.0.0.1:3000/login"
done
```
