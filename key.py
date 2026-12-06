import secrets
keys = []
for i in range(30):
    key = secrets.token_bytes(32)
    keys.append(key)
name = 0
for i in keys:
    name += 1
    with open(f"./keys/api_{name}.key", mode="+wb") as f:
        f.write(i)