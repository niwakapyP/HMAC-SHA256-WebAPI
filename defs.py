from fastapi import FastAPI, Depends, APIRouter, HTTPException, Request
import time
import re
import hashlib
import hmac
HEX64 = re.compile(r"[0-9a-f]{64}\Z")
TS = re.compile(r"(?:0|[1-9][0-9]*)\Z")
DOMAIN = b"HMAC-SHA256\n1\n"
async def check(requests: Request):
    headers = requests.scope["headers"]
    timestamps: list[bytes] = [
        value for name, value in headers
        if name.lower() == b"x-auth-timestamp"
    ]

    signatures: list[bytes] = [
        value for name, value in headers
        if name.lower() == b"x-auth-signature"
    ]
    if len(timestamps) != 1 or len(signatures) != 1:
        raise HTTPException(status_code=401)
    try:
        timestamp = timestamps[0].decode("ascii")
        signature = signatures[0].decode("ascii")
    except UnicodeDecodeError:
        raise HTTPException(status_code=401)

    if not TS.fullmatch(timestamp):
        raise HTTPException(status_code=401)
    if not HEX64.fullmatch(signature):
        raise HTTPException(status_code=401)

    if abs(int(time.time()) - int(timestamp)) > 40:
        raise HTTPException(status_code=401)

    method = requests.method
    raw_path = requests.scope.get("raw_path")
    query = requests.scope.get("query_string", b"")
    if not isinstance(raw_path, bytes):
        raise HTTPException(status_code=401)

    if not raw_path.startswith(b"/"):
        raise HTTPException(status_code=401)
    path = raw_path + (b"?" + query if query else b"")            #########

    body = await requests.body()
    body_hash = hashlib.sha256(body).hexdigest()

    key_index = (int(timestamp) // 60) % 30 +1                    # 鍵選択　60s
    with open(f"./keys/api_{key_index}.key", mode="rb") as f:
        selected_key = f.read()

    signing_base = (
        DOMAIN
        + timestamp.encode("ascii") + b"\n"
        + method.encode("ascii") + b"\n"
        + path + b"\n"
        + body_hash.encode("ascii") + b"\n"
    )
    expected = hmac.new(
        selected_key,
        signing_base,
        hashlib.sha256
    ).digest()
    if not hmac.compare_digest(
        expected,
        bytes.fromhex(signature)
    ):
        raise HTTPException(status_code=401)