
import hashlib
import hmac
import json
import time

import requests
from urllib.parse import urlsplit

# 接続先
URL = "http://localhost:8000/data"
KEY_POOL = []
# 共有鍵30個（サーバー側と同じ鍵を設定）
for i in range(30):
    with open(f"keys/api_{i+1}.key", mode="rb") as f:
        KEY_POOL.append(f.read())

DOMAIN = b"HMAC-SHA256\n1\n"


def main():
    if len(KEY_POOL) != 30 or any(len(key) != 32 for key in KEY_POOL):
        raise ValueError("共有鍵は32 byteのものを30個設定してください")

    # リクエスト情報
    method = "POST"
    timestamp = str(int(time.time()))

    payload = {
        "message": "Hello FastAPI",
        "value": 123
    }

    body = json.dumps(
        payload,
        ensure_ascii=False,
        separators=(",", ":")
    ).encode("utf-8")

    # リクエストURL
    parts = urlsplit(URL)
    path = parts.path or "/"

    if parts.query:
        path += "?" + parts.query

    path = path.encode("ascii")

    # 本文ハッシュ
    body_hash = hashlib.sha256(body).hexdigest()

    # 署名基底生成
    signing_base = (
        DOMAIN
        + timestamp.encode("ascii") + b"\n"
        + method.encode("ascii") + b"\n"
        + path + b"\n"
        + body_hash.encode("ascii") + b"\n"
    )

    # 鍵選択
    key_index = (int(timestamp) // 60) % 30
    selected_key = KEY_POOL[key_index]

    # HMAC署名
    signature = hmac.new(
        selected_key,
        signing_base,
        hashlib.sha256
    ).hexdigest()

    # リクエスト送信
    headers = {
        "content-type": "application/json",
        "x-auth-timestamp": timestamp,
        "x-auth-signature": signature
    }

    response = requests.post(
        URL,
        data=body,
        headers=headers,
        timeout=10
    )

    # 結果表示
    print("HTTP Status:", response.status_code)
    print("Response:")

    try:
        print(json.dumps(
            response.json(),
            indent=4,
            ensure_ascii=False
        ))
    except requests.exceptions.JSONDecodeError:
        print(response.text)


if __name__ == "__main__":
    main()
