import asyncio, httpx
from fastapi import FastAPI, Request
from fastapi.responses import StreamingResponse, Response

UPSTREAM = "https://integrate.api.nvidia.com"
RETRY_CODES = {408, 429, 500, 502, 503, 504}
app = FastAPI()

@app.api_route("/{path:path}", methods=["GET", "POST", "OPTIONS"])
async def proxy(path: str, request: Request):
    body = await request.body()
    headers = {
        k: v for k, v in request.headers.items()
        if k.lower() not in {"host", "content-length"}
    }
    url = f"{UPSTREAM}/{path}"
    attempt = 0

    while True:
        attempt += 1
        client = httpx.AsyncClient(timeout=httpx.Timeout(300.0, connect=30.0))
        try:
            req = client.build_request(request.method, url, headers=headers, content=body)
            resp = await client.send(req, stream=True)
            if resp.status_code not in RETRY_CODES:
                async def stream_gen():
                    try:
                        async for chunk in resp.aiter_raw():
                            yield chunk
                    finally:
                        await resp.aclose()
                        await client.aclose()

                out_headers = {
                    k: v for k, v in resp.headers.items()
                    if k.lower() not in {"content-encoding", "transfer-encoding", "content-length"}
                }
                return StreamingResponse(stream_gen(), status_code=resp.status_code, headers=out_headers)

            retry_after = resp.headers.get("retry-after")
            delay = float(retry_after) if retry_after and retry_after.isdigit() else min(3 * attempt, 20)
            print(f"[NIM {resp.status_code}] attempt #{attempt} -> retrying in {delay}s...", flush=True)
            await resp.aclose()
            await client.aclose()
            await asyncio.sleep(delay)
        except Exception as e:
            await client.aclose()
            delay = min(3 * attempt, 20)
            print(f"[NET ERR: {e}] attempt #{attempt} -> retrying in {delay}s...", flush=True)
            await asyncio.sleep(delay)