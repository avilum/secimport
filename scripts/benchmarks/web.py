"""In-process ASGI requests including client work and JSON serialization."""
import asyncio
import os
import time

import httpx
from fastapi import FastAPI

app = FastAPI()


@app.get("/items/{item_id}")
async def item(item_id: int):
    return {"id": item_id}


async def run():
    transport = httpx.ASGITransport(app=app)
    async with httpx.AsyncClient(transport=transport, base_url="http://app") as client:
        for _ in range(10):
            await client.get("/items/1")
        start = time.perf_counter_ns()
        total = 0
        for i in range(500):
            response = await client.get(f"/items/{i}")
            response.raise_for_status()
            total += response.json()["id"]
        elapsed = time.perf_counter_ns() - start
        if total != 124750:
            raise ValueError(total)
        os.write(1, f"{total} {elapsed}\n".encode())


asyncio.run(run())
