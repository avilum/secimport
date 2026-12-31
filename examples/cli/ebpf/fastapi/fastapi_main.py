"""Optional ASGI example. Install fastapi and uvicorn in the target interpreter."""

from fastapi import FastAPI
import uvicorn

app = FastAPI()


@app.get("/")
async def root():
    return {"message": "Hello from secimport"}


if __name__ == "__main__":
    uvicorn.run(app, host="0.0.0.0", port=8000)
