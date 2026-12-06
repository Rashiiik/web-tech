from fastapi import FastAPI

from app import seed
from app.routers import auth, orders

app = FastAPI(title="ReportBox API (Student A: Auth + Orders)")
app.include_router(auth.router)
app.include_router(orders.router)

seed.reset()


@app.get("/")
def health():
    return {"status": "ok"}
