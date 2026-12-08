from fastapi import FastAPI

from app.auth import router as auth_router
from app.core.errors import register_exception_handlers
from app.db import seed
from app.oauth import router as oauth_router
from app.orders import router as orders_router

app = FastAPI(title="Webtech go brrrr")
register_exception_handlers(app)
app.include_router(auth_router.router)
app.include_router(orders_router.router)
app.include_router(oauth_router.router)

seed.reset()


@app.get("/")
def health():
    return {"status": "ok"}
