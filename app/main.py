from fastapi import FastAPI

from app.routers import auth

app = FastAPI(title="ReportBox API (Student A: Auth + Orders)")
app.include_router(auth.router)


@app.get("/")
def health():
    return {"status": "ok"}
