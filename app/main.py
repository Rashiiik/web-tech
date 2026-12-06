from fastapi import FastAPI

app = FastAPI(title="ReportBox API (Student A: Auth + Orders)")


@app.get("/")
def health():
    return {"status": "ok"}
