"""HTTP API: upload logs, get the triage report back."""

from fastapi import FastAPI, File, HTTPException, Query, UploadFile
from fastapi.responses import HTMLResponse, PlainTextResponse

from .pipeline import run

app = FastAPI(title="SOC log triage")
MAX_BYTES = 20 * 1024 * 1024


async def _lines(f: UploadFile | None) -> list[str]:
    if f is None:
        return []
    data = await f.read(MAX_BYTES + 1)
    if len(data) > MAX_BYTES:
        raise HTTPException(413, "log file larger than 20 MB")
    return data.decode("utf-8", errors="replace").splitlines()


@app.get("/healthz")
def healthz():
    return {"status": "ok"}


@app.post("/analyze")
async def analyze(
    auth: UploadFile | None = File(None),
    web: UploadFile | None = File(None),
    format: str = Query("json", pattern="^(json|md|html)$"),
    year: int | None = None,
):
    if auth is None and web is None:
        raise HTTPException(400, "upload at least one of: auth, web")
    report, text = run(await _lines(auth), await _lines(web), fmt=format, year=year)
    if format == "html":
        return HTMLResponse(text)
    if format == "md":
        return PlainTextResponse(text, media_type="text/markdown")
    return report
