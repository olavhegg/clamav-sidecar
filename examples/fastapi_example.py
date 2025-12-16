"""Example: FastAPI app with ClamAV file scanning."""

from fastapi import FastAPI, UploadFile
from clamav_client import AsyncClamAVScanner

app = FastAPI()
scanner = AsyncClamAVScanner()


@app.post("/upload")
async def upload(file: UploadFile):
    contents = await file.read()
    result = await scanner.scan_bytes(contents)

    if not result.scanned:
        return {"status": "error", "message": f"Scan failed: {result.error}"}
    if result.infected:
        return {"status": "rejected", "threat": result.threat_name}
    return {"status": "clean", "scan_ms": result.scan_time_ms}
