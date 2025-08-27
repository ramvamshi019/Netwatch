import os
import asyncio
import time
from fastapi import FastAPI, WebSocket, WebSocketDisconnect
from fastapi.responses import HTMLResponse, FileResponse
from fastapi.staticfiles import StaticFiles
from dotenv import load_dotenv
from queue import Queue, Empty

from .detectors import ConnectionMonitor, DNSniffer

load_dotenv()

app = FastAPI(title="NetWatch", version="0.1.0")

# Serve static files (frontend)
BASE_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
STATIC_DIR = os.path.join(BASE_DIR, "static")
# Serve static assets under /static, and serve index.html at /
app.mount("/static", StaticFiles(directory=STATIC_DIR), name="static")

from fastapi.responses import FileResponse

@app.get("/")
async def root():
    return FileResponse(os.path.join(STATIC_DIR, "index.html"))

# --- Event bus ---
events_q: Queue = Queue()            # thread-safe queue
clients: set[WebSocket] = set()      # connected websockets


def publish(event: dict):
    """Called by background threads to push events."""
    events_q.put(event)


@app.on_event("startup")
async def startup():
    # Start background detectors
    poll_seconds = int(os.getenv("CONNECTIONS_POLL_SECONDS", "3"))
    app.state.conn_mon = ConnectionMonitor(publish, poll_seconds=poll_seconds)
    app.state.conn_mon.start()

    enable_dns = os.getenv("ENABLE_DNS_SNIFFER", "false").lower() == "true"
    if enable_dns:
        iface = os.getenv("INTERFACE", "en0")
        app.state.dns_sniffer = DNSniffer(publish, interface=iface)
        app.state.dns_sniffer.start()
    else:
        publish({"type": "info", "component": "DNSniffer", "msg": "DNS sniff disabled (set ENABLE_DNS_SNIFFER=true to enable).", "ts": time.time()})

    # Start broadcaster
    app.state.bcast_task = asyncio.create_task(broadcaster())


@app.on_event("shutdown")
async def shutdown():
    try:
        app.state.conn_mon.stop()
    except Exception:
        pass
    try:
        sniffer = getattr(app.state, "dns_sniffer", None)
        if sniffer:
            sniffer.stop()
    except Exception:
        pass
    try:
        app.state.bcast_task.cancel()
    except Exception:
        pass


async def broadcaster():
    """Broadcast items from events_q to all connected websockets."""
    while True:
        item = await asyncio.get_event_loop().run_in_executor(None, events_q.get)
        stale = set()
        for ws in list(clients):
            try:
                await ws.send_json(item)
            except Exception:
                stale.add(ws)
        for s in stale:
            try:
                clients.remove(s)
            except Exception:
                pass


@app.get("/api/health")
async def health():
    return {"ok": True, "clients": len(clients)}


@app.websocket("/ws")
async def ws_endpoint(ws: WebSocket):
    await ws.accept()
    clients.add(ws)
    try:
        await ws.send_json({"type": "hello", "ts": time.time(), "msg": "NetWatch connected"})
        while True:
            # Keep connection open; we don't need to receive messages for now
            await asyncio.sleep(60)
    except WebSocketDisconnect:
        pass
    finally:
        try:
            clients.remove(ws)
        except Exception:
            pass
