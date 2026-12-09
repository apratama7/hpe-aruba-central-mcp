"""
Aruba Central Stream Collector
==============================

Background process that subscribes to the New Central Streaming API (WSS), decodes
CloudEvents + protobuf and stores the events in SQLite. The MCP server reads that
SQLite store through the central_stream_* and central_troubleshoot tools.

Why separate from the MCP server: MCP is request/response and only lives while
Claude Desktop is open, while a stream has to be listened to all the time.

Notes from the New Central documentation:
- Needs an Advanced subscription on the streamed devices.
- Auth: the same OAuth bearer token as the REST API (valid 2 hours).
- Endpoint: wss://<base-url>/<service>/<version>/<event>
- When the connection drops, Central keeps events for 15 minutes and resends them on reconnect.
- A unique Subscriber-Id = mirror mode (gets every event without disturbing other consumers).

Usage:
  python collector.py                      # live, uses the CENTRAL_* env
  CENTRAL_MOCK=1 python collector.py       # event simulator (no Central needed)
  CENTRAL_MOCK=1 python collector.py --seed-minutes 60 --once
                                           # seed 60 minutes of dummy history, then exit

Extra environment:
  CENTRAL_STREAM_TOPICS           default: alert-events,ap-events,clients-events,switch-events,audit-trail-events
  CENTRAL_STREAM_RETENTION_HOURS  default: 24
  CENTRAL_STREAM_DB               default: ~/.aruba-central-mcp/stream.db
"""

from __future__ import annotations

import argparse
import json
import os
import random
import signal
import sys
import threading
import time
import uuid
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

import stream_store as store  # noqa: E402

MOCK = os.environ.get("CENTRAL_MOCK", "").lower() in ("1", "true", "yes")
RETENTION_H = float(os.environ.get("CENTRAL_STREAM_RETENTION_HOURS", "24"))
DEFAULT_TOPICS = "alert-events,ap-events,clients-events,switch-events,audit-trail-events"

# Route per topic: (service, version). Sumber: pycentral.streaming SUPPORTED_EVENTS.
ROUTES = {
    "audit-trail-events": ("network-services", "v1alpha1"),
    "location": ("network-services", "v1alpha1"),
    "rssi-events": ("network-services", "v1alpha1"),
    "geofence": ("network-services", "v1alpha1"),
    "ap-events": ("network-monitoring", "v1alpha1"),
    "clients-events": ("network-monitoring", "v1"),
    "switch-events": ("network-monitoring", "v1"),
    "alert-events": ("network-notifications", "v1"),
}

PING_INTERVAL = 10  # value required by Central (as in pycentral)
PING_TIMEOUT = 5

STOP = threading.Event()
DB_LOCK = threading.Lock()


def log(msg: str) -> None:
    print(f"{time.strftime('%Y-%m-%d %H:%M:%S')} [collector] {msg}", file=sys.stderr, flush=True)


def subscriber_id() -> str:
    """A UUIDv4 persisted per machine -> mirror mode; does not 'steal' events from other consumers."""
    f = store.STATE_DIR / "subscriber_id"
    store.STATE_DIR.mkdir(parents=True, exist_ok=True)
    if f.exists():
        return f.read_text().strip()
    sid = str(uuid.uuid4())
    f.write_text(sid)
    return sid


# ---------------------------------------------------------------------------
# Protobuf decoder (uses the official *_pb2 files from pycentral)
# ---------------------------------------------------------------------------


class Decoder:
    def __init__(self) -> None:
        try:
            from google.protobuf import symbol_database
            from google.protobuf.json_format import MessageToDict
            from pycentral.streaming.events.alert import alert_pb2
            from pycentral.streaming.events.ap import ap_events_pb2
            from pycentral.streaming.events.audit import audit_trail_pb2
            from pycentral.streaming.events.client import client_pb2
            from pycentral.streaming.events.event import event_pb2
            from pycentral.streaming.events.geofence import geofence_pb2
            from pycentral.streaming.events.location import location_pb2
            from pycentral.streaming.events.location_analytics import location_analytics_pb2
            from pycentral.streaming.events.switch import sw_pb2
        except ImportError as e:
            raise SystemExit(
                f"Streaming dependencies are not installed ({e}). Run: pip install -r requirements.txt"
            )
        self._sym = symbol_database.Default()
        self._to_dict = MessageToDict
        self._event_pb2 = event_pb2
        self._ap = ap_events_pb2
        self._fixed = {
            "audit-trail-events": audit_trail_pb2.AuditTrail,
            "location": location_pb2.StreamLocationMessage,
            "rssi-events": location_analytics_pb2.RssiEvent,
            "geofence": geofence_pb2.StreamGeofenceMessage,
            "clients-events": client_pb2.StreamClientMessage,
            "switch-events": sw_pb2.StreamSwitchMessage,
            "alert-events": alert_pb2.AlertStreamingMessage,
        }

    def decode(self, topic: str, raw: bytes) -> tuple[str, dict, float | None]:
        ce = self._event_pb2.CloudEvent()
        ce.ParseFromString(raw)
        ce_time = None
        if ce.HasField("time") and ce.time.seconds:
            ce_time = ce.time.seconds + ce.time.nanos / 1e9
        which = ce.WhichOneof("data")
        if which == "text_data":
            try:
                return ce.type, json.loads(ce.text_data), ce_time
            except json.JSONDecodeError:
                return ce.type, {"text": ce.text_data}, ce_time
        if which != "proto_data":
            return ce.type, {"binary_len": len(ce.binary_data)}, ce_time

        msg_cls = self._fixed.get(topic)
        type_name = ce.proto_data.type_url.rsplit("/", 1)[-1]
        if msg_cls is None:  # ap-events: dispatch dinamis via type_url
            try:
                msg_cls = self._sym.GetSymbol(type_name)
            except KeyError:
                msg_cls = getattr(self._ap, type_name.rsplit(".", 1)[-1], None)
        if msg_cls is None:
            return ce.type or type_name, {"undecoded_type": type_name}, ce_time
        msg = msg_cls()
        msg.ParseFromString(ce.proto_data.value)
        data = self._to_dict(msg, preserving_proto_field_name=True)
        return ce.type or type_name, data, ce_time


# ---------------------------------------------------------------------------
# Satu thread per topic
# ---------------------------------------------------------------------------


class TopicStream(threading.Thread):
    def __init__(self, topic: str, client, decoder: Decoder, db, sub_id: str) -> None:
        super().__init__(name=f"stream-{topic}", daemon=True)
        self.topic = topic
        self.client = client
        self.decoder = decoder
        self.db = db
        self.sub_id = sub_id
        self.ws = None
        self.backoff = 5

    def status(self, **fields) -> None:
        with DB_LOCK:
            store.set_status(self.db, self.topic, **fields)
            self.db.commit()

    def url(self) -> str:
        import server

        service, version = ROUTES[self.topic]
        host = server.BASE_URL.split("://", 1)[-1].rstrip("/")
        return f"wss://{host}/{service}/{version}/{self.topic}"

    def on_open(self, ws) -> None:
        log(f"{self.topic}: connected")
        self.backoff = 5
        self.status(state="connected", connected_since=time.time(), last_error=None)

    def on_message(self, ws, message) -> None:
        if isinstance(message, str):
            message = message.encode()
        try:
            ce_type, data, ce_time = self.decoder.decode(self.topic, message)
        except Exception as e:  # corrupt payload or changed schema: log it, do not kill the stream
            log(f"{self.topic}: decode failed ({e})")
            return
        ts = ce_time or time.time()
        with DB_LOCK:
            store.insert_event(self.db, self.topic, ce_type, data, ts)
            store.bump_count(self.db, self.topic, ts)
            self.db.commit()

    def on_error(self, ws, error) -> None:
        import websocket

        code = getattr(error, "status_code", None)
        if isinstance(error, websocket.WebSocketBadStatusException) and code == 401:
            log(f"{self.topic}: 401, the token will be refreshed")
            self.client._token = None  # force a new token on reconnect
            self.status(state="reconnecting", last_error="401 Unauthorized (token refresh)")
            return
        if code in (403, 404):
            hint = (
                "403: the credentials have no access, or the account's devices have no Advanced license."
                if code == 403
                else "404: streaming endpoint not found on this cluster (check the base URL / API version)."
            )
            log(f"{self.topic}: {hint}")
            self.status(state="error", last_error=hint)
            self.backoff = 600  # do not hammer; retry in 10 minutes
            return
        log(f"{self.topic}: error {error}")
        self.status(state="reconnecting", last_error=str(error)[:300])

    def on_close(self, ws, code, msg) -> None:
        log(f"{self.topic}: closed ({code} {msg or ''})")

    def run(self) -> None:
        import server
        import websocket

        ctx = server.ssl_context()
        sslopt = {"context": ctx} if not isinstance(ctx, bool) else {}
        while not STOP.is_set():
            try:
                token = self.client._get_token()
                exp = self.client._token_exp
            except Exception as e:
                self.status(state="error", last_error=f"Token: {e}"[:300])
                log(f"{self.topic}: could not get a token: {e}")
                STOP.wait(60)
                continue

            self.status(state="connecting")
            self.ws = websocket.WebSocketApp(
                self.url(),
                header=[f"Authorization: Bearer {token}", f"Subscriber-Id: {self.sub_id}"],
                on_open=self.on_open,
                on_message=self.on_message,
                on_error=self.on_error,
                on_close=self.on_close,
            )
            # Reconnect 2 minutes before the token expires so the server does not cut us off
            # mid-stream (pending events stay queued at Central for 15 minutes).
            renew_in = max(60.0, exp - time.time() - 120)
            timer = threading.Timer(renew_in, self._renew)
            timer.daemon = True
            timer.start()
            try:
                self.ws.run_forever(
                    sslopt=sslopt, ping_interval=PING_INTERVAL, ping_timeout=PING_TIMEOUT
                )
            finally:
                timer.cancel()
            if STOP.is_set():
                break
            if getattr(self, "_renewing", False):
                self._renewing = False
                continue  # reconnect right away with a new token
            self.status(state="reconnecting")
            STOP.wait(self.backoff)
            self.backoff = min(self.backoff * 2, 600)
        self.status(state="stopped")

    def _renew(self) -> None:
        log(f"{self.topic}: token about to expire, reconnecting with a new token")
        self._renewing = True
        self.client._token = None
        if self.ws:
            self.ws.close()

    def stop(self) -> None:
        if self.ws:
            self.ws.close()


# ---------------------------------------------------------------------------
# Simulator (CENTRAL_MOCK=1): a realistic troubleshooting scenario
# ---------------------------------------------------------------------------

AP_BAD, AP_GOOD = "CNXXAP0107", "CNXXAP0001"
SW_HQ, SW_SBY = "SGXXSW0001", "SGXXSW0303"
CLIENT_BAD, CLIENT_GOOD = "aa:bb:cc:00:00:02", "aa:bb:cc:00:00:01"


def mock_events(now: float, minutes: int) -> list[tuple[float, str, str, dict]]:
    """Build a timeline: RADIUS config change -> 802.1X timeouts -> AP uplink flaps -> AP down."""
    t0 = now - minutes * 60
    ev: list[tuple[float, str, str, dict]] = []

    def at(frac: float) -> float:
        return t0 + frac * minutes * 60

    ev.append((at(0.10), "audit-trail-events", "audit-trail.config-change", {
        "category": "Configuration", "action": "UPDATE", "sub_category": "WLAN Profile",
        "description": "WLAN profile CLINICAL: RADIUS server group changed from rad-grp-1 to rad-grp-dc2",
        "source": "admin@example.com", "site_id": "1003"}))
    for i in range(14):
        ev.append((at(0.18 + i * 0.045), "clients-events", "client_state", {
            "client_state": {"client_mac": CLIENT_BAD if i % 3 else f"aa:bb:cc:00:01:{i:02x}",
                             "device_name": "nurse-tablet-12" if i % 3 else f"client-{i}",
                             "serial_number": AP_BAD, "site_id": "1003", "status": "FAILED",
                             "wlan_name": "CLINICAL", "failure_reason": "802.1X authentication timeout (RADIUS no response)",
                             "band": "2.4 GHz", "rssi": -79}}))
    ev.append((at(0.30), "alert-events", "alert", {
        "name": "Client Authentication Failures", "severity": "Major", "category": "Clients",
        "device_type": "Access Point", "site_id": "1003", "site_name": "Branch-Surabaya", "state": "Open",
        "summary": "Wireless 802.1X failures above threshold on WLAN CLINICAL",
        "impacted_entities": [{"serial_number": AP_BAD}]}))
    for i, st in enumerate(["DOWN", "UP", "DOWN", "UP", "DOWN", "UP"]):
        ev.append((at(0.55 + i * 0.03), "switch-events", "interface_state", {
            "interface_state": {"serial_number": SW_SBY, "device_name": "SW-SBY-ACC-03", "site_id": "1003",
                                "interface": "1/1/12", "oper_status": st, "lldp_neighbor": "AP-SBY-L2-07",
                                "lldp_neighbor_serial": AP_BAD,
                                "reason": "link flap, CRC errors increasing"}}))
    ev.append((at(0.66), "ap-events", "ap.APSystemStat", {
        "serial_number": AP_BAD, "device_name": "AP-SBY-L2-07", "site_id": "1003",
        "cpu_utilization": 91, "mem_utilization": 78, "uplink_errors": 1342}))
    ev.append((at(0.74), "ap-events", "ap.APInfo", {
        "serial_number": AP_BAD, "device_name": "AP-SBY-L2-07", "site_id": "1003",
        "status": "DOWN", "reason": "Heartbeat lost (uplink 1/1/12 on SW-SBY-ACC-03)"}))
    ev.append((at(0.75), "alert-events", "alert", {
        "name": "AP Disconnected", "severity": "Critical", "category": "System",
        "device_type": "Access Point", "site_id": "1003", "site_name": "Branch-Surabaya", "state": "Open",
        "summary": "AP-SBY-L2-07 lost connectivity to Central",
        "impacted_entities": [{"serial_number": AP_BAD}]}))
    # normal traffic at HQ for comparison
    for i in range(6):
        ev.append((at(0.05 + i * 0.16), "clients-events", "client_stats", {
            "client_stats": {"client_mac": CLIENT_GOOD, "device_name": "laptop-finance-01",
                             "serial_number": AP_GOOD, "site_id": "1001", "status": "CONNECTED",
                             "rssi": -58, "tx_bytes": 1048576 * (i + 1)}}))
    ev.append((at(0.40), "switch-events", "device_stats", {
        "device_stats": {"serial_number": SW_HQ, "device_name": "SW-HQ-CORE-01", "site_id": "1001",
                         "cpu_utilization": 22, "mem_utilization": 41}}))
    return sorted(ev)


def run_mock(db, seed_minutes: int, once: bool) -> None:
    for t in ROUTES:
        if t in DEFAULT_TOPICS.split(","):
            store.set_status(db, t, state="connected (simulator)", connected_since=time.time(),
                             last_error=None, event_count=0)
    empty = db.execute("SELECT COUNT(*) FROM events").fetchone()[0] == 0
    if seed_minutes or empty:
        seed_minutes = seed_minutes or 60
        db.execute("DELETE FROM events")
        for ts, topic, ce_type, data in mock_events(time.time(), seed_minutes):
            store.insert_event(db, topic, ce_type, data, ts)
            store.bump_count(db, topic, ts)
        db.commit()
        log(f"simulator: seeded {seed_minutes} minutes of history into {store.db_path()}")
    if once:
        return
    log("simulator: sending dummy events every ~20 seconds (Ctrl+C to stop)")
    while not STOP.wait(20):
        topic = random.choice(["clients-events", "ap-events", "switch-events"])
        sample = [e for e in mock_events(time.time(), 1) if e[1] == topic]
        _, topic, ce_type, data = random.choice(sample)
        store.insert_event(db, topic, ce_type, data, time.time())
        store.bump_count(db, topic, time.time())
        store.prune(db, RETENTION_H)
        db.commit()


# ---------------------------------------------------------------------------


def main() -> None:
    ap = argparse.ArgumentParser(description="Aruba Central Streaming API collector")
    ap.add_argument("--seed-minutes", type=int, default=0, help="(mock) seed N minutes of dummy history")
    ap.add_argument("--once", action="store_true", help="(mock) seed, then exit")
    args = ap.parse_args()

    signal.signal(signal.SIGTERM, lambda *_: STOP.set())
    signal.signal(signal.SIGINT, lambda *_: STOP.set())

    db = store.connect()
    log(f"database: {store.db_path()}")

    if MOCK:
        run_mock(db, args.seed_minutes, args.once)
        return

    import server

    if not (server.BASE_URL and server.CLIENT_ID and server.CLIENT_SECRET):
        raise SystemExit("CENTRAL_BASE_URL / CENTRAL_CLIENT_ID / CENTRAL_CLIENT_SECRET are not set")

    topics = [t.strip() for t in os.environ.get("CENTRAL_STREAM_TOPICS", DEFAULT_TOPICS).split(",") if t.strip()]
    unknown = [t for t in topics if t not in ROUTES]
    if unknown:
        raise SystemExit(f"Unknown topic(s): {unknown}. Choices: {sorted(ROUTES)}")

    client = server.CentralClient()
    client._check_config()
    decoder = Decoder()
    sub_id = subscriber_id()
    log(f"subscriber-id {sub_id} (mirror mode), topics: {', '.join(topics)}")

    streams = [TopicStream(t, client, decoder, db, sub_id) for t in topics]
    for s in streams:
        s.start()
        time.sleep(0.5)

    while not STOP.wait(600):
        with DB_LOCK:
            n = store.prune(db, RETENTION_H)
            db.commit()
        if n:
            log(f"retention: deleted {n} events older than {RETENTION_H:g} hours")

    log("stopping...")
    for s in streams:
        s.stop()
    for s in streams:
        s.join(timeout=5)


if __name__ == "__main__":
    main()
