#!/usr/bin/env python3
"""
Local mock Telegram Bot API server for Chaos Lab Scenario 4 (chaos-deadlock).
Captures sendMessage / editMessageText / answerCallbackQuery calls and automatically
emits a simulated [Approve Fix] callback_query via getUpdates once an approval prompt arrives.
"""
import http.server
import json
import os
import queue
import socketserver
import sys
import threading

STATE_FILE = sys.argv[1] if len(sys.argv) > 1 else "/tmp/mock_telegram_state.json"
PORT = int(sys.argv[2]) if len(sys.argv) > 2 else 18099

LOCK = threading.Lock()
STATE = {
    "sent_messages": [],
    "edited_messages": [],
    "answered_callbacks": [],
}
PENDING_UPDATES: "queue.Queue[dict]" = queue.Queue()
UPDATE_ID = 100
MSG_ID = 500


def persist_state():
    with open(STATE_FILE, "w") as f:
        json.dump(STATE, f, indent=2)


class TelegramMockHandler(http.server.BaseHTTPRequestHandler):
    def do_POST(self):
        global UPDATE_ID, MSG_ID
        length = int(self.headers.get("Content-Length", "0"))
        raw = self.rfile.read(length) if length > 0 else b"{}"
        payload = json.loads(raw.decode("utf-8"))

        method = self.path.rsplit("/", 1)[-1]

        if method == "sendMessage":
            with LOCK:
                MSG_ID += 1
                msg_id = MSG_ID
                STATE["sent_messages"].append(payload)
                # If this message has an inline approval button, queue an authorized [Approve Fix] click!
                markup = payload.get("reply_markup", {})
                keyboard = markup.get("inline_keyboard", [])
                for row in keyboard:
                    for btn in row:
                        cb_data = btn.get("callback_data", "")
                        if cb_data.startswith("approve:"):
                            UPDATE_ID += 1
                            PENDING_UPDATES.put(
                                {
                                    "update_id": UPDATE_ID,
                                    "callback_query": {
                                        "id": f"cb-{UPDATE_ID}",
                                        "from": {"id": payload.get("chat_id", 123456789)},
                                        "message": {
                                            "message_id": msg_id,
                                            "chat": {"id": payload.get("chat_id", 123456789)},
                                        },
                                        "data": cb_data,
                                    },
                                }
                            )
                persist_state()
            self._reply({"ok": True, "result": {"message_id": msg_id}})

        elif method == "editMessageText":
            with LOCK:
                STATE["edited_messages"].append(payload)
                persist_state()
            self._reply({"ok": True, "result": {}})

        elif method == "answerCallbackQuery":
            with LOCK:
                STATE["answered_callbacks"].append(payload)
                persist_state()
            self._reply({"ok": True, "result": True})

        elif method == "getUpdates":
            offset = payload.get("offset", 0)
            updates = []
            try:
                upd = PENDING_UPDATES.get(timeout=0.8)
                if upd["update_id"] >= offset:
                    updates.append(upd)
            except queue.Empty:
                pass
            self._reply({"ok": True, "result": updates})

        else:
            self._reply({"ok": True, "result": {}})

    def do_GET(self):
        self._reply({"ok": True, "result": {"username": "aegisd_chaos_mock_bot"}})

    def _reply(self, obj):
        body = json.dumps(obj).encode("utf-8")
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, format, *args):
        return


class Server(socketserver.ThreadingMixIn, http.server.HTTPServer):
    allow_reuse_address = True
    daemon_threads = True


persist_state()
print(f"mock_telegram listening on 127.0.0.1:{PORT}", flush=True)
with Server(("127.0.0.1", PORT), TelegramMockHandler) as srv:
    srv.serve_forever()
