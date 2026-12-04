import http.server
import os
import socketserver
import time

MARKER = "/tmp/deadlock_recovered_marker"
START_TIME = time.monotonic()
# On first boot, serve 200 OK for 4s then simulate a 0% CPU HTTP deadlock (8s hang).
# After aegisd restarts the container, the marker file exists so the container stays healthy.
ALREADY_RECOVERED = os.path.exists(MARKER)


class HealthHandler(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        if self.path != "/health":
            self.send_response(404)
            self.end_headers()
            return

        if not ALREADY_RECOVERED and (time.monotonic() - START_TIME) >= 4.0:
            if not os.path.exists(MARKER):
                with open(MARKER, "w") as f:
                    f.write("deadlocked_once\n")
            print("WARN chaos-deadlock mutex stalled; hanging /health for 8s", flush=True)
            time.sleep(8.0)

        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.end_headers()
        self.wfile.write(b'{"status":"ok"}\n')

    def log_message(self, format, *args):
        return


class ReusableTCPServer(socketserver.ThreadingMixIn, http.server.HTTPServer):
    allow_reuse_address = True
    daemon_threads = True


print(
    f"INFO chaos-deadlock listening on :18080 (recovered_mode={ALREADY_RECOVERED})",
    flush=True,
)
with ReusableTCPServer(("0.0.0.0", 18080), HealthHandler) as httpd:
    httpd.serve_forever()
