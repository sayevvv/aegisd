import sys
import time

# Emits 50,000 INFO lines/sec in buffered bursts + injects 1 novel FATAL line
# containing a fake Bearer secret to verify both priority backpressure and secret redaction.
print("INFO chaos-logflood ready", flush=True)
time.sleep(3.0)

batch = "".join(
    f"2026-12-04T12:00:00Z INFO request completed method=GET path=/api/v1/items status=200 latency={i % 90}ms ip=10.0.0.{(i % 200) + 1}\n"
    for i in range(5000)
)

for sec in range(10):
    t0 = time.monotonic()
    for _ in range(10):  # 10 * 5000 = 50,000 INFO lines/sec
        sys.stdout.write(batch)
    sys.stdout.flush()

    if sec == 4:
        sys.stdout.write(
            "2026-12-04T12:00:05Z FATAL unrecoverable payment ledger corruption shard=77 Authorization: Bearer secret_flood_token_999\n"
        )
        sys.stdout.flush()

    elapsed = time.monotonic() - t0
    if elapsed < 1.0:
        time.sleep(1.0 - elapsed)

print("INFO chaos-logflood burst finished; idling", flush=True)
while True:
    time.sleep(30.0)
