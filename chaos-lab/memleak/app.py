import sys
import time

# Leaks +2 MB/sec of dirty resident memory pages to trigger predictive OOM ETA
# before Docker's 128 MB container memory limit is hit.
chunks = []
print("INFO chaos-memleak started; allocating +2MB/sec", flush=True)
tick = 0
while True:
    if len(chunks) < 50:  # Cap at ~100 MB so container stays alive long enough for aegisd to predict & restart
        chunks.append(bytearray(b"\x5a" * (2 * 1024 * 1024)))
    tick += 1
    if tick % 3 == 0:
        print(f"INFO memleak heartbeat allocated_mb={len(chunks) * 2}", flush=True)
    time.sleep(1.0)
