import sys
import time

print("INFO chaos-crashloop starting up", flush=True)
time.sleep(4.5)
print("ERROR chaos-crashloop fatal database schema mismatch; exiting 1", flush=True)
sys.exit(1)
