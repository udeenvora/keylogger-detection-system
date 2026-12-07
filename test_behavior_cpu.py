import threading
import time

def burn_cpu():
    while True:
        pass

# Create many threads (abnormal behavior)
threads = []
for _ in range(30):
    t = threading.Thread(target=burn_cpu)
    t.start()
    threads.append(t)

# Keep process alive
while True:
    time.sleep(1)
