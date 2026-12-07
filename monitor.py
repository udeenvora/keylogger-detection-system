import psutil
import time

def collect_process_behavior(interval=5):
    behaviors = []

    for proc in psutil.process_iter(['pid', 'name']):
        try:
            cpu = proc.cpu_percent(interval=None)
            mem = proc.memory_percent()
            threads = proc.num_threads()
            runtime = time.time() - proc.create_time()

            behaviors.append({
                "pid": proc.pid,
                "cpu": cpu,
                "memory": mem,
                "threads": threads,
                "runtime": runtime
            })

        except (psutil.NoSuchProcess, psutil.AccessDenied):
            continue

    return behaviors
