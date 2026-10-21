import os
import psutil
import time

def measure_agent_footprint():
    """Calculates CPU percentage and Memory usage of the running Python Agent."""
    process = psutil.Process(os.getpid())
    
    # Trigger initial CPU count
    process.cpu_percent(interval=None)
    time.sleep(0.5)
    
    cpu_usage = process.cpu_percent(interval=None)
    memory_info = process.memory_info()
    ram_usage_mb = memory_info.rss / (1024 * 1024)  # Convert bytes to MB

    print(f"\n📊 [Agent Performance Profile]")
    print(f" ├─ RAM Footprint : {ram_usage_mb:.2f} MB")
    print(f" └─ CPU Footprint : {cpu_usage:.2f} %")
    
    return {
        "ram_mb": round(ram_usage_mb, 2),
        "cpu_percent": round(cpu_usage, 2)
    }

if __name__ == "__main__":
    measure_agent_footprint()