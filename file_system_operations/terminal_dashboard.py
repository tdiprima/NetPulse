# 🧭 Terminal Dashboard
import time

import psutil
from rich.console import Console
from rich.table import Table

console = Console()

try:
    while True:
        console.clear()
        table = Table(title="System Stats")
        table.add_column("Metric")
        table.add_column("Value")
        table.add_row("CPU %", f"{psutil.cpu_percent()}%")
        table.add_row("RAM %", f"{psutil.virtual_memory().percent}%")
        console.print(table)
        time.sleep(2)
except KeyboardInterrupt:
    print("Exiting")
