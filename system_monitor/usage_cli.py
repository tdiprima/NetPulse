# System Monitor
import click
import psutil


@click.command()
def monitor():
    """Show CPU, memory, and disk usage"""
    cpu = psutil.cpu_percent(interval=1)
    mem = psutil.virtual_memory().percent
    disk = psutil.disk_usage("/").percent
    click.echo(f"💻 CPU: {cpu}% | 🧠 Memory: {mem}% | 💾 Disk: {disk}%")


monitor()
