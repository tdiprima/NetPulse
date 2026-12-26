# Y'all want to know how your computer's doin'? Well, look no further!
import psutil


def report():
    text = f"""
    CPU: {psutil.cpu_percent()}%
    RAM: {psutil.virtual_memory().percent}%
    Disk: {psutil.disk_usage('/').percent}%
    Battery: {psutil.sensors_battery().percent}%
    """
    return text


print(report())
