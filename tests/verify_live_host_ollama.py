"""Live verification of Windows host Ollama state, Scheduled Task, and API."""

import subprocess
import json
import urllib.request

def check_task():
    cmd = ["powershell", "-NoProfile", "-Command", "Get-ScheduledTask -TaskName 'OllamaVMnet8Supervisor' | Select-Object -Property TaskName, State | ConvertTo-Json"]
    res = subprocess.run(cmd, capture_output=True, text=True)
    print("Scheduled Task Status:")
    print(res.stdout.strip())

def check_listening_ports():
    cmd = ["powershell", "-NoProfile", "-Command", "Get-NetTCPConnection -State Listen | Where-Object { $_.LocalPort -in 11434, 11435 } | Select-Object -Property LocalAddress, LocalPort, OwningProcess | ConvertTo-Json"]
    res = subprocess.run(cmd, capture_output=True, text=True)
    print("\nListening Ports (11434 / 11435):")
    print(res.stdout.strip())

def check_ollama_api():
    url = "http://192.168.100.1:11435/api/tags"
    print(f"\nQuerying Ollama tags: {url}")
    try:
        req = urllib.request.Request(url)
        with urllib.request.urlopen(req, timeout=5) as response:
            data = json.loads(response.read().decode())
            print(f"HTTP {response.status} OK")
            models = [m.get("name") for m in data.get("models", [])]
            print(f"Available models: {models}")
    except Exception as e:
        print(f"Error querying {url}: {e}")

if __name__ == "__main__":
    check_task()
    check_listening_ports()
    check_ollama_api()
