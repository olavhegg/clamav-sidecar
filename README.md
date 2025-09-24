# clamav-sidecar

Ready-to-deploy ClamAV sidecar container with a Python client library. Run antivirus scanning alongside your app in Kubernetes or Azure Container Apps without managing ClamAV infrastructure.

## What's included

- **Sidecar container** — ClamAV daemon with automatic signature updates via freshclam
- **Python client** — Scan files or bytes over TCP using the INSTREAM protocol
- **Deploy manifests** — Kubernetes Pod spec and Azure Container App Bicep template
- **Health checks** — Built-in PING/PONG health monitoring

## Quick start

```bash
# Start ClamAV sidecar
docker compose up -d

# Wait for signature download (~1-2 min first time)
docker compose logs -f clamav

# Install Python client
pip install -e client/
```

```python
from clamav_client import ClamAVScanner

scanner = ClamAVScanner(host="localhost", port=3310)

# Check if clamd is ready
print(scanner.ping())       # True
print(scanner.version())    # ClamAV 1.2.x/27xxx/...

# Scan a file
result = scanner.scan_file("suspicious.exe")
print(result.clean)         # True/False
print(result.threat_name)   # None or "Win.Malware.xyz"
print(result.scan_time_ms)  # 150.3

# Scan bytes directly
result = scanner.scan_bytes(file_contents)
```

## ScanResult

```python
@dataclass
class ScanResult:
    scanned: bool          # True if scan completed
    infected: bool         # True if threat found
    threat_name: str|None  # ClamAV threat identifier
    scan_time_ms: float    # Scan duration
    scanner: str           # "clamav"
    error: str|None        # Error message if scan failed
```

## Deploy as sidecar

### Kubernetes

```yaml
# See deploy/k8s-sidecar.yml
containers:
  - name: app
    env:
      - name: CLAMD_HOST
        value: "localhost"
  - name: clamav
    image: clamav/clamav:1.2
    ports:
      - containerPort: 3310
```

### Azure Container Apps

```bash
az deployment group create --template-file deploy/container-app.bicep ...
```

## Configuration

| Env var | Default | Description |
|---------|---------|-------------|
| `CLAMD_HOST` | localhost | ClamAV daemon host |
| `CLAMD_PORT` | 3310 | ClamAV daemon port |

ClamAV config is in `sidecar/clamd.conf`. Key settings:
- `MaxFileSize 100M` — max file size to scan
- `StreamMaxLength 100M` — max INSTREAM payload
- `MaxThreads 4` — concurrent scan threads

## Graceful degradation

If ClamAV is unavailable, `scan_file` returns `ScanResult(scanned=False)` with an error message instead of raising. Your app can decide whether to reject or accept unscanned files.
