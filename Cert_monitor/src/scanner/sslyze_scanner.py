from sslyze import Scanner, ServerScanRequest, ServerNetworkLocation
from sslyze import ScanCommand, ServerScanStatusEnum

def scan_endpoint(host: str, port: int=443):
    """Run SSLyze on a single endpoint and return the result."""
    try:
        request = ServerScanRequest(server_location=ServerNetworkLocation(hostname=host, port=port))
    except Exception as e:
        print(f"Invalid target {host}:{port}: {e}")
        return None
    scanner = Scanner()
    scanner.queue_scans([request])             # Run the scan (concurrent worker pool)
    for result in scanner.get_results():       # Retrieve as soon as done
        if result.scan_status == ServerScanStatusEnum.ERROR_NO_CONNECTIVITY:
            print(f"Unable to connect to {host}:{port}")
            return None
        return result.scan_result             # sslyze.ScanResult object
