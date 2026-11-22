
from datetime import datetime, timezone


def collect_windows_server_evidence():
    """
    Generate simulated Windows Server infrastructure evidence.

    This is test data only. It does not connect to or inspect
    a real Windows Server.
    """

    return {
        "collector": "windows_server",
        "collection_type": "simulated",
        "collected_at": datetime.now(timezone.utc).isoformat(),
        "status": "success",
        "evidence": {
            "operating_system": "Windows Server 2022",
            "hostname": "NS-WIN-SERVER-01",
            "environment": "testing",
            "services": [
                {
                    "name": "DNS",
                    "status": "running"
                },
                {
                    "name": "DHCP",
                    "status": "running"
                },
                {
                    "name": "Windows Update",
                    "status": "stopped"
                }
            ],
            "disk": {
                "drive": "C:",
                "total_gb": 100,
                "free_gb": 65
            },
            "network": {
                "ip_address": "192.168.10.10",
                "status": "connected"
            }
        }
    }
