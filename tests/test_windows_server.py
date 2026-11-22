
from datetime import datetime

from backend.app.collectors.windows_server import (
    collect_windows_server_evidence,
)


def test_collector_returns_successful_evidence():
    result = collect_windows_server_evidence()

    assert result["collector"] == "windows_server"
    assert result["collection_type"] == "simulated"
    assert result["status"] == "success"


def test_collector_includes_timestamp():
    result = collect_windows_server_evidence()

    timestamp = datetime.fromisoformat(result["collected_at"])

    assert timestamp.tzinfo is not None


def test_collector_includes_system_information():
    result = collect_windows_server_evidence()
    evidence = result["evidence"]

    assert evidence["operating_system"] == "Windows Server 2022"
    assert evidence["hostname"] == "NS-WIN-SERVER-01"
    assert evidence["environment"] == "testing"


def test_collector_includes_service_status():
    result = collect_windows_server_evidence()
    services = result["evidence"]["services"]

    service_statuses = {
        service["name"]: service["status"]
        for service in services
    }

    assert service_statuses["DNS"] == "running"
    assert service_statuses["DHCP"] == "running"
    assert service_statuses["Windows Update"] == "stopped"


def test_collector_includes_disk_information():
    result = collect_windows_server_evidence()
    disk = result["evidence"]["disk"]

    assert disk["drive"] == "C:"
    assert disk["total_gb"] == 100
    assert disk["free_gb"] == 65


def test_collector_includes_network_information():
    result = collect_windows_server_evidence()
    network = result["evidence"]["network"]

    assert network["ip_address"] == "192.168.10.10"
    assert network["status"] == "connected"
