"""Tests for threat intel integrations, graceful degradation, response approval, simulation, and rollback."""

from unittest.mock import MagicMock, patch
import requests
from conftest import auth_headers


def test_threat_intel_demo_mode_and_url_check(client, seeded_users):
    headers = auth_headers(client, "soc_analyst", "AnalystPass123!")

    ip_res = client.post("/api/threat/check", headers=headers, json={"indicator": "185.220.101.47"})
    assert ip_res.status_code == 200
    ip_data = ip_res.get_json()
    assert ip_data["is_demo_mode"] is True
    assert len(ip_data["results"]) == 3

    url_res = client.post("/api/threat/check", headers=headers, json={"indicator": "https://malicious.example.test/login"})
    assert url_res.status_code == 200
    assert url_res.get_json()["indicator_type"] == "url"


def test_threat_intel_continues_when_one_provider_fails(app, client, seeded_users):
    app.config["ABUSEIPDB_API_KEY"] = "fake-abuse-key"
    app.config["VIRUSTOTAL_API_KEY"] = "fake-vt-key"
    app.config["OTX_API_KEY"] = ""

    vt_mock_resp = MagicMock()
    vt_mock_resp.status_code = 200
    vt_mock_resp.ok = True
    vt_mock_resp.json.return_value = {
        "data": {
            "attributes": {
                "country": "DE",
                "last_analysis_stats": {"malicious": 6, "suspicious": 2, "harmless": 55},
            }
        }
    }

    def fake_get(url, **kwargs):
        if "abuseipdb" in url:
            raise requests.Timeout("Simulated AbuseIPDB timeout")
        return vt_mock_resp

    headers = auth_headers(client, "soc_analyst", "AnalystPass123!")
    with patch("requests.get", side_effect=fake_get):
        res = client.post("/api/threat/check", headers=headers, json={"indicator": "45.155.205.92"})

    assert res.status_code == 200
    results = {r["provider"]: r for r in res.get_json()["results"]}
    assert results["abuseipdb"]["status"] == "unavailable"
    assert results["virustotal"]["status"] == "success"
    assert results["virustotal"]["malicious_count"] == 6
    assert results["alienvault"]["status"] == "demo"


def test_response_approval_simulation_and_rollback(client, seeded_users):
    analyst_headers = auth_headers(client, "soc_analyst", "AnalystPass123!")
    admin_headers = auth_headers(client, "soc_admin", "AdminPass123!")

    # Analyst submits IP block request
    req = client.post(
        "/api/responses",
        headers=analyst_headers,
        json={
            "action_type": "ip_block",
            "target": "45.155.205.92",
            "reason": "Testing simulated IP block workflow",
        },
    )
    assert req.status_code == 201
    action_id = req.get_json()["action"]["id"]

    # Analyst cannot approve
    forbid = client.post(f"/api/responses/{action_id}/approve", headers=analyst_headers, json={})
    assert forbid.status_code == 403

    # Admin approves and executes in simulation mode
    approve = client.post(
        f"/api/responses/{action_id}/approve",
        headers=admin_headers,
        json={"execute_now": True},
    )
    assert approve.status_code == 200
    act = approve.get_json()["action"]
    assert act["mode"] == "simulation"
    assert act["status"] == "Successful"
    assert "SIMULATION" in act["execution_details"]

    # Verify IP appears in blocked-ips
    blocked = client.get("/api/blocked-ips?status=active", headers=admin_headers)
    assert blocked.status_code == 200
    ips = [b["ip_address"] for b in blocked.get_json()["items"]]
    assert "45.155.205.92" in ips

    # Rollback safely unblocks IP
    rb = client.post(f"/api/responses/{action_id}/rollback", headers=admin_headers)
    assert rb.status_code == 200
    assert rb.get_json()["action"]["status"] == "Rolled Back"

    blocked_after = client.get("/api/blocked-ips?status=active", headers=admin_headers)
    assert "45.155.205.92" not in [b["ip_address"] for b in blocked_after.get_json()["items"]]


def test_host_isolation_simulation_and_restore(client, seeded_users):
    admin_headers = auth_headers(client, "soc_admin", "AdminPass123!")

    req = client.post(
        "/api/responses",
        headers=admin_headers,
        json={
            "action_type": "host_isolation",
            "target": "wks-fin-14.corp.local",
            "reason": "Malware containment drill",
        },
    )
    assert req.status_code == 201
    action_id = req.get_json()["action"]["id"]

    approve = client.post(
        f"/api/responses/{action_id}/approve",
        headers=admin_headers,
        json={"execute_now": True},
    )
    assert approve.status_code == 200
    assert approve.get_json()["action"]["status"] == "Successful"

    hosts = client.get("/api/hosts", headers=admin_headers).get_json()["items"]
    wks = next(h for h in hosts if h["hostname"] == "wks-fin-14.corp.local")
    assert wks["isolation_status"] == "isolated_simulated"

    restore = client.post(f"/api/hosts/{wks['id']}/restore", headers=admin_headers)
    assert restore.status_code == 200
    assert restore.get_json()["host"]["isolation_status"] == "normal"


def test_dashboard_stats_and_integrations_status(client, seeded_users):
    admin_headers = auth_headers(client, "soc_admin", "AdminPass123!")
    client.post("/api/alerts/demo", headers=admin_headers, json={"scenario_index": 0})

    stats = client.get("/api/dashboard/stats", headers=admin_headers)
    assert stats.status_code == 200
    body = stats.get_json()
    assert body["kpis"]["total_alerts"] >= 1
    assert body["response_mode"] == "simulation"

    intg = client.get("/api/integrations/status", headers=admin_headers)
    assert intg.status_code == 200
    assert len(intg.get_json()["integrations"]) == 5


def test_frontend_static_pages_served(client):
    for path in ("/api/health", "/", "/login.html", "/css/soc-theme.css", "/js/api.js", "/pages/alert-detail.html"):
        resp = client.get(path)
        assert resp.status_code == 200, f"Failed serving {path}"


def test_admin_can_configure_integrations_write_only(client, seeded_users):
    analyst_headers = auth_headers(client, "soc_analyst", "AnalystPass123!")
    admin_headers = auth_headers(client, "soc_admin", "AdminPass123!")

    forbid = client.post(
        "/api/integrations/configure",
        headers=analyst_headers,
        json={"ABUSEIPDB_API_KEY": "secret-test-key"},
    )
    assert forbid.status_code == 403

    res = client.post(
        "/api/integrations/configure",
        headers=admin_headers,
        json={"ABUSEIPDB_API_KEY": "secret-test-key-123"},
    )
    assert res.status_code == 200
    body = res.get_json()
    assert "ABUSEIPDB_API_KEY" in body["updated_keys"]
    assert "secret-test-key-123" not in str(body)
    abuse = next(i for i in body["integrations"] if i["provider"] == "abuseipdb")
    assert abuse["configured"] is True
    assert abuse["mode"] == "live"
