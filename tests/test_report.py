"""Runs static/report.js in Node, because the wording and fixes on the page come from it."""

import json
from pathlib import Path
import re
import shutil
import subprocess

import pytest

from app import app

ROOT = Path(__file__).resolve().parent.parent
NODE = shutil.which("node")
needs_node = pytest.mark.skipif(NODE is None, reason="Node is not installed")

HEADERS = [
    ("Strict-Transport-Security", 20, "max-age=31536000"),
    ("Content-Security-Policy", 25, "default-src 'self'"),
    ("X-Frame-Options", 15, "DENY"),
    ("X-Content-Type-Options", 15, "nosniff"),
    ("Referrer-Policy", 10, "same-origin"),
    ("Permissions-Policy", 15, "camera=()"),
]


def _scan(missing: tuple[str, ...] = (), **changes) -> dict:
    headers = [
        {
            "header": name,
            "present": name not in missing,
            "points": 0 if name in missing else points,
            "max_points": points,
            "value": None if name in missing else value,
        }
        for name, points, value in HEADERS
    ]
    data = {
        "partial_errors": [],
        "scanned_at": "2026-12-22T11:05:00Z",
        "target": {"host": "shop.example.com", "primary_ip": "93.184.216.34", "is_ip": False},
        "geo": {"city": "Frankfurt", "country": "Germany", "latitude": 50.1, "longitude": 8.7},
        "dns": {
            "records": {"A": ["93.184.216.34"]},
            "posture": {
                "spf_configured": True,
                "spf_status": "Soft fail (~all)",
                "dmarc_policy": "reject",
                "dmarc_domain": "example.com",
            },
        },
        "ports": {"status": "disabled"},
        "web": {
            "reachable": True,
            "https_active": True,
            "grade": "A+",
            "score": sum(item["points"] for item in headers),
            "headers": headers,
            "tls": {"available": True, "verified": True, "days_remaining": 80},
            "disclosures": [],
            "redirect": None,
        },
    }
    for key, value in changes.items():
        data[key] = {**data[key], **value} if isinstance(value, dict) else value
    return data


def _run(function: str, data: dict):
    script = (
        "globalThis.window = {};"
        f"require({json.dumps(str(ROOT / 'static' / 'report.js'))});"
        "const input = JSON.parse(require('fs').readFileSync(0, 'utf8'));"
        f"process.stdout.write(JSON.stringify(window.NetReconReport.{function}(input)));"
    )
    result = subprocess.run(
        [str(NODE), "-e", script], input=json.dumps(data), capture_output=True, text=True, check=True
    )
    return json.loads(result.stdout)


@needs_node
def test_clean_scan_has_no_findings() -> None:
    data = _scan()
    assert _run("collectFindings", data) == []
    assert _run("gradeSummary", data)["text"] == "All six security headers are set."


@needs_node
def test_missing_headers_come_with_a_value_to_copy() -> None:
    data = _scan(missing=("Permissions-Policy", "Content-Security-Policy"))
    findings = _run("collectFindings", data)
    assert [item["title"] for item in findings] == ["Content-Security-Policy", "Permissions-Policy"]
    assert findings[0]["points"] == "25 points"
    assert findings[0]["code"].startswith("Content-Security-Policy: default-src 'self'")
    assert _run("gradeSummary", data)["text"] == (
        "Four of six security headers are set. "
        "Content-Security-Policy and Permissions-Policy are missing."
    )


@needs_node
def test_dmarc_fix_keeps_the_owner_record_and_reports() -> None:
    posture = {"dmarc_policy": "none", "dmarc_domain": "example.com"}
    record = "v=DMARC1; p=reject; sp=none; rua=mailto:a@example.com"
    finding = _run("collectFindings", _scan(dns={"posture": posture, "records": {"DMARC": [record]}}))[0]
    assert finding["code"] == "v=DMARC1; p=reject; sp=quarantine; rua=mailto:a@example.com"
    assert "uses the record from example.com" in finding["why"]


@needs_node
def test_failed_checks_are_never_shown_as_clean_or_missing() -> None:
    posture = {"dmarc_policy": "unavailable", "spf_configured": False, "spf_status": "Unavailable"}
    data = _scan(partial_errors=["web"], web={"reachable": False, "headers": [], "tls": {}})
    data["dns"]["posture"] = posture
    assert _run("collectFindings", data) == []
    assert _run("noFindingsText", data) == "No findings from the checks that finished."
    assert _run("gradeSummary", data)["title"] == "No header grade"
    assert [row["value"] for row in _run("dnsRows", data)][-2:] == ["Lookup failed", "Lookup failed"]


@needs_node
def test_version_fix_matches_the_server_and_ignores_via() -> None:
    disclosures = [
        {"header": "Server", "value": "nginx/1.24.0"},
        {"header": "Via", "value": "1.1 varnish"},
        {"header": "X-Powered-By", "value": "Express"},
    ]
    findings = _run("collectFindings", _scan(web={"disclosures": disclosures}))
    assert [(item["title"], item["code"]) for item in findings] == [
        ("Server header", "server_tokens off;")
    ]
    disclosures[0]["value"] = "Microsoft-IIS/10.0"
    assert _run("collectFindings", _scan(web={"disclosures": disclosures}))[0]["code"] == ""


@needs_node
def test_missing_coordinates_are_not_plotted() -> None:
    place = _run("locationSummary", _scan(geo={"latitude": None, "longitude": None}))
    assert place["lat"] is None and place["lon"] is None


@pytest.mark.parametrize("path", ["/", "/privacy", "/missing"])
def test_pages_have_nothing_the_content_policy_would_block(path: str) -> None:
    html = app.test_client().get(path).get_data(as_text=True)
    assert not re.search(r"\sstyle=|\son[a-z]+=|<style", html)
    assert not re.search(r"<script(?![^>]*(src=|ld\+json))", html)


def test_every_id_used_by_the_scripts_exists_in_the_page() -> None:
    html = app.test_client().get("/").get_data(as_text=True)
    for name in ("app.js", "render.js"):
        source = (ROOT / "static" / name).read_text(encoding="utf-8")
        for element_id in re.findall(r'\$\("#([A-Za-z]+)"\)', source):
            assert f'id="{element_id}"' in html, f"{name} uses #{element_id}"
