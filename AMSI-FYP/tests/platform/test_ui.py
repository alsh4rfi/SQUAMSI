"""Browser tests of the web interface (Playwright + Chromium).

Skipped automatically when Playwright or its browser is not installed:
    pip install playwright && python -m playwright install chromium
"""

from __future__ import annotations

import re
import threading

import pytest

pw = pytest.importorskip("playwright.sync_api")

from .conftest import RUN3  # noqa: E402

PAGES = [("/", "Research overview"), ("/live", "Live monitoring"), ("/experiments", "Experiments"), ("/variant-lab", "Variant laboratory"),
         ("/detections", "Detection analysis"), ("/telemetry", "Telemetry explorer"), ("/correlation", "Event correlation"),
         ("/sensors", "Sensor management"), ("/statistics", "Statistical analysis"), ("/rules", "Detection rules"), ("/reports", "Reports"),
         ("/evidence", "Evidence repository"), ("/lab-config", "Laboratory configuration"), ("/settings", "System settings")]


@pytest.fixture(scope="module")
def site(env):
    from werkzeug.serving import make_server

    from dashboard.app import create_app
    server = make_server("127.0.0.1", 0, create_app(env["paths"], auto_bootstrap=False), threaded=True)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    yield f"http://127.0.0.1:{server.server_port}"
    server.shutdown()


@pytest.fixture(scope="module")
def browser():
    with pw.sync_playwright() as p:
        try:
            b = p.chromium.launch()
        except Exception as exc:  # noqa: BLE001
            pytest.skip(f"Chromium not available: {exc}")
        yield b
        b.close()


@pytest.fixture()
def page(browser):
    ctx = browser.new_context(viewport={"width": 1500, "height": 950}, accept_downloads=True)
    p = ctx.new_page()
    p.errors = []
    p.on("console", lambda m: p.errors.append(m.text) if m.type == "error" else None)
    p.on("pageerror", lambda e: p.errors.append(str(e)))
    yield p
    ctx.close()


def go(page, site, path):
    page.goto(site + path, wait_until="networkidle")
    page.wait_for_selector("#main h1")
    page.wait_for_timeout(350)


@pytest.mark.parametrize("path,title", PAGES)
def test_page_renders_without_errors(page, site, path, title):
    go(page, site, path)
    assert page.locator("#main h1").first.inner_text() == title
    assert page.locator(".error-box").count() == 0 and page.locator("#main .skel").count() == 0
    assert "null" not in page.locator("#main").inner_text().split() and "undefined" not in page.locator("#main").inner_text().split()
    assert page.errors == []
    assert page.locator(".nav-item.active").count() == 1


def test_sidebar_navigation_reaches_every_page_without_reload(page, site):
    go(page, site, "/")
    page.evaluate("window.__marker = 1")
    for i in range(14):
        item = page.locator(".nav-item").nth(i)
        label = item.inner_text().strip()
        item.click()
        page.wait_for_selector("#main h1")
        assert page.locator("#page-title").inner_text() == label
        assert page.locator(".nav-item.active").inner_text().strip() == label
    assert page.evaluate("window.__marker") == 1 and page.errors == []
    page.go_back()
    page.wait_for_selector("#main h1")
    assert page.locator("#page-title").inner_text() == "Laboratory Configuration"


def test_top_bar_shows_lab_collection_and_job_status(page, site):
    go(page, site, "/")
    assert "amsi-lab-vm" in page.locator("#chip-lab").inner_text()
    assert page.locator("#chip-collection").inner_text().strip() == "Historical data"
    assert page.locator("#chip-job").inner_text().strip() == "No job running"
    page.click("#notif-btn")
    assert page.locator("#notif-pop .note-item").count() > 0
    page.keyboard.press("Escape")
    assert page.locator("#notif-pop").is_hidden()
    page.click("#user-btn")
    page.wait_for_selector("#main h1")
    assert page.url.endswith("/settings")


def test_overview_kpi_and_heatmap_click_through(page, site):
    go(page, site, "/")
    assert page.locator(".kpi").count() == 8
    assert page.locator(".kpi", has_text="False Positives").locator(".kpi-value").inner_text() == "1"
    assert page.locator(".hm-c").count() == 23 * 8
    page.locator(".hm-r", has_text="B02").click()
    page.wait_for_selector("#drawer:not([hidden]) >> text=Expected versus actual telemetry")
    assert "VirtualProtect on dummy region" in page.locator("#drawer-title").inner_text()
    page.keyboard.press("Escape")
    assert page.locator("#drawer").is_hidden()
    page.locator(".kpi", has_text="Total Events Collected").click()
    page.wait_for_selector("#main h1 >> text=Telemetry explorer")
    assert page.errors == []


def test_dataset_selector_switches_to_an_emulated_run_and_labels_it(page, site):
    go(page, site, "/")
    assert "Measured data." in page.locator("#main .banner").first.inner_text()
    opt = page.locator("#run-select option", has_text="Variant C").first.get_attribute("value")
    page.select_option("#run-select", opt)
    page.wait_for_selector("#main .banner.emu")
    assert "Emulated profile." in page.locator("#main .banner.emu").inner_text() and "not a bypass" in page.locator("#main .banner.emu").inner_text()
    assert f"run_id={opt}" in page.url


def test_telemetry_search_filter_sort_paging_and_event_drawer(page, site):
    go(page, site, f"/telemetry?run_id={RUN3}")
    assert "of 24 events" in page.locator(".pager").inner_text()
    page.fill("input[type=search]", "VirtualProtect")
    page.wait_for_function("document.querySelector('.pager').innerText.includes('of 2 events')")     # 4103 record + classic 800 record
    page.locator("table.t tbody tr", has_text="command invocation").click()
    page.wait_for_selector("#drawer:not([hidden]) >> text=Truncated message.")
    for tab in ("Raw", "Raw vs normalised", "Related", "Rules (4)", "Evidence"):
        page.locator("#drawer .tabs button", has_text=tab).first.click()
    assert "SHA-256" in page.locator("#drawer-body").inner_text()
    page.locator("#drawer .tabs button", has_text="Raw vs normalised").click()
    assert page.locator("#drawer .split pre").count() == 2
    page.click("#drawer-close")
    page.fill("input[type=search]", "")
    page.wait_for_function("document.querySelector('.pager').innerText.includes('of 24 events')")
    page.locator(".filters select").first.select_option("sysmon")
    page.wait_for_function("document.querySelector('.pager').innerText.includes('of 11 events')")
    page.locator("th", has_text="PID").first.click()
    page.wait_for_timeout(400)
    assert "sort=pid" in page.url and page.errors == []
    with page.expect_download() as dl:
        page.locator("a.btn", has_text="CSV").click()
    assert dl.value.suggested_filename.endswith(".csv")


def test_experiment_drawer_runs_a_job_to_completion(page, site):
    go(page, site, f"/experiments?run_id={RUN3}")
    assert page.locator("table.t tbody tr").count() >= 23
    page.locator("tr", has_text="VirtualProtect on dummy region").first.click()
    page.wait_for_selector("#drawer:not([hidden]) >> text=Research hypothesis")
    assert page.locator("#drawer-body >> text=Lab executions (3)").count() == 1
    page.locator("#drawer button", has_text="Run / repeat").click()
    assert "Nothing is executed" in page.locator("#modal-body").inner_text()
    page.click("#modal-ok")
    page.wait_for_selector("#drawer .banner.ok >> text=Completed.", timeout=60000)
    assert page.locator("#drawer .stages li.completed").count() == 10 and page.errors == []


def test_variant_lab_configure_run_and_compare(page, site):
    go(page, site, f"/variant-lab?reference={RUN3}")
    assert page.locator(".pcard").count() == 6 and page.locator(".pcard .badge.good", has_text="supported").count() == 5
    assert page.locator(".hm-r").count() == 6                                   # baseline + five profiles in the workspace
    page.locator(".pcard", has_text="Variant E").click()
    assert "VAR-E" in page.locator(".card-head h2").first.inner_text()
    assert "enhanced strategy detects B02" in page.locator("#main").inner_text()
    page.locator("#main button", has_text="Run profile").click()
    page.click("#modal-ok")
    page.wait_for_selector("#main .banner.ok >> text=Completed.", timeout=60000)
    assert page.locator("#main .stages li.completed").count() == 10
    page.locator(".pcard", has_text="Baseline (lab measurement)").click()
    assert page.locator("#main button", has_text="Run profile").count() == 0     # the measured baseline cannot be "run"
    assert page.errors == []


def test_statistics_tabs_and_insufficient_data_labels(page, site):
    go(page, site, f"/statistics?run_id={RUN3}")
    assert page.locator("svg.ci").count() == 2
    for tab, text in (("Sensors", "Insufficient data"), ("Ablation", "Effect of withholding one sensor"), ("Cross-run consistency", "Repeated measures, not independent samples."), ("Definitions", "unit of analysis")):
        page.locator(".tabs button", has_text=tab).first.click()
        page.wait_for_timeout(250)
        assert text in page.locator("#main").inner_text()
    assert "tab=methods" in page.url and page.errors == []


def test_rules_drawer_testing_and_correlation_views(page, site):
    go(page, site, "/rules")
    assert page.locator("table.t").first.locator("tbody tr").count() == 10
    page.locator("tr", has_text="squ-amsi-004").first.click()
    page.wait_for_selector("#drawer:not([hidden]) >> text=Sigma source")
    assert "temporal" in page.locator("#drawer-body").inner_text() and "Generated, not tested." in page.locator("#drawer-body").inner_text()
    page.click("#drawer-close")
    page.select_option("select[aria-label='Test dataset']", "fixtures")
    page.locator("button", has_text="Run test").click()
    page.wait_for_selector(".banner.warn >> text=Synthetic fixtures.")
    assert page.locator(".badge.critical", has_text="FAIL").count() == 0 and page.locator(".badge.good", has_text="pass").count() >= 25
    go(page, site, f"/correlation?run_id={RUN3}")
    for tab in ("Process tree", "Event sequence", "Host sessions", "Cross-sensor matches", "PID reuse", "Missing telemetry", "Correlation graph"):
        page.locator(".tabs button", has_text=tab).first.click()
        page.wait_for_timeout(250)
    go(page, site, f"/correlation?run_id={RUN3}&tab=tree")
    assert page.locator(".tnode", has_text="csc.exe").count() == 2 and page.locator(".tnode.inferred", has_text="powershell.exe").count() == 1
    page.locator(".tnode", has_text="cvtres.exe").first.click()
    page.wait_for_selector("#drawer:not([hidden]) >> text=Normalised")
    assert page.errors == []


def test_reports_and_evidence_actions(page, site):
    go(page, site, "/reports")
    assert "Nothing entered yet" in page.locator("#main").inner_text() or "Saved" in page.locator("#main").inner_text()
    page.locator("#main button", has_text="Generate").first.click()
    page.wait_for_selector(".toast >> text=Reports generated")
    page.wait_for_selector("#main h1")
    assert page.locator("tr", has_text="report_").count() >= 4
    go(page, site, "/evidence")
    page.locator("tr", has=page.locator("b", has_text=re.compile(r"^Run 3$"))).locator("button", has_text="Reproduce").click()
    page.wait_for_selector("#drawer:not([hidden]) >> text=Analysis reproduced.")
    assert "All checksums match." in page.locator("#drawer-body").inner_text()
    page.click("#drawer-close")
    page.locator("button", has_text="Verify all checksums").click()
    page.wait_for_selector(".toast >> text=All registered files verified")
    assert page.errors == []


def test_live_page_states_that_data_is_historical(page, site):
    go(page, site, "/live")
    text = page.locator("#main").inner_text()
    assert "Not collecting. This page shows historical data." in text and "Stopped" in text
    assert page.locator("tr", has_text="AMSI ETW").inner_text().count("never subscribed") == 1
    assert page.locator("button", has_text="Start collection").count() == 1 and page.errors == []


def test_narrow_viewport_has_no_horizontal_page_scroll(browser, site):
    ctx = browser.new_context(viewport={"width": 760, "height": 900})
    p = ctx.new_page()
    for path in ("/", "/telemetry", "/variant-lab"):
        p.goto(site + path, wait_until="networkidle")
        p.wait_for_selector("#main h1")
        assert p.evaluate("document.documentElement.scrollWidth <= window.innerWidth + 1"), path
    p.click("#menu-btn")
    assert p.locator("#sidebar.open").count() == 1
    ctx.close()
