"""Browser checks of the replay page, run against site/ served on 127.0.0.1 (or EFR_PAGE_URL).

Skipped when Playwright is not installed: `.venv/bin/pip install playwright==1.62.0` and
`.venv/bin/playwright install chromium` enable them. They click every conclusion, as a reader would.
"""
from __future__ import annotations

import functools
import http.server
import json
import os
import threading
from pathlib import Path

import pytest

sync_api = pytest.importorskip("playwright.sync_api")

SITE = Path(__file__).resolve().parents[1] / "site"
RUN = json.loads((SITE / "data" / "run.json").read_text())
MODELS = RUN["models"]["requested"]


def cited(fw, cid, models=MODELS):
    ids = set()
    for cb in RUN["combos"]:
        if cb["framework"] == fw and cb["model"] in models:
            it = cb["items"].get(cid) or {}
            ids.update((it.get("checked") or {}).get("evidence", []))
    return ids


@pytest.fixture(scope="module")
def base_url():
    if os.environ.get("EFR_PAGE_URL"):
        yield os.environ["EFR_PAGE_URL"]
        return
    handler = functools.partial(http.server.SimpleHTTPRequestHandler, directory=str(SITE))
    handler.log_message = lambda *a, **k: None
    srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), handler)
    t = threading.Thread(target=srv.serve_forever, daemon=True)
    t.start()
    yield f"http://127.0.0.1:{srv.server_address[1]}/"
    srv.shutdown()
    srv.server_close()


@pytest.fixture(scope="module")
def browser():
    with sync_api.sync_playwright() as p:
        b = p.chromium.launch()
        yield b
        b.close()


def open_page(browser, base_url, width, height):
    page = browser.new_page(viewport={"width": width, "height": height})
    page.emulate_media(reduced_motion="reduce")
    errors = []
    page.on("pageerror", lambda e: errors.append(str(e)))
    page.goto(base_url)
    page.wait_for_selector("#sheet tr.row")
    page.evaluate("document.fonts.ready")
    return page, errors


def select(page, selector):
    el = page.locator(selector)
    el.scroll_into_view_if_needed()
    if "selected" in (el.get_attribute("class") or ""):
        el.locator(".claim-meta").first.click()  # deselect first: a click toggles
    el.locator(".claim-meta").first.click()
    page.wait_for_timeout(120)
    assert "selected" in (page.locator(selector).get_attribute("class") or "")


VISIBLE_IN_RAIL = """(ids) => {
  const rail = document.querySelector('#rail').getBoundingClientRect();
  const head = document.querySelector('.rail-head').getBoundingClientRect();
  return ids.filter((id) => {
    const el = document.getElementById('ex-' + id);
    if (!el || !el.classList.contains('cited')) return false;
    const r = el.getBoundingClientRect();
    const top = Math.max(r.top, head.bottom, 0), bottom = Math.min(r.bottom, rail.bottom, innerHeight);
    return bottom - top > 24;
  });
}"""

VISIBLE_INLINE = """(sel) => [...document.querySelectorAll(sel + ' .inline-cite')].filter((el) => {
  const r = el.getBoundingClientRect(); return r.height > 0 && r.top < innerHeight - 24 && r.bottom > 24;
}).map((el) => el.dataset.id)"""


def test_opens_on_a_divergent_row_with_its_evidence_lit(browser, base_url):
    page, errors = open_page(browser, base_url, 1440, 900)
    first = page.locator("#sheet tr.row").first
    assert first.get_attribute("data-c") == "Z3" and "selected" in first.get_attribute("class")
    assert page.evaluate(VISIBLE_IN_RAIL, sorted(cited("zap", "Z3")))
    assert first.bounding_box()["y"] < 900, "the first comparator row must start in the first screen at 1440"
    assert not errors
    page.close()


@pytest.mark.parametrize("fw", ["zap", "bbot"])
def test_every_conclusion_shows_a_cited_observation_in_the_rail_at_1440(browser, base_url, fw):
    page, errors = open_page(browser, base_url, 1440, 900)
    page.click(f'#picker button[data-fw="{fw}"]')
    for c in RUN["conclusions"][fw]:
        select(page, f'#sheet tr.row[data-c="{c["id"]}"]')
        seen = page.evaluate(VISIBLE_IN_RAIL, sorted(cited(fw, c["id"])))
        assert seen, f"{fw} {c['id']}: no cited observation visible in the rail"
        assert page.locator("#rail-sub").inner_text().startswith(c["id"])
    assert not errors
    page.close()


@pytest.mark.parametrize("model", MODELS)
def test_frameworks_view_shows_cited_observations_and_the_same_verdicts(browser, base_url, model):
    page, errors = open_page(browser, base_url, 1440, 900)
    page.click("#tab-frameworks")
    page.click(f'#picker button[data-m="{model}"]')
    for cb in RUN["combos"]:
        if cb["model"] != model:
            continue
        for cid, it in cb["items"].items():
            item = page.locator(f'#sheet .fw-item[data-c="{cid}"]')
            text = item.inner_text()
            state = it["final"]["state"]
            if state == "withheld":
                assert "Withheld: unsupported" in text and "Withheld from the report" in text, f"{cid} hides a withheld answer"
                assert item.locator(".decision.void").count() == 1
            elif any("ceiling" in f for f in it["final"]["flags"]):
                assert f"Report keeps it at {it['final']['severity']}" in text
            else:
                assert "Withheld" not in text
            select(page, f'#sheet .fw-item[data-c="{cid}"]')
            assert page.evaluate(VISIBLE_IN_RAIL, sorted(cited(cb["framework"], cid, [model]))), f"{cid}: nothing visible in the rail"
    assert not errors
    page.close()


@pytest.mark.parametrize("fw", ["zap", "bbot"])
def test_every_conclusion_shows_its_observations_inline_at_390(browser, base_url, fw):
    page, errors = open_page(browser, base_url, 390, 844)
    page.click(f'#picker button[data-fw="{fw}"]')
    for c in RUN["conclusions"][fw]:
        sel = f'#sheet tr.row[data-c="{c["id"]}"]'
        select(page, sel)
        seen = page.evaluate(VISIBLE_INLINE, sel)
        assert seen and set(seen) <= cited(fw, c["id"]), f"{fw} {c['id']}: no cited observation on screen"
    assert page.evaluate("document.documentElement.scrollWidth") <= 390
    assert not errors
    page.close()


def test_first_screen_at_390_reaches_the_comparator(browser, base_url):
    page, _ = open_page(browser, base_url, 390, 844)
    assert page.locator("#sheet tr.row").first.bounding_box()["y"] < 844
    page.close()


def test_case_tabs_mark_where_models_differ(browser, base_url):
    page, _ = open_page(browser, base_url, 1440, 900)
    marked = page.eval_on_selector_all("#case-tabs button", "bs => bs.filter(b => b.querySelector('.differ')).map(b => b.dataset.case)")
    assert marked == ["C4", "C5", "C6"]
    assert "Neither BBOT nor ZAP raised it" in page.locator("#case").inner_text()
    page.click('#case-tabs button[data-case="C3"]')
    answers = page.locator("#case .answer").all_inner_texts()
    assert all(a.count("historical_only cannot support decision unknown") == 1 for a in answers)
    page.close()
