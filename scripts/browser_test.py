"""Exercise the static workspace in Chrome and capture the product tour states."""
from pathlib import Path
from http.server import ThreadingHTTPServer, SimpleHTTPRequestHandler
from threading import Thread
from functools import partial
import json
import tomllib
from playwright.sync_api import sync_playwright

out = Path("captures")
out.mkdir(exist_ok=True)
class StaticSite(SimpleHTTPRequestHandler):
    def end_headers(self):
        for item in json.loads(Path("vercel.json").read_text())["headers"][0]["headers"]:
            self.send_header(item["key"], item["value"])
        super().end_headers()


server = ThreadingHTTPServer(("127.0.0.1", 0), partial(StaticSite, directory="public"))
Thread(target=server.serve_forever, daemon=True).start()
url = f"http://127.0.0.1:{server.server_port}"
with sync_playwright() as pw:
    browser = pw.chromium.launch(channel="chrome")
    page = browser.new_page(viewport={"width": 1440, "height": 900})
    page.set_default_timeout(5000)
    errors, targets = [], {}
    page.on("pageerror", lambda error: errors.append(str(error)))
    page.goto(url)
    page.evaluate("document.fonts.ready")
    def capture(name, selector=None):
        page.wait_for_timeout(300)
        if selector:
            targets[name] = page.locator(selector).first.bounding_box()
        page.screenshot(path=out / (name + ".png"))
    def click(selector):
        page.locator(selector).first.click()
    def check(selector, expected):
        actual = page.locator(selector).first.inner_text()
        assert actual == expected, (selector, actual, expected)

    metadata = page.request.get(url + "/.well-known/agent.json")
    assert metadata.ok and "application/json" in metadata.headers["content-type"]
    card = metadata.json()
    assert card["discoveryOnly"] and not card["supportedInterfaces"]
    assert card["version"] == tomllib.loads(Path("Cargo.toml").read_text())["workspace"]["package"]["version"]
    guide = page.request.get(url + "/llms.txt")
    assert guide.ok and "text/plain" in guide.headers["content-type"]
    assert {s["id"] for s in card["skills"]} == {"sovereign-spend", "mcp-wrap", "ldk-spendguard"}
    page.context.grant_permissions(["clipboard-read", "clipboard-write"], origin=url)
    click('footer a[href="#review"]')
    click("#copy-review")
    page.get_by_text("Summary and source links copied.", exact=True).wait_for()
    summary = page.evaluate("navigator.clipboard.readText()")
    for skill in card["skills"]:
        assert skill["source"] in summary and skill["source"] in guide.text()
        assert skill["source"].startswith(card["repository"] + "/blob/main/")
        assert Path(skill["source"].split("/blob/main/")[1]).is_file()
    assert card["securityPolicyUrl"] in summary and "remain outstanding" in summary
    page.goto(url + "/#simulator")
    page.wait_for_timeout(150)
    for video, duration in [("launch", 52), ("walkthrough", 56)]:
        click(f'[data-video="{video}"]')
        for _ in range(50):
            page.wait_for_timeout(100)
            if page.locator("video").evaluate("el => el.currentTime") > 0:
                break
        else:
            raise AssertionError(f"{video} did not start playing")
        assert abs(page.locator("video").evaluate("el => el.duration") - duration) < 0.1
        page.keyboard.press("Escape")
        page.wait_for_selector("video", state="detached")
    capture("home", "#run")
    check("#yes", "5")
    check("#no", "5")
    click("#run")
    for n in range(1, 11):
        page.wait_for_selector(f'tr[data-row="{n}"]')
        page.screenshot(path=out / f"run{n}.png")
    capture("done", '[data-filter="Blocked"]')
    click('[data-filter="Blocked"]')
    capture("filtered", "tbody button")
    check("#info", "5 of 10 requests shown")
    click("tbody button")
    capture("details", "#close")
    check("#modal-title", "REQ-006 · Agent 06")
    click("#close")
    with page.expect_download() as download:
        click("#csv")
    csv = download.value.path().read_text()
    assert csv.count("Blocked") == 5 and "Reserved,10" not in csv
    capture("slider", "#cap")
    page.focus("#cap")
    for i in range(1, 9):
        page.keyboard.press("ArrowRight")
        page.screenshot(path=out / f"slide{i}.png")
    check("#yes", "7")
    check("#no", "3")
    capture("changed", 'nav a[href="#policy"]')
    click('nav a[href="#policy"]')
    capture("policy", "#day")
    page.fill("#day", "14")
    capture("edited", "#save")
    with page.expect_download() as download:
        click("#save")
    data = download.value.path().read_bytes()
    assert tomllib.loads(data.decode())["daily_cap_usd"] == 14
    assert data == Path("scripts/sample.toml").read_bytes()
    (out / "sample.toml").write_bytes(data)
    page.fill("#day", "1")
    assert page.is_disabled("#save")
    page.fill("#day", "14")
    click("#builder details:nth-of-type(2) summary")
    page.fill("#agent", 'bad"key')
    assert page.is_disabled("#save")
    page.fill("#agent", "agent-01")
    assert "agents" in tomllib.loads(page.inner_text("#toml"))
    capture("next", 'nav a[href="#architecture"]')
    click('nav a[href="#architecture"]')
    click("#pause")
    for i in range(5):
        click(f"#steps button:nth-child({i+1})")
        capture(f"arch{i}", f"#steps button:nth-child({min(i+2,5)})")
    click('[data-route="mcp"]')
    capture("mcp", 'nav a[href="#lab"]')
    click('nav a[href="#lab"]')
    capture("lab", "#compare")
    click("#compare")
    capture("compare", "#scan")
    click("#scan")
    capture("inspected")
    assert "Blocked" in page.inner_text("#hash")
    assert "REDACTED" in page.inner_text("#result")
    page.fill("#memo", "<!-- <img src=x onerror=alert(1)> -->")
    click("#scan")
    assert page.locator("#result img").count() == 0
    (out / "targets.json").write_text(json.dumps(targets))
    for width in (320, 390, 768, 1024, 1280):
        page.set_viewport_size({"width": width, "height": 900})
        for section in ("simulator", "policy", "lab", "architecture"):
            click(f'nav a[href="#{section}"]')
            page.wait_for_timeout(120)
            if width == 390:
                capture("mobile-"+section)
            if page.evaluate("document.body.scrollWidth") > width:
                errors.append(f"{section} overflows at {width}")
    assert not errors, errors
    browser.close()
server.shutdown()
