"""Record the tour against the real static workspace with an on-screen guide."""
from functools import partial
from http.server import SimpleHTTPRequestHandler, ThreadingHTTPServer
from threading import Thread
from time import monotonic
from pathlib import Path
from playwright.sync_api import sync_playwright

server = ThreadingHTTPServer(("127.0.0.1", 0), partial(SimpleHTTPRequestHandler, directory="web"))
Thread(target=server.serve_forever, daemon=True).start()
with sync_playwright() as pw:
    b = pw.chromium.launch(channel="chrome")
    size = {"width": 1440, "height": 810}
    ctx = b.new_context(viewport=size, record_video_size=size, record_video_dir="raw")
    t = ctx.new_page()
    t.goto(f"http://127.0.0.1:{server.server_port}")
    t.evaluate("document.fonts.ready")
    t.evaluate("""() => {
      const guide=document.createElement('div');
      guide.id='guide';
      guide.innerHTML='<div id="guideText"></div><div id="progress"></div><svg width="36" height="40" id="pointer"><path d="M3 3L32 22L17 24L11 36Z" fill="#713cf7" stroke="white" stroke-width="2.4" stroke-linejoin="round"/></svg>';
      document.body.append(guide);
    }""")
    t.add_style_tag(content="""
      #guide{pointer-events:none;position:fixed;inset:0;z-index:10000}
      #guideText{position:fixed;bottom:0;left:0;width:100%;height:82px;background:#101d37;
        display:flex;align-items:center;justify-content:center;gap:22px;color:white;font-size:24px;letter-spacing:-.6px}
      #guideText strong{color:#afcaff;font-size:16px;letter-spacing:1.4px}
      #progress{position:fixed;bottom:0;left:0;height:5px;background:#7ea2ff;width:100%;transform-origin:left;animation:timeline 56s linear}
      @keyframes timeline{from{transform:scaleX(0)}to{transform:scaleX(1)}}
      #pointer{position:fixed;left:0;top:0;transform:translate(985px,329px);
        transition:transform .72s cubic-bezier(.32,.05,.16,1);filter:drop-shadow(0 3px 4px #15173844)}
    """)
    start = monotonic()
    def at(second):
        t.wait_for_timeout(max(0, (start+second-monotonic())*1000))
    def caption(section, line):
        t.evaluate("""([k,v])=>{
          const el=document.querySelector('#guideText');
          el.replaceChildren();
          const tag=document.createElement('strong');
          tag.textContent=k; el.append(tag,document.createTextNode(v));
          el.animate([{opacity:.65},{opacity:1}],{duration:260});
        }""",[section,line])
    def point(x,y):
        t.evaluate("([x,y])=>document.querySelector('#pointer').style.transform='translate('+x+'px,'+y+'px)'",[x,y])
        t.mouse.move(x,y)
    def tap(sel):
        el=t.locator(sel).first
        box=el.bounding_box()
        x,y=box["x"]+box["width"]*.58,box["y"]+box["height"]*.59
        point(x,y)
        t.wait_for_timeout(800)
        t.evaluate("""()=>document.querySelector('#pointer').animate([{scale:'1'},{scale:'.77'},{scale:'1'}],{duration:290})""")
        el.click()
    caption("01    SIMULATE","Ten agents each request $2. What happens at a $10 daily limit?")
    at(2.6); tap("#run")
    at(4.2); point(334,387)
    at(6.6); caption("01    SIMULATE","Five requests reserve the full $10. The next five are blocked.")
    at(9.3); tap('[data-filter="Blocked"]')
    at(11.1); caption("02    INSPECT","Open the first blocked request to see how much was left.")
    at(12.4); tap("tbody button")
    at(16.6); t.keyboard.press("Escape")
    at(17); caption("03    ADJUST","Raise the daily limit to $14. Two more requests now fit.")
    point(1030,468);at(18)
    t.focus("#cap")
    point(1097,468)
    for i in range(8):
        t.keyboard.press("ArrowRight")
        t.wait_for_timeout(105)
    assert t.inner_text("#yes")=="7"
    at(20);point(260,481)
    at(22);caption("04    CONFIGURE","Set the same limit in the policy builder and check the TOML preview.")
    tap('nav a[href="#policy"]')
    at(24);tap("#day")
    t.keyboard.press("Control+a")
    t.keyboard.type("14",delay=220)
    at(26);point(967,406)
    at(28);caption("04    CONFIGURE","Download the unsigned policy. Review and sign it on a trusted host.")
    at(29)
    with t.expect_download() as d:
        tap("#save")
    assert d.value.suggested_filename=="policy.toml"
    at(32);caption("05    TEST","Compare the new tool description with its pinned version.")
    tap('nav a[href="#lab"]')
    at(34);tap("#compare")
    at(36);caption("05    TEST","The hashes differ. Now inspect a memo for hidden instructions.")
    at(37);tap("#scan")
    at(39);point(1197,630)
    at(41);caption("06    TRACE","Follow the private proxy from policy checks to budget reservation.")
    tap('nav a[href="#architecture"]')
    at(42.3);tap("#pause")
    at(43.3);tap("#steps button:nth-child(2)")
    at(45.4);tap("#steps button:nth-child(3)")
    at(47);caption("06    TRACE","Only admitted requests reach the provider. Reported usage settles later.")
    at(47.4);tap("#steps button:nth-child(4)")
    at(49.4);tap("#steps button:nth-child(5)")
    at(52);caption("SOVEREIGN SPEND","Simulate here. Run the proxy and ledger on your own infrastructure.")
    tap('nav a[href="#simulator"]')
    at(53.8);point(1439,809)
    at(56.5)
    video=t.video
    ctx.close()
    video.save_as("tour.webm")
    b.close()
server.shutdown()
