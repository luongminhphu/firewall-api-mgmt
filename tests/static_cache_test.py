"""Cache tệp tĩnh: ?v=<băm> + import map + Cache-Control.
Chạy: bash tests/run_e2e.sh tests/static_cache_test.py
"""
import hashlib
import json
import pathlib
import re

import httpx

c = httpx.Client(base_url="http://localhost:8090")
FRONT = pathlib.Path(__file__).resolve().parent.parent / "frontend"
NO_CACHE = "no-cache, must-revalidate"
IMMUTABLE = "public, max-age=31536000, immutable"
passed = failed = 0


def check(name, cond, detail=""):
    global passed, failed
    passed, failed = passed + bool(cond), failed + (not cond)
    print(f"{'PASS' if cond else 'FAIL'} {name} {'' if cond else detail}")


def digest(rel):
    return hashlib.sha256((FRONT / rel).read_bytes()).hexdigest()[:12]


def cc(url, **kw):
    return c.get(url, **kw).headers.get("cache-control")


r = c.get("/")
html = r.text
check("index no-store", r.headers["cache-control"] == "no-store")
check("/index.html no-store", cc("/index.html") == "no-store")
m = re.search(r'<script type="importmap">(.*?)</script>', html, re.S)
imports = json.loads(m.group(1))["imports"] if m else {}
js = sorted(p.relative_to(FRONT).as_posix() for p in (FRONT / "js").rglob("*.js"))
check("import map đủ mọi tệp js, đúng băm", imports == {f"./{u}": f"./{u}?v={digest(u)}" for u in js}, imports)
check("url trong map tồn tại", imports and all(c.get(v[1:]).status_code == 200 for v in imports.values()))
first_module = min(html.find('rel="modulepreload"'), html.find('<script type="module"'))
check("import map đứng trước modulepreload và script module", m and m.start() < first_module)
check("modulepreload đủ, cùng URL", re.findall(r'rel="modulepreload" href="([^"]+)"', html) ==
      list(imports.values()))
check("main.js một URL duy nhất", f'src="js/main.js?v={digest("js/main.js")}"' in html)
for name in ("fonts.css", "theme.css", "styles.css"):
    check(f"{name} có ?v", f'href="{name}?v={digest(name)}"' in html)

for url in ("js/main.js", "js/pages/block.js", "styles.css"):
    good = f"/{url}?v={digest(url)}"
    res = c.get(good)
    check(f"{url} v đúng → immutable", res.headers["cache-control"] == IMMUTABLE, res.headers["cache-control"])
    res = c.get(good, headers={"If-None-Match": res.headers["etag"]})
    check(f"{url} 304 v đúng → immutable", res.status_code == 304 and res.headers["cache-control"] == IMMUTABLE)
    check(f"{url} v sai → no-cache", cc(f"/{url}?v=000000000000") == NO_CACHE)
    check(f"{url} không v → no-cache", cc(f"/{url}") == NO_CACHE)
check("v của tệp khác → no-cache", cc(f"/js/api.js?v={digest('js/util.js')}") == NO_CACHE)
check("404 → no-cache", cc("/js/khong-co.js?v=abc") == NO_CACHE and cc("/assets/fonts/x.woff2") == NO_CACHE)
check("woff2 → 7 ngày", cc("/assets/fonts/firasans-400-latin.woff2") == "public, max-age=604800")
check("API không đổi", cc("/api/health?v=abc") is None)

print(f"\n{passed} passed, {failed} failed")
raise SystemExit(1 if failed else 0)
