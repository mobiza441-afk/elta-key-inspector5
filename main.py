import ipaddress, re, socket
from urllib.parse import urljoin, urlparse
import httpx
from fastapi import FastAPI
from fastapi.responses import HTMLResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, HttpUrl

app = FastAPI(title="Delta Key Link Inspector")
app.mount("/static", StaticFiles(directory="static"), name="static")
ALLOWED_START_HOSTS = {"auth.platorelay.com"}
MAX_REDIRECTS, MAX_BODY, TIMEOUT = 8, 1_500_000, 12.0

class InspectRequest(BaseModel):
    url: HttpUrl

def validate_public_url(url):
    p = urlparse(url)
    if p.scheme != "https" or not p.hostname or p.username or p.password:
        raise ValueError("อนุญาตเฉพาะ URL HTTPS ที่ถูกต้อง")
    host = p.hostname.lower().rstrip(".")
    if host == "localhost" or host.endswith((".localhost", ".local", ".internal")):
        raise ValueError("ไม่อนุญาตให้เข้าถึงโฮสต์ภายใน")
    try:
        infos = socket.getaddrinfo(host, 443, type=socket.SOCK_STREAM)
    except socket.gaierror:
        raise ValueError("ไม่สามารถค้นหา IP ของโดเมนได้")
    ips = {ipaddress.ip_address(x[4][0]) for x in infos}
    if not ips or any(not ip.is_global for ip in ips):
        raise ValueError("โดเมนชี้ไปยัง IP ที่ไม่ใช่สาธารณะ จึงถูกบล็อก")
    return host

def find_visible_keys(body):
    patterns = [
        r'''(?i)(?:key|access[_-]?key|license[_-]?key|token)["']?\s*[:=]\s*["']([A-Za-z0-9._-]{8,200})''',
        r'''(?i)(?:key|access[_-]?key|license[_-]?key)\s*[:=]\s*([A-Za-z0-9._-]{8,200})'''
    ]
    found = []
    for pat in patterns:
        for value in re.findall(pat, body):
            if value not in found and value.lower() not in {"undefined","null","your_key_here","example_key","test_key"}:
                found.append(value)
    return found[:20]

async def inspect_chain(start):
    current, hops = start, []
    async with httpx.AsyncClient(timeout=TIMEOUT, follow_redirects=False,
        headers={"User-Agent":"DeltaKeyInspector/1.0","Accept":"text/html,application/json,text/plain,*/*"}) as client:
        for _ in range(MAX_REDIRECTS + 1):
            host = validate_public_url(current)
            response = await client.get(current)
            hops.append({"url":current,"status":response.status_code,"host":host,"location":response.headers.get("location")})
            if response.status_code in (301,302,303,307,308):
                location = response.headers.get("location")
                if not location: break
                current = urljoin(current, location)
                continue
            body = response.content[:MAX_BODY].decode(response.encoding or "utf-8", errors="replace")
            return response, body, hops, len(response.content) > MAX_BODY
    raise ValueError("Redirect มากเกินกำหนดหรือปลายทางไม่สมบูรณ์")

@app.get("/", response_class=HTMLResponse)
async def home():
    return open("static/index.html", encoding="utf-8").read()

@app.post("/api/inspect")
async def inspect(req: InspectRequest):
    start = str(req.url)
    host = (urlparse(start).hostname or "").lower()
    if host not in ALLOWED_START_HOSTS:
        return {"ok":False,"error":"เวอร์ชันนี้รับเฉพาะ auth.platorelay.com"}
    try:
        response, body, hops, truncated = await inspect_chain(start)
        low = body.lower()
        signals = []
        if "captcha" in low: signals.append("พบคำว่า CAPTCHA")
        if "cloudflare" in low: signals.append("พบข้อความหรือทรัพยากร Cloudflare")
        if "window.open" in low or "popunder" in low: signals.append("พบโค้ดที่อาจเปิดหน้าต่างใหม่")
        keys = find_visible_keys(body)
        return {"ok":True,"final_url":str(response.url),"http_status":response.status_code,
            "content_type":response.headers.get("content-type",""),"redirects":hops,
            "key_candidates":keys,"key_found":bool(keys),"signals":signals,"truncated":truncated,
            "note":"ตรวจเฉพาะข้อความที่เซิร์ฟเวอร์ส่งกลับมา ไม่รัน JavaScript และไม่ข้าม CAPTCHA, login, payment, timer หรือขั้นตอนอนุญาตสิทธิ์"}
    except (ValueError, httpx.HTTPError) as e:
        return {"ok":False,"error":str(e)}
