"""Exercise a disposable, running LogDetector test instance with Python 3 and no packages."""
import http.cookiejar
import json
import re
import secrets
import sys
import time
from pathlib import Path
import urllib.error
import urllib.parse
import urllib.request

base = sys.argv[1].rstrip("/")
assert base.startswith(("http://127.0.0.1:", "http://localhost:")), "Use an isolated local test instance."
password = "Check9" + secrets.token_hex(12)

class Client:
    def __init__(self):
        self.http = urllib.request.build_opener(
            urllib.request.ProxyHandler({}),
            urllib.request.HTTPCookieProcessor(http.cookiejar.CookieJar()))
        self.email = secrets.token_hex(8) + "@example.test"
        self.get("/Account/Register")
        self.post("/Account/Register", Email=self.email, Password=password,
                  ConfirmPassword=password, FirstName="Test", LastName="User")
        assert self.url.endswith("/Projects"), self.url

    def call(self, url, data=None, expected=200):
        try:
            response = self.http.open(base + url, data, timeout=20)
        except urllib.error.HTTPError as error:
            response = error
        body = response.read().decode("utf-8-sig")
        assert response.code == expected, (url, response.code, body[:250])
        self.url = response.geturl()
        match = re.search('name="__RequestVerificationToken"[^>]+value="([^"]+)"', body)
        if match:
            self.token = match[1]
        return body

    def get(self, url, expected=200):
        return self.call(url, expected=expected)

    def post(self, url, expected=200, **fields):
        fields["__RequestVerificationToken"] = self.token
        return self.call(url, urllib.parse.urlencode(fields).encode(), expected)

    def upload(self, url, filename, data, expected=202):
        boundary = secrets.token_hex(20)
        fields = f'--{boundary}\r\nContent-Disposition: form-data; name="logFile"; filename="{filename}"\r\n'
        body = (fields + 'Content-Type: text/plain\r\n\r\n').encode() + data + f'\r\n--{boundary}--\r\n'.encode()
        req = urllib.request.Request(base + url, data=body, headers={
            "Content-Type": "multipart/form-data; boundary=" + boundary, "X-CSRF-TOKEN": self.token})
        try:
            result = self.http.open(req, timeout=20)
        except urllib.error.HTTPError as error:
            result = error
        assert result.code == expected, (result.code, result.read()[:150])

    def create(self, name):
        self.post("/Projects/Create", name=name)
        return self.url.split("/p/")[1].split("/")[0]

owner, member, outsider = Client(), Client(), Client()
a, b = owner.create("Web 1"), owner.create("Web 2")
pa, pb = "/p/" + a + "/", "/p/" + b + "/"
owner.post("/Projects/Grant/" + a, email=member.email, role="Moderator")
owner.post("/Projects/Grant/" + b, email=member.email, role="Viewer")
assert "Moderator" in member.get(pa + "Index")
assert "Viewer" in member.get(pb + "Index")
outsider.get(pa + "Rows", 403)
member.post(pb + "Upload", 403, sample=True)
member.post("/Projects/Grant/" + a, 403, email=outsider.email, role="Viewer")
assert not json.loads(owner.get(pa + "Summary"))["points"]
print("PASS registration, roles and membership")
file = json.loads(member.post(pa + "Upload", 202, sample=True))["id"]
for attempt in range(60):
    body = owner.get(pa + "Files")
    if "Complete" in body or "Failed" in body:
        break
    time.sleep(.15)
assert "9 requests" in body and "5 detections" in body, body[:1000]
overview = json.loads(owner.get(pa + "Summary"))
assert overview["high"] == 4 and sum(x["requests"] for x in overview["points"]) == 9, overview
assert sum(x["detections"] for x in overview["points"]) == 5
assert len(owner.get(pa + "Export?severity=High").splitlines()) == 5
assert len(owner.get(pa + "Export?kind=activity").splitlines()) == 25
assert len(owner.get(pb + "Export").splitlines()) == 1
rows = member.get(pa + "Rows?severity=High")
item = re.search('data-id="([0-9]+)"', rows)[1]
assert "Finding #" in owner.get(pa + "Detail?id=" + item)
owner.get(pb + "Detail?id=" + item, 404)
owner.post(pb + "Resolve", 404, id=item, resolved=True)
member.post(pa + "Resolve", id=item, resolved=True)
assert json.loads(owner.get(pa + "Summary"))["high"] == 3
member.post(pa + "Resolve", id=item, resolved=False)
print("PASS import, aggregation, CSV, cross-project isolation, resolve and reopen")
fixture = Path(__file__).resolve().parents[1] / "LogDetector" / "Samples" / "Web2.log"
owner.upload(pb + "Upload", "empty.log", b"", 400)
owner.upload(pb + "Upload", fixture.name, fixture.read_bytes())
for attempt in range(60):
    body = owner.get(pb + "Files")
    if "Complete" in body or "Failed" in body:
        break
    time.sleep(.15)
assert "Complete" in body and "1 skipped" in body
full = json.loads(member.get(pb + "Summary"))["points"]
hour = json.loads(member.get(pb + "Summary?hours=1"))["points"]
assert sum(x["requests"] for x in full) == 1000
assert hour[-1]["end"] - hour[0]["start"] == 3600000
assert 0 < sum(x["requests"] for x in hour) < 1000
assert len(member.get(pb + "Export").splitlines()) > 21
assert 'data-id="' in member.get(pb + "Rows?page=2")
assert len(owner.get(pa + "Export").splitlines()) == 6
print("PASS multipart upload, skipped line, 1-hour range, pagination and viewer CSV")
member.post(pa + "Block", ip="192.0.2.1", reason="Test listing")
block = re.search('data-unblock="([0-9]+)"', owner.get(pa + "Blocks"))[1]
assert "192.0.2.1" not in owner.get(pb + "Blocks")
member.post(pa + "Unblock", id=block)
member.post(pa + "DeleteFile", 403, id=file)
assert "401" in owner.get(pa + "Feed")
owner.post(pa + "DeleteFile", id=file)
assert not json.loads(owner.get(pa + "Summary"))["points"]
assert len(owner.get(pa + "Export").splitlines()) == 1
assert "401" not in owner.get(pa + "Feed")
page = owner.get("/Projects/Manage/" + a)
uid = re.search('name="userId" value="([^"]+)"', page)[1]
owner.post("/Projects/Revoke/" + a, userId=uid)
member.get(pa + "Index", 403)
member.get(pb + "Index")
owner.post("/Projects/Delete/" + a, confirm="Web 1")
owner.post("/Projects/Delete/" + b, confirm="Web 2")
member.get(pb + "Index", 403)
owner.post("/Account/Logout")
owner.get("/Account/Login")
owner.post("/Account/Login", Email=owner.email, Password=password)
assert owner.url.endswith("/Projects")
print("PASS blocklist, deletion, revocation and sign-in")
