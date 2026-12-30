"""Exercise the installed host. Never follow redirects to the synthetic callback."""
import base64
import hashlib
import html
import json
import os
import re
import secrets
import urllib.error
import urllib.parse as url
import urllib.request as http
from http.cookiejar import CookieJar
from pathlib import Path

BASE = "http://localhost:5002"
APP = os.environ["APP_ID"]
CALLBACK = "https://client.example.test/callback"


class LocalOnly(http.HTTPRedirectHandler):
    def redirect_request(self, *args):
        return None


client = http.build_opener(LocalOnly(), http.HTTPCookieProcessor(CookieJar()))


def request(path, *, method=None, body=None, headers=None, status=200):
    path = path.removeprefix(BASE)
    assert path.startswith("/") and not path.startswith("//")
    req = http.Request(BASE + path, data=body, headers=headers or {}, method=method)
    try:
        response = client.open(req, timeout=10)
    except urllib.error.HTTPError as error:
        response = error
    with response:
        if response.status != status:
            raise RuntimeError(f"{path.split('?')[0]} returned {response.status}, expected {status}")
        return response.headers.get("Location"), response.read()


def manage(path, body, method="POST", bearer=None):
    headers = {"Content-Type": "application/json", "X-ServiceMantle-Request": "1"}
    if bearer:
        headers["Authorization"] = "Bearer " + bearer
    return request("/api/admin/" + path, method=method, body=json.dumps(body).encode(), headers=headers)[1]


def token(status=200, **fields):
    fields.update(client_id=APP, client_secret=os.environ["APP_SECRET"])
    return json.loads(request("/oauth2/token", body=url.urlencode(fields).encode(), status=status)[1])


def main():
    credentials = dict(username="smoke_admin", password=os.environ["ADMIN_PASSWORD"])
    admin = json.loads(manage("session/bearer/login", credentials))["accessToken"]
    app = f"apps/{APP}/"
    manage(app + "audience-mode", dict(mode="PerApplication"), "PUT", admin)
    manage(app + "oidc/redirect-uris", dict(kind="Redirect", uris=[CALLBACK]), "POST", admin)
    manage(app + "oidc-policy", dict(clientType="Confidential", allowAuthorizationCode=True,
           allowRefreshToken=True, allowedScopes=["openid", "profile", "offline_access"]), "PUT", admin)

    verifier = secrets.token_urlsafe(48)
    challenge = base64.urlsafe_b64encode(hashlib.sha256(verifier.encode()).digest()).decode().rstrip("=")
    state = secrets.token_urlsafe(32)
    params = dict(client_id=APP, redirect_uri=CALLBACK, response_type="code",
                  scope="openid profile offline_access", code_challenge_method="S256",
                  code_challenge=challenge, nonce=secrets.token_urlsafe(32), state=state)
    login, _ = request("/oauth2/authorize?" + url.urlencode(params), status=302)
    assert url.urlsplit(login).path == "/oauth2/login"
    _, page = request(login)
    fields = {k: html.unescape(v) for k, v in re.findall(
        r'type="hidden" name="([^"]+)" value="([^"]+)"', page.decode())}
    assert "login_handle" in fields
    fields.update(action="login", **credentials)
    callback, _ = request("/oauth2/login", status=302, headers={"Origin": BASE},
                          body=url.urlencode(fields).encode())
    assert callback.startswith(CALLBACK + "?")
    query = url.parse_qs(url.urlsplit(callback).query)
    assert query["state"] == [state]
    issued = token(grant_type="authorization_code", code=query["code"][0],
                   redirect_uri=CALLBACK, code_verifier=verifier)
    assert issued["access_token"] and issued["id_token"] and issued["refresh_token"]
    Path("/tmp/access_token").write_text(issued["access_token"])
    refresh = dict(grant_type="refresh_token", refresh_token=issued["refresh_token"])
    rotated = token(**refresh)
    assert rotated["refresh_token"] and rotated["refresh_token"] != issued["refresh_token"]
    replay = token(400, **refresh)
    if replay.get("error") != "invalid_grant" or "access_token" in replay:
        raise RuntimeError("consumed refresh token replay was accepted")


if __name__ == "__main__":
    main()
