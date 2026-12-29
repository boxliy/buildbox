import os
import re
from urllib.error import HTTPError
from urllib.parse import quote, urlsplit
from urllib.request import HTTPRedirectHandler, Request, build_opener

from .core import canonical, parse, read, require


class NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, *args):
        return None


def request(url, token=None, body=None):
    require(urlsplit(url).scheme == "https", "HTTPS required")
    headers = {"Accept": "application/json", "Content-Type": "application/json"}
    if token:
        headers["Authorization"] = f"Bearer {token}"
    data = canonical(body).encode() if body is not None else None
    with build_opener(NoRedirect).open(Request(url, data, headers), timeout=90) as response:
        payload = response.read(64 * 1024 * 1024 + 1)
        require(len(payload) <= 64 * 1024 * 1024, "oversize response")
        return parse(payload) if payload else {}


class Hawk:
    def __init__(self, identity, stage):
        self.base = os.environ["HAWK_BASE_URL"].rstrip("/") + "/api/v1/buildbox/"
        self.identity = identity
        self.stage = stage
        if stage == "validation":
            require(re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.:-]{0,127}", identity), "invalid validation id")
            self.scope = f"validations/{identity}/"
        else:
            require(re.fullmatch("[0-9]+", identity), "invalid run id")
            self.scope = f"runs/{identity}/"
        self.exchange()

    def exchange(self):
        proof = read(os.environ["GITHUB_EVENT_PATH"])["inputs"]["dispatch_proof"]
        require(re.fullmatch("[a-f0-9]{64}", proof), "invalid dispatch proof")
        print(f"::add-mask::{proof}")
        url = os.environ["ACTIONS_ID_TOKEN_REQUEST_URL"]
        url += ("&" if "?" in url else "?") + "audience=" + quote(os.environ["HAWK_OIDC_AUDIENCE"], safe="")
        oidc = request(url, os.environ["ACTIONS_ID_TOKEN_REQUEST_TOKEN"])["value"]
        body = dict(oidcToken=oidc, dispatchProof=proof)
        endpoint = "auth/exchange"
        if self.stage == "validation":
            endpoint = self.scope + endpoint
        else:
            body.update(runId=self.identity, stage=self.stage)
        result = request(self.base + endpoint, body=body)
        if self.stage != "validation":
            require(result["stage"] == self.stage, "wrong stage credential")
        self.token = result["token"]
        require(re.fullmatch(r"\S+", self.token), "invalid credential")
        print(f"::add-mask::{self.token}")

    def call(self, endpoint, body=None):
        url = self.base + self.scope + endpoint
        try:
            return request(url, self.token, body)
        except HTTPError as error:
            error.close()
            if self.stage != "finalize" or error.code != 401:
                raise
            self.exchange()
            return request(url, self.token, body)
