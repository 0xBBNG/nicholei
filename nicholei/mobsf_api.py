"""Small MobSF REST API client: upload -> scan -> report_json."""

from __future__ import annotations

from pathlib import Path


class MobSFError(RuntimeError):
    pass


class MobSFClient:
    def __init__(self, url: str, api_key: str, verify: bool = True, proxy: str | None = None, log=None):
        import requests

        if not api_key:
            raise MobSFError("MobSF API key missing (--mobsf-key, MOBSF_API_KEY env var or config mobsf.api_key)")
        self.base = url.rstrip("/")
        self.log = log
        self.s = requests.Session()
        self.s.verify = verify
        if proxy:
            self.s.proxies = {"http": proxy, "https": proxy}
        self.s.headers.update({"Authorization": api_key, "X-Mobsf-Api-Key": api_key})

    def _post(self, endpoint: str, data=None, files=None, timeout: int = 120) -> dict:
        import requests

        try:
            r = self.s.post(f"{self.base}{endpoint}", data=data, files=files, timeout=timeout)
        except requests.RequestException as e:
            raise MobSFError(f"{endpoint}: {e}") from None
        try:
            body = r.json()
        except ValueError:
            body = None
        if r.status_code != 200 or not isinstance(body, dict):
            snippet = (r.text or "")[:300].replace("\n", " ")
            raise MobSFError(f"{endpoint}: HTTP {r.status_code}: {snippet}")
        if "error" in body and len(body) <= 2:
            raise MobSFError(f"{endpoint}: {body['error']}")
        return body

    def upload(self, path: str | Path) -> dict:
        p = Path(path)
        with open(p, "rb") as fh:
            return self._post("/api/v1/upload", files={"file": (p.name, fh, "application/octet-stream")}, timeout=600)

    def scan(self, hash_: str, upload_info: dict | None = None, rescan: bool = False) -> dict:
        data = {"hash": hash_, "re_scan": 1 if rescan else 0}
        if upload_info:
            data.update({k: upload_info[k] for k in ("scan_type", "file_name") if k in upload_info})
        return self._post("/api/v1/scan", data=data, timeout=3600)

    def report_json(self, hash_: str) -> dict:
        body = self._post("/api/v1/report_json", data={"hash": hash_}, timeout=300)
        if body.get("report") == "Report not Found":
            raise MobSFError("report not found")
        return body

    def fetch_report(self, app: str | None = None, hash_: str | None = None, rescan: bool = False) -> dict:
        upload_info = None
        if app:
            if self.log:
                self.log.info(f"uploading {app} to MobSF {self.base}")
            upload_info = self.upload(app)
            hash_ = upload_info.get("hash")
        if not hash_:
            raise MobSFError("need an app (-a) or --hash to fetch a MobSF report")
        if not rescan:
            try:
                return self.report_json(hash_)
            except MobSFError:
                pass
        if self.log:
            self.log.info(f"running MobSF static analysis for {hash_} (this can take a few minutes)")
        self.scan(hash_, upload_info, rescan)
        return self.report_json(hash_)
