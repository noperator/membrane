"""Exercise the real handler hooks without installing mitmproxy on the host."""
import json
from pathlib import Path
import runpy
from types import SimpleNamespace
import unittest
from unittest.mock import MagicMock, mock_open, patch


def load(allow, deny=()):
    modules = {name: MagicMock() for name in (
        "mitmproxy", "mitmproxy.net.tls", "mitmproxy.proxy", "mitmproxy.proxy.layers",
        "mitmproxy.proxy.layers.http", "mitmproxy.proxy.layers.tls", "mitmproxy.proxy.utils")}
    modules["mitmproxy"].http.Response.make.side_effect = lambda status, *_: status
    policy = json.dumps({"allow": allow, "deny": deny})
    with patch.dict("sys.modules", modules), patch("builtins.open", mock_open(read_data=policy)):
        return runpy.run_path(str(Path(__file__).resolve().parents[1] / "docker/handler/addon.py"))["request"]


def status(request, path, method="POST"):
    flow = SimpleNamespace(
        request=SimpleNamespace(path=path, method=method, pretty_host="example.org", http_version="HTTP/2"),
        server_conn=SimpleNamespace(peername=None, address=("192.0.2.1", 443)), response=None)
    request(flow)
    return flow.response or 200


class Paths(unittest.TestCase):
    # Existing rules depend on decoded prefixes, segment boundaries and absolute
    # paths overriding the URL base. Globs must not change any of these.
    def test_prefix(self):
        request = load([dict(type="url", host="example.org", path="/v1/", http=[
            dict(paths=[dict(path="messages/"), dict(path="/models")])])])
        for path in ("/v1/messages", "/v1/messages/", "/v1/messages/id?x=/../",
                     "/models/1", "/v1//%256dessages", "/other/../models"):
            self.assertEqual(status(request, path), 200, path)
        for path in ("/v1/messages2", "/v1/models", "/models/../admin", "/v1?x=/messages"):
            self.assertEqual(status(request, path), 403, path)

    # An encoded or normalized alias must neither grant a POST nor evade
    # a deny when another source permits every request to the same host.
    def test_glob(self):
        rule = dict(type="url", host="example.org", path="/base/", http=[
            dict(methods=["POST"], paths=[dict(path="*/items", glob=True),
                                         dict(path="/*/*/git-upload-pack", glob=True)])])
        allow = load([rule])
        deny = load([dict(type="host", host="example.org")], [rule])
        for path in ("/owner/repo/git-upload-pack", "/owner/repo.git/git-upload-pack",
                     "/A.1_~/a-b/git-upload-pack?next=%2f../", "/base/one/items"):
            self.assertEqual(status(allow, path), 200, path)
            self.assertEqual(status(deny, path), 403, path)
            self.assertEqual(status(deny, path, "GET"), 200, path)
        for path in ("/", "/owner/repo/git-receive-pack", "/owner/repo/git-upload-pack/extra",
                     "/owner/repo/extra/git-upload-pack", "/repo/git-upload-pack",
                     "/one/items", "/base/one/items2", "/base/one/items/child"):
            self.assertEqual(status(allow, path), 403, path)
            self.assertEqual(status(deny, path), 200, path)
        for path in ("/owner//git-upload-pack", "/owner//repo/git-upload-pack",
                     "/owner/repo/git-upload-pack/", "/owner/../git-upload-pack",
                     "/owner/./repo/git-upload-pack", "/o%2fr/git-upload-pack",
                     "/o%252Fr/git-upload-pack", "/o/r/%67it-upload-pack",
                     "/o/r%5c/git-upload-pack", r"/o/r\x/git-upload-pack",
                     "/o/r;param/git-upload-pack", "/o/%zz/git-upload-pack",
                     "/o/%/git-upload-pack", "/o/répo/git-upload-pack"):
            self.assertEqual(status(allow, path), 403, path)
            self.assertEqual(status(deny, path), 403, path)

    # A broader glob must not undo a plain veto, and a literal star in
    # an existing untagged path must never acquire wildcard privileges.
    def test_mixed_rules(self):
        request = load([dict(type="url", host="example.org", http=[dict(
            paths=[dict(path="/a/*/read", glob=True), dict(path="/b/*/read")])])],
            [dict(type="url", host="example.org", path="/a/private")])
        self.assertEqual(status(request, "/a/public/read"), 200)
        self.assertEqual(status(request, "/a/private/read"), 403)
        self.assertEqual(status(request, "/b/public/read"), 403)
        self.assertEqual(status(request, "/b/*/read/child"), 200)


if __name__ == "__main__":
    unittest.main()
