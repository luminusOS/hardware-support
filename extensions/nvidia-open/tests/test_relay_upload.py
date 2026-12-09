import base64
import hashlib
import importlib.util
import json
import os
import subprocess
import sys
import tempfile
import threading
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from unittest.mock import patch

ENTRY = Path(__file__).resolve().parents[1] / "bin/relay-upload.py"
SPEC = importlib.util.spec_from_file_location("relay_upload", ENTRY)
client = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(client)

MIB = 1024 * 1024
REQUEST_TOKEN = "request-token-private"


class RelayHandler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def do_GET(self):
        self.server.oidc_requests.append((self.path, dict(self.headers)))
        if self.server.oidc_failure:
            self.send_response(401)
            self.end_headers()
            self.wfile.write(REQUEST_TOKEN.encode())
            return
        payload = base64.urlsafe_b64encode(
            json.dumps({"jti": str(len(self.server.jwt_tokens))}).encode()
        ).rstrip(b"=").decode()
        jwt = f"header.{payload}.signature"
        self.server.jwt_tokens.append(jwt)
        self.send_response(200)
        self.end_headers()
        self.wfile.write(json.dumps({"value": jwt}).encode())

    def handle_request(self):
        length = int(self.headers.get("Content-Length", "0"))
        body = self.rfile.read(length)
        self.server.requests.append((self.command, self.path, dict(self.headers), body))
        if self.server.on_request:
            self.server.on_request(self.path)
        status = 201
        if self.server.failure and self.server.failure[0] in self.path:
            status = self.server.failure[1]
            response = {"error": {"code": "digest_mismatch",
                                  "message": "secret-token " + REQUEST_TOKEN + " "
                                  + self.headers.get("Authorization", "")}}
        elif self.path.endswith("/init"):
            init = json.loads(body)
            self.server.init = init
            response = {"upload_id": self.server.upload_id, "part_size": init["part_size"],
                        "part_count": (init["total_bytes"] + init["part_size"] - 1) // init["part_size"],
                        "max_part_bytes": 50 * MIB}
        elif "/parts/" in self.path:
            response = {"part_sha256": hashlib.sha256(body).hexdigest(), "byte_length": len(body)}
        else:
            response = {"archive_sha256": self.headers.get("X-Archive-Sha256")
                        or self.server.init["archive_sha256"], "archive_size":
                        len(body) if body else self.server.init["total_bytes"],
                        "archive_key": "candidates/1/2/3/candidate.tar",
                        "receipt_key": "candidates/1/2/3/receipt.json"}
            if self.server.response_override is not None:
                response = self.server.response_override(response)
        self.send_response(status)
        if status == 302:
            self.send_header("Location", "/stolen")
        self.end_headers()
        self.wfile.write(json.dumps(response).encode())

    do_POST = handle_request
    do_PUT = handle_request


class RelayUploadTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.path = Path(self.temp.name) / "candidate.tar"
        self.server = ThreadingHTTPServer(("127.0.0.1", 0), RelayHandler)
        self.server.requests = []
        self.server.failure = None
        self.server.on_request = None
        self.server.upload_id = "id+safe="
        self.server.oidc_requests = []
        self.server.jwt_tokens = []
        self.server.oidc_failure = False
        self.server.response_override = None
        thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        thread.start()
        self.addCleanup(self.server.server_close)
        self.addCleanup(self.server.shutdown)
        self.url = f"http://127.0.0.1:{self.server.server_port}"
        self.tokens = iter(f"token-{i}" for i in range(20))

    def upload(self, **kwargs):
        return client.upload(self.path, self.url, lambda: next(self.tokens),
                             allow_local_http=True, **kwargs)

    def test_multipart_three_parts_distinct_tokens_and_reassembly(self):
        raw = bytes(range(256)) * ((10 * MIB + 10240) // 256)
        self.path.write_bytes(raw)
        result = self.upload(part_size=5 * MIB, max_single_put_bytes=5 * MIB)
        requests = self.server.requests
        self.assertEqual(len(requests), 5)
        self.assertEqual(len({headers["Authorization"] for _, _, headers, _ in requests}), 5)
        parts = requests[1:4]
        self.assertEqual([(method, path) for method, path, _, _ in requests], [
            ("POST", "/v1/candidates/multipart/init"),
            ("PUT", "/v1/candidates/multipart/id%2Bsafe%3D/parts/1"),
            ("PUT", "/v1/candidates/multipart/id%2Bsafe%3D/parts/2"),
            ("PUT", "/v1/candidates/multipart/id%2Bsafe%3D/parts/3"),
            ("POST", "/v1/candidates/multipart/id%2Bsafe%3D/complete"),
        ])
        for index, (_, _, headers, body) in enumerate(requests):
            self.assertEqual(headers["Authorization"], f"Bearer token-{index}")
            self.assertEqual(headers["Content-Length"], str(len(body)))
        init_headers = requests[0][2]
        self.assertEqual(init_headers["Content-Type"], "application/json")
        self.assertNotIn("X-Archive-Sha256", init_headers)
        self.assertEqual(json.loads(requests[0][3]), {
            "archive_sha256": hashlib.sha256(raw).hexdigest(),
            "total_bytes": len(raw), "part_size": 5 * MIB})
        self.assertNotIn("Content-Type", requests[-1][2])
        self.assertNotIn("X-Part-Sha256", requests[-1][2])
        self.assertEqual(b"".join(r[3] for r in parts), raw)
        self.assertLess(len(parts[-1][3]), 5 * MIB)
        for _, _, headers, body in parts:
            self.assertEqual(headers["X-Part-Sha256"], hashlib.sha256(body).hexdigest())
            self.assertNotIn("X-Archive-Sha256", headers)
            self.assertNotIn("Content-Type", headers)
        self.assertEqual(result["archive_sha256"], hashlib.sha256(raw).hexdigest())
        self.assertEqual(result["archive_key"], "candidates/1/2/3/candidate.tar")
        self.assertEqual(result["receipt_key"], "candidates/1/2/3/receipt.json")

    def test_single_put(self):
        self.path.write_bytes(b"a" * 10240)
        result = self.upload()
        self.assertEqual(result["archive_key"], "candidates/1/2/3/candidate.tar")
        self.assertEqual(result["receipt_key"], "candidates/1/2/3/receipt.json")
        self.assertEqual(self.server.requests[0][0:2], ("PUT", "/v1/candidates"))
        self.assertEqual(len(self.server.requests), 1)
        _, _, headers, body = self.server.requests[0]
        self.assertEqual(headers["Authorization"], "Bearer token-0")
        self.assertEqual(headers["X-Archive-Sha256"], hashlib.sha256(body).hexdigest())
        self.assertEqual(headers["Content-Length"], "10240")
        self.assertNotIn("X-Part-Sha256", headers)
        self.assertNotIn("Content-Type", headers)

    def test_rejects_invalid_archive_and_receipt_keys(self):
        self.path.write_bytes(b"a" * 10240)
        cases = [
            ("archive_key", None), ("receipt_key", None),
            ("archive_key", ""), ("receipt_key", 1),
            ("archive_key", "candidates/01/2/3/candidate.tar"),
            ("archive_key", "candidates/1/2/3/candidate.tar\n"),
            ("receipt_key", "candidates/1/2/4/receipt.json"),
            ("receipt_key", "candidates/1/2/3/candidate.tar"),
            ("archive_key", "candidates/12345678901234567890/2/3/candidate.tar"),
        ]
        cases += [(key, f"candidates/{'/'.join(parts)}/{filename}")
                  for key, filename in (("archive_key", "candidate.tar"),
                                        ("receipt_key", "receipt.json"))
                  for parts in (["9223372036854775808", "2", "3"],
                                ["1", "9223372036854775808", "3"],
                                ["1", "2", "9223372036854775808"])]
        for multipart in (False, True):
            self.path.write_bytes(b"a" * (5 * MIB + 10240 if multipart else 10240))
            for key, value in cases:
                with self.subTest(multipart=multipart, key=key, value=value):
                    def alter(response, key=key, value=value):
                        if value is None:
                            response.pop(key)
                        else:
                            response[key] = value
                        return response
                    self.server.response_override = alter
                    self.tokens = iter(f"token-{i}" for i in range(20))
                    with self.assertRaises(client.UploadError):
                        self.upload(part_size=5 * MIB, max_single_put_bytes=5 * MIB)

    def test_accepts_maximum_signed_ids_in_both_upload_modes(self):
        maximum = "9223372036854775807"
        for multipart in (False, True):
            with self.subTest(multipart=multipart):
                self.path.write_bytes(b"a" * (5 * MIB + 10240 if multipart else 10240))
                def alter(response):
                    prefix = f"candidates/{maximum}/{maximum}/{maximum}/"
                    response["archive_key"] = prefix + "candidate.tar"
                    response["receipt_key"] = prefix + "receipt.json"
                    return response
                self.server.response_override = alter
                self.tokens = iter(f"token-{i}" for i in range(20))
                result = self.upload(part_size=5 * MIB, max_single_put_bytes=5 * MIB)
                self.assertEqual(result["archive_key"], f"candidates/{maximum}/{maximum}/{maximum}/candidate.tar")
                self.assertEqual(result["receipt_key"], f"candidates/{maximum}/{maximum}/{maximum}/receipt.json")

    def test_rejects_matching_overflow_ids_in_both_upload_modes(self):
        overflow = "9223372036854775808"
        for multipart in (False, True):
            self.path.write_bytes(b"a" * (5 * MIB + 10240 if multipart else 10240))
            for parts in ((overflow, "2", "3"), ("1", overflow, "3"), ("1", "2", overflow)):
                with self.subTest(multipart=multipart, parts=parts):
                    def alter(response, parts=parts):
                        prefix = "candidates/" + "/".join(parts) + "/"
                        response["archive_key"] = prefix + "candidate.tar"
                        response["receipt_key"] = prefix + "receipt.json"
                        return response
                    self.server.response_override = alter
                    self.tokens = iter(f"token-{i}" for i in range(20))
                    with self.assertRaises(client.UploadError):
                        self.upload(part_size=5 * MIB, max_single_put_bytes=5 * MIB)

    def test_invalid_files_and_url(self):
        self.path.write_bytes(b"a")
        with self.assertRaises(client.UploadError):
            self.upload()
        self.path.unlink()
        self.path.symlink_to("/dev/null")
        with self.assertRaises(client.UploadError):
            self.upload()
        self.path.unlink()
        with self.path.open("wb") as f:
            f.truncate(512 * MIB + 10240)
        with self.assertRaises(client.UploadError):
            self.upload()
        self.path.write_bytes(b"a" * 10240)
        with self.assertRaises(client.UploadError):
            client.upload(self.path, "http://example.com", lambda: "secret-token")
        self.assertFalse(self.server.requests)

    def test_redirect_and_conflict_do_not_leak_token(self):
        self.path.write_bytes(b"a" * 10240)
        for status in (302, 409):
            with self.subTest(status=status):
                self.server.failure = ("/v1/candidates", status)
                with self.assertRaises(client.UploadError) as error:
                    client.upload(self.path, self.url, lambda: "secret-token", allow_local_http=True)
                self.assertNotIn("secret-token", str(error.exception))
        self.assertEqual(len(self.server.requests), 2)
        self.assertFalse(any(path == "/stolen" for _, path, _, _ in self.server.requests))

    def test_complete_digest_failure_is_closed(self):
        self.path.write_bytes(b"a" * (10 * MIB + 10240))
        self.server.failure = ("/complete", 400)
        with self.assertRaises(client.UploadError) as error:
            self.upload(part_size=5 * MIB, max_single_put_bytes=5 * MIB)
        self.assertNotIn("secret-token", str(error.exception))
        self.assertEqual(len(self.server.requests), 5)

    def test_file_mutation_stops_before_completion(self):
        self.path.write_bytes(b"a" * (10 * MIB + 10240))
        def mutate(path):
            if "/parts/1" in path:
                with self.path.open("ab") as archive:
                    archive.write(b"x")
        self.server.on_request = mutate
        with self.assertRaises(client.UploadError):
            self.upload(part_size=5 * MIB, max_single_put_bytes=5 * MIB)
        self.assertFalse(any(path.endswith("/complete") for _, path, _, _ in self.server.requests))

    def test_oidc_provider_requests_audience_and_rejects_repeated_jti(self):
        payload = base64.urlsafe_b64encode(json.dumps({"jti": "same"}).encode()).rstrip(b"=").decode()
        jwt = f"a.{payload}.c"
        env = {"ACTIONS_ID_TOKEN_REQUEST_URL": "https://oidc.example/token?existing=1",
               "ACTIONS_ID_TOKEN_REQUEST_TOKEN": "secret-token"}
        with patch.dict(os.environ, env), patch.object(client, "request", return_value={"value": jwt}) as req:
            provider = client.GithubTokenProvider("relay audience")
            self.assertEqual(provider(), jwt)
            self.assertIn("audience=relay+audience", req.call_args.args[2])
            with self.assertRaises(client.UploadError) as error:
                provider()
            self.assertNotIn("secret-token", str(error.exception))

    def test_rejects_path_segment_upload_ids(self):
        self.path.write_bytes(b"a" * (10 * MIB))
        for upload_id in ("/", "bad/id", ".", ".."):
            with self.subTest(upload_id=upload_id):
                self.server.upload_id = upload_id
                start = len(self.server.requests)
                with self.assertRaises(client.UploadError):
                    self.upload(part_size=5 * MIB, max_single_put_bytes=5 * MIB)
                self.assertEqual(len(self.server.requests) - start, 1)

    def test_exact_multiple_part_size_and_base64url_id(self):
        self.path.write_bytes(b"b" * (10 * MIB))
        self.server.upload_id = "safe-_id"
        self.upload(part_size=5 * MIB, max_single_put_bytes=5 * MIB)
        self.assertEqual([path for _, path, _, _ in self.server.requests], [
            "/v1/candidates/multipart/init",
            "/v1/candidates/multipart/safe-_id/parts/1",
            "/v1/candidates/multipart/safe-_id/parts/2",
            "/v1/candidates/multipart/safe-_id/complete",
        ])
        self.assertEqual([len(request[3]) for request in self.server.requests[1:3]],
                         [5 * MIB, 5 * MIB])

    def test_external_http_rejected_with_local_flag_without_connection(self):
        self.path.write_bytes(b"a" * 10240)
        with patch.object(client.http.client, "HTTPConnection") as connection:
            for host in ("example.com", "169.254.169.254"):
                with self.subTest(host=host):
                    with self.assertRaises(client.UploadError):
                        client.upload(self.path, f"http://{host}", lambda: "token",
                                      allow_local_http=True)
            connection.assert_not_called()

    def run_cli(self, relay_url=None, extra_args=()):
        shim = Path(self.temp.name) / "sitecustomize.py"
        shim.write_text(
            "import http.client\n"
            "_http = http.client.HTTPConnection\n"
            "def oidc_connection(host, port=None, **kwargs):\n"
            "    if host != 'oidc.example':\n"
            "        raise RuntimeError('unexpected HTTPS connection')\n"
            f"    return _http('127.0.0.1', {self.server.server_port}, **kwargs)\n"
            "http.client.HTTPSConnection = oidc_connection\n"
        )
        env = dict(os.environ, ACTIONS_ID_TOKEN_REQUEST_URL="https://oidc.example/token",
                   ACTIONS_ID_TOKEN_REQUEST_TOKEN=REQUEST_TOKEN, PYTHONPATH=self.temp.name,
                   PYTHONDONTWRITEBYTECODE="1")
        return subprocess.run(
            [sys.executable, str(ENTRY), str(self.path), "--relay-url",
             relay_url or self.url, "--audience", "test-audience", "--allow-local-http",
             *extra_args], env=env, text=True, capture_output=True, timeout=30)

    def assert_cli_secrets_absent(self, result):
        for output in (result.stdout, result.stderr):
            self.assertNotIn(REQUEST_TOKEN, output)
            for jwt in self.server.jwt_tokens:
                self.assertNotIn(jwt, output)

    def test_cli_outputs_do_not_disclose_tokens_on_success_or_failures(self):
        scenarios = [
            ("success", None, False, 10240, 0),
            ("conflict", ("/v1/candidates", 409), False, 10240, 1),
            ("digest", ("/complete", 400), False, 10 * MIB, 1),
            ("token", None, True, 10240, 1),
        ]
        for name, failure, oidc_failure, size, expected in scenarios:
            with self.subTest(scenario=name):
                self.path.write_bytes(b"c" * size)
                self.server.failure = failure
                self.server.oidc_failure = oidc_failure
                before = len(self.server.jwt_tokens)
                request_start = len(self.server.requests)
                result = self.run_cli(extra_args=("--part-size", str(5 * MIB),
                                                   "--max-single-put-bytes", str(5 * MIB)))
                self.assertEqual(result.returncode, expected, result.stderr)
                self.assert_cli_secrets_absent(result)
                if name == "success":
                    self.assertEqual(json.loads(result.stdout)["archive_size"], size)
                    self.assertEqual(json.loads(result.stdout)["archive_key"],
                                     "candidates/1/2/3/candidate.tar")
                    self.assertEqual(json.loads(result.stdout)["receipt_key"],
                                     "candidates/1/2/3/receipt.json")
                else:
                    self.assertEqual(result.stdout, "")
                    self.assertIn("relay upload failed", result.stderr)
                if name == "conflict":
                    self.assertIn("status 409", result.stderr)
                if name == "digest":
                    self.assertIn("status 400", result.stderr)
                    self.assertTrue(self.server.requests[-1][1].endswith("/complete"))
                    self.assertEqual(len(self.server.requests) - request_start, 4)
                    self.assertEqual(len(self.server.jwt_tokens) - before, 4)
                if name == "token":
                    self.assertIn("OIDC token request failed", result.stderr)
                    self.assertEqual(len(self.server.requests), request_start)
                if not oidc_failure:
                    self.assertGreater(len(self.server.jwt_tokens), before)
        self.assertTrue(all(headers["Authorization"] == f"Bearer {REQUEST_TOKEN}"
                            for _, headers in self.server.oidc_requests))
        self.assertTrue(all("audience=test-audience" in path
                            for path, _ in self.server.oidc_requests))

    def test_cli_external_http_rejected_even_with_flag(self):
        self.path.write_bytes(b"a" * 10240)
        for host in ("example.com", "169.254.169.254"):
            with self.subTest(host=host):
                result = self.run_cli(relay_url=f"http://{host}")
                self.assertNotEqual(result.returncode, 0)
                self.assertIn("Invalid relay URL", result.stderr)
                self.assert_cli_secrets_absent(result)
        self.assertFalse(self.server.oidc_requests)
        self.assertFalse(self.server.requests)

    def test_default_part_size_uses_eight_mib_within_protocol_limits(self):
        self.assertEqual(client.MIN_PART, 5 * MIB)
        self.assertEqual(client.MAX_PART, 50 * MIB)
        self.assertEqual(client.DEFAULT_PART, 8 * MIB)
        self.assertTrue(client.MIN_PART <= client.DEFAULT_PART <= client.MAX_PART)

        raw = b"d" * (8 * MIB + 8192)
        self.path.write_bytes(raw)
        result = self.upload()
        self.assertEqual(result["archive_size"], len(raw))
        self.assertEqual([path for _, path, _, _ in self.server.requests], [
            "/v1/candidates/multipart/init",
            "/v1/candidates/multipart/id%2Bsafe%3D/parts/1",
            "/v1/candidates/multipart/id%2Bsafe%3D/parts/2",
            "/v1/candidates/multipart/id%2Bsafe%3D/complete",
        ])
        self.assertEqual(json.loads(self.server.requests[0][3])["part_size"], 8 * MIB)
        self.assertEqual([len(req[3]) for req in self.server.requests[1:3]], [8 * MIB, 8192])

        self.server.requests.clear()
        self.path.write_bytes(b"e" * (8 * MIB - 2048))
        self.upload()
        self.assertEqual([(method, path) for method, path, _, _ in self.server.requests],
                         [("PUT", "/v1/candidates")])

        self.server.requests.clear()
        self.path.write_bytes(raw)
        self.upload(part_size=client.MAX_PART, max_single_put_bytes=client.MAX_PART)
        self.assertEqual([(method, path) for method, path, _, _ in self.server.requests],
                         [("PUT", "/v1/candidates")])

    def test_cli_defaults_to_eight_mib_multipart(self):
        raw = b"f" * (8 * MIB + 8192)
        self.path.write_bytes(raw)
        result = self.run_cli()
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assert_cli_secrets_absent(result)
        self.assertEqual(json.loads(result.stdout)["archive_size"], len(raw))
        self.assertEqual([path for _, path, _, _ in self.server.requests], [
            "/v1/candidates/multipart/init",
            "/v1/candidates/multipart/id%2Bsafe%3D/parts/1",
            "/v1/candidates/multipart/id%2Bsafe%3D/parts/2",
            "/v1/candidates/multipart/id%2Bsafe%3D/complete",
        ])
        self.assertEqual(json.loads(self.server.requests[0][3])["part_size"], 8 * MIB)
        self.assertEqual([len(req[3]) for req in self.server.requests[1:3]], [8 * MIB, 8192])
