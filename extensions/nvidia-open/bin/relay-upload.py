#!/usr/bin/env python3
import argparse
import base64
import hashlib
import http.client
import json
import os
import re
import stat
import sys
import urllib.parse

MIB = 1024 * 1024
MAX_ARCHIVE = 512 * MIB
MAX_PART = 50 * MIB
MIN_PART = 5 * MIB
DEFAULT_PART = 8 * MIB
RECORD = 10240


class UploadError(Exception):
    pass


def valid_keys(archive_key, receipt_key, expected_prefix=None):
    if expected_prefix is not None:
        return (archive_key == f"{expected_prefix}/candidate.tar"
                and receipt_key == f"{expected_prefix}/receipt.json")
    prefix = r"(candidates/[1-9][0-9]{0,18}/[1-9][0-9]{0,18}/[1-9][0-9]{0,18}/)"
    if not isinstance(archive_key, str) or not isinstance(receipt_key, str):
        return False
    archive_match = re.fullmatch(prefix + r"candidate\.tar", archive_key)
    receipt_match = re.fullmatch(prefix + r"receipt\.json", receipt_key)
    return bool(archive_match and receipt_match and archive_match[1] == receipt_match[1]
                and all(1 <= int(part) <= (1 << 63) - 1
                        for part in archive_match[1].split("/")[1:4]))


def parse_url(url, allow_local_http=False):
    try:
        parsed = urllib.parse.urlsplit(url)
        port = parsed.port
        if (not parsed.hostname or parsed.username is not None or parsed.password is not None
                or parsed.query or parsed.fragment or parsed.path not in ("", "/")):
            raise ValueError
        if parsed.scheme != "https" and not (
                allow_local_http and parsed.scheme == "http"
                and parsed.hostname in ("localhost", "127.0.0.1")):
            raise ValueError
        return parsed.scheme, parsed.hostname, port
    except ValueError:
        raise UploadError("Invalid relay URL") from None


def request(origin, method, path, headers, body, expected):
    scheme, host, port = origin
    connection = (http.client.HTTPSConnection if scheme == "https" else
                  http.client.HTTPConnection)(host, port, timeout=60)
    try:
        connection.request(method, path, body=body, headers=headers)
        response = connection.getresponse()
        if response.status not in expected:
            raise UploadError(f"HTTP request failed (status {response.status})")
        data = response.read(65537)
        if len(data) > 65536:
            raise UploadError("Response too large")
        result = json.loads(data)
        if not isinstance(result, dict):
            raise ValueError
        return result
    except UploadError:
        raise
    except Exception:
        raise UploadError("HTTP request or response failed") from None
    finally:
        connection.close()


class GithubTokenProvider:
    def __init__(self, audience):
        self.url = os.environ.get("ACTIONS_ID_TOKEN_REQUEST_URL", "")
        self.secret = os.environ.get("ACTIONS_ID_TOKEN_REQUEST_TOKEN", "")
        self.audience = audience
        self.jtis = set()

    def __call__(self):
        try:
            parsed = urllib.parse.urlsplit(self.url)
            if (parsed.scheme != "https" or not parsed.hostname or parsed.username is not None
                    or parsed.password is not None or parsed.fragment or not self.secret
                    or not self.audience):
                raise ValueError
            query = urllib.parse.parse_qsl(parsed.query, keep_blank_values=True)
            query = [(k, v) for k, v in query if k != "audience"]
            query.append(("audience", self.audience))
            path = (parsed.path or "/") + "?" + urllib.parse.urlencode(query)
            result = request(("https", parsed.hostname, parsed.port), "GET", path,
                             {"Authorization": "Bearer " + self.secret}, None, {200})
            token = result["value"]
            if not isinstance(token, str) or not re.fullmatch(
                    r"[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+", token):
                raise ValueError
            payload = token.split(".")[1]
            claims = json.loads(base64.urlsafe_b64decode(payload + "=" * (-len(payload) % 4)))
            jti = claims["jti"]
            if not isinstance(jti, str) or not jti or jti in self.jtis:
                raise ValueError
            self.jtis.add(jti)
            return token
        except Exception:
            raise UploadError("OIDC token request failed") from None


def upload(path, relay_url, token_provider, *, allow_local_http=False,
           part_size=DEFAULT_PART, max_single_put_bytes=DEFAULT_PART, expected_prefix=None):
    origin = parse_url(relay_url, allow_local_http)
    if not (MIN_PART <= part_size <= MAX_PART and 1 <= max_single_put_bytes <= MAX_PART):
        raise UploadError("Invalid upload limits")
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    except OSError:
        raise UploadError("Cannot open archive") from None
    try:
        initial = os.fstat(fd)
        size = initial.st_size
        if not stat.S_ISREG(initial.st_mode) or not 0 < size <= MAX_ARCHIVE or size % RECORD:
            raise UploadError("Invalid archive size or file type")

        def unchanged():
            current = os.fstat(fd)
            if (current.st_dev, current.st_ino, current.st_size, current.st_mtime_ns,
                    current.st_ctime_ns) != (initial.st_dev, initial.st_ino, initial.st_size,
                                             initial.st_mtime_ns, initial.st_ctime_ns):
                raise UploadError("Archive changed during upload")

        digest = hashlib.sha256()
        remaining = size
        while remaining:
            data = os.read(fd, min(remaining, MIB))
            if not data:
                raise UploadError("Archive changed during upload")
            digest.update(data)
            remaining -= len(data)
        unchanged()
        archive_hash = digest.hexdigest()
        os.lseek(fd, 0, os.SEEK_SET)
        tokens = set()

        def send(method, route, body, extra, expected):
            unchanged()
            try:
                token = token_provider()
                if not isinstance(token, str) or not token or token in tokens or not re.fullmatch(
                        r"[A-Za-z0-9._~-]+", token):
                    raise ValueError
                tokens.add(token)
            except Exception:
                raise UploadError("OIDC token request failed") from None
            headers = {"Authorization": "Bearer " + token, "Content-Length": str(len(body)), **extra}
            result = request(origin, method, route, headers, body, expected)
            unchanged()
            return result

        def read_exact(length):
            chunks = []
            while length:
                chunk = os.read(fd, min(length, MIB))
                if not chunk:
                    raise UploadError("Archive changed during upload")
                chunks.append(chunk)
                length -= len(chunk)
            return b"".join(chunks)

        if size <= max_single_put_bytes:
            body = read_exact(size)
            if hashlib.sha256(body).hexdigest() != archive_hash:
                raise UploadError("Archive changed during upload")
            result = send("PUT", "/v1/candidates", body,
                          {"X-Archive-Sha256": archive_hash}, {201})
        else:
            count = (size + part_size - 1) // part_size
            body = json.dumps({"archive_sha256": archive_hash, "total_bytes": size,
                               "part_size": part_size}, separators=(",", ":")).encode()
            result = send("POST", "/v1/candidates/multipart/init", body,
                          {"Content-Type": "application/json"}, {201})
            upload_id = result.get("upload_id")
            if (not isinstance(upload_id, str) or upload_id in (".", "..")
                    or not re.fullmatch(r"[A-Za-z0-9._~+=-]{1,512}", upload_id)
                    or type(result.get("part_size")) is not int or result["part_size"] != part_size
                    or type(result.get("part_count")) is not int or result["part_count"] != count
                    or type(result.get("max_part_bytes")) is not int
                    or result["max_part_bytes"] < part_size):
                raise UploadError("Invalid multipart initialization response")
            route = "/v1/candidates/multipart/" + urllib.parse.quote(upload_id, safe="")
            sent_digest = hashlib.sha256()
            for number in range(1, count + 1):
                body = read_exact(min(part_size, size - (number - 1) * part_size))
                sent_digest.update(body)
                part_hash = hashlib.sha256(body).hexdigest()
                response = send("PUT", f"{route}/parts/{number}", body,
                                {"X-Part-Sha256": part_hash}, {200, 201})
                if response.get("part_sha256") != part_hash or response.get("byte_length") != len(body):
                    raise UploadError("Invalid part response")
            if sent_digest.hexdigest() != archive_hash:
                raise UploadError("Archive changed during upload")
            result = send("POST", route + "/complete", b"", {}, {201})
        if (result.get("archive_sha256") != archive_hash or result.get("archive_size") != size
                or not valid_keys(result.get("archive_key"), result.get("receipt_key"), expected_prefix)):
            raise UploadError("Invalid archive response")
        unchanged()
        return result
    except OSError:
        raise UploadError("Archive I/O failed") from None
    finally:
        os.close(fd)


def main():
    parser = argparse.ArgumentParser(description="Upload a candidate archive to the private relay")
    parser.add_argument("archive")
    parser.add_argument("--relay-url", required=True)
    parser.add_argument("--audience", required=True)
    parser.add_argument("--part-size", type=int, default=DEFAULT_PART)
    parser.add_argument("--max-single-put-bytes", type=int, default=DEFAULT_PART)
    parser.add_argument("--allow-local-http", action="store_true")
    args = parser.parse_args()
    try:
        result = upload(args.archive, args.relay_url, GithubTokenProvider(args.audience),
                        part_size=args.part_size, max_single_put_bytes=args.max_single_put_bytes,
                        allow_local_http=args.allow_local_http)
        print(json.dumps({"archive_sha256": result["archive_sha256"],
                          "archive_size": result["archive_size"],
                          "archive_key": result["archive_key"],
                          "receipt_key": result["receipt_key"]}, sort_keys=True))
        return 0
    except UploadError as error:
        print(f"relay upload failed: {error}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
