import csv
import gzip
import io
import ipaddress
import json
import re
from contextlib import nullcontext
from pathlib import Path
from tempfile import NamedTemporaryFile, TemporaryFile

import requests
from urllib3.exceptions import HTTPError


SERVERS = ("https://api.fusion.ptsecurity.tech", "https://api.fusion.ptsecurity.com")
INTEL_DIR = Path("zeek_conf/pt-fusion")
FEED_ID = re.compile(r"[a-z0-9_-]{1,64}")
HEADER = "#fields\tindicator\tindicator_type\tmeta.source\n"
IOC_TYPES = {"ip": ("IPAddress", "Intel::ADDR"), "domain": ("DomainName", "Intel::DOMAIN")}


class FeedHTTPError(ValueError):
    def __init__(self, status_code, message):
        super().__init__(message)
        self.status_code = status_code


def request(server, key, path, **params):
    if server not in SERVERS or not key or "\n" in key or "\r" in key:
        raise ValueError("Проверьте сервер и ключ API.")
    try:
        response = requests.get(
            server + path, headers={"X-API-KEY": key, "Accept-Encoding": "identity"},
            params=params, timeout=(10, 60), stream=True, allow_redirects=False,
        )
    except requests.exceptions.SSLError as error:
        raise ValueError(f"Ошибка TLS при подключении к {server}.") from error
    except requests.exceptions.Timeout as error:
        raise ValueError(f"PT Fusion не ответил вовремя. Сервер {server}.") from error
    except requests.RequestException as error:
        raise ValueError(f"Не удалось подключиться к {server}.") from error
    if response.status_code != 200:
        message = f"PT Fusion вернул HTTP {response.status_code}."
        if response.status_code == 401:
            message += " Проверьте ключ API."
        elif response.status_code == 403:
            message += " У ключа нет доступа к ресурсу."
        if response.status_code == 429 and response.headers.get("Retry-After"):
            message += f" Повтор по Retry-After: {response.headers['Retry-After']}."
        response.close()
        raise FeedHTTPError(response.status_code, message)
    return response


def collections(server, key):
    with request(server, key, "/api/v1/feeds/collections") as response:
        return response.json()


def json_values(stream, record_type):
    records = json.load(stream)
    if not isinstance(records, list):
        raise ValueError("Ожидался JSON-массив IOC.")
    for record in records:
        if not isinstance(record, dict):
            continue
        if record.get("type") != record_type or not isinstance(record.get("keys"), list):
            continue
        for item in record["keys"]:
            if isinstance(item, dict):
                yield item.get("value")


def csv_values(stream):
    try:
        with io.TextIOWrapper(stream, encoding="utf-8-sig", newline="") as text:
            for row in csv.reader(text, strict=True):
                if row:
                    if len(row) != 1:
                        raise ValueError("Ожидался один столбец IOC в CSV.")
                    yield row[0]
    except (csv.Error, UnicodeError) as error:
        raise ValueError("Фид повреждён или имеет неизвестную схему CSV.") from error


def indicators(stream, kind, feed_format="json"):
    record_type, intel_type = IOC_TYPES[kind]
    values = csv_values(stream) if feed_format == "csv" else json_values(stream, record_type)
    for value in values:
        if not isinstance(value, str) or any(c.isspace() or ord(c) < 32 for c in value):
            continue
        try:
            if kind == "ip":
                if "%" in value:
                    continue
                value = str(ipaddress.ip_address(value))
            else:
                value = value.removesuffix(".").encode("idna").decode("ascii").lower()
                if len(value) > 253 or not all(
                    re.fullmatch(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?", label)
                    for label in value.split(".")
                ):
                    continue
        except (ValueError, UnicodeError):
            continue
        yield value, intel_type


def download(server, key, feed_id, kind, output, seen):
    path = f"/api/v1/feeds/{feed_id}/download/file"
    feed_format = "json"
    try:
        response = request(server, key, path, type_of_obj=kind, feed_format=feed_format)
    except FeedHTTPError as error:
        if error.status_code != 502:
            raise
        feed_format = "csv"
        response = request(server, key, path, type_of_obj=kind, feed_format=feed_format)
    with response, TemporaryFile() as raw:
        try:
            for chunk in response.raw.stream(65536, decode_content=False):
                raw.write(chunk)
        except (HTTPError, OSError) as error:
            raise ValueError("Поток фида оборвался.") from error
        length = response.headers.get("Content-Length")
        if length is not None and raw.tell() != int(length):
            raise ValueError("Размер фида не совпал с Content-Length.")
        raw.seek(0)
        compressed = raw.read(2) == b"\x1f\x8b"
        raw.seek(0)
        accepted = 0
        with (gzip.GzipFile(fileobj=raw) if compressed else nullcontext(raw)) as stream:
            for value, intel_type in indicators(stream, kind, feed_format):
                accepted += 1
                entry = (value, intel_type)
                if entry not in seen:
                    output.write(f"{value}\t{intel_type}\tpt-fusion:{feed_id}\n")
                    seen.add(entry)
        if not accepted:
            raise ValueError(f"{kind}: выгрузка пуста или имеет неизвестную схему {feed_format.upper()}.")


def migrate_legacy_feed(directory):
    legacy = directory.with_suffix(".intel")
    try:
        with legacy.open(encoding="utf-8") as source:
            if source.readline() != HEADER:
                return
            metadata = source.readline().rstrip("\n").rsplit("\t", 1)[-1]
        prefix, separator, feed_id = metadata.partition(":")
        if prefix != "pt-fusion" or not separator or not FEED_ID.fullmatch(feed_id):
            return
        directory.mkdir(parents=True, exist_ok=True)
        (directory / f"{feed_id}.intel").hardlink_to(legacy)
    except (FileNotFoundError, FileExistsError):
        return
    legacy.unlink(missing_ok=True)


def saved_feeds():
    migrate_legacy_feed(INTEL_DIR)
    return sorted(path for path in INTEL_DIR.glob("*.intel")
                  if FEED_ID.fullmatch(path.stem) and path.is_file())


def update_feed(server, key, feed_id, kinds, destination=None):
    if not FEED_ID.fullmatch(feed_id) or not kinds or not set(kinds) <= IOC_TYPES.keys():
        raise ValueError("Укажите коллекцию и типы IOC.")
    if destination is None:
        migrate_legacy_feed(INTEL_DIR)
        INTEL_DIR.mkdir(parents=True, exist_ok=True)
        destination = INTEL_DIR / f"{feed_id}.intel"
    seen = set()
    with NamedTemporaryFile(mode="w", encoding="utf-8", dir=destination.parent, delete=False) as output:
        staged = Path(output.name)
        try:
            output.write(HEADER)
            for kind in kinds:
                download(server, key, feed_id, kind, output, seen)
            output.flush()
            staged.replace(destination)
        finally:
            staged.unlink(missing_ok=True)
    return len(seen)
