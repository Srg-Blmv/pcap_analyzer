import fcntl
from datetime import datetime
import subprocess
from pathlib import Path
from tempfile import NamedTemporaryFile

import geoip2.database


def run_command(*args, timeout=300):
    result = subprocess.run(args, capture_output=True, text=True, timeout=timeout)
    if result.returncode:
        output = (result.stderr or result.stdout).strip()
        raise RuntimeError(output.splitlines()[-1] if output else f"Код завершения {result.returncode}")
    return result.stdout + result.stderr


def update_geoip():
    destination = Path("db/GeoLite2-City.mmdb")
    with NamedTemporaryFile(dir=destination.parent, delete=False) as stream:
        staged = Path(stream.name)
    try:
        run_command("wget", "-q", "-O", str(staged), "https://git.io/GeoLite2-City.mmdb")
        with geoip2.database.Reader(staged) as reader:
            if "City" not in reader.metadata().database_type:
                raise ValueError("Получена база GeoIP другого типа")
        if destination.exists():
            staged.chmod(destination.stat().st_mode & 0o777)
        staged.replace(destination)
    finally:
        staged.unlink(missing_ok=True)
    return "Проверенная база установлена"


def update_zeek():
    folder = Path("zeek_conf/Zeek-Intelligence-Feeds")
    git = ("git", "-C", str(folder))
    run_command(*git, "fetch", "origin", "master")
    if run_command(*git, "rev-parse", "HEAD") == run_command(*git, "rev-parse", "FETCH_HEAD"):
        return "Уже актуально"

    config = folder / "main.zeek"
    previous = config.read_bytes()
    upstream_path = b"/usr/local/zeek/share/zeek/site/"
    original = subprocess.check_output([*git, "show", "HEAD:main.zeek"])
    adapted = previous == original.replace(upstream_path, b"/opt/")
    if adapted:
        config.write_bytes(original)
    try:
        # Detached checkout keeps the previous branch and refuses conflicting local changes.
        run_command(*git, "switch", "--detach", "--no-overwrite-ignore", "FETCH_HEAD")
    except BaseException:
        if adapted:
            config.write_bytes(previous)
        raise
    if adapted:
        config.write_bytes(config.read_bytes().replace(upstream_path, b"/opt/"))
    return "Ленты обновлены"


def update_suricata():
    output = run_command("docker", "exec", "suricata", "suricata-update", timeout=None)
    failures = [line.partition("Failed to fetch ")[2] for line in output.splitlines() if "Failed to fetch " in line]
    if failures:
        return "Частичное обновление. Не удалось скачать: " + "\n".join(dict.fromkeys(failures))
    return "Обновление правил завершено"


def update_clamav():
    output = run_command("docker", "exec", "clamav", "freshclam")
    if "updated" in output.lower():
        return "Базы обновлены"
    if "up-to-date" in output.lower():
        return "Базы уже актуальны"
    return "freshclam завершился успешно"


SOURCE_UPDATES = {
    "Suricata": update_suricata,
    "GeoIP": update_geoip,
    "Zeek": update_zeek,
    "ClamAV": update_clamav,
}


def update_sources(root, selected=None):
    if selected is None:
        selected = SOURCE_UPDATES
    root.mkdir(parents=True, exist_ok=True)
    with (root / ".source-update.lock").open("a") as lock:
        try:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            yield "Обновление", False, "Уже выполняется"
            return
        for label, update in SOURCE_UPDATES.items():
            if label not in selected:
                continue
            try:
                detail = update()
            except Exception as error:
                yield label, False, str(error)
                continue
            stamp = datetime.now().astimezone().strftime("%d.%m.%Y %H:%M %z")
            if detail.startswith("Частичное обновление."):
                stamp += " · частично"
            try:
                with NamedTemporaryFile(mode="w", encoding="utf-8", dir=root, delete=False) as stream:
                    stream.write(stamp)
                Path(stream.name).replace(root / f".updated-{label}")
            except OSError as error:
                yield label, False, f"{detail}. Не удалось сохранить дату: {error}"
                continue
            yield label, True, detail
