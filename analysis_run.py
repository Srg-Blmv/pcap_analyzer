import fcntl
import json
import os
import subprocess
import time
from pathlib import Path
from tempfile import NamedTemporaryFile
from uuid import uuid4

from pt_fusion import saved_feeds


MANIFEST = "analysis.json"
RUN_LOCK = ".analysis.lock"
SURICATA_EXEC = ["docker", "exec", "--user", "0:0", "suricata"]
SURICATA_SOCKET = "/var/run/suricata/suricata-command.socket"


class SuricataStateUnknown(RuntimeError):
    pass


def save_manifest(directory, manifest):
    with NamedTemporaryFile(
        mode="w", encoding="utf-8", dir=directory, delete=False
    ) as stream:
        temporary = Path(stream.name)
        try:
            json.dump(manifest, stream, ensure_ascii=False, indent=2)
            stream.flush()
        except BaseException:
            temporary.unlink(missing_ok=True)
            raise
    try:
        temporary.replace(directory / MANIFEST)
    finally:
        temporary.unlink(missing_ok=True)


def allocate_run(root, original_name, *, publish=True):
    extension = Path(original_name).suffix.lower()
    if extension not in {".pcap", ".pcapng"}:
        raise ValueError("Поддерживаются только файлы PCAP и PCAPNG")

    root.mkdir(parents=True, exist_ok=True)
    directory = root / uuid4().hex
    directory.mkdir()
    manifest = {
        "id": directory.name,
        "original_name": original_name,
        "input": f"capture{extension}",
        "status": "running",
        "stages": {},
    }
    if publish:
        save_manifest(directory, manifest)
    return directory, manifest


def run_analysis(root, original_name, source, *, on_stage=None):
    directory, manifest = allocate_run(root, original_name, publish=False)
    with (directory / RUN_LOCK).open("a") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        save_manifest(directory, manifest)
        return _run_analysis(directory, manifest, source, on_stage)


def _run_analysis(directory, manifest, source, on_stage):
    import shutil

    directory = directory.resolve()
    capture = directory / manifest["input"]
    docker_tmp = f"/tmp/{directory.name}"
    docker_pcap = f"/pcap/{directory.name}"
    output_owner = f"{os.getuid()}:{os.getgid()}"
    docker_exec = ["docker", "exec", "--user", output_owner]

    def status(name, state, detail=None):
        manifest["stages"][name] = {"status": state, "detail": detail}
        save_manifest(directory, manifest)
        if on_stage is not None:
            on_stage(name, state, detail)

    def command(args, log, accepted=(0,), docker=False):
        with log.open("wb") as output:
            try:
                result = subprocess.run(
                    args, stdout=output, stderr=subprocess.STDOUT, timeout=3600
                )
            except (subprocess.TimeoutExpired, KeyboardInterrupt):
                if docker:
                    manifest["safe_to_delete"] = False
                raise
        if result.returncode not in accepted:
            raise RuntimeError(f"Код завершения {result.returncode}. Журнал: {log.name}")
        return result.returncode

    def stage(name, work):
        status(name, "running")
        try:
            detail = work()
        except SuricataStateUnknown as error:
            status(name, "unknown", str(error))
            return False
        except (OSError, RuntimeError, subprocess.SubprocessError, ValueError, KeyError) as error:
            status(name, "failed", str(error))
            return False
        status(name, "complete", detail)
        return True

    def ensure_file(path):
        with path.open("rb") as stream:
            stream.read(1)

    def suricata():
        output = directory / "suricata"
        output.mkdir()
        pcap = f"{docker_tmp}/{capture.name}"
        log_dir = f"{docker_tmp}/suricata"

        with (directory / "suricata-process.log").open("w", encoding="utf-8") as log:
            def request(query, *, record=False):
                result = subprocess.run(
                    [*SURICATA_EXEC, "suricatasc", "-c", query, SURICATA_SOCKET],
                    capture_output=True, text=True, timeout=15,
                )
                if record or result.returncode or result.stderr:
                    log.write(result.stdout + result.stderr)
                    log.flush()
                if result.returncode:
                    detail = result.stderr.strip() or result.stdout.strip()
                    raise RuntimeError(f"Ошибка сокета Suricata: {detail}")
                response = json.loads(result.stdout)
                if response["return"] != "OK":
                    raise RuntimeError(f"Suricata: {response['message']}")
                return response["message"]

            rules = request("ruleset-stats")
            if not any(ruleset["rules_loaded"] for ruleset in rules):
                raise RuntimeError("В демоне Suricata не загружены правила")

            deadline = time.monotonic() + 3600
            try:
                request(f"pcap-file {pcap} {log_dir}", record=True)
                while True:
                    try:
                        # Check the queue first so a file that starts between queries stays visible.
                        queued = request("pcap-file-list")["files"]
                        if pcap not in queued and request("pcap-current") != pcap:
                            break
                    except subprocess.TimeoutExpired as error:
                        log.write(f"{error}\n")
                        log.flush()
                        if time.monotonic() >= deadline:
                            raise
                    if time.monotonic() >= deadline:
                        raise RuntimeError("Истекло время ожидания обработки PCAP в Suricata")
                    time.sleep(0.5)
            except KeyboardInterrupt:
                manifest["safe_to_delete"] = False
                raise
            except Exception as error:
                manifest["safe_to_delete"] = False
                raise SuricataStateUnknown(f"Состояние задания Suricata неизвестно: {error}") from error

        command(
            [*SURICATA_EXEC, "chown", "-R", output_owner, log_dir],
            directory / "suricata-ownership.log", docker=True,
        )
        eve = output / "eve.json"
        ensure_file(eve)
        if eve.stat().st_size == 0:
            # The daemon also creates an empty EVE file when it cannot read the capture.
            check_log = directory / "suricata-capture-check.log"
            command(
                ["capinfos", "-T", "-t", "-M", "-r", "-B", str(capture)], check_log,
            )
            file_type = check_log.read_text(encoding="utf-8").strip().rpartition("\t")[2]
            if "pcap" not in file_type:
                raise RuntimeError(f"Suricata не смогла прочитать PCAP/PCAPNG (формат: {file_type})")

    def zeek():
        (directory / "zeek").mkdir()
        intel_scripts = []
        feeds = saved_feeds()
        if feeds:
            paths = ", ".join(json.dumps(f"/opt/{path.relative_to('zeek_conf')}") for path in feeds)
            intel_scripts = [
                "/opt/pt_fusion.zeek", "-e",
                f"redef PTFusion::feeds = {{{paths}}}; redef Intel::read_files += PTFusion::feeds;",
            ]
        command(
            [*docker_exec, "-w", f"{docker_pcap}/zeek", "zeek", "zeek",
             "-C", "-r", f"{docker_pcap}/{capture.name}", "/opt/conf.zeek",
             *intel_scripts, "LogAscii::use_json=T"],
            directory / "zeek-process.log", docker=True,
        )
        for path in (directory / "zeek").glob("*.log"):
            ensure_file(path)

    def clamav():
        result = command(
            [*docker_exec, "clamav", "clamscan", "-r",
             f"{docker_tmp}/zeek/extract_files"],
            directory / "clamav.log", accepted=(0, 1), docker=True,
        )
        return "Обнаружена угроза" if result == 1 else "Угроз не обнаружено"

    def ndpi():
        output = directory / "ndpi"
        output.mkdir()
        command(
            [str(Path("ndpi/ndpiReader").resolve()), "-i", str(capture), "-d", "-F",
             "-t", "-K", "json", "-k", str(output / "ndpi.json")],
            output / "ndpi_summary.log",
        )
        ensure_file(output / "ndpi.json")
        ensure_file(output / "ndpi_summary.log")

    def tshark():
        output = directory / "tshark"
        output.mkdir()
        raw = output / "ipv4_dialog.raw"
        destination = output / "ipv4_dialog.csv"
        fields = ["ip.src", "eth.src", "eth.src_resolved",
                  "ip.dst", "eth.dst", "eth.dst_resolved"]
        with raw.open("wb") as stream, (output / "process.log").open("wb") as errors:
            subprocess.run(
                ["tshark", "-r", str(capture), "-Y", "ip", "-T", "fields",
                 *[argument for field in fields for argument in ("-e", field)],
                 "-E", "separator=,", "-E", "occurrence=f", "-E", "quote=d"],
                stdout=stream, stderr=errors, check=True, timeout=3600,
            )
        command(["sort", "-u", str(raw)], destination)
        raw.unlink()
        ensure_file(destination)

    def summarize():
        import analysis_summary

        (directory / "summary").mkdir()
        errors = []
        operations = []
        if zeek_ready:
            operations.extend((analysis_summary.zeek, analysis_summary.http_files))
        if ndpi_ready:
            operations.append(analysis_summary.ndpi_log)
        for operation in operations:
            try:
                operation(directory)
            except Exception as error:
                errors.append(f"{operation.__name__}: {error}")
        if errors:
            raise RuntimeError(" | ".join(errors))

    def copy_capture():
        with capture.open("wb") as stream:
            shutil.copyfileobj(source, stream)

    try:
        if stage("input", copy_capture):
            stage("suricata", suricata)
            zeek_ready = stage("zeek", zeek)
            if zeek_ready and (directory / "zeek/extract_files").is_dir():
                stage("clamav", clamav)
            else:
                status("clamav", "skipped",
                       "Нет извлечённых файлов" if zeek_ready else "Сбой Zeek")
            ndpi_ready = stage("ndpi", ndpi)
            if zeek_ready or ndpi_ready:
                stage("summary", summarize)
            else:
                status("summary", "skipped", "Сбой Zeek и nDPI")
            stage("tshark", tshark)
            failed = any(item["status"] in {"failed", "unknown"} for item in manifest["stages"].values())
            manifest["status"] = "partial" if failed else "complete"
        else:
            manifest["status"] = "failed"
    except BaseException:
        manifest["status"] = "interrupted"
        raise
    finally:
        manifest["finished_at"] = time.time()
        save_manifest(directory, manifest)
    return directory, manifest


def load_manifest(directory):
    try:
        manifest = json.loads((directory / MANIFEST).read_text(encoding="utf-8"))
    except FileNotFoundError:
        return None
    if not isinstance(manifest, dict) or manifest.get("status") not in {"running", "interrupted"}:
        return manifest
    if manifest["status"] == "running":
        try:
            with (directory / RUN_LOCK).open("r") as lock:
                try:
                    fcntl.flock(lock, fcntl.LOCK_SH | fcntl.LOCK_NB)
                except BlockingIOError:
                    return manifest
                # The writer might have completed between the first read and lock acquisition.
                manifest = json.loads((directory / MANIFEST).read_text(encoding="utf-8"))
                if manifest["status"] != "running":
                    return manifest
                manifest["status"] = "interrupted"
        except FileNotFoundError:
            manifest["status"] = "unknown"
    manifest["safe_to_delete"] = False
    for result in manifest.get("stages", {}).values():
        if result["status"] == "running":
            result.update(status="unknown", detail="Завершение этапа не подтверждено")
    return manifest


def _can_check_suricata_before_removal(manifest):
    stages = manifest.get("stages", {})
    suricata = stages.get("suricata", {})
    detail = suricata.get("detail") or ""
    # Older manifests only identify the timed-out command in the error text.
    return (
        manifest.get("status") == "partial"
        and manifest.get("input") in {"capture.pcap", "capture.pcapng"}
        and suricata.get("status") == "unknown"
        and (
            ("timed out" in detail and ("'pcap-file-list'" in detail or "'pcap-current'" in detail))
            or "Истекло время ожидания обработки PCAP в Suricata" in detail
        )
        and all(stages.get(name, {}).get("status") in {"complete", "skipped"}
                for name in ("zeek", "clamav"))
    )


def can_remove_analysis(manifest, run_id):
    return (
        isinstance(manifest, dict)
        and manifest.get("id") == run_id
        and manifest.get("status") in {"complete", "partial", "failed", "interrupted"}
        and (manifest.get("safe_to_delete", True) or _can_check_suricata_before_removal(manifest))
    )


def remove_analysis(root, run_id):
    import shutil

    root = root.resolve()
    directory = root / run_id
    if not run_id or directory.is_symlink() or directory.resolve().parent != root:
        raise ValueError("Недопустимый каталог анализа")
    if directory.name != run_id or (directory / MANIFEST).is_symlink():
        raise ValueError("Недопустимый идентификатор анализа")
    manifest = load_manifest(directory)
    if not can_remove_analysis(manifest, run_id):
        raise ValueError("Завершение анализа не подтверждено")
    if not manifest.get("safe_to_delete", True):
        pcap = f"/tmp/{directory.name}/{manifest['input']}"

        def request(query):
            output = subprocess.run(
                [*SURICATA_EXEC, "suricatasc", "-c", query, SURICATA_SOCKET],
                capture_output=True, text=True, timeout=15, check=True,
            )
            response = json.loads(output.stdout)
            if response["return"] != "OK":
                raise ValueError(response["message"])
            return response["message"]

        try:
            queued = request("pcap-file-list")["files"]
            if not isinstance(queued, list):
                raise ValueError("Некорректный список PCAP")
            current = request("pcap-current")
            if not isinstance(current, str):
                raise ValueError("Некорректный ответ о текущем PCAP")
        except (OSError, subprocess.SubprocessError, ValueError, TypeError, KeyError) as error:
            raise ValueError(f"Не удалось проверить состояние Suricata: {error}") from error
        if pcap in queued or current == pcap:
            raise ValueError("Suricata ещё обрабатывает этот PCAP или он находится в очереди")
    for folder, _, _ in os.walk(directory):
        if not os.access(folder, os.R_OK | os.W_OK | os.X_OK):
            raise PermissionError(f"Нет прав для удаления каталога: {folder}")
    shutil.rmtree(directory)
