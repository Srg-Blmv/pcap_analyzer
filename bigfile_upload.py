import argparse
from pathlib import Path

from analysis_run import run_analysis


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("pcap", type=Path, help="Путь к PCAP или PCAPNG")
    args = parser.parse_args()
    try:
        with args.pcap.open("rb") as source:
            directory, manifest = run_analysis(Path("data"), args.pcap.name, source)
    except (OSError, ValueError) as error:
        print(f"Ошибка запуска анализа: {error}")
        return 1
    print(f"{directory}: {manifest['status']}")
    for name, stage in manifest["stages"].items():
        detail = stage["detail"]
        print(f"{name}: {stage['status']}" + (f" — {detail}" if detail else ""))
    return 0 if manifest["status"] == "complete" else 1


if __name__ == "__main__":
    raise SystemExit(main())
