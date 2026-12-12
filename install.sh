#!/usr/bin/env bash
set -euo pipefail
cd -- "$(dirname -- "$0")"
project_dir=$(pwd -P)

enable_pt_fusion=0
for option in "$@"; do
    case "$option" in
        --with-pt-fusion) enable_pt_fusion=1 ;;
        -h|--help)
            echo "Использование: ./install.sh [--with-pt-fusion]"
            exit 0
            ;;
        *)
            echo "Неизвестный параметр: $option. Справка: ./install.sh --help" >&2
            exit 2
            ;;
    esac
done

if ! docker info >/dev/null; then
    echo "Требуется запущенный Docker с доступом для текущего пользователя." >&2
    exit 1
fi

as_root=()
if (( EUID != 0 )); then as_root=(sudo); fi
"${as_root[@]}" apt-get update
"${as_root[@]}" env DEBIAN_FRONTEND=noninteractive apt-get install -y \
    git wget python3-venv libpcap-dev tshark graphviz

mkdir -p data
if [[ ! -x venv/bin/python ]]; then python3 -m venv venv; fi
venv/bin/python -m pip install -r requirements.txt

feeds=zeek_conf/Zeek-Intelligence-Feeds
if [[ ! -d "$feeds/.git" ]]; then
    git clone https://github.com/CriticalPathSecurity/Zeek-Intelligence-Feeds "$feeds"
fi
sed -i 's|/usr/local/zeek/share/zeek/site/|/opt/|g' "$feeds/main.zeek"

start_container() {
    local name=$1 image=$2 data_mount=$3
    shift 3
    if docker container inspect "$name" >/dev/null 2>&1; then
        local mount_source
        mount_source=$(docker inspect -f "{{range .Mounts}}{{if eq .Destination \"$data_mount\"}}{{.Source}}{{end}}{{end}}" "$name")
        if [[ "$mount_source" != "$project_dir/data" || $(docker inspect -f '{{.Config.Image}}' "$name") != "$image" ]]; then
            echo "Контейнер $name уже существует с другим образом или каталогом данных." >&2
            return 1
        fi
        docker start "$name"
    else
        docker run -d --name "$name" -v "$project_dir/data:$data_mount" "$@"
    fi
}

suricata_image=jasonish/suricata:8.0.6
zeek_image=zeek/zeek:8.2
clamav_image=clamav/clamav:1.5.4-debian13-slim
start_container suricata "$suricata_image" /tmp -v "$project_dir/suricata_conf:/home/suricata" \
    "$suricata_image" suricata -c /home/suricata/suricata.yaml --unix-socket
start_container zeek "$zeek_image" /pcap -v "$project_dir/zeek_conf:/opt" "$zeek_image" sleep infinity
start_container clamav "$clamav_image" /tmp "$clamav_image" sleep infinity

docker exec zeek zkg refresh
docker exec zeek zkg install zeek/foxio/ja4 --force
docker exec suricata suricata-update update-sources
for source in et/open abuse.ch/sslbl-ja3 abuse.ch/sslbl-blacklist abuse.ch/feodotracker \
    abuse.ch/urlhaus tgreen/hunting etnetera/aggressive pawpatrules ptrules/open \
    stamus/lateral aleksibovellan/nmap ipfire/dbl julioliraup/antiphishing the-hunters-ledger/open; do
    docker exec suricata suricata-update enable-source "$source"
done
docker exec suricata suricata-update
docker exec clamav freshclam
if (( enable_pt_fusion )); then
    mkdir -p .streamlit
    touch .streamlit/pt-fusion.enabled
fi
echo "Установка завершена. Запуск из каталога проекта: venv/bin/streamlit run upload.py"
