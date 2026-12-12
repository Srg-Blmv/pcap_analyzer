# 🛡 PCAP Analyzer 

![Демо PCAP Analyzer в светлой теме](docs/demo.gif)

### Анализ происходит через: 
- suricata
- zeek
- nDPI
- ClamAV
- tshark  mac resolve

### Карта на основе данных из лога:
- zeek conn.log


### Установка

Для Debian/Ubuntu x86-64 с Python 3.13 и работающим Docker. Запускайте из каталога проекта под пользователем с доступом к Docker и правом `sudo` для установки системных пакетов.

```bash
./install.sh
```

Запуск веб-интерфейса:

```bash
venv/bin/streamlit run upload.py
```

#### Вкладка PT Fusion

При новой установке вкладка скрыта по умолчанию. Чтобы сразу показать её в меню, запустите установщик с флагом:

```bash
./install.sh --with-pt-fusion
```

Для переключения после установки выполните нужную команду из каталога проекта:

```bash
# Показать вкладку
mkdir -p .streamlit
touch .streamlit/pt-fusion.enabled

# Скрыть вкладку
rm -f -- .streamlit/pt-fusion.enabled
```

Обновите страницу приложения в браузере. Настройка управляет видимостью вкладки. Уже загруженные коллекции продолжат использоваться Zeek.

#### Большие файлы

Веб-интерфейс принимает PCAP и PCAPNG до 1 ГиБ. Для файлов большего размера используйте CLI:

```bash
venv/bin/python bigfile_upload.py sample.pcap
```

Перевисти ioc из jsonl в zeek
```
jsonl_to_intel-zeek.py
```
