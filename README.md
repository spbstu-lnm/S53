# S53 — Лабораторная работа №3

Вариант 4: туннелирование UDP посредством SMTP.

Проект реализуется на **Modern C++23**.

## Структура

- `src/common` — сериализация Syslog RFC 5424, UDP, Base64.
- `src/sender` — отправка контрольных и туннельных SMTP-писем.
- `src/receiver` — опрос REST API smtp4dev, извлечение MIME-вложения и пересылка Syslog.
- `src/collector` — UDP-приёмник Syslog.
- `src/tests` — модульные тесты протокольной логики и разбора писем.

## Сборка и тестирование

Требуются CMake 3.25 или новее и компилятор с поддержкой C++23 (`std::expected`).

Нативная сборка:

```sh
cmake -S src -B build -DCMAKE_BUILD_TYPE=Release
cmake --build build --parallel 2
ctest --test-dir build --output-on-failure
```

Для запуска Receiver и Collector в отдельном Docker-контейнере без установки системных библиотек собери статические Linux-бинарники:

```sh
cmake -S src -B build-vm2 \
  -DCMAKE_BUILD_TYPE=Release \
  -DS53_STATIC_LINUX_RUNTIME=ON \
  -DBUILD_TESTING=ON
cmake --build build-vm2 --parallel 2
ctest --test-dir build-vm2 --output-on-failure
```

Статическая сборка требует наличия статических библиотек C/C++ в toolchain.

Для кросс-компиляции Windows x86-64 на Void Linux требуются CMake, make и MinGW-w64:

```sh
sudo xbps-install -S cmake make cross-x86_64-w64-mingw32
./scripts/build-windows.sh
```

Готовый `s53_sender-windows-x86_64.exe`, `SHA256SUMS` и `BUILD-INFO.txt` появятся в `dist/`. Скрипт проверяет поддержку `std::expected`, формат PE x86-64 и создаёт SHA-256 checksum. MinGW runtime статически линкуется; Winsock и другие системные компоненты Windows остаются системными.

## Публикация GitHub Release

Установи GitHub CLI (`gh`) и авторизуйся:

```sh
gh auth login
./scripts/publish-release.sh lab3-v0.2.0
```

Скрипт собирает Windows Sender и публикует exe, checksum и сведения о компиляторе в репозитории `spbstu-lnm/S53`.

## Отправитель

```text
s53_sender <control|tunnel> [smtp-host] [smtp-port=25] [interval-ms=3000]
```

По умолчанию используются следующие адреса:

- `control`: `192.168.122.1` — smtp4dev на хосте;
- `tunnel`: `192.168.122.20` — smtp4dev в контейнере.

Отправитель формирует четыре письма от `agent@lab.local` одному получателю. Каждое письмо отправляется через отдельное TCP-соединение без TLS. Интервал между отправками по умолчанию равен трём секундам, чтобы детектор успел применить блокировку после третьего письма.

Каждое письмо содержит одно MIME-вложение `event.bin` (`application/octet-stream`) в Base64. В контрольном режиме вложение содержит только текст Syslog RFC 5424 в UTF-8. В туннельном режиме перед текстом Syslog добавляется восьмибайтовый UDP-заголовок: исходный порт 43000, порт назначения 5514, длина дейтаграммы и нулевая контрольная сумма UDP/IPv4.

## Receiver и Syslog Collector

Receiver опрашивает REST API smtp4dev (`/api/messages/new`), получает исходное письмо через `/api/messages/{id}/download`, извлекает и декодирует Base64-вложение `event.bin`, проверяет UDP length, порт назначения и формат Syslog RFC 5424. Только корректная полезная нагрузка Syslog пересылается по UDP в Collector.

При старте Receiver запоминает ID последнего уже имеющегося письма и обрабатывает только новые письма. Поэтому сначала запусти оба сервиса, а затем отправляй новую туннельную серию.

В текущей конфигурации smtp4dev `smtp4dev-tunnel` работает в Docker и имеет IP `192.168.122.20`. Чтобы Receiver и Collector обращались друг к другу через `127.0.0.1`, запусти их в отдельных контейнерах, совместно использующих сетевое пространство имён smtp4dev. Команды выполняются из корня репозитория после статической сборки в `build-vm2`:

```sh
sudo docker pull debian:bookworm-slim

sudo docker run -d \
  --name s53-syslog-collector \
  --restart unless-stopped \
  --network container:smtp4dev-tunnel \
  -v "$(pwd)/build-vm2/s53_syslog_collector:/usr/local/bin/s53_syslog_collector:ro" \
  --entrypoint /usr/local/bin/s53_syslog_collector \
  debian:bookworm-slim 127.0.0.1 5514

sudo docker run -d \
  --name s53-smtp-receiver \
  --restart unless-stopped \
  --network container:smtp4dev-tunnel \
  -v "$(pwd)/build-vm2/s53_receiver:/usr/local/bin/s53_receiver:ro" \
  --entrypoint /usr/local/bin/s53_receiver \
  debian:bookworm-slim \
  http://127.0.0.1:80 agent@lab.local 127.0.0.1 5514 1000
```

В этом режиме `127.0.0.1:80` — REST API smtp4dev, а `127.0.0.1:5514` — Syslog Collector в том же сетевом пространстве имён. Collector намеренно слушает только loopback-интерфейс.

Проверка журналов:

```sh
sudo docker logs -f s53-smtp-receiver
sudo docker logs -f s53-syslog-collector
```

После запуска контейнеров отправь на Windows 11 новую серию:

```powershell
.\s53_sender-windows-x86_64.exe tunnel
```

В журнале Receiver должны появиться строки `Forwarded EVENT01` ... `Forwarded EVENT04`, а в журнале Collector — соответствующие сообщения Syslog. Контрольная серия `s53_sender control` отправляется на отдельный smtp4dev хоста и этим Receiver не обрабатывается.

Остановка сервисов:

```sh
sudo docker rm -f s53-smtp-receiver s53-syslog-collector
```

> Примечание по стенду: если роль второй ВМ выполняет Linux-контейнер, Collector реализован на C++23, а не PowerShell. Это отклонение от требования методички о Windows-ВМ и PowerShell Collector следует явно указать в отчёте. Сетевая схема с loopback-адресом `127.0.0.1:5514` при этом сохранена.