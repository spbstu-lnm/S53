# S53 — Лабораторная работа №3

Вариант 4: туннелирование UDP посредством SMTP.

Проект реализуется на **Modern C++23**.

## Структура

- `src/common` — общие структуры и функции для Syslog, UDP и Base64.
- `src/sender` — отправка контрольных и туннельных SMTP-писем.
- `src/receiver` — получение писем через REST API smtp4dev и пересылка Syslog по UDP.
- `src/detector` — анализ SMTP-трафика и блокировка через Windows Firewall.
- `src/tests` — тесты общей протокольной логики.

## Сборка

Для нативной сборки на Linux:

```sh
cmake -S src -B build -DCMAKE_BUILD_TYPE=Debug
cmake --build build
ctest --test-dir build --output-on-failure
```

Для кросс-компиляции Windows x86-64 на Void Linux требуются CMake, make и MinGW-w64. Проверь доступность пакета кросс-компилятора:

```sh
xbps-query -Rs cross-x86_64-w64-mingw32
```

В актуальных шаблонах Void пакет MinGW для x86-64 указан как `cross-x86_64-w64-mingw32`. Установи его и CMake:

```sh
sudo xbps-install -S cmake make cross-x86_64-w64-mingw32
```

Сборка отправителя:

```sh
./scripts/build-windows.sh
```

Готовые файлы появятся в `dist/`. Скрипт проверяет поддержку `std::expected` в C++23, собирает PE x86-64, статически линкует MinGW runtime и создаёт SHA-256 checksum. Для MinGW runtime не нужны дополнительные DLL рядом с exe; системные библиотеки Windows, включая Winsock, остаются системными.

## Публикация GitHub Release

Установи GitHub CLI (`gh`) и авторизуйся в своём аккаунте:

```sh
gh auth login
```

Затем запусти:

```sh
./scripts/publish-release.sh lab3-v0.1.0
```

Скрипт заново собирает приложение и создаёт Release в `spbstu-lnm/S53`, прикрепляя exe, checksum и сведения о компиляторе. Release будет указывать на текущую ветку `variant-4-smtp`.

## Отправитель

```text
s53_sender <control|tunnel> [smtp-host] [smtp-port=25] [interval-ms=3000]
```

По умолчанию используются следующие адреса:

- `control`: `192.168.122.1` — smtp4dev на хосте;
- `tunnel`: `192.168.122.20` — smtp4dev в контейнере.

Отправитель формирует четыре письма от одного отправителя одному получателю. Каждое письмо отправляется через отдельное SMTP-соединение без TLS. Интервал между отправками по умолчанию равен трём секундам, чтобы детектор успел применить блокировку после третьего письма.

Каждое письмо содержит одно MIME-вложение `application/octet-stream`, закодированное Base64. Для контрольной серии вложение содержит только текст Syslog RFC 5424 в UTF-8. Для туннельной серии перед текстом Syslog добавляется восьмибайтовый заголовок UDP (порты 43000 и 5514, нулевая контрольная сумма для UDP/IPv4).
