# DNS-Resolver

Консольный DNS-клиент для Linux с glibc. Запрашивает записи у рекурсивного
DNS-сервера через libresolv. По умолчанию использует настройки системы
из /etc/resolv.conf и тип A. Собственного кэша нет.

## Сборка и тесты

Понадобятся CMake 3.16+, компилятор C++17 и заголовки glibc.

```sh
cmake -S . -B build
cmake --build build
(cd build && ctest --output-on-failure)
```

Тесты подменяют сетевой вызов res_nsend при линковке и работают без интернета.

## Примеры

```sh
./build/dns-resolver example.org
./build/dns-resolver example.org AAAA
./build/dns-resolver example.org MX 1.1.1.1
./build/dns-resolver example.org TXT 127.0.0.1:5353
./build/dns-resolver 1.1.1.1.in-addr.arpa PTR
```

Поддерживаются A, AAAA, CNAME, MX, NS, TXT и PTR. Для явного выбора
сервера укажите его IPv4-адрес после типа записи. Порт по умолчанию 53.
Для PTR укажите имя в зоне in-addr.arpa или ip6.arpa.

Каждая строка содержит имя, TTL в секундах, класс IN, тип и данные записи.
Клиент показывает также CNAME из секции ответов. Если сервер вернул только
псевдоним, клиент не отправляет дополнительный запрос.

Код завершения 0 означает, что получена запись нужного типа, 1 означает
ошибку запроса или отсутствие записи, 2 означает ошибку аргументов.
