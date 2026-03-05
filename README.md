Ответ на тестовое задание на стажировку по направлению "Информационная безопасность"

# Анализ дампа трафика

Для анализа дампа трафика применялась утилита **Wireshark**.

## 1. ARP-запросы и сетевое окружение

В первых шести пакетах наблюдаются широковещательные ARP-запросы, которые узел `192.168.118.129` отправляет для обнаружения шлюза `192.168.118.1`. Такие запросы продолжают периодически появляться на протяжении всего дампа, однако ответов на них не поступает.

Вероятно, это связано с тем, что шлюз в данной сети имеет другой адрес. Косвенным подтверждением служат последние пакеты, направленные DHCP-серверу с адресом `192.168.118.254`. Также нельзя исключать, что шлюз в этой локальной сети отсутствует вовсе, поскольку дамп мог быть собран в изолированной среде из двух виртуальных машин, например, для выполнения лабораторной работы.

## 2. Установка TCP-соединения

Далее узел `192.168.118.129` с помощью аналогичных ARP-запросов определяет MAC-адрес узла `192.168.118.128`, после чего между ними устанавливается TCP-соединение (порты `41256` и `1337`), что подтверждается полным циклом тройного рукопожатия: SYN, SYN-ACK, ACK.

## 3. Передача приватного ключа

В одном из пакетов, передаваемых между этими хостами (`HTTP GET /k3y`), был передан приватный ключ шифрования:
-----BEGIN PRIVATE KEY-----
MIIEvAIBADANBgkqhkiG9w0BAQEFAASCBKYwggSiAgEAAoIBAQCxhuccdeBj5vkl
tfhMijMd3wK8LSNwVcdILoexrTFNEFylGML708QhQoc5/DFhjkdl658HRN4Xyjeg
/8jpgWxdIAlrqkkVC3GZFBmEESWIQ8BXWNs+eXOlQDQ9Y6yBSLCXqsx0fBqp4T83
JQoFZRjE3WEEo9kTl8t69UtsVlSFcZZLz95ELhEsMFotfSGdM6Lb25fRy4FWKSeA
7X0wyZgZNpntEuvSoqadz6yHGyF75zsf8wuipQLHmECNZ6su1/p0195uqasO8nGb
n8+EqME8LpXQLRPSaViv+dLFH/CcNTnm5cCR0b09gz2vhs+h54atQ1Iof5vqcqWo
zOjs3gmPAgMBAAECggEAa32lfmQZZCQ8g4r1N1MOtG2N+GbUaHZn3dreqsSVb3YS
wpyFo3mL7h+cRY3gUJOXw6yxc/NNDtaQbFm0Sz7kYFa/nYNUEPwG4ot7D65aLXHo
inrw9ZkQXuTLPMiXcQiUdKEkfvuOIYKThk5VDQMzxi/NSMP08pocyOyxqH11W/5y
s8PwI2jAC7osJ4TUqNVNXezexNLm3EcnmbXjYphpyRnMnVxIucUoEX9sXk+ZLh7G
kYPAttIKfMZdwvTD1qsd8i8ANwKjd9aHnfhrsvIjv5C3WcsGj5eINwwainNb7OGM
/mxaVuPaIm7PE0JU8mQrss2MvAeG/NuhTUCvTgmfoQKBgQDYRyfRM6atTgKKfJVZ
ySkBtbO7DukcKb/dd6lS13PKO8Xr7X/FTii3B1abPSBrpN9+v1wm46JG0ismrPcf
rm9m1NLvRLJEznVdGKuCQ9bR3xOuRBSkfTCMldxcn57/PIoxtLVHTVOXLIuw6W2Y
f/FCakn10IRZW5XPRYkzpkJcxwKBgQDSIcX/n9GzFiy6bfkvXFg2HUBcH+NkB8su
jFIu9wgg0Zx1v5+0QH5Pl3Twh/Nb78cTnBgSmSMCDZmf2TlD4g/axj5V0RaEcNxA
xuzBgm5CFYF2DYtoT1Zy2eWb4glpNhYjGRxnwDBDG67Viz2jVDkj3q/sGA94xa6E
JBtBQ5vU+QKBgF7pGvgbipGTIlpTwdbdCDnP20fDi1jomWI/GPdZxV6CTKD0YJXd
btCjT8ZgVNHoUIv2viHy00vw/y7ByNEGY6zkyIxnwTOgxrBMGzfXPXZsRt660bQ9
nAiV21ZqVgP8NUkK3GKl9IDq84J3bbj2rJFQw5Q0JWBxaJTFFyirVYQRAoGALTFk
UyD9ScX4IrRqRlxXAHR0FhwpnKbsdPtq5Xztu5k5TD3FTFAemmGZne2vUlOUfkwx
BTb4R4XDR5TBcy8Yd9XxLCXG8P8Q78GYw9mYexADAu/QzsNZdWQVtNv9aCpgwnWx
HUNBXf2DMZw7ynffvi4zqdRW54Okj/jv/65ZwokCgYAhT8q6ck9lP1UaOhYh5E/r
6q9dQiGX7Gt9LsrnEbZh+5NR7dl7j0kE9qDBiGfITwlcayV3teeA+5CVPPSdJ795
Cx7pzpLmGtxDlhS/v4sh1gxLLW95JANr9jSe98MH0PN2bVTe7kPQnrfKenODj2Fg
3bKzKyfX+fj+FqIEhT+4+w==
-----END PRIVATE KEY-----

Подобная ситуация представляет собой серьезную уязвимость, поскольку в нормальных условиях клиент и сервер должны обмениваться секретами по защищенному протоколу HTTPS, исключающему возможность столь простого перехвата ключа.

## 4. Информация о веб-сервере

Этот же пакет содержит информацию о веб-сервере **Apache/2.4.27**. Данная версия является устаревшей и имеет известные уязвимости, зарегистрированные в базе CVE, такие как:
- CVE-2018-17189
- CVE-2017-9798

## 5. TLS-соединение

Впоследствии клиент и сервер устанавливают зашифрованное TLS-соединение между портами `43493` и `1338` и начинают обмениваться данными приложения (запросы Application Data). Однако используемая версия **TLS 1.0** уже давно устарела и также содержит ряд уязвимостей.

## 6. DHCP-взаимодействие

В завершающей части дампа происходит обмен пакетами с DHCP-сервером. Поскольку зафиксированы только два пакета — DHCP Request и DHCP ACK — можно предположить, что это продление аренды IP-адреса хостом `192.168.118.128`. Появление адреса `192.168.118.130`, вероятно, связано с особенностью отображения Wireshark, так как для получения нового IP-адреса от DHCP-сервера требуется полный цикл DORA из четырех пакетов.

## 7. Расшифровка трафика

С помощью найденного приватного ключа в Wireshark была выполнена расшифровка переданного трафика. После расшифровки обнаруживаются два пакета:
- `GET /file HTTP/1.1`
- `HTTP/1.1 200 OK (PNG)`

Из пакета `/file` извлекается сертификат, содержащий следующую информацию:
- **Организация:** Dsec Penetration Testing Department
- **Имя сервера:** testSrv
- **Страна:** RU
- **Штат:** Some-State
- **Город:** Saint-Petersburg
- **Даты действия сертификата (notBefore/notAfter):** `180411153838Z` и `190411153838Z`

Второй пакет содержит изображение с перепиской в мессенджере, на котором присутствует стикер с потягивающимся котом и текст:

> «Поздравляю, вы нашли секретное сообщение!»

## 8. Выявленные уязвимости

1. **Передача приватного ключа по HTTP** — ключ передавался по незащищенному протоколу, что сделало его легкодоступным для перехвата.
2. **Использование TLS 1.0** — устаревший протокол, обладающий известными уязвимостями, упрощающими расшифровку трафика.
3. **Устаревшая версия веб-сервера Apache/2.4.27** — хотя на момент записи дампа (2018 год) эта версия была актуальна, в настоящее время она считается устаревшей и содержит известные уязвимости CVE.

## 9. Использованные инструменты

При выполнении работы использовался искусственный интеллект для уточнения отдельных аспектов работы с Wireshark и настройки расшифровки трафика с использованием приватного ключа.
