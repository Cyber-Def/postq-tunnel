# Инструкция по запуску и настройке (PostQ-Tunnel)

## 0. Требования к инфраструктуре
- Go 1.24 или новее (рекомендуется `Go 1.26`).
- Публичный VPS с выделенным внешним IP-адресом (например, виртуальная машина на Ubuntu или Debian).
- Домен (например, `yourdomain.com`) с A-записью на IP вашего VPS и wildcard-записью `*.yourdomain.com` (или CNAME), чтобы туннели могли динамически занимать поддомены вида `api.yourdomain.com`.

## 1. Компиляция бинарников
Проект собирается в два отдельных бинарных файла без внешних зависимостей. В корне репозитория выполните:

```bash
# Сборка публичного Edge-Сервера (этот файл поедет на VPS)
/usr/local/go/bin/go build -o qtunnel ./cmd/server/main.go

# Сборка локального агента-клиента (этот файл остается на вашем компьютере/Mac)
/usr/local/go/bin/go build -o qtun ./cmd/qtun/main.go
```

## 2. Настройка VPS (публичный шлюз)
Скопируйте бинарник `qtunnel` на сервер. Он принимает внешний трафик и автоматически выпускает TLS-сертификаты.

Задайте переменные окружения и запустите процесс (удобнее через systemd-юнит, `screen` или `tmux`):
```bash
export QTUN_DOMAIN="tunnels.yourdomain.com"
export QTUN_EMAIL="admin@yourdomain.com"  # Нужен для регистрации сертификатов Let's Encrypt
export QTUN_TOKEN="replace-with-strong-random-token" # Обязателен в продакшне для аутентификации агентов

# Внимание: для бинда публичных портов (80 и 443) обычно требуются права root или CAP_NET_BIND_SERVICE.
sudo -E ./qtunnel
```
Откройте в фаерволе VPS (UFW или iptables) следующие порты:
- `80` и `443`: публичный HTTP и HTTPS для браузеров и внешних клиентов.
- `4443`: PQC TLS-транспорт для подключений агентов.
- `9090`: опциональный порт метрик Prometheus (`/metrics`).

## 3. Запуск туннеля локально (ваш ПК или Mac)
Запустите агент на машине, где работают локальные сервисы.

Проброс локального React-сервера на публичный поддомен:
```bash
./qtun -server IP_ВАШЕГО_VPS:4443 -sub react -local localhost:3000
```
После запуска сервис доступен по адресу `https://react.tunnels.yourdomain.com`.

Проброс с защитой паролем (Basic Auth):
```bash
./qtun -server IP_ВАШЕГО_VPS:4443 -sub internal-api -local localhost:8080 -auth "admin:supersecret"
```
Запросы без пары логин/пароль будут отклоняться на уровне Edge-сервера.

Проброс внутренней веб-панели (например, Adminer или pgAdmin) с ограничением по IP корпоративного VPN:
```bash
export QTUN_TOKEN="replace-with-strong-random-token"
./qtun -server tunnels.yourdomain.com:4443 -sub admin-ui -local localhost:8081 -allow-ip "192.168.1.0/24"
```
