# Інструкція із запуску та налаштування (PostQ-Tunnel)

## 0. Вимоги до інфраструктури
- Go 1.24 або новішої версії (рекомендовано `Go 1.26`).
- Публічний VPS із виділеною зовнішньою IP-адресою (наприклад, віртуальна машина на Ubuntu або Debian).
- Домен (наприклад, `yourdomain.com`) з A-записом на IP вашого VPS та wildcard-записом `*.yourdomain.com` (або CNAME), щоб тунелі могли динамічно займати піддомени на зразок `api.yourdomain.com`.

## 1. Компіляція бінарників
Проєкт збирається у два окремі бінарні файли без зовнішніх залежностей. У кореневій папці репозиторію виконайте:

```bash
# Збірка публічного Edge-сервера (цей файл піде на VPS)
/usr/local/go/bin/go build -o qtunnel ./cmd/server/main.go

# Збірка локального агента-клієнта (цей файл залишається на вашому Mac/ПК)
/usr/local/go/bin/go build -o qtun ./cmd/qtun/main.go
```

## 2. Налаштування VPS (публічний шлюз)
Скопіюйте скомпільований файл `qtunnel` на сервер. Він приймає вхідні запити та автоматично отримує TLS-сертифікати.

Задайте змінні оточення та запустіть процес (зручно використовувати `systemd` або `tmux`):
```bash
export QTUN_DOMAIN="tunnels.yourdomain.com"
export QTUN_EMAIL="admin@yourdomain.com"  # Потрібен для Let's Encrypt
export QTUN_TOKEN="replace-with-strong-random-token" # Обов'язковий у продакшені

# Увага: для прив'язки до портів (80 і 443) потрібні права root або CAP_NET_BIND_SERVICE.
sudo -E ./qtunnel
```
Відкрийте у фаєрволі на VPS такі порти:
- `80` і `443`: публічний HTTP та HTTPS для браузерів і зовнішніх клієнтів.
- `4443`: транспорт PQC TLS для підключень агентів.
- `9090`: опціональний порт метрик Prometheus (`/metrics`).

## 3. Запуск тунелю локально (ваш ПК або Mac)
Запустіть агент на комп'ютері, де працює локальний сервіс.

Швидкий прокид локального порту:
```bash
./qtun -server IP_ВАШОГО_VPS:4443 -sub react -local localhost:3000
```
Після запуску застосунок доступний за адресою `https://react.tunnels.yourdomain.com`.

Прокид із захистом паролем (Basic Auth):
```bash
./qtun -server IP_ВАШОГО_VPS:4443 -sub internal-api -local localhost:8080 -auth "admin:supersecret"
```

Прокид внутрішньої веб-панелі (наприклад, Adminer або pgAdmin) із фільтрацією за IP корпоративного VPN:
```bash
export QTUN_TOKEN="replace-with-strong-random-token"
./qtun -server tunnels.yourdomain.com:4443 -sub admin-ui -local localhost:8081 -allow-ip "192.168.1.0/24"
```
