# Production deployment (AlmaLinux / Docker Compose)

Рекомендуемая начальная ВМ для порядка десяти устройств: 4 vCPU, 4–8 ГиБ RAM, SSD 50 ГБ с контролем роста БД. Это оценка, не результат нагрузочного теста. Установите Docker Engine и Compose v2 из доверенного репозитория, настройте время, DNS и firewall. Приложение работает одним непривилегированным контейнером, SQLite (AUTO: WAL на локальном/блочном томе, DELETE на распознанном NFS); PostgreSQL и Redis не нужны.

## Развёртывание

Распакуйте проект в `/opt/mihomo-manager`. Для новой установки создайте `.env` из `.env.example`, сгенерируйте случайные `SECRET_KEY` (например `openssl rand -hex 32`) и пароль (12+ символов). При миграции используйте исходный ключ. `chmod 600 .env`.

Пример параметров (замените адреса и сети своими):

```ini
PUBLIC_URL=https://rules.example.com
ADMIN_URL=https://mihomo.example.com
BIND_ADDRESS=127.0.0.1
COOKIE_SECURE=true
OIDC_ALLOW_HTTP=false
OIDC_ALLOWED_HOSTS=keycloak.example.com
MANAGEMENT_CIDRS=172.31.255.0/24
BACKUP_MAX_MIB=1024
```

```bash
docker compose build --pull
docker compose up -d
docker compose ps
docker compose logs --tail=100 manager
curl -fsS http://127.0.0.1:8080/healthz
```

Сохраните default named volume `data` (`/data` в контейнере). Если хотите bind mount, **до первой установки** замените `data:/data` на `/var/lib/mihomo-manager:/data:Z` в `compose.yaml`; создайте каталог с UID/GID 10001, mode 0700. Не переключайте хранилище существующей установки без миграции. Не копируйте работающую БД без WAL.

## Reverse proxy / OIDC

Шаблон `deploy/nginx.conf.example` разделяет административный origin и раздачу правил, предполагает Nginx на той же ВМ и уже выпущенные сертификаты. Подставьте домены, сертификаты, management CIDR. Если SELinux не позволяет Nginx подключаться к loopback backend, настройте соответствующее разрешение по локальной политике (не отключайте SELinux). Проверьте `nginx -t` перед reload. На firewall не открывайте порт 8080 внешней сети. Для upload установите лимит, равный BACKUP_MAX_MIB, и проверьте свободное место для буферов Nginx. Не сохраняйте секретные заголовки в логах.

Keycloak: confidential client, Standard flow, PKCE S256, RS256 (или другой поддерживаемый асимметричный алгоритм); Valid redirect URIs `https://mihomo.example.com/auth/oidc/callback`, Valid post logout redirect URIs `https://mihomo.example.com/`. Настройте group mapper в ID token, `picture` и `name` либо `given_name`/`family_name`. Локальный аварийный вход должен оставаться доступным. Прочие настройки см. README и SECURITY.md.

## Приёмка

- Проверьте вход SSO и аварийный вход; неправильный Bearer и отсутствие сессии должны давать отказ.
- На тестовом MikroTik проверьте выдачу MRS, ETag, отдельные назначения FQDN и откат. Не считайте 304 подтверждением применения правил.
- Восстановите backup на отдельном тестовом экземпляре с тем же ключом, сравните SHA-256 MRS, активную ревизию и токены. Перед переключением остановите старый менеджер.
- Проверьте недоступность IdP, источников и маршрутизатора, рост RAM/CPU, SQLite/WAL и диска на ожидаемой нагрузке. Используйте Zabbix из `monitoring/`.
- Запланируйте ежедневный backup, копирование за пределы ВМ, регулярную проверку восстановления и мониторинг свободного места. Страховочные копии не очищаются автоматически.
- Обновления: сначала backup и `.env`, затем новый архив и `docker compose up -d --build --force-recreate`. Для отката используйте старый архив и соответствующий backup.

Версия приложения 1.0.2 не отменяет необходимости выполнения CI, сканирования образа и интеграционного теста на вашей инфраструктуре. См. TEST-REPORT.md.

## CI / готовый образ

В Compose задан локальный тег `mihomo-manager:1.0.2`. В `.github/workflows/security.yml` — тесты, pip-audit, Docker build и тесты внутри образа. `.github/workflows/release.yml` запускается на теге `v1.*` в вашем репозитории и при успешных проверках публикует версионированный образ в GHCR с SBOM/provenance. Проверьте права пакета и правила доступа репозитория до запуска. Образ соответствующего тега публикуется только после успешного release workflow. Лицензию проекта должен выбрать владелец; при распространении учитывайте лицензии зависимостей и Mihomo.

Для Kubernetes см. [KUBERNETES.md](KUBERNETES.md). BACKUP_DIR позволяет хранить завершённые backup отдельно от /data. Режим DELETE на NFS — компромисс, а не гарантия корректной работы сетевого хранилища.
