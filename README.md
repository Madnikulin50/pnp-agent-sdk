# pnp-agent-sdk

Общий SDK для Go-агентов платформы Lowcode (Corteza): авторизация (токен/env + self-enroll через `AGENT_SHARED_SECRET`), контракт агента, compose-клиент, хранилища, skills.

Модуль: `github.com/madnikulin50/pnp-agent-sdk`. Релизы — semver-теги `vMAJOR.MINOR.PATCH` (`v1.0.0` — исходное состояние без изменений API).

## Разработка

```bash
go build ./...
go test ./...
```

## Как внести изменение в SDK

1. Откройте PR в этот репозиторий — `test.yml` прогоняет build/vet/test и проверяет отсутствие `replace`-директив.
2. После мержа поставьте тег по semver (breaking-изменения — только с бампом мажора):
   ```bash
   git tag v1.1.0 && git push origin v1.1.0
   ```
3. В агентах, которым нужна новая возможность, поднимите версию:
   ```bash
   cd ../pnp-<agent> && go get github.com/madnikulin50/pnp-agent-sdk@v1.1.0 && go mod tidy
   ```
   и выпустите новую версию агента (тег в его репозитории).

## Локальная совместная разработка (агент + изменение в SDK)

Временно добавьте в `go.mod` агента (НЕ коммитьте):

```
replace github.com/madnikulin50/pnp-agent-sdk => ../pnp-agent-sdk
```

CI агента отклоняет закоммиченные `replace`-директивы — перед пушем замену нужно снять.

## Репозитории агентов

Агенты живут в отдельных репозиториях `madnikulin50/pnp-<agent>` (backup, cmdb, invest, pto, stroykontrol, checkkit, calc-evm, scan-cidr, syslog). Матрица совместимости с платформой — `docs/agents/compatibility.md` в монорепе lowcode.

## Отладка агентов в IDE (GoLand / VSCode)

Каждый репозиторий агента содержит готовые конфигурации локальной отладки:

- **GoLand** — `.run/<agent>.run.xml`: каталог репозитория открывается как отдельный проект (свой `go.mod` → свой модуль), конфигурация «<agent> (debug)» уже содержит параметры запуска и env.
- **VSCode** — `.vscode/launch.json`: F5, delve читает env из `.env` (`envFile`).

Универсальный порядок:

1. Поднимите платформу (GoLand `:3333` или стенд: test9 `:28083`, test11 `:28084`, test13 `:28088`, test14 `:28089`).
2. В репозитории агента: `cp .env.example .env`, заполните `AGENT_SHARED_SECRET`/`TOKEN` из `.env` стенда и `LOWCODE_API` под платформу.
3. Отлаживайте: точки останова в коде агента работают штатно; HTTP-запросы агента уходят на платформу через enroll/JWT.

Особенности:

- **Мультирепозиторность**: платформа и агенты — разные проекты IDE. Переходы по коду между ними — через поиск по символу, а не Go-to-Definition; SDK доступен агенту как модуль (в т.ч. в отладку — шаги заходят в код SDK).
- **Правка SDK при отладке**: `replace github.com/madnikulin50/pnp-agent-sdk => ../pnp-agent-sdk` в `go.mod` агента — GoLand/VSCode подхватят локальный SDK с вашими изменениями. Не коммитьте replace (CI проверяет).
- **Rust (pnp-syslog)**: только VSCode (rust-analyzer + CodeLLDB, конфигурация в репозитории).
- Порты агентов при отладке на хосте — те же, что в Dockerfile: backup `:8087`, cmdb `:8085`, invest `:8086`, calc-evm `:8088`, scan-cidr `:8089`, backup-verify `:8090`, stroykontrol `:8092`, pto `:8101`, syslog `:8091`.

## Несколько агентов рядом (локальная разработка)

Общего compose «все агенты» нет — раскладка клонов у каждого своя. Поднимите только нужное рядом с платформой:

```bash
git clone https://github.com/Madnikulin50/pnp-backup && cd pnp-backup && make ddebug && docker compose up -d   # агент + MinIO
cd ../pnp-cmdb && make ddebug && docker run --rm -d --name cmdb --cap-add NET_RAW --cap-add NET_ADMIN -p 8085:8085 pnp-cmdb:dev --listen=:8085 --api=http://host.docker.internal:3333
```

Платформа видит агенты через enroll (`AGENT_SHARED_SECRET`) или ручной `TOKEN` (см. README каждого агента). Порты не пересекайте: backup :8087, cmdb :8085, invest :8086, stroykontrol :8092, pto :8102 (host worker), syslog :8091.

`Makefile.inc` в этом репозитории — эталон сборочной логики агентов; копия включается в каждый репозиторий агента.
