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

## Несколько агентов рядом (локальная разработка)

Общего compose «все агенты» нет — раскладка клонов у каждого своя. Поднимите только нужное рядом с платформой:

```bash
git clone https://github.com/Madnikulin50/pnp-backup && cd pnp-backup && make ddebug && docker compose up -d   # агент + MinIO
cd ../pnp-cmdb && make ddebug && docker run --rm -d --name cmdb --cap-add NET_RAW --cap-add NET_ADMIN -p 8085:8085 pnp-cmdb:dev --listen=:8085 --api=http://host.docker.internal:3333
```

Платформа видит агенты через enroll (`AGENT_SHARED_SECRET`) или ручной `TOKEN` (см. README каждого агента). Порты не пересекайте: backup :8087, cmdb :8085, invest :8086, stroykontrol :8092, pto :8102 (host worker), syslog :8091.

`Makefile.inc` в этом репозитории — эталон сборочной логики агентов; копия включается в каждый репозиторий агента.
