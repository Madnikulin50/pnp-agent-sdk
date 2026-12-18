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

`Makefile.inc` в этом репозитории — эталон сборочной логики агентов; копия включается в каждый репозиторий агента.
