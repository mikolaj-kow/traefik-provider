# HANDOFF — traefik-provider-fork (2026-11-29)

## 1. Gdzie jest

- **Fork lokalny:** `/home/harness/smartloft-meta/traefik-provider-fork`
- **Branch:** `v0.3.1-swx.1`, HEAD `fec2c3e` (przed dołożeniem tego handoffu)
- **GitHub fork:** https://github.com/mikolaj-kow/traefik-provider (parent: `im-kulikov/traefik-provider`)
- **Remote'y w forkach:**
  - `github` → `https://github.com/mikolaj-kow/traefik-provider.git`
  - `upstream` → `https://github.com/im-kulikov/traefik-provider.git`
  - `fork-local` → `/tmp/opencode/tp-upstream` (pomocniczy klon analityczny)
- **Repo produkcyjne (inny projekt):** `/home/harness/smartloft-meta/traefik-fabric`, branch `fix/swx-restore-20261128`, commity lokalne `0cd467d`…`9e393cd`, **niepushowane**.

## 2. Cel i decyzje ownera

Naprawić fail-closed zachowanie pluginu `traefik-provider` używanego na `tr-main` (DC swx). Zakres zatwierdzony: **B1–B5**.

| ID | Co | Skąd |
|---|---|---|
| B1 | Start nie失败的 przy niedostępnym endpointcie (`PrepareClients` loguje zamiast `return err`) | PR #9 |
| B2 | Błąd jednego klienta nie canceluje całego poll-u (`fetchConfig`: log + swallow, bez `return err`) | PR #9 |
| B3 | `Client.emit` z `select` na `ctx.Done()` — brak zablokowanej gorutyny | PR #9 |
| B4 | `cli := client` przed `run.Go` — Yaegi v1 współdzieli zmienną pętli | PR #10 |
| B5 | `tls.ignoreInsecure` z publicznego configu dociera do `internal.Config` | nasza poprawka |

Odrzucone świadomie: nazwane klastry (Enterprise), `authorizationHeader` (**backlog w Project knowledge**), router-per-entrypoint, retry/backoff, metryki, mTLS, zmiana klucza providera.

## 3. Baza i commity

Baza: `acb4245f94a18140299e98f452b8e3067fbc1321` = `v0.3.0-rc.1` (wersja z produkcji). **PR #9 i #10 są zbase'owane na `007d5f8` (v0.2.0)** — nie cherry-pickuj na ślepo, zrobi się bałagan w nazewnictwie `host:apiPort`.

| Commit | Treść |
|---|---|
| `40f6040` | PR #9 backport (tolerate unreachable endpoints) |
| `e989329` | PR #10 backport (loop capture pod Yaegi) |
| `ef98bd1` | B5 — `tls.ignoreInsecure` |
| `d1de0c1` | rename modułu na `github.com/smartloft/traefik-provider-fabric` |
| `fec2c3e` | **`package traefik_provider_fabric`** — nazwa pakietu musi odpowiadać ostatniemu segmentowi `moduleName` |

Przy łączeniu PR-ów: w `FetchRaw` zachowano error wrapping z `acb4245` (`(client:%q): %w`), testy PR-ów poprawione na `internal.PrepareName`, w `fetchConfig` jest jednocześnie `cli := client` i log+swallow z #9.

## 4. Stan wdrożenia (zrobione, nie powtarzaj)

- `config/tr-main/docker-compose.yml` w `traefik-fabric`: mount `./plugins-local:/plugins-local:ro` (CWD procesu w kontenerze = `/`).
- `config/tr-main/traefik.yml`: zamiast `experimental.plugins.traefik-provider` jest `experimental.localPlugins.traefik-provider` z `moduleName: github.com/smartloft/traefik-provider-fabric`. **Klucz `providers.plugin.traefik-provider` bez zmiany** → suffix routerów `@plugin-traefik-provider` i `verify-rawdata.sh` działają.
- Na hoście 75.50 źródła pluginu: `/opt/traefik-fabric/config/tr-main/plugins-local/src/github.com/smartloft/traefik-provider-fabric/` (skopiowane bez `.git`).
- `tr-main` po recreate: healthy, **38 routerów (4 `@plugin`), 0 błędów w logach**. `repo.swx`/`trek.swx`/`bao.smartloft.eu` = 200.
- Backup-i: `backup-20261129-003459` na 75.50 (static config + compose), `backup-20261128-225736` na 99.10, `/etc/traefik/traefik.yml.bak-20261128` na 75.11.

## 5. Pułapki — nie powtarzaj

1. **Nazwa pakietu vs `moduleName`.** Pierwszy recreate wpadł w crash-loop: `failed to eval CreateConfig: 1:28: undefined: traefik_provider_fabric`. Yaegi wyprowadza pakiet z ostatniego segmentu `moduleName` (`-` → `_`). Zmiana `moduleName` = zmiana `package` w plikach root + **restart Traefika**.
2. **Rollback wykonany raz i cofnięty.** Static config sprzed zmiany przywrócił 38 routerów; potem poprawka pakietu i ponowny deploy. Nie wciskaj recreate „na próbę" bez backupu.
3. **`localPlugins` ładuje się tylko przy starcie.** Zmiana kodu = skopiowanie źródeł + recreate kontenera.
4. **Nie zostawiaj równolegle** `experimental.plugins.traefik-provider` i `localPlugins.traefik-provider` — kolizja nazwy przy starcie.
5. **Nie pushuj brancha `fix/swx-restore-20261128` na `main` w `newforge`** — `deploy.yml` ma `branches: [main], paths: config/**` i odpali deploy też na stary edge 99.9. Push samego brancha jest bezpieczny (tylko `verify.yml`).

## 6. Testy — stan

- `gofmt -l` (bez vendor) pusty, `go vet ./...` OK.
- `go test -count=10 ./...` OK. **`go test -race` nieuruchomiony** — brak kompilatora C w harnessie.
- Repro Yaegi v1: przed `[gamma gamma gamma]`, po 5/5 × 3 unikalne wartości.
- Nie testowano całego pluginu pod prawdziwym Traefikiem z atrapą martwego endpointu (tylko izolowany repro i testy Go).

Środowisko testowe w tym sesji: `export PATH=/tmp/opencode/go/bin:/tmp/opencode/bin:$PATH` (go1.27.4, yaegi v0.16.1). Repro: `/tmp/opencode/looprepro.go`. Push do GitHubu: `GIT_ASKPASS=/tmp/opencode/gh-askpass.sh` (skrypt czyta token z `~/.config/openchamber/github-auth.json`; nie wypisuje go).

## 7. Otwarte zadania dla następnej sesji

1. ~~**Decyzja ownera: wyrównać `moduleName` z nazwą forka?**~~ **ROZSTRZYGNIĘTE 2026-11-29: TAK — wyrównano w kodzie.** Szczegóły i kroki wdrożenia w §9.
2. E2E test odporności: dodać martwy endpoint do listy i potwierdzić log `endpoint unreachable at startup, will retry on next poll` oraz że zdrowe routery `@plugin` zostają w rawdata (potem cofnąć).
3. `go test -race` — dociągnąć kompilator C albo uruchomić na hostcie deweloperskim.
4. PR do upstreamu `im-kulikov/traefik-provider` (#9/#10 wciąż otwarte) — tylko na wyraźne żądanie.
5. Backlog (Project knowledge): `authorizationHeader` / zabezpieczenie API L2.
6. ~~PMTU `75↔80` i endpoint `80.50`~~ — **ZROBIONE 2026-11-29**: router
   Edimax RA21S/MT7621 ma `eth0` MTU 1504 (jumbo nie przechodzi), więc owner
   wybrał obejście MSS: `zz-tcp-mss-clamp` na `75.50` i `80.50`
   (`TCPMSS --set-mss 1300`, persistentne przez `if-up.d`). Endpoint `80.50`
   przywrócony w `config/tr-main/traefik.yml`; po recreacie 42 routerów,
   8 `@plugin`, `bao.swx` = 200. Docelowo: wirtualizacja routera i jumbo end-to-end.

## 8. Czego NIE dotykać bez zgody

- hostów swx (SSH/deploy/restart) poza wdrożeniem opisanym w §4,
- `config/tr-main/traefik.yml` w `traefik-fabric` bez świadomego restartu,
- `main` w `newforge`,
- tokenu OAuth / plików poświadczeń (czytać przez skrypt, nie wypisywać).

## 9. Decyzja ownera z 2026-11-29 — wyrównanie nazwy (zrobione w kodzie, nie wdrożone)

- **Zgoda ownera:** wyrównać `moduleName`/`package` z nazwą repo (`mikolaj-kow/traefik-provider`).
- W kodzie: `go.mod` → `module github.com/mikolaj-kow/traefik-provider`; root `package traefik_provider`; importy wewnętrzne → `github.com/mikolaj-kow/traefik-provider/internal`; `.traefik.yml` (`import:`) i README zaktualizowane. `vendor/` bez zmian — nie zawiera ścieżki własnego modułu.
- **Weryfikacja lokalna:** gofmt / `go vet ./...` / `go test ./...` OK.
- **NIE WDROŻONE na hostach.** Wdrożenie wymaga świadomego restartu i backupu wg §4–5:
  1. Skopiować całe źródła (**z `vendor/`**, bez `.git`) do `/opt/traefik-fabric/config/tr-main/plugins-local/src/github.com/mikolaj-kow/traefik-provider/` na 75.50.
  2. W `config/tr-main/traefik.yml` zmienić `experimental.localPlugins.traefik-provider.moduleName` na `github.com/mikolaj-kow/traefik-provider`. Klucz `providers.plugin.traefik-provider` bez zmiany.
  3. Backup static configu + compose, recreate `tr-main`, sprawdzić 38 routerów (4 `@plugin`), 0 błędów i brak `undefined: traefik_provider` w logach.
  4. Stary katalog `.../github.com/smartloft/traefik-provider-fabric/` usunąć dopiero po potwierdzeniu działania.
- Yaegi wyprowadza pakiet z ostatniego segmentu `moduleName` (`-` → `_`) → `traefik_provider`, zgodne z nowym `package`.

## 10. Fail-safe snapshot + hardening (2026-11-29)

- **M1:** deadline pojedynczego fetchu to teraz `ConnTimeout`, nie `PollInterval`; agregator żyje na kontekście `top`. Przy niepełnym poll-u albo gdy żaden endpoint nie odpowiedział, provider publikuje ostatni pełny snapshot (`lastGood`) zamiast okrojonego/pustego. Pierwszy poll bez danych nadal publikuje `{}` (zgodnie ze starymi testami).
- **M2:** nil-guards w `prepareResponse` (`res`, `res.HTTP`, router, `service`, `service.LoadBalancer`) i w `FetchRaw` — serwis `weighted`/`mirroring`/`failover` nie crashuje już całego Traefika.
- **M3:** `routine.Go` ma `defer Done()` + `recover` — panika w gorutynie nie wiesza `Stop()`/`Wait()`, tylko canceluje poll.
- **M4:** wysyłka do `out` przez `select` na `top.Done()` — zablokowany konsument nie zatrzymuje pollingu.
- **N5:** `provideOnce` — powtórne `Provide()` nie uruchamia drugiej pętli.
- Testy: `provider_resilience_test.go`, `internal/nilguard_test.go`; `gofmt`/`go vet`/`go test -count=10 ./...` OK.
- **Zmiana zachowania do obserwacji:** przy chwilowej niedostępności *wszystkich* endpointów routery `@plugin` zostają (ostatni snapshot) zamiast znikać. Celowe (fail-safe); w logach pojawia się `keeping last known configuration`. `go test -race` nadal do uruchomienia poza harnessem.
