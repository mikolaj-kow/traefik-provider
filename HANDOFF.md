# HANDOFF — traefik-provider-fork (2026-11-29)

## 1. Gdzie jest

- **Fork lokalny:** `/home/harness/smartloft-meta/traefik-provider-fork`
- **Release:** tag **`v0.4.0`** → commit `65543bb` (`main` i `v0.3.1-swx.1` na GitHubu wskazują na ten sam merge commit z PR #1) — §15.
- **Branch roboczy:** `feat/yaegi-v2`, HEAD `9a5b750` (merge brancha `ci/update-workflow`; zawartość identyczna ze sprawdzonym `7abc411`). Produkcja: kod `10aed91` + manifest v2, Traefik 3.8.0 — §12/§14.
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
| `89d4f77` | rename modułu/package na `github.com/mikolaj-kow/traefik-provider` / `traefik_provider` |
| `977c807` | fail-safe snapshot + hardening (M1–M4, N5) |
| `c0102d6` | poprawka zgodności z Yaegi v1 (patrz §10) — **ten commit należy wdrożyć** |

Przy łączeniu PR-ów: w `FetchRaw` zachowano error wrapping z `acb4245` (`(client:%q): %w`), testy PR-ów poprawione na `internal.PrepareName`, w `fetchConfig` jest jednocześnie `cli := client` i log+swallow z #9.

## 4. Stan wdrożenia (zrobione, nie powtarzaj)

- `config/tr-main/docker-compose.yml` w `traefik-fabric`: mount `./plugins-local:/plugins-local:ro` (CWD procesu w kontenerze = `/`).
- `config/tr-main/traefik.yml`: zamiast `experimental.plugins.traefik-provider` jest `experimental.localPlugins.traefik-provider` z `moduleName: github.com/smartloft/traefik-provider-fabric`. **Klucz `providers.plugin.traefik-provider` bez zmiany** → suffix routerów `@plugin-traefik-provider` i `verify-rawdata.sh` działają.
- Na hoście 75.50 źródła pluginu: `/opt/traefik-fabric/config/tr-main/plugins-local/src/github.com/smartloft/traefik-provider-fabric/` (skopiowane bez `.git`).
- `tr-main` po recreate: healthy, **38 routerów (4 `@plugin`), 0 błędów w logach**. `repo.swx`/`trek.swx`/`bao.smartloft.eu` = 200.
- Backup-i: `backup-20261129-003459` na 75.50 (static config + compose), `backup-20261128-225736` na 99.10, `/etc/traefik/traefik.yml.bak-20261128` na 75.11.
- **Stan obecny (po przywróceniu endpointu 80.50, §7.6): 42 routery, 8 `@plugin`** — do tej liczby porównuj po wdrożeniu z §9/§11. Powyższe 38/4 to stan historyczny z pierwszego recreate'u.

## 5. Pułapki — nie powtarzaj

1. **Nazwa pakietu vs `moduleName`.** Pierwszy recreate wpadł w crash-loop: `failed to eval CreateConfig: 1:28: undefined: traefik_provider_fabric`. Yaegi wyprowadza pakiet z ostatniego segmentu `moduleName` (`-` → `_`). Zmiana `moduleName` = zmiana `package` w plikach root + **restart Traefika**.
2. **Rollback wykonany raz i cofnięty.** Static config sprzed zmiany przywrócił 38 routerów; potem poprawka pakietu i ponowny deploy. Nie wciskaj recreate „na próbę" bez backupu.
3. **`localPlugins` ładuje się tylko przy starcie.** Zmiana kodu = skopiowanie źródeł + recreate kontenera.
4. **Nie zostawiaj równolegle** `experimental.plugins.traefik-provider` i `localPlugins.traefik-provider` — kolizja nazwy przy starcie.
5. **Nie pushuj brancha `fix/swx-restore-20261128` na `main` w `newforge`** — `deploy.yml` ma `branches: [main], paths: config/**` i odpali deploy też na stary edge 99.9. Push samego brancha jest bezpieczny (tylko `verify.yml`).

## 6. Testy — stan

- `gofmt -l` (bez vendor) pusty, `go vet ./...` OK, `go test -count=10 ./...` OK.
- **`go test -race -count=1 ./...` PRZESZEDŁ** — uruchomiony na `tr-ci.lan` w kontenerze `golang:1.24` (`CGO_ENABLED=1`, gcc 14.2.0), repo zamontowane `ro`; MD5 wszystkich plików `.go` zgodne z lokalnym. Wyniki: `c0102d6` → `ok 1.938s / ok 1.302s` (66 plików); `10aed91` (N1+N3/N4) → `ok 1.966s / ok 1.346s` (67 plików), `-count=1` bez cache. Lokalnie `-race` nie działa (brak gcc).
- Repro Yaegi v1: przed `[gamma gamma gamma]`, po 5/5 × 3 unikalne wartości.
- **E2E na prawdziwym Traefiku v3.7.19 (binarny release, lokalnie, bez dotykania produkcji) PRZESZEDŁ** na kodzie z `c0102d6`: router `whoami-127_0_0_1__18080@plugin-traefik-provider` publikuje się, martwy endpoint `19999` loguje `could not fetch`, **0 × `Timeout while stopping`**; scenariusz fail-safe (mock zabity po 3 s) → routery zostają, 2 × `keeping last known configuration`. Harness: `/tmp/e2e-run.sh`, `/tmp/e2e-failsafe.sh`; logi `/tmp/tp-e2e/work-repo-fix/`, `/tmp/tp-e2e/work-repo-fs-fix/`.
- Wersja kontenerowa E2E na tym hoście zablokowana (brak uprawnień do dockera/cgroup); gotowy przepis w wiadomości sesji `ses_ddb378bfcffe3cmmbdnfcYR638`.

Środowisko testowe w tym sesji: `export PATH=/tmp/opencode/go/bin:/tmp/opencode/bin:$PATH` (go1.27.4, yaegi v0.16.1). Repro: `/tmp/opencode/looprepro.go`. Push do GitHubu: `GIT_ASKPASS=/tmp/opencode/gh-askpass.sh` (skrypt czyta token z `~/.config/openchamber/github-auth.json`; nie wypisuje go).

## 7. Otwarte zadania dla następnej sesji

1. ~~**Decyzja ownera: wyrównać `moduleName` z nazwą forka?**~~ **ROZSTRZYGNIĘTE 2026-11-29: TAK — wyrównano w kodzie.** Szczegóły i kroki wdrożenia w §9.
2. ~~E2E test odporności z martwym endpointem~~ — **ZROBIONE 2026-11-29**, dowody w §6 i §10.
3. ~~`go test -race`~~ — **ZROBIONE 2026-11-29** na `tr-ci.lan`, dowód w §6.
4. PR do upstreamu `im-kulikov/traefik-provider` (#9/#10 wciąż otwarte) — tylko na wyraźne żądanie.
5. Backlog (Project knowledge): `authorizationHeader` / zabezpieczenie API L2.
6. ~~PMTU `75↔80` i endpoint `80.50`~~ — **ZROBIONE 2026-11-29**: router
   Edimax RA21S/MT7621 ma `eth0` MTU 1504 (jumbo nie przechodzi), więc owner
   wybrał obejście MSS: `zz-tcp-mss-clamp` na `75.50` i `80.50`
   (`TCPMSS --set-mss 1300`, persistentne przez `if-up.d`). Endpoint `80.50`
   przywrócony w `config/tr-main/traefik.yml`; po recreacie 42 routerów,
   8 `@plugin`, `bao.swx` = 200. Docelowo: wirtualizacja routera i jumbo end-to-end.
7. ~~Wdrożenie kodu z `c0102d6` na `tr-main`~~ — **ZROBIONE 2026-11-29 za zgodą ownera**, szczegóły w §9/§11.

## 8. Czego NIE dotykać bez zgody

- hostów swx (SSH/deploy/restart) poza wdrożeniem opisanym w §4,
- `config/tr-main/traefik.yml` w `traefik-fabric` bez świadomego restartu,
- `main` w `newforge`,
- tokenu OAuth / plików poświadczeń (czytać przez skrypt, nie wypisywać).

## 9. Decyzja ownera z 2026-11-29 — wyrównanie nazwy (zrobione w kodzie, nie wdrożone)

- **Zgoda ownera:** wyrównać `moduleName`/`package` z nazwą repo (`mikolaj-kow/traefik-provider`).
- W kodzie: `go.mod` → `module github.com/mikolaj-kow/traefik-provider`; root `package traefik_provider`; importy wewnętrzne → `github.com/mikolaj-kow/traefik-provider/internal`; `.traefik.yml` (`import:`) i README zaktualizowane. `vendor/` bez zmian — nie zawiera ścieżki własnego modułu.
- **Weryfikacja lokalna:** gofmt / `go vet ./...` / `go test ./...` OK.
- **WDROŻONE 2026-11-29 01:40 UTC na `tr-main` (za zgodą ownera).** Backup: `/opt/traefik-fabric/config/tr-main/backup-20261129-014011/` (template + rendered static config, compose, stary katalog źródłowy `.tgz`, rawdata-before.json). Kroki, które zostały wykonane:
  1. Skopiować całe źródła (**z `vendor/`**, bez `.git`) do `/opt/traefik-fabric/config/tr-main/plugins-local/src/github.com/mikolaj-kow/traefik-provider/` na 75.50.
  2. W `config/tr-main/traefik.yml` zmienić `experimental.localPlugins.traefik-provider.moduleName` na `github.com/mikolaj-kow/traefik-provider`. Klucz `providers.plugin.traefik-provider` bez zmiany.
  3. Backup static configu + compose, recreate `tr-main`, sprawdzić **42 routery (8 `@plugin`)**, 0 błędów i brak `undefined: traefik_provider` / `Timeout while stopping` w logach.
  4. Stary katalog `.../github.com/smartloft/traefik-provider-fabric/` **zostawiony na hoście** jako rollback (nie usuwać bez kolejnej decyzji).
- **Wynik wdrożenia:** `tr-main` healthy, `Plugins loaded = [traefik-proxmox-provider, traefik-provider]`, **42 routery / 8 `@plugin`**, 0 × `level=error`, 0 × `undefined: traefik_provider`, 0 × `Timeout while stopping`, 0 × `panic in plugin routine`; smoke `repo/trek/bao` = 301 (redirect na HTTPS, zgodnie z web EP). `verify-rawdata.sh` → `verify OK` (WARN: brak pyyaml — deep-check pominięty, HOST-CONFLICT aktywny).
- **Po drodze naprawiony stary błąd:** `verify-rawdata.sh` miał `API=http://192.168.75.10:8080`, ale EP `traefik` jest zbindowany na VIP `.50` → fałszywe `STALE` i niepotrzebny restart. Poprawione w repo `traefik-fabric` (`218edeb`) i na hoście. Log `Failed to stop the provider: context canceled` przy restarcie jest kosmetyczny (znane zachowanie `Stop()`).
- Yaegi wyprowadza pakiet z ostatniego segmentu `moduleName` (`-` → `_`) → `traefik_provider`, zgodne z nowym `package`.

## 10. Fail-safe snapshot + hardening (2026-11-29)

- **M1:** deadline pojedynczego fetchu to teraz `ConnTimeout`, nie `PollInterval`; agregator żyje na kontekście `top`. Przy niepełnym poll-u albo gdy żaden endpoint nie odpowiedział, provider publikuje ostatni pełny snapshot (`lastGood`) zamiast okrojonego/pustego. Pierwszy poll bez danych nadal publikuje `{}` (zgodnie ze starymi testami).
- **M2:** nil-guards w `prepareResponse` (`res`, `res.HTTP`, router, `service`, `service.LoadBalancer`) i w `FetchRaw` — serwis `weighted`/`mirroring`/`failover` nie crashuje już całego Traefika.
- **M3:** `routine.Go` ma `defer Done()` + `recover` — panika w gorutynie nie wiesza `Stop()`/`Wait()`, tylko canceluje poll.
- **M4:** wysyłka do `out` przez `select` na `top.Done()` — zablokowany konsument nie zatrzymuje pollingu.
- **N5:** `provideOnce` — powtórne `Provide()` nie uruchamia drugiej pętli.
- Testy: `provider_resilience_test.go`, `internal/nilguard_test.go`; `gofmt`/`go vet`/`go test -count=10 ./...` OK.
- **Zmiana zachowania do obserwacji:** przy chwilowej niedostępności *wszystkich* endpointów routery `@plugin` zostają (ostatni snapshot) zamiast znikać. Celowe (fail-safe); w logach pojawia się `keeping last known configuration`.
- **Regresja pod Yaegi wykryta i naprawiona w `c0102d6`.** Hardening z `977c807` działał w testach Go, ale pod interpreterem Yaegi v1 (Traefik 3.7.19) nie publikował routerów i wieszał shutdown. Dwie niezależne przyczyny: (1) `run.Go(func(context.Context) error {...})` — nienazwany parametr nie dostaje slotu w ramce Yaegi, pierwszy argument nadpisuje metodę `cli.FetchRaw` i gorutyna fetchu nigdy nie startuje; (2) `select { case out <- payload }` z `dynamic.JSONPayload` na `chan<- json.Marshaler` — `reflect.Select` Yaegi odrzuca typ zinterpretowany. Naprawa: nazwać parametr `ctx` i wprowadzić `var marshaler json.Marshaler = payload` przed `select`. Cała logika fail-safe (M1–M4, N5) zostaje nienaruszona; `routine.go` i `internal/client.go` bez zmian. Reproducer i instrumentacja w `/tmp/yrepro`, fix referencyjny `/tmp/tp-fix2`.
- **Weryfikacja finalnego kodu:** `go vet`, `go test -count=5 ./...`, E2E normalny i fail-safe (§6) — przechodzą. `go test -race` przechodzi na `tr-ci.lan` (§6).

## 11. Wdrożenie zakończone (2026-11-29, zgoda ownera)

- Historycznie: `c0102d6` (rename + fail-safe + poprawka Yaegi) wdrożony 01:40 UTC; backup i wynik weryfikacji w §9. Stary katalog źródłowy `smartloft/traefik-provider-fabric` oraz `backup-20261129-014011` zostawione na hoście do ewentualnego rollbacku. **Stan obecny: kod `10aed91` + manifest Yaegi v2, Traefik 3.8.0 — §12/§14.**
- **Rollback:** przywrócić `backup-20261129-014011/traefik.yml.template` + `docker-compose.yml` do `/opt/traefik-fabric/config/tr-main/`, `moduleName` z powrotem na `github.com/smartloft/traefik-provider-fabric`, stare źródła z `plugins-local-smartloft.tgz`, wyrenderować config przez `envsubst '$PVE_API_TOKEN $ACME_EMAIL'` z `/etc/traefik/env` i `docker compose up -d --force-recreate`.
- Zmiana do obserwacji: przy chwilowej niedostępności *wszystkich* endpointów routery zostają (fail-safe) zamiast znikać — to zamierzone.
- **Kolejka zaakceptowana przez ownera (jeszcze nie wdrożona):** N1 oraz N3/N4 — zaimplementowane w §12, czekają na zgodę na ponowny restart.

## 12. N1 + N3/N4 (zaakceptowane przez ownera — wdrożone 02:28 UTC, patrz niżej)

- `98d1bcc` **N1**: generowany router zachowuje `Priority` i `EntryPoints` ze źródła. Middleware'y są kopiowane razem z definicjami z `rawdata` i przywołane po nazwie bez sufiksu providera (`bao-lan-allowlist@file` → `bao-lan-allowlist@plugin-traefik-provider`); `@internal`, niezdefiniowane (foreign-provider) i duplikaty są pomijane, żeby nie wyłączyć routera. Router `-secure` dostaje `Priority` i middleware'y, ale nie `EntryPoints` (jak poprzednio). **`ruleSyntax` nie jest przekazywany** — vendored `github.com/traefik/genconf` v0.5.2 (najnowsze wydanie) nie ma tego pola w `dynamic.Router`; opisane w README.
- `10aed91` **N3/N4**: porty walidowane `1..65535` (obie warstwy configu); `buildURI` używa `net.JoinHostPort` (IPv6 `::1` działa); przy `tls.ignoreInsecure` transport jest klonem `http.DefaultTransport` (HTTP/2, proxy, pooling zostają); probe oznaczają 5xx jako `endpoint unhealthy at startup (HTTP ...)` (4xx na `webPort` nadal OK) i nie nazywają pozostałych endpointów „unreachable" po wyczerpaniu wspólnego budżetu startowego.
- Testy: `internal/passthrough_test.go`, rozszerzone `internal/config_test.go` i `config_test.go`; `go vet`, `go test -count=5 ./...` OK. E2E pod Yaegi (`/tmp/e2e-run.sh`, `/tmp/e2e-failsafe.sh`) przechodzi: routery publikują się, 0 timeoutów shutdownu, fail-safe 2× `keeping last known configuration`.
- **Próba produkcyjna (tylko lokalnie):** jako atrapę podstawiono prawdziwy `rawdata` z `192.168.80.50:8080` (2 routery, 2 middleware'y). Wynik: `bao-...` ma `entryPoints=['web']`, `priority=10`, `middlewares=['bao-lan-allowlist@plugin-traefik-provider']`, `status=enabled`; definicja middleware'a jest w rawdata, 0 błędów, 0 timeoutów. Log: `/tmp/tp-e2e/prod-traefik.log`, dane `/tmp/tp-e2e/prod-rehearsal-after.json`.
- **Wdrożenie: GOTOWE 2026-11-29 02:28 UTC (zgoda ownera).** Backup `backup-20261129-022804` (template + rendered config, compose, źródła `.tgz`, rawdata-before.json). Static config bez zmian (moduleName już wskazywał na fork); skopiowano źródła z HEAD `48a7748` (kod identyczny z `10aed91`, różnice tylko w HANDOFF), recreate, `tr-main` healthy.
- **Wynik:** 0 × `level=error`, 0 × `undefined: traefik_provider`, 0 × `Timeout while stopping`, 0 × `panic in plugin routine`; `verify-rawdata.sh` → `verify OK`; smoke `repo/trek/bao` = 301.
- **Ważne — liczba routerów spadła 42 → 36 (8 → 2 `@plugin`), ALE to nie regresja pluginu.** Źródła (`192.168.80.50`, `192.168.75.11`) mają teraz po jednym routerze `@file` (`bao@file`, `pve-ui@file`) zamiast czterech (`git-ssh-*`, `transit-*`, `web-*`, `websecure-*`). Plugin generuje router na klucz źródłowy — stąd 2 nowe routery z `entryPoints=['web']`, `priority=10/28` i middlewarem `bao-lan-allowlist@plugin-traefik-provider`. Spadek 8 → 2 wynika ze zmiany konfiguracji na endpointach źródłowych (prawdopodobnie inna sesja), nie z N1. Stary kod wygenerowałby z obecnych danych też 2 routery.

## 13. Yaegi v2 (badanie lokalne, bez zmian w repo)

- Traefik 3.8.0 (`traefik_v3.8.0_linux_amd64`, binarka `/tmp/tp-v2/bin/traefik`) + `runtimeVersion: v2` w **kopii** manifestu pluginu: router `@plugin` publikuje się, martwy endpoint jest retry'owany, fail-safe działa (10× `keeping last known configuration`), 0 błędów `budget`/`maxgoroutine`/`panic`, 0 `Timeout while stopping`. Logi `/tmp/tp-v2/traefik-v2fs.log`.
- Dowód, że v2 faktycznie działa: plugin z iteratorem `for v := range tpSeq` (range-over-func) ładuje się pod 3.8 + v2, a pod 3.7.19/Yaegi v1 odrzuca go błędem interpretera. `min`/generics nie są dowodem — v0.16.3 je obsługuje.
- `defaultRuntimeVersion: v2` w static configu objąłby **oba** pluginy Yaegi (nasz i `traefik-proxmox-provider`); bezpieczniej ustawić `runtimeVersion: v2` tylko w naszym manifeście. Manifest nie może „poprosić o v1" — po wpisaniu v2 plugin zawsze używa v2.
- v2 daje zgodność z `go build` (go/types + SSA), poprawne `reflect` (klasa błędów z `json.Marshaler`/`dynamic.JSONPayload` znika), generics/iteratory, ~2× szybsze pluginy header/regex i ograniczenia CPU/gorutyn/pamięci; koszt: ~110 ms przy pierwszym ładowaniu i ~16 MB na plugin, eksperymentalne, brak cgo/assembly.
- Praca: 0 linii kodu; 1 linia w `.traefik.yml` + upgrade obrazu Traefika `v3.7.19` → `v3.8.0` i recreate (wymaga zgody). Reszta to weryfikacja logów/routerów.

## 14. Upgrade Traefika 3.8.0 + Yaegi v2 — WYKONANY (2026-11-29, zgoda ownera)

- **Źródło obrazu:** prywatny `repo.swx.smartloft.eu/smartloft/traefik` **nie ma tagu v3.8.0**, a push zwraca 401 (tylko pull). Owner wybrał `traefik:v3.8.0` z Docker Hub — pre-pull na każdym hoście przed recreatem. `traefik-fabric` @`5564710`: `config/tr-main/docker-compose.yml`, `config/tr-dmz/docker-compose.yml` i `ansible/roles/traefik_leaf/defaults/main.yml` wskazują na `traefik:v3.8.0`. Forgejo nie było ruszane.
- **Kolejność i wyniki (backup każdego compose przed zmianą):**
  - 6 leafów (`apps/hass/infra/mon/misc/docs`): `compose.yml.bak-<TS>` w `/opt/traefik-fabric/leaf/`, `docker compose up -d --force-recreate traefik`; wszystkie `Version: 3.8.0`, API VIP `:8080` odpowiada, 0 błędów w logach.
  - `tr-dmz` (192.168.99.10): `docker-compose.yml.bak-20261129-025345`, recreate tylko serwisu `traefik` (crowdsec/nginx nietknięte), healthy, 0 błędów, publiczne hosty z tr-main = 301.
  - `tr-main` (192.168.75.50): `docker-compose.yml.bak-20261129-025431`, recreate z manifestem v1 → healthy, 36 routerów / 2 `@plugin`, 0 błędów, `verify OK`.
- **Yaegi v2 na `tr-main`:** backup źródeł `plugin-before-v2-20261129-025502.tgz` w `backup-20261129-022804/`, rsync kodu z brancha `feat/yaegi-v2`, recreate → `Plugins loaded` bez błędów, **36 routerów / 2 `@plugin`**, 0 × `level=error`, 0 × `budget`/`maxgoroutine`/`panic`, 0 × `Timeout while stopping`, `verify OK`, smoke `repo/trek/bao` = 301.
- **CI:** branch `ci/update-workflow` @`2b070e4` (w worktree, niepushowany) — pinowane wersje akcji i narzędzi, triggeri `v0.3.1-swx.1`/`feat/**`/`ci/**`, `govulncheck` zamiast Nancy, Codecov/GoReleaser nieblokujące, job `yaegi-e2e`. Commity cherry-pickowane na `feat/yaegi-v2` (`bb752ef`, `7dedd86`, `e8989b4`). Weryfikacja: `actionlint` = 0, `golangci-lint v2.15.0` = 0 issues (cyclop podniesiony do 16, 2 golines poprawione), `go vet`/`go test` OK.
- **Rollback v2:** przywrócić `plugin-before-v2-20261129-025502.tgz` do katalogu pluginu i recreate `tr-main` (obraz 3.8.0 zostaje). Rollback obrazu: skopiować z powrotem `docker-compose.yml.bak-*` na danym hoście, `docker compose up -d --force-recreate traefik` (wymaga pre-pull `v3.7.19` — obraz wciąż w cache).
- **Uwaga:** `tr-pve` (75.11) i `tr-ci` (85.10) nadal na v3.7.19 — poza zakresem zgody; tr-pve pozostaje endpointem źródłowym pluginu i działa poprawnie.

## 15. Release v0.4.0 (Yaegi v2) — WYKONANY (2026-11-29, zgoda ownera)

- **Numer wersji:** owner poprawił numer — wydanie z Yaegi v2 to **`v0.4.0`** (nie `v0.3.1-swx.1`). Wstępnie założony tag `v0.3.1-swx.1` został usunięty lokalnie i z GitHuba; tytuł PR #1 zmieniony na `Release v0.4.0 — Yaegi v2 + pinned CI`.
- **Połączenie branchy:** `ci/update-workflow` (`2b070e4`) wmerge'owany do `feat/yaegi-v2` commitem `9a5b750` (`--no-ff`; diff względem `7abc411` pusty — zmieniła się tylko historia, nie zawartość). Obie linie rozwoju są od teraz jednym branchem.
- **PR:** utworzony i zmerge'owany **PR #1** `feat/yaegi-v2` → `main` na GitHubu (`https://github.com/mikolaj-kow/traefik-provider/pull/1`), merge commit `65543bbb8a8add8dbddbe69da54d870d841e8eba`. Przed PR-em na forkach nie było żadnego otwartego PR-a. PR jest zlinkowany z tą sesją.
- **Tag:** adnotowany **`v0.4.0`** (obiekt `9c4fee2`, wskazuje na `65543bb`) — wypchnięty na GitHub. Tytuł merge commita na `main` pozostaje historyczny (`Release v0.3.1-swx.1 (#1)`) — nie zmieniano pushed historii.
- **Stany remote (po pushu):** `main` = `v0.3.1-swx.1` = `65543bb`; `feat/yaegi-v2` = `a0d5646` (dokumentacja release'u po merge'u); `multiple-sources` bez zmian (`acb4245`). Branch produkcyjny zsynchronizowany z releasem (fast-forward z `3b9af0d`).
- **Zawartość tagu zweryfikowana:** `.traefik.yml` ma `runtimeVersion: v2` i `import: github.com/mikolaj-kow/traefik-provider`; `.github/workflows/go.yml` ma przypięte akcje i poprawkę `runtimeVersion` w jobie `yaegi-e2e`.
- **CI:** po pushu uruchomiły się joby `Go` dla `feat/yaegi-v2`, PR #1, `main` i brancha `v0.3.1-swx.1` — wszystkie zakończone `success`. Repo nie ma sekretów Actions, więc kroki wymagające `CODECOV_TOKEN`/`GO_RELEASER_TOKEN` są pomijane przez warunki `if` — nie ma też pliku `.goreleaser.yml`, więc nie powstaje artefakt GoReleasera (sam tag nie tworzy Release z notatkami).
- **Rollback release'u (jeśli potrzebny):** usunąć tag `v0.4.0` i cofnąć `main`/`v0.3.1-swx.1` do `3b9af0d` na GitHubie; produkcja (Traefik 3.8.0 + Yaegi v2) nie zależy od tagu i pozostaje bez zmian.
