# Security — traefik-provider (fork, v0.5.0 materials)

Ten dokument opisuje model zagrożeń i ustawienia hardeningu wdrożone w commitach
S0–S4 (`5fbf703`, `49a29e7`, `57400cc`, `44c6f97`, `365c82a`, `eb68f70`,
`e31cb74`). Dotyczy **wyłącznie** wersji z manifestem `runtimeVersion: v2`,
czyli Traefika **3.8.0 lub nowszego**. Nie przygotowujemy backportu pod Yaegi v1.

Materiały v0.5.0 są przygotowane lokalnie: **nie ma tagu, release'u ani pushu**.
Publikacja wymaga osobnej zgody ownera.

## Model zagrożeń

### 1. Zaufanie do leafów (`/api/rawdata`)

Odpowiedź leafa zawiera całą topologię routingu oraz definicje middleware'ów —
w tym konfiguracje `basicAuth` / `forwardAuth`. Przejęcie leafa lub dowolnego
źródła jego konfiguracji oznacza próbę wstrzyknięcia routera do huba. Provider
traktuje leaf jako **niezaufany** i:

* kopiuje tylko wybrane typy middleware (`passthroughMiddlewares`), nadając im
  sufiks endpointu, by nie kolidować z definicjami huba (S1);
* odrzuca routery z serwisami `weighted` / `failover` / `mirroring` (S4);
* rozwiązuje kolizje nazw deterministycznie (najmniejszy klucz źródłowy wygrywa,
  reszta dostaje WARN) zamiast wybierać w zależności od kolejności mapy (S1);
* ogranicza liczbę routerów w jednym snapshocie (`maxRouters`, domyślnie 500)
  i odrzuca cały snapshot przy przekroczeniu (S2);
* sprawdza reguły v3 własnym lekserem i **fail-closed**: każda gałąź `||` musi
  mieć pozytywny `Host` albo `HostRegexp`, składnia nieznana lub uszkodzona nie
  jest publikowana (S2).

Uwaga: bez bloku `policy` (tryb `off`, domyślny) **żadne filtrowanie nie działa**.
To świadoma kompatybilność wsteczna, nie stan bezpieczny.

### 2. Sieć i integralność odpowiedzi

API Traefika jest tylko do odczytu, ale samo w sobie nie uwierzytelnia
odpowiadającego. Atakujący w sieci może odpowiedzieć fałszywym rawdata, a
nagłówek autoryzacji chroni tylko żądanie, nie treść odpowiedzi. Mechanizmy:

* `tls.pinSha256` weryfikuje sha256 DER certyfikatu leafa przez
  `VerifyConnection` (stały czas porównania `hmac.Equal`), więc działa także przy
  wznowieniu sesji;
* `tls.ca` / `tls.caFile` dodaje zaufany PEM CA;
* `tls.serverName` ustawia SNI / nazwę weryfikacji;
* `auth.basic` / `auth.bearer` / `auth.header` dodaje poświadczenia do poll-i i
  sond startowych;
* `maxRedirects` (domyślnie 2, jawne `0` wyłącza) i `maxResponseBytes`
  (domyślnie 32 MiB) ograniczają powierzchnię nadużycia; przekierowania są
  dozwolone tylko w tym samym origin.

Autoryzacja API leafów/huba (S6a, `ipAllowList` na routerach API) to osobna
warstwa poza pluginem — nie zastępuje TLS z pinem/CA.

### 3. Sekrety

Wartości `passwordEnv` / `tokenEnv` / `valueEnv` oraz `certEnv` / `keyEnv` są
czytane ze środowiska. Komunikaty błędów i logi pluginu **redagują sekrety** —
żadna wartość nie trafia do logu. Pliki (`caFile`, `certFile`, `keyFile`) powinny
mieć uprawnienia tylko dla użytkownika Traefika. Preferuj `...Env` albo pliki nad
sekrety wpisane wprost w konfigurację statyczną (która bywa logowana przez
Traefika na poziomie DEBUG).

Granica: plugin nie może ukryć zmiennych przed procesem Traefika — są one
widoczne w jego środowisku (`/proc`, narzędzia operatora, wspólne kontenery).

### 4. Odporność i ciągłość

Panika w jednym cyklu poll nie wyłącza już providera do restartu Traefika
(recover per cycle, S4). `Stop()` odróżnia zwykłe zatrzymanie od prawdziwego
błędu. Linia stanu poll (`poll: endpoints …/… reached (stale …, failed …),
routers … published, skipped […]`) idzie do DBG, a prawdziwe błędy do ERR.

## Tabela opcji S0–S4

Wszystkie opcje są ustawiane w `providers.plugin.traefik-provider`. Bloki
`policy`, `tls` i `auth` mogą być globalne albo per endpoint; **blok endpointu
zastępuje globalny, nie jest z nim scalany**. Maksymalnie 64 endpointy.

| Opcja | Poziom | Domyślnie | Znaczenie | Bezpieczna rekomendacja |
|---|---|---|---|---|
| `pollInterval` | global | `5s` (min `1s`) | Częstotliwość poll-i; po błędzie to zarazem retry | `5s`; nie schodzić poniżej `1s` |
| `connTimeout` | global | `15s` (min `100ms`) | Deadline jednego żądania | `5s`–`15s`, krótszy niż `pollInterval` |
| `maxResponseBytes` | global (S0) | `33554432` (32 MiB; 64 KiB–1 GiB) | Limit ciała odpowiedzi | `65536`–`1048576` dla rawdata |
| `maxRedirects` | global (S0) | `2`; jawne `0` = brak, max `10` | Przekierowania tylko w tym samym origin | `0` gdy leaf jest lokalny |
| `passthroughMiddlewares` | global (S1) | allowlista typów bezpiecznych | Typy middleware kopiowane z leafa; nieznany typ lub duplikat = błąd startu | Ustawić jawnie minimalną listę |
| `policy.mode` | global / endpoint (S2) | `off` | `off` = brak filtra, `warn` = log bez odrzucenia, `enforce` = odrzucenie | `warn` → `enforce` |
| `policy.allowedHosts` | global / endpoint (S2) | `[]` (bez ograniczeń) | Hosty dozwolone; obsługuje `*.example.com` | Jawna lista domen leafów |
| `policy.allowedHostRegexp` | global / endpoint (S2) | `[]` | Wyrażenia regularne hostów; kompilowane przy starcie | Tylko gdy lista zwykła nie wystarcza |
| `policy.allowedEntryPoints` | global / endpoint (S2) | `[]` (bez ograniczeń) | Dozwolone entryPointy routerów | Ograniczyć do `web`/`websecure` |
| `policy.requireHost` | global / endpoint (S2) | `true` (gdy jest blok `policy`) | Router bez pozytywnego `Host`/`HostRegexp` nie przechodzi | Zostawić `true` |
| `policy.maxPriority` | global / endpoint (S2) | `0` (bez limitu) | Przekroczenie **odrzuca** router, nie przycina priorytetu | Ustawić poniżej priorytetów usług wewnętrznych |
| `policy.maxRouters` | global / endpoint (S2) | `500` (`0` też znaczy 500) | Limit routerów w snapshocie; przekroczenie odrzuca cały snapshot | `500` lub mniej |
| `tls.pinSha256` | global / endpoint (S3) | brak | Sha256 (64 hex) certyfikatu leafa w DER; `VerifyConnection` + `hmac.Equal` | Preferowana metoda dla self-signed |
| `tls.ca` / `tls.caFile` | global / endpoint (S3) | brak | PEM CA dla łańcucha; wzajemnie wykluczają się | Użyć **zamiast** pinu, nie razem |
| `tls.serverName` | global / endpoint (S3) | brak | SNI i nazwa weryfikacji certyfikatu | Ustawić przy weryfikacji CA |
| `tls.insecureSkipVerify` (alias `ignoreInsecure`) | global / endpoint (S3) | `false` | Wyłącza weryfikację; start generuje WARN o braku integralności | Unikać; konflikt aliasów = błąd startu |
| `tls.cert` / `certFile` / `certEnv` + `key` / `keyFile` / `keyEnv` | global / endpoint (S3) | brak | Certyfikat klienta (mTLS); pary wariantów wykluczają się | Tylko z własną PKI; patrz ograniczenia |
| `auth.basic.username` + `password` / `passwordEnv` | global / endpoint (S3) | brak | Basic auth do poll-i | `passwordEnv` |
| `auth.bearer.token` / `tokenEnv` | global / endpoint (S3) | brak | Nagłówek `Authorization: Bearer` | `tokenEnv` |
| `auth.header.name` + `value` / `valueEnv` | global / endpoint (S3) | brak | Dowolny nagłówek żądania | `valueEnv` + TLS |
| `tlsResolver` | global (S4) | brak | Nazwa resolwera dla routerów `-secure` | Wymagany przy `secureEntryPoints` |
| `secureEntryPoints` | global (S4) | `[]` (brak zmian) | Tworzy wariant `-secure` z `tls.certResolver` tylko dla wskazanych EP-ów | Wymienić EP-y TLS |
| `staleTimeout` | global (S4) | brak / `0` (wyłączone), max `24h` | Trzyma ostatni dobry snapshot N s po utracie łączności, potem jawnie wycofuje routery | `5s`–`60s` |
| `endpoints[].host` / `apiPort` / `webPort` | endpoint (S0) | — | IP/hostname i porty `1..65535`; dozwolone IPv6, duplikaty odrzucane | Poprawne, jednoznaczne adresy |

## Zasada fail-safe

Snapshot jest publikowany **wyłącznie w całości** i wyłącznie wtedy, gdy przeszedł
wszystkie kontrole: status `200`, limit rozmiaru, dozwolone przekierowania,
poprawny JSON, polityka publikacji (w trybie `enforce`), pin TLS / CA i nagłówek
autoryzacji.

* Przy naruszeniu reguły przez **pojedynczy router** w `enforce` — router jest
  pomijany, pozostałe routery tego leafa są publikowane; w `warn` — router
  zostaje opublikowany, a w logu pojawia się `violates policy (warn mode, kept)`.
* Przy błędzie **całego snapshotu** (np. `certificate pin mismatch`,
  `unexpected status 403`, `maxRouters`, uszkodzony JSON) plugin loguje błąd i
  trzyma ostatnią dobrą konfigurację (`keeping last known configuration`). Nie
  publikuje częściowej ani pustej konfiguracji „przez przypadek".
* `staleTimeout` nie osłabia powyższych zasad: cache trafia tylko snapshot,
  który przeszedł politykę i kontrolę TLS. Po wygaśnięciu TTL plugin **jawnie**
  publikuje pustą konfigurację (`{"http":{},"tcp":{},"udp":{}}`) i loguje
  `stale timeout elapsed` — bez tego Traefik zignorowałby nilowe mapy i routery
  zostałyby na miejscu.
* Sekrety w logach są zredagowane; nawet błędy TLS nie include wartości
  poświadczeń ani PEM-u.

## Jawne ograniczenia (HANDOFF §20/§21)

1. **Wartości `...Env` są widoczne w środowisku procesu Traefika.** Plugin nie
   może tego zmienić; nie traktuj ich jako tajemnicy przed operatorem hosta.
2. **Pin nie sprawdza łańcucha przy `ca`.** `VerifyConnection` dla pinu ustawia
   wewnętrznie `InsecureSkipVerify=true`; przy jednoczesnym `ca` łańcuch nie jest
   weryfikowany. Należy wybrać jedną metodę (pin **albo** CA).
3. **mTLS nie jest testowane E2E.** Ładowanie `tls.Certificates` ma pokrycie
   jednostkowe, ale pełny handshake z certyfikatem klienta nie był uruchomiony
   pod Traefikiem.
4. **Hook testowy w kodzie.** Jednorazowy test seam w `provider.go` jest aktywny
   wyłącznie przy `TP_S4_PANIC_PROBE=1` i służy do odtwarzalnego dowodu E2E.
   Domyślnie jest inertny; **przy PR-e do upstreamu zostanie usunięty** i oparty
   na teście jednostkowym.
5. **`policy.mode: off` domyślnie = brak filtrowania.** Trzeba jawnie ustawić
   `warn`/`enforce`; brak polityki nie jest konfiguracją bezpieczną.
6. **`auth` bez TLS nie daje integralności odpowiedzi.** Nagłówek uwierzytelnia
   żądanie, ale nie gwarantuje, że odpowiedź pochodzi z prawdziwego leafa.
7. **Autoryzacja API (S6a) jest poza pluginem.** `ipAllowList` na routerach API
   ogranicza dostęp do rawdata, ale nie zastępuje TLS.
8. **`ruleSyntax` nie jest propagowana** (vendored `genconf` v0.5.2 nie ma pola).
   Reguły są sprawdzane własnym lekserem v3; reguła bez pozytywnego
   `Host`/`HostRegexp` jest odrzucana w `enforce`.
9. **Metryki nie są dostępne w pluginie** (Yaegi udostępnia tylko stdlib i
   `pkg/plugins.PP`). Zamiast nich służy linia stanu poll i alert na liczbę
   routerów `@plugin` w API Traefika.
10. **`maxPriority` odrzuca router, nie przycina priorytetu.** Blok per endpoint
    zastępuje globalny — łatwo o niezamierzone rozluźnienie polityki.

## Jak włączyć hardening bez wywrócenia konfiguracji

1. **Zacznij od baseline.** Zostaw istniejące `endpoints`, dodaj tylko
   `pollInterval`, `connTimeout`, `maxResponseBytes: 65536` i `maxRedirects: 0`
   (jeśli leaf jest lokalny). Uruchom CI (`security-e2e`) lub obserwuj linię
   `poll: …` w logach.
2. **Włącz politykę w trybie `warn`** z `allowedHosts` i `allowedEntryPoints`
   odpowiadającymi realnym routerom leafów. Przez kilka cykli zbieraj logi
   `violates policy (warn mode, kept)` — to lista rzeczy, które `enforce`
   odrzuci. Nie ruszaj jeszcze reszty konfiguracji.
3. **Przełącz na `enforce`** i ustaw `maxPriority` / `maxRouters`. Sprawdź w API
   (`/api/rawdata`), że zniknęły tylko odrzucone routery.
4. **Dodaj tożsamość leafa:** `tls.pinSha256` (self-signed) **albo** `tls.caFile` +
   `serverName`, oraz `auth.header` z `valueEnv`. Nie łącz pinu z `ca`.
5. **Na końcu dodaj dostępność:** `secureEntryPoints` wraz z `tlsResolver` oraz
   `staleTimeout` (np. `10s`). Oba tworzą nowe zachowania widoczne w API —
   najpierw przetestuj je na jednym endpointcie.
6. **Zabezpiecz wycofanie:** zmiany wprowadzaj jedną opcją na raz; wycofanie to
   usunięcie danego bloku (powrót do zachowania sprzed S-x). Nie zmieniaj klucza
   `providers.plugin.traefik-provider` — zmienia sufiks wszystkich routerów.

Pełny przykład konfiguracji znajduje się w [README.md](README.md#configuration);
scenariusze weryfikujące każdy krok są w [`e2e/`](e2e/README.md) i w jobie
`security-e2e`.
