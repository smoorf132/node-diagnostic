# Changelog

Формат — [Keep a Changelog](https://keepachangelog.com/ru/1.1.0/).

## [Unreleased]

Установка ноды из eGamesAPI/remnawave-reverse-proxy (без Caddy и ufw), сертификаты,
WARP, IPv6 и команда `rr`. fail2ban заменён на CrowdSec; SSH можно пускать из всей подсети NetBird.

### Added
- **protect: несколько портов мостов** — `--bridge-port 8443,8444` и `protect bridge port 8443,8444` (запятая или пробел; список заменяет прежний). В `protect.conf` — `BRIDGE_PORT="8443 8444"`, в nft — одно правило на пул `tcp dport { 8443, 8444 }`, в ufw — `port 8443,8444`. Каждый порт проверяется на 443/80/SSH/NODE_PORT; живая таблица пересобирает правила `nd:bridge`, только если набор портов изменился. Меню принимает список. Старые conf с одним портом читаются как раньше.
- **`ssh-keys`** (меню `[15]`, модуль `modules/sshkeys.sh`) — редактирование SSH `authorized_keys`: `list` (отпечатки), `add` (аргумент / stdin / вставка), `del` (номер, отпечаток, комментарий), `edit` (в `$EDITOR`). Проверка `ssh-keygen`, пропуск дубликатов, бэкап, атомарная запись с сохранением прав, подтверждение при удалении последнего ключа. smoke: add/дубликат/stdin/битый ключ/del/защита последнего.
- **`node`** (меню `[14]`, модули `modules/node.sh`, `modules/node_conf.py`) — управление установленной нодой, правки `/opt/remnanode` на месте с бэкапом:
  - `node domain list|add|del` — домены сайта-заглушки в `nginx.conf`. Новый домен — копия первого сайта (ручные правки сохраняются) с путями своего сертификата; сертификат проверяется, нет — в терминале предлагается выпуск. Все `ssl_certificate*` проверяются на диске, `nginx -t` во временном контейнере, затем запись на месте (`nginx.conf` смонтирован файлом), `nginx -t` в живом контейнере и reload; при ошибке — прежний конфиг. Последний домен не удаляется.
  - `node update [nginx|node]` — обновление образов nginx и remnanode до последней версии **по запросу** (без таймеров). nginx на новом образе сначала проходит `nginx -t`; remnanode перед перезапуском спрашивает подтверждение; `docker image prune`.
  - `node xray URL|off|status` — своё ядро Xray по ссылке на бинарь или zip: проверка ELF и архитектуры, `xray version` в образе remnanode, `/opt/xray-core/xray` → `/usr/local/bin/xray:ro` в remnanode. `install node` спрашивает ссылку (Enter — встроенное).
  - `modules/node_conf.py` (stdlib): разбор `nginx.conf` по скобкам с учётом кавычек и `${var}`, построчная правка томов compose без PyYAML. `tests/test_node_conf.py` — 27 тестов.
- **`rr` подтягивает актуальную версию при каждом запуске** (git, без git — tarball, тайм-аут 20 с). Нет доступа к GitHub — предупреждение и запуск локальной копии; `ND_NO_PULL=1` — без подтягивания. Ноды до 4.5.0: один раз выполнить команду установки, чтобы переписать обёртку.
- **`balancer`** (меню `[13]`, `install balancer`, модуль `modules/balancer.sh`) — L4-балансер перед нодами: nginx stable из официального репозитория nginx.org (apt — ключ со сверкой отпечатка и pin 900, dnf/yum — `nginx-stable`), `stream` + `ssl_preread`: SNI → upstream'ы с `proxy_protocol on`. Маршруты задаются `--route SNI=HOST:PORT[,…]`, интерактивно или командами `add`/`del`/`default`, хранятся в `/etc/node-diagnostic/balancer.conf`. `nginx.conf` генерируется по шаблону (`map … hostnames`, маски `*.domain`, IPv6-upstream'ы), с бэкапом прежнего; при провале `nginx -t` бэкап возвращается. `status` проверяет TCP-доступность upstream'ов. smoke: рендер, валидация, `nginx -t` в `nginx:stable-alpine`.
- **protect: HY2 y/n** — `--hy2 y|n` (меню спрашивает явно). `n` закрывает 443/udp в `firewall.nft` и `firewall-ufw.sh`, без флага — как раньше.
- **protect: trusted4/6** — `--trust IP|CIDR` (v4/v6, повторяемый): на 443 мимо per-IP лимитов `conn443`/`syn443`, правила `nd:trusted` до лимитов, `banned4` сильнее.
- **protect: порт мостов/балансеров** — `--bridge-port N|off` + пул `--bridge-from IP|CIDR` (set'ы `bridge4/6`): порт (напр. 8443, xray с proxy-protocol) открыт только пулу, правила `nd:bridge` перед финальным drop. Совпадение с 443/80/SSH/NODE_PORT отвергается.
- **protect trust|bridge — на лету**: `trust add|del|list`, `bridge add|del|list|port N|off`. Правят `<каталог>/protect.conf`, перегенерируют артефакты, вносят дельту в живую `node_protect` одной транзакцией `nft -f -` (у таблицы от старой версии set'ы и правила досоздаются по handle) и обновляют `/etc/nftables.d/node_protect.nft`, если он есть. Повторный `protect` берёт параметры из `protect.conf`. integration: netns с живой таблицей, в т.ч. старой.
- `lib/common.sh`: `ip6_norm` / `net_norm` — канон IPv4/IPv6 с обнулением хост-битов.
- **`balancer log on|off`, `balancer log [-f]`** (меню `[13]` → `[6]`/`[7]`) — access-лог stream в `/var/log/nginx/stream.log`: IP, SNI, upstream, код, байты, длительность. Хранится в `balancer.conf` (`access_log on|off`), переживает перегенерацию `nginx.conf`. По умолчанию выключен.
- **protect `--role balancer`** — firewall для сервера балансера: 443/80 всем с per-IP лимитами, trusted, SSH; без NODE_PORT, панели, UDP и порта мостов. Меню `[3]` → `[1]` спрашивает роль; `balancer install` подсказывает команду.
- **protect `--ssh-from any`** — SSH с любого адреса: только rate-limit (v4 и v6 по /64), `APPLY.txt` требует CrowdSec и вход по ключу. В меню — ответ `any`.
- **protect: banned6** — `BAN_NETS` принимает IPv6, drop в input и forward.
- **protect: фильтр невозможных TCP-флагов** (SYN+FIN, SYN+RST, null, xmas) после `established` — под NOTRACK их не ловит `ct state invalid`.
- **protect: счётчики** на каждом лимитирующем `drop`.

- **`install node`** (меню `[7]` → `[1]`, модуль `modules/node.sh`) — нода Remnawave под ключ, порт варианта с nginx из [eGamesAPI/remnawave-reverse-proxy](https://github.com/eGamesAPI/remnawave-reverse-proxy) без Caddy и ufw. Ставятся Docker, certbot, зеркала Docker Hub и unattended-upgrades. Проверяется A-запись selfsteal-домена (без прокси Cloudflare); если её нет, она создаётся через API Cloudflare / Gcore / Bunny или вручную. Спрашиваются IP панели, `SECRET_KEY` (понимает вставку целиком с `NODE_PORT=`) и `NODE_PORT`. Затем выпускается сертификат, в `/opt/remnanode` пишутся `docker-compose.yml`, `.env` (600) и `nginx.conf`: nginx на unix-сокете `/dev/shm/nginx.sock` с `proxy_protocol`, неизвестные SNI обрываются. Ставится случайный рандомизированный шаблон сайта, после `docker compose up -d` проверяется `https://домен`. Прежние конфиги сохраняются в `*.bak-<время>`. В конце подсказывается `rr protect` под IP панели вместо ufw.
- **`certs`** (меню `[10]`, модуль `modules/certs.sh`) — сертификаты: продление тех, у кого ≤30 дней, выпуск и загрузка своего. Пять методов: Cloudflare / Gcore / Bunny DNS-01 (wildcard), ACME HTTP-01, свой `fullchain.pem` + `privkey.pem` (проверяются пара, покрытие домена и срок; wildcard переносится в папку базы). Есть хуки продления (перезапуск `remnawave-nginx`; для HTTP-01 — остановка и запуск nginx, без ufw), cron, починка симлинков `live/`. Если пропал ini-файл ключа DNS-плагина, ключ спрашивается заново. Без Telegram-уведомлений.
- **`warp`** (меню `[7]` → `[2]`, модуль `modules/warp.sh`) — установка и удаление distillium/warp-native. Скрипт запускается только тогда, когда два независимых источника отдали одинаковые байты. После установки печатается JSON outbound'а `warp-out` для профиля Xray.
- **`ipv6`** (меню `[11]`, модуль `modules/ipv6.sh`) — статус и включение/выключение IPv6 через `/etc/sysctl.d/99-remnawave-ipv6.conf` (тот же файл, что у апстрима). Применение проверяется: `ipv6.disable=1` в GRUB sysctl молча игнорирует. Если адреса нет, предлагается обновить сеть. Перед выключением при SSH по IPv6 спрашивается подтверждение.
- **Команда `rr`**: `install.sh` ставит обёртку `/usr/local/bin/rr` (без root — `~/.local/bin`), которая не под root перезапускается через `sudo`. Alias `rr` от remnawave-reverse-proxy в `/etc/bash.bashrc` комментируется, иначе он перекрыл бы команду.
- `lib/dns.sh`: `extract_domain` с двухуровневыми суффиксами (`com.ru`, `co.uk`…), `public_ipv4`, диапазоны Cloudflare, A-записи через API. В `lib/common.sh`: `ask`, `is_ipv4`, `download_file`, `download_verified`, `REMNANODE_DIR`.
- `protect` находит `NODE_PORT` в `docker-compose.yml` ноды (`- NODE_PORT=2222` / `NODE_PORT: 2222`), то есть и в установках remnawave-reverse-proxy.
- nginx ноды: сайт `nginx.conf` (TLS 1.3, без OCSP stapling — у Let's Encrypt он выключен, access-лог `proxy_protocol`, security-заголовки, кэш статики, `:80` → https) и главный `nginx-main.conf` → `/etc/nginx/nginx.conf` контейнера (`worker_connections 4096`, `worker_rlimit_nofile`, буферы, `open_file_cache`, gzip, `log_format proxy_protocol`). Образ — `nginx:1.30.6-alpine`. Установщик проверяет, что свободны и 443, и 80.
- smoke: диспетчеры node/certs/warp/ipv6, отказ без TTY, `extract_domain`/`cert_covers_domain`, рендер compose/.env/nginx.conf/nginx-main.conf, `docker compose config`, `nginx -t` обоих конфигов в образе ноды, детект `NODE_PORT` из compose.
- **`ssh-port`** (меню `[9]`, модуль `modules/sshport.sh`) — быстрая смена SSH-порта без лок-аута. Сначала sshd слушает старый и новый порт, новый открывается в firewall (`node_protect` / ufw / firewalld) для тех же источников, что и старый, при SELinux Enforcing порт размечается через `semanage`. После подтверждения входа во втором окне старый порт снимается; не подтвердил — конфиги sshd возвращаются из бэкапа. Учтены аддитивность `Port` (чужие строки комментируются), конфиги без `Include` и socket-activation Ubuntu 22.10+ (`daemon-reload` + `restart ssh.socket`). В CI новая джоба `sshport`: настоящий sshd под systemd на Ubuntu 24.04 и Debian 12, проверяются оба шага, вход и откат.
- **protect: SSH из подсети NetBird** — если текущая SSH-сессия пришла через NetBird, правила nft/ufw открывают SSH всей подсети NetBird (`wt0` или `netbird status`), а не одному IP пира. Новый флаг `--ssh-from IP|CIDR` и вопрос в меню `[3]` задают источник явно; хост-биты обнуляются (`100.92.13.5/16` → `100.92.0.0/16`, ufw иначе отвергает правило). Отдельные предупреждения на экране и в `APPLY.txt`: «SSH только через NetBird», «текущая сессия вне разрешённой подсети — firewall её оборвёт». Если NetBird есть, а сессия пришла с публичного IP, модуль подсказывает готовый `--ssh-from`.
- **protect: перманентный бан подсетей** — в `firewall.nft` появился set `banned4` (`flags interval`, `auto-merge`) из `BAN_NETS`, по умолчанию `185.224.228.0/22 195.209.120.0/22 212.192.156.0/23 212.192.158.0/24 194.165.22.0/23`. Drop стоит раньше `established` в input и в forward (docker-bridge после DNAT), со счётчиком. Хост-биты обнуляются, не-IPv4 пропускается с предупреждением. Если SSH-источник или IP панели попадает в забаненную подсеть, модуль предупреждает о лок-ауте. `BAN_NETS=""` отключает бан.
- `lib/common.sh`: `ipv4_net`, `ip_in_cidr`, `netbird_addr`, `netbird_cidr`.
- `install crowdsec`: подсеть NetBird заносится в allowlist; уже выданные решения по ней снимаются (`decisions delete --range … --contained`).
- **`install crowdsec`** (меню `[7]` → `[5]`): движок CrowdSec из packagecloud + `crowdsec-firewall-bouncer-nftables`, коллекции `crowdsecurity/linux` + `crowdsecurity/sshd`. SSH-IP и IP панели заносятся в allowlist `node-diagnostic` до установки bouncer'а, уже выданные по ним решения снимаются, чтобы IP из community-блоклиста не оборвал SSH-сессию посреди установки. Если acquisition для SSH нет, пишется fallback (файлы rsyslog или journald `ssh.service`/`sshd.service`). Перед установкой проверяется, что свободен порт LAPI 8080. Найденный fail2ban установщик предлагает остановить и удалить. Только deb/rpm + systemd.
- `diagnose` в рекомендациях предлагает `install.sh crowdsec`, если CrowdSec не установлен.
- **`guard`** (меню `[12]`, модули `modules/guard.sh`, `nd-guard-xdp.bpf.c`, `nd-guard-tc.bpf.c`) — защита от DDoS на 443/80: XDP + tc + NOTRACK. Вариант 1 — `guard on --geo ru` (только Россия), вариант 2 — `guard on` (весь мир). Оба ставят NOTRACK на 443/80 TCP+UDP; SYN-cookies в XDP по умолчанию `auto` (порог 10000 SYN/с, удержание 60 с), `--cookies always|off` меняет. Cookie проверяет tc через `bpf_sk_assign_tcp_reqsk` (ядро ≥ 6.9; на старом — NOTRACK + гео + syncookies ядра). Команды `on/off/status/reattach/allow/unallow/update-geo/confirm`; после `on` dead-man откатывает всё через 5 минут без `guard confirm`, SSH не затрагивается. Гео-список: RIPEstat + db-ip country lite (CC BY 4.0, [db-ip.com](https://db-ip.com)), еженедельный таймер, sanity-проверка, без списка гео не включается. Хуки certbot снимают гео с :80 на время HTTP-01 продления; на veth (LXC/Proxmox) cookie-путь идёт через generic XDP; Docker bridge с 80/443 — отказ. Остальные ACME-клиенты (Caddy auto-ACME) вариантом 1 не покрыты. Нужен BTF ядра и ядро ≥ 5.10.
- Команда `guard` (алиас `ddos`) в диспетчере и `usage`, строка «Guard (DDoS)» в `rr status`; smoke: `help: guard`, диспетчер, SYN-rate в `protect`.

### Changed
- **install node: сертификаты в nginx — каталогами** `/etc/letsencrypt/live:/etc/nginx/ssl:ro` и `/etc/letsencrypt/archive:/etc/nginx/archive:ro` вместо двух файлов одного сертификата: любой домен и продление видны без правки compose. Старые compose переводятся автоматически первой командой `node`.
- **install node: образ nginx — `nginx:alpine`** вместо закреплённого `nginx:1.30.6-alpine`; обновление — `rr node update nginx`.
- **DNS: A-запись меняется только с согласия.** При несовпадении (чужой IP, прокси Cloudflare, нет записи) `check_domain` предлагает: изменить через API / оставить как есть (по умолчанию) / отмена. Раньше при сохранённом ключе Cloudflare / Gcore / Bunny запись переписывалась сразу — нода за балансером теряла бы маршрут через него.
- **certs: ссылки `live/ → archive/` относительные** (`../../archive/<lineage>/…`, как у certbot): `fix_letsencrypt_structure` делал абсолютные, и nginx в контейнере с каталогами live/archive их не разрешил бы. Абсолютные ссылки прежних версий переделываются при проверке сертификатов (`le_relativize_links`).
- **balancer: `listen 443` без `deferred`.** С TCP_DEFER_ACCEPT часть клиентов зависала в `ssl_preread` до `preread_timeout`: в логе `sni="" up=- in=0 t=5.0`, у пользователей нестабильное подключение. На проде без `deferred` всё стабильно, маршрутизация по SNI работает.
- **protect: per-IP лимиты — set'ы с size и timeout вместо `meter`.** Записи meter'а не истекали: set забивался (65535), и на полном set'е лимит молча переставал действовать для новых адресов. Теперь `RL_SIZE4=131072`, `RL_SIZE6=65536`, `RL_TIMEOUT=30s` (SSH — 5 мин).
- **protect: IPv6-лимиты по /64** (`ip6 saddr and ffff:ffff:ffff:ffff::`) — по /128 обходились перебором адресов. NDP (neighbor/router solicit/advert с `hoplimit 255`) пропускается до лимита: весь `fe80::/64` иначе делил бы один бакет, и на шумном L2 нода теряла бы шлюз по IPv6.
- **protect: HY2 под guard** — `udp443` под NOTRACK считает только QUIC Long Header: раньше лимит на каждый пакет срезал HY2 до ~2 Мбит/с на IP. Без guard — только новые потоки.
- **protect: trusted/bridge** — `/0` не принимается, префиксы короче /8 (v4) и /32 (v6) — только с подтверждением или `ND_WIDE_OK=1`.
- **protect: автозагрузка firewall** — `APPLY.txt` кладёт в `/etc/nftables.d/node_protect.nft` только свою таблицу вместо `nft list ruleset > /etc/nftables.conf`: полный дамп утаскивал таблицы Docker и CrowdSec (дубли docker-правил и протухшие баны после ребута).
- Репозиторий по умолчанию — `smoorf132/node-diagnostic` (`install.sh`, подсказки, README).
- **protect**: meter'ы `syn443_4`/`syn443_6` считают SYN по `tcp flags & (fin|syn|rst|ack) == syn`, а не по `ct state new` — при NOTRACK (guard) `ct state new` не срабатывает никогда. `conn443` (`ct count`) при включённом guard не действует; пометка в `firewall.nft` и `APPLY.txt`.
- **shape**: свои tc-фильтры ставятся и снимаются по `pref` (`clsact` не сносится целиком — на нём же живёт guard), attach идемпотентен: `tc_filter_put` снимает `pref` перед `add`, двойной attach не плодит дубли.

### Removed
- **`install node` / `install selfsteal` от DigneZzZ/remnawave-scripts**: оба писали в `/opt/remnanode` и конфликтовали бы с новой установкой. Selfsteal теперь часть `install node`, а `install selfsteal` подсказывает новую команду (rc=2).
- **protect: fail2ban** — `fail2ban-sshd.local` больше не генерируется. В `APPLY.txt` шаг 2 теперь ставит CrowdSec, откат — `apt purge crowdsec crowdsec-firewall-bouncer-nftables`.

### Fixed
- **guard: `--cookies always` обрывал все новые соединения к xray.** Go ≥ 1.24, а с ним `rw-core`, по умолчанию слушает MPTCP, и kfunc `bpf_sk_assign_tcp_reqsk` такой listener отвергает (`-EINVAL`). Клиент получал SYN-ACK с cookie, а ACK уходил в ядро без request sock и получал RST; в status это выглядело как `cookie_ok=0`, `assign_err` в тысячах. Теперь XDP перед ответом ищет listener (`bpf_skc_lookup_tcp`) и выдаёт cookie только обычному TCP-listener'у. SYN к MPTCP-listener'у (`bpf_skc_to_mptcp_sock`; проверка собирается при MPTCP в ядре и kfunc) и к порту без listener'а уходит ядру: закрытый порт больше не выглядит открытым, а SYN после TIME_WAIT не рвётся. Новые счётчики — `syn_mptcp`, `syn_nolisten`. `guard on` и `guard status` предупреждают о MPTCP-listener'ах на портах guard и подсказывают `net.mptcp.enabled=0`. Status больше не называет потерей XDP_TX ситуацию, когда ACK приходят, но ядро отвергает соединения: для неё теперь отдельное предупреждение по `assign_err`.
- **install crowdsec**: на части маршрутов пакет `crowdsec` не ставился — postinst падал на `cscli hub update` с `TLS handshake timeout`, хотя `curl https://version.crowdsec.net/latest` отвечал. cscli собран на Go 1.27 и шлёт постквантовый ClientHello (X25519MLKEM768, ~1,8 КБ), который DPI на пути до Cloudflare режет; curl на OpenSSL 3.0 шлёт маленький. Теперь пакеты и коллекции ставятся с `GODEBUG=tlsmlkem=0`, а ежедневный `crowdsec-hubupdate.service` получает тот же `GODEBUG` через drop-in `99-node-diagnostic.conf`. Демон это не затрагивает: в `version.crowdsec.net` ходит только cscli.
- **install.sh**: при обновлении существующей копии `git fetch` шёл из её старого `origin`, а не из `REPO`. Установка из апстрима `Case211` молча оставалась на нём, даже если установщик запускали из форка или с `ND_REPO`. Теперь `origin` переставляется на `REPO` с сообщением «источник: старый → новый».
- **detect_virt**: на bare-metal `systemd-detect-virt` печатает `none` и выходит с кодом 1, поэтому `|| echo unknown` дописывал вторую строку: в баннере меню выходило `none` + `unknown`, в `diagnose` — переносы в поле Virt. `diagnose` теперь использует общий `detect_virt`.
- **guard, shape: bpftool на Debian и на Ubuntu с XanMod.** Раньше пробовались только пакеты `linux-tools-*`: в Debian их нет (пакет называется `bpftool`), а на ядре XanMod обёртка Ubuntu `/usr/sbin/bpftool` не запускается. Вариант 1 отказывал, вариант 2 оставался без XDP. Теперь `ensure_bpftool` (`lib/common.sh`) ищет bpftool на libbpf ≥ 1.0 по порядку: PATH, пакет `bpftool`, `linux-tools` Ubuntu (новейший, мимо обёртки), статический bpftool v7.8.1 из релиза libbpf/bpftool с закреплённым sha256 в `/usr/local/lib/node-diagnostic/bpftool`. `shape_ctrl.py` берёт путь из `BPFTOOL`. Новая джоба CI `guard-distro-bpftool` грузит guard тулчейном Ubuntu 24.04 (linux-tools или статический) и Ubuntu 26.04 (пакет `bpftool`).
- **guard: tc-объект, собранный clang 14** (Debian 12, Ubuntu 22.04), не загружался («Invalid size for section .rodata»): таблицы MSS теперь константы, а не `static const`-массивы.
- **guard: загрузка с явным pin-путём** (`bpftool prog load … progs/nd_guard_xdp`): старый bpftool пинил `loadall` по имени секции, и attach не находил программу. tc-объект не загрузился — cookies выключаются, XDP остаётся для гео; вариант 1 из-за tc больше не отказывает.
- **guard: перезагрузка до `guard confirm`** делала неподтверждённый guard постоянным: таймер dead-man reboot не переживает, а юнит guard включён. Теперь `on` без подтверждения оставляет метку `unconfirmed`, и `reattach` на boot выполняет `guard off`. Метку снимают `guard confirm`, ответ «y» и `on --confirm`.
- **guard: порт SSH в `--ports`** — отказ (rc 2) до любых изменений.
- **guard: чёрная дыра PMTU.** ICMP-ошибки (frag-needed, packet-too-big) о потоках на портах guard попадали в `ct state invalid` и отбрасывались `protect`/ufw раньше разрешения ICMP. Теперь они тоже идут мимо conntrack.
- **guard: ёмкость гео-карт** — 131072 префикса на семейство (реальный RU — около 12 тыс. v4 и 9 тыс. v6), `guard_geo.py` отвергает список больше половины ёмкости (`--max-v4-prefixes`/`--max-v6-prefixes`, rc 3) вместо ENOSPC в `geo-sync`.
- **guard status** предупреждает, когда cookie-ответов ушло ≥ 100, а соединений по ним нет (драйвер теряет XDP_TX), и показывает команду `--cookies off` с тем же вариантом.
- **guard: интерфейс без Ethernet-заголовка** (tun/wg/ppp, `link/none`) — отказ: XDP и tc его не разбирают, а status показывал бы «включён».
- **guard: XDP под SYN-флудом** переписывал общий `attack_until_ns` на каждый SYN; теперь — только когда срок сдвигается на секунду и больше.
- **guard: подсказка про ядро без kfunc.** На Ubuntu 24.04 `guard on` и `guard status` советуют сначала HWE-ядро (`apt install --install-recommends linux-generic-hwe-24.04` и reboot): штатное ядро 6.8 kfunc не имеет, HWE 6.11+ — имеет. XanMod (`rr bbr3 --install`) — альтернатива; на других системах подсказка прежняя.
- **certs: первый выпуск HTTP-01** (`certonly --standalone`) при guard варианте 1 зовёт `guard hook pre`/`post` сам: renewal-хуки certbot на выпуске не срабатывают.
- **shape: обновление с версии без `pref`.** Её фильтры (авто-pref 49152) не снимались: `shape off` оставлял шейпинг старыми картами, `shape on` шейпил дважды. Теперь свои фильтры снимаются на любом pref по имени программы; guard (pref 10) и чужие не задеваются.
- **clsact_ensure**: юниты guard и шейпера на boot стартуют параллельно, и проигравший `tc qdisc add clsact` получал EEXIST. Теперь clsact, уже добавленный соседом, — успех.

## [4.4.0] — в `main` с 2026-07-20

Per-IP eBPF-шейпер полосы, диагностика «reality over sysctl» и точечный
сетевой тюнинг. Идеи из ресёрча DonMatteoVPN/Reshala-Remnawave-Bedolaga (MIT)
и jestivald/node-accelerator.

### Added
- **Шейпер трафика (`[8]` в меню, команда `shape`, eBPF + EDT)** — per-IP лимиты
  полосы: каждый клиентский IP получает независимый DL/UL под правилом порта,
  whitelist обходит шейпинг, опц. dynamic-режим со штраф-рейтом абузеру.
  `nd-shaper.bpf.c` (clsact: DL=EDT egress, UL=token-bucket ingress) +
  `shape_ctrl.py` (bpftool) + `shape.sh` (компиляция/attach/persist/rollback).
  Требует ядро ≥5.4 + clang/bpftool/libbpf-dev. CI собирает BPF (`bpf-compile`).
- **diagnose: reality-чеки (24→27)** — CPU steal % (оверселл VPS), UDP
  RcvbufErrors (дропы QUIC/Hysteria2/TUIC), PSI (`/proc/pressure`), accept-queue
  backlog, а также BBR live-socket, MSS-коллапс по живым сокетам, single-queue
  NIC — «считаем живое, а не только sysctl».
- **optimize: irqbalance + journald-cap** (в `--all`), **zram-swap** (opt-in
  `--zram` / меню `[z]`), sysctl `netdev_budget`/`tcp_ecn=2`/`src_valid_mark=1`,
  `ethtool -K lro off`.

### Fixed
- `src_valid_mark=1` рядом с `rp_filter` — иначе строгий reverse-path мог молча
  ронять исходящий WireGuard/WARP на ноде.

## [4.3.0] — в `main` с 2026-07-20

Провижининг ноды из меню и надёжный `optimize` на минимальных образах.

### Added
- **Меню: пункт «Установка Remnanode»** (`[7]`, команда `install`, модуль `modules/install.sh`) с четырьмя сабкомандами. Внешние установщики запускаются только после явного подтверждения (показ команды + `confirm`).
  - `node` — установщик ноды Remnawave (`remnanode.sh @ install`, DigneZzZ/remnawave-scripts).
  - `selfsteal` — установщик Selfsteal (`selfsteal.sh @ install`).
  - `netbird` — агент NetBird (`pkgs.netbird.io/install.sh`) + `netbird up --setup-key` (ключ спрашивается интерактивно).
  - `monitoring` — cAdvisor 0.53.0 + node_exporter 1.9.1 + vmagent (vmutils 1.123.0) точно по гайду wiki.egam.es: `/opt/monitoring`, конфиги `scrape.yml`/`conf.d`, три systemd-юнита; спрашивает имя инстанса и IP сервера мониторинга (NetBird) для `remoteWrite`; всё слушает `127.0.0.1`; гейты root/amd64/systemd.
- **`lib/common.sh`: общий `confirm()`** (y/N-подтверждение).

### Fixed
- **`optimize` сам ставит свои зависимости** (`iproute2`/`ethtool`/`iptables`). Раньше их тянул только `diagnose` — на минимальной ноде без `iproute2` `default_iface` слепла и RPS/RFS/XPS + NIC-тюнинг молча пропускались («интерфейс не определён»). Добавлен `ensure_pkg` в `lib/common.sh` (root + пакетный менеджер, `apt update` максимум раз за процесс).

## [4.2.0] — в `main` с 2026-07-13

Единый визуальный язык на весь тулкит, полноценный dual-stack IPv6, проверенные до конца установочные пути и новый чек безопасности. XanMod-путь впервые прогнан живьём (ключ → репо → пакет ядра → prereboot-чеки) на Ubuntu 24.04 и Debian 12.

### Added
- **UI: единый визуальный язык «карточки в рамках»** — дашборд диагностики (сводка по категориям + карточка «ВЕРДИКТ» со score-баром), `status` и вывод модулей собраны из общих UI-примитивов в `lib/common.sh` (`box_*`, `ui_head`/`ui_divider`/`ui_rule`, семантические токены). Ширина рамки считается по видимым колонкам (`vlen`: срез ANSI + учёт кириллицы/вариационных селекторов), адаптируется под ширину терминала; `⚠` форсит text-presentation (1 колонка везде).
- **diagnose: 24-й чек «Открытые порты»** — скан публичных листенеров (`ss`): docker-API 2375/2376 и голые БД (postgres/mysql/redis/mongo/es/etcd) на `0.0.0.0`/`[::]` → критично; нестандартные порты → предупреждение; свой SSH/443/80 — штатны.
- **protect: полный dual-stack IPv6** — SSH/NODE_PORT/panel_ip генерятся по семейству адреса (`ip6 saddr`/`ipv6_addr`), per-IP лимиты 443 продублированы на v6 (раньше v6-клиенты обходили rate-limit). `nft -c` проходит во всех комбинациях v4/v6. Прежний код при v6-адресе просто ставил плейсхолдер.
- **status** — новая команда и пункт меню [6]: что тулкит наложил на систему (drop-in'ы, юниты, MSS clamp), ядро, cc/qdisc, хвост журнала применённого.
- **tests/integration.sh + CI-джоба** — реальное применение `optimize --all` → сверка значений в ядре → идемпотентность → `rollback` дочиста → `protect`/`nft -c` в privileged-контейнере (Ubuntu 24.04 + Debian 12). То, что smoke (dry-run) не покрывал. CI-матрица расширена до Ubuntu 22.04/24.04 + Alpine.

### Fixed
- **bbr3**: XanMod дропает репозитории старых релизов (`jammy`/`focal` → 404) — раньше скрипт успевал поставить ключ и источник, ломал `apt update` юзеру и падал с невнятным warn. Теперь пре-чек suite ДО любых изменений: на Ubuntu 22.04 — внятный отказ («система не тронута»), с живыми альтернативами.
- **bbr3**: при психе `apt update` после добавления репо источник и ключ убираются автоматически (apt юзера восстанавливается).
- **bbr3**: подбор пакета перепрыгивал v3 — CPU уровня v4 получал v2-ядро, хотя v3 в репо есть (v4 XanMod не публикует). Деградация теперь ступенчатая v4→v3→v2→v1; на реальном CPU v4 выбирается `linux-xanmod-lts-x64v3`.
- **diagnose/ensure_deps**: dpkg-лок-таймаут 60с (unattended-upgrades на Ubuntu держит лок — установка молча отваливалась); честный отчёт «не удалось поставить: …» в дашборд; список устанавливаемого — в лог; `iproute2/iproute` добавлен в карту (минимальные RHEL-образы без `ip` — NIC/туннели были слепые). dnf-путь впервые проверен живьём (Rocky 9: все 10 утилит ставятся), apk — тоже.
- **diagnose/CPU**: колонка softirq в mpstat искалась по фиксированному номеру `$9` — это `%steal`, не `%soft`: детект «softirq — настрой RPS» годами читал не ту метрику. Колонки теперь ищутся по имени из заголовка (sysstat с/без `%gnice`, busybox).
- **optimize/MSS clamp**: `iptables-persistent` на apt-дистро ставится автоматически (тихо, noninteractive) — раньше правила не переживали reboot, а скрипт лишь советовал доустановить руками.

## [4.1.1] — в `main` с 2026-07-13

Второй аудит — косяки, найденные живыми прогонами на Alpine (busybox) и non-root Debian.

### Fixed
- **diagnose/variance**: расчёт разброса шёл через `bc` с тернарником `?:`, которого у bc нет (ни GNU, ни busybox) — строка всегда падала, `ratio` был пустой («(x)» в сводке), а пороги троттлинга x2/x3 не срабатывали. Детект троттлинга по разбросу был мёртв. Переведено на целочисленный bash.
- **diagnose/4-flow**: под non-root/минимальной системой без `bc` результат был пустым — дашборд показывал «Speed: 4-flow  Mbit/s» без числа и печатал «integer expression expected». Считается нативным bash.
- **optimize/RPS**: битмаска CPU обнулялась при 64+ ядрах (переполнение `1<<n`) и давала невалидный формат при 33–63 — RPS/RFS/XPS не применялся. Хелпер `cpu_mask` генерит корректный многословный формат (`ffffffff,ffffffff`).
- **protect/ufw**: правило `ufw limit <ssh>/tcp` («анти-брут») — это ALLOW отовсюду с рейт-лимитом: оно открывало SSH всему интернету и обесценивало ограничение по IP. Удалено (анти-брут — fail2ban), в скрипте предупреждение.
- **protect**: подсказка для remnanode в docker-bridge (NODE_PORT-фильтр в input не видит DNAT-трафик — готовое правило для forward закомментировано в firewall.nft + пометка в APPLY.txt); IPv6-адрес SSH/панели больше не уезжает в IPv4-шаблон (плейсхолдер + предупреждение); детект authorized_keys видит `ecdsa-sha2-*` и `sk-*` ключи; комментарий для fail2ban без systemd (Alpine).
- **diagnose**: полностью выпилен `bc` (identify/CPU/bufferbloat/retrans/variance/4-flow) — на системах без bc пороги молча не работали; убран из автоустановки. Совместимость с busybox: MTU без `grep -P` (на Alpine был «слеп»), «ping без `-M do`» отличается от «ICMP порезан», fallback MemFree для ядер без MemAvailable, `export LANG`.
- **diagnose/bufferbloat**: объём под нагрузкой меряется по файлу (`stat`), а не `-w %{size_download}` — kill по дедлайну терял вывод, и на каналах медленнее ~115 Mbit/s тест всегда фейлился «0 bytes».
- **diagnose/services**: один повторный запрос при коде 000 — разовый сетевой чих больше не даёт ложное «Недоступны: …».
- **optimize**: на системах без systemd (Alpine/OpenRC) — честное предупреждение вместо сырой ошибки записи юнита; runtime-применение sysctl через `sysctl -p` (busybox без `--system`).
- **install**: обновление по тегу работало только при первой установке (`origin/<тег>` не существует — теперь `FETCH_HEAD`); ошибки git/скачивания больше не молчат; tarball-путь пробует и `refs/tags`.
- **меню**: октеты IPv4 проверяются (`300.1.1.1` отклоняется), NODE_PORT — число 1–65535 с переспросом.

## [4.1.0] — в `main` с 2026-07-12

Меню доведено до полностью интерактивного: флаги больше не нужны ни для одного пункта.

### Added
- **Меню → Диагностика**: выбор режима — полная (~5 мин) / быстрая `[q]` (~1 мин).
- **Меню → Защита**: визард спрашивает IP панели (с проверкой, что это IPv4) и NODE_PORT; Enter — плейсхолдер/автодетект как раньше.
- **Меню → BBRv3**: план (dry-run) и установка запускаются прямо из пункта (`[d]`/`[i]`), установка — со своим подтверждением y/N; в не-TTY по-прежнему печатаются команды.

### Fixed
- **diagnose**: тихая установка зависимостей (`ensure_deps`) наследовала TTY — debconf съедал клавиатурный ввод, и меню после диагностики зависало на «Enter — вернуться» (найдено TTY-тестом меню). Теперь пакетные менеджеры получают `</dev/null` + `DEBIAN_FRONTEND=noninteractive`.

## [4.0.1] — в `main` с 2026-07-12

Пакет фиксов по аудиту v4.0 после мержа в main.

### Fixed
- **protect**: явное предупреждение о лок-ауте при динамическом SSH-IP — на экране при генерации и в `APPLY.txt` (варианты: CIDR подсети провайдера / только rate-limit+fail2ban / проверка VNC-консоли).
- **версия**: `ND_VERSION`/`SCRIPT_VERSION` дублировались — теперь единый источник `lib/common.sh` (диспетчер передаёт через env, standalone diagnose вытягивает сам).
- **optimize**: RPS-юнит писал мусор в корень ФС (`/rps_cpus` и др.) и не восстанавливал RPS/RFS/XPS после ребута — systemd раскрывал `$q` в ExecStart (нужно `$$`).
- **protect**: connlimit на 443 был глобальным на порт (душил ноду при >2048 суммарных соединений), а не per-IP — теперь `meter { ip saddr ct count }`.
- **protect**: `detect_node_port` мог взять published-порт чужого контейнера и брал internal-часть маппинга вместо хостовой.
- **bbr3**: sysctl-конфликт с optimize — `…-tuning.conf` сортируется позже `…-bbr.conf` и перекрывал cc обратно (сценарий «поставил XanMod, а cc снова cubic»).
- **bbr3**: гейт контейнеров не видел Docker/Podman (`/.dockerenv`, `/run/.containerenv`, cgroup) — установка ядра предлагалась внутри контейнера.
- **bbr3**: dry-run и сообщение об отсутствии пакета игнорировали `--level`.
- **diagnose**: ложный «PMTU=28» (crit) когда ICMP не ходит вовсе — теперь skip с подсказкой.
- **diagnose**: спидтесты затирали вывод curl при exit 28 — ложные fail на каналах медленнее ~70 (1-flow) / ~160 (variance) Mbit/s; теперь считается реально скачанное.
- **diagnose**: отсутствие `nc` считалось блокировкой UDP/443.
- **diagnose**: `--no-net` всё равно ходил в интернет (идентификация: ipify/гео-базы/latency-пробы).
- **diagnose**: 403 анти-бот-фронтов (Claude, Reddit) считался блокировкой IP на любом IP.
- **diagnose**: спиннер лился кадрами в пайп/лог (не гейтился на TTY); `apt-get update` дёргался на каждом прогоне даже без недостающих пакетов.
- **common**: `verify_sysctl` не нормализовал табы — multi-value ключи вечно «не применились».
- **common/optimize**: ошибки редиректов (`> file 2>/dev/null`) летели на экран, persist модулей в `modules-load.d` молча терялся без каталога — после ребута слетали bbr/conntrack-ключи.
- **все точки входа**: запуск через pipe (`curl … | bash`) падал с «BASH_SOURCE[0]: unbound variable»; модули без common.sh продолжали работать вхолостую — теперь внятный отказ с подсказкой.
- **install**: обещанное меню после `curl | sudo bash` никогда не открывалось (stdin занят пайпом) — теперь через `/dev/tty`.
- **CI**: `nft -c` фактически не выполнялся (нет CAP_NET_ADMIN) — smoke под sudo/NET_ADMIN, фейл под root блокирующий.

## [4.0] — в `main` с 2026-07-11 (PR #1)

Переработка монолита в модульный тулкит + защита под Remnawave + BBRv3.

### Added
- Модульная структура: `node-diagnostic.sh` (меню + диспетчер команд) · `lib/common.sh` · `modules/{diagnose,optimize,protect,bbr3,rollback}.sh`.
- Интерактивное меню и подкоманды (`diagnose`/`optimize`/`protect`/`bbr3`/`rollback`) + флаги для CI/non-TTY.
- `optimize`: `tcp_min_snd_mss=512`, FD-лимиты (`fs.file-max` + systemd `DefaultLimitNOFILE` для xray + pam), SYN-flood/anti-spoof, TIME_WAIT/keepalive, UDP-буферы, буферы и conntrack масштабом по RAM, RPS/RFS/XPS, NIC offloads. Загрузка модулей (`tcp_bbr`/`nf_conntrack`/`sch_cake`) + verify-after-apply + выбор cc/qdisc по доступности. Флаг `--from-findings`.
- `protect`: генерация firewall (nftables/ufw — 443/80 всем, NODE_PORT только с IP панели, per-IP rate-limit), fail2ban, SSH-хардненинг + `APPLY.txt` с защитой от лок-аута. Режим только генерация.
- `bbr3`: установка ядра XanMod (BBRv3) — гейт контейнеров, проверка отпечатка GPG-ключа, psABI-детект, override `--level`, предупреждение о маскированном CPU, без автоперезагрузки.
- `rollback`: откат namespaced-артефактов.
- `diagnose --json` — машиночитаемый вывод для агрегации по флоту.
- `install.sh` — бутстрап `curl | bash`.
- CI (GitHub Actions): shellcheck + smoke на Ubuntu и Debian · `tests/smoke.sh`.

### Changed
- Движок 23 чеков вынесен в `modules/diagnose.sh`; sysctl теперь в namespaced drop-in (`/etc/sysctl.d/99-node-diagnostic-*.conf`), откат детерминированный.

### Fixed
- `tcp_mtu_probing=1` без `tcp_min_snd_mss` → коллапс send-MSS до 48б на лоссовом плече (перенято из node-accelerator).
- sysctl `bbr`/conntrack применялись вслепую — теперь грузятся модули и проверяется фактическое значение.

## [3.4] и ранее

Монолитный `node-diagnostic.sh`: 23 чека (система/сеть/скорость/сервисы/репутация IP/Xray) + inline-автофиксы (sysctl/MSS clamp/RPS/ring).