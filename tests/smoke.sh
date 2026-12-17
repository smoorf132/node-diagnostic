#!/usr/bin/env bash
# tests/smoke.sh — быстрые неразрушающие проверки тулкита (для CI и локально).
# Ничего не применяет к системе: только bash -n, dry-run, генерация во временный каталог,
# статусы и валидность JSON. Ненулевой код выхода = провал.
set -u
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT" || exit 2
fail=0
ok()  { echo "  ✓ $*"; }
bad() { echo "  ✗ $*"; fail=1; }

echo "== bash -n =="
for f in node-diagnostic.sh install.sh lib/common.sh lib/dns.sh modules/*.sh tests/smoke.sh tests/sshport-it.sh; do
    bash -n "$f" && ok "$f" || bad "syntax $f"
done

echo "== help / version =="
bash node-diagnostic.sh --version 2>/dev/null | grep -q 'node-diagnostic' && ok "version" || bad "version"
bash node-diagnostic.sh help 2>/dev/null | grep -q 'diagnose' && ok "help" || bad "help"

echo "== optimize --all --dry-run =="
bash modules/optimize.sh --all --dry-run >/dev/null 2>&1 && ok "optimize dry-run" || bad "optimize dry-run"

echo "== protect (генерация) =="
out=$(mktemp -d)
bash modules/protect.sh --panel-ip 203.0.113.5 --node-port 2222 --out "$out" >/dev/null 2>&1
if [ -s "$out/firewall.nft" ] && [ -s "$out/firewall-ufw.sh" ] && [ -s "$out/APPLY.txt" ]; then
    ok "protect artifacts"
else
    bad "protect artifacts"
fi
# анти-брут — CrowdSec через install, fail2ban больше не генерируется
if [ ! -e "$out/fail2ban-sshd.local" ] && grep -q 'install crowdsec' "$out/APPLY.txt" 2>/dev/null; then
    ok "protect: без fail2ban, APPLY ведёт на CrowdSec"
else
    bad "protect: fail2ban-артефакт или нет шага CrowdSec в APPLY.txt"
fi
# перманентный бан подсетей: set banned4 с дефолтными BAN_NETS + drop в input и forward
if grep -q 'elements = { 185.224.228.0/22, 195.209.120.0/22, 212.192.156.0/23, 212.192.158.0/24, 194.165.22.0/23 }' "$out/firewall.nft" 2>/dev/null \
   && [ "$(grep -c 'ip saddr @banned4 counter drop' "$out/firewall.nft" 2>/dev/null)" = "2" ]; then
    ok "protect: бан подсетей (banned4)"
else
    bad "protect: нет set banned4 или drop-правил"
fi
# BAN_NETS="" — пустой set без elements (иначе nft не примет), мусор отбрасывается
nob=$(mktemp -d)
BAN_NETS="" bash modules/protect.sh --panel-ip 203.0.113.5 --node-port 2222 --out "$nob" >/dev/null 2>&1
BAN_NETS="bogus 10.1.2.3/8" bash modules/protect.sh --panel-ip 203.0.113.5 --node-port 2222 --out "$nob/j" >/dev/null 2>&1
if ! grep -q 'elements = { *}' "$nob/firewall.nft" 2>/dev/null && grep -q 'set banned4' "$nob/firewall.nft" 2>/dev/null \
   && grep -q 'elements = { 10.0.0.0/8 }' "$nob/j/firewall.nft" 2>/dev/null; then
    ok "protect: BAN_NETS пустой / с мусором"
else
    bad "protect: BAN_NETS пустой / с мусором"
fi
# синтаксис nft (если есть nft) — подставляем плейсхолдеры реальными значениями
if command -v nft >/dev/null 2>&1; then
    sed -e 's/<PANEL_IP>/198.51.100.1/g' -e 's/<YOUR_SSH_IP>/198.51.100.2/g' \
        -e 's/<NODE_PORT>/2222/g' "$out/firewall.nft" > "$out/fw.checked.nft"
    if nft -c -f "$out/fw.checked.nft" >/dev/null 2>&1; then
        ok "nft -c (синтаксис ruleset)"
    elif [ "$(id -u)" -eq 0 ]; then
        # под root nft -c обязан работать — фейл значит битый ruleset
        bad "nft -c (синтаксис ruleset)"
    else
        echo "  ~ nft -c не прошёл (без root netlink недоступен) — не блокирую"
    fi
fi

echo "== protect --ssh-from (SSH из подсети NetBird) =="
# хелперы CIDR: хост-биты обнуляются (NetBird отдаёт 100.92.13.5/16), вхождение в подсеть
cidr_ok=$(bash -c 'source lib/common.sh
    [ "$(ipv4_net 100.92.13.5/16)" = "100.92.0.0/16" ] && ip_in_cidr 100.92.7.7 100.92.0.0/16 \
    && ! ip_in_cidr 100.93.0.1 100.92.0.0/16 && ! ipv4_net 300.1.1.1 >/dev/null && echo yes' 2>/dev/null)
[ "$cidr_ok" = "yes" ] && ok "ipv4_net / ip_in_cidr" || bad "ipv4_net / ip_in_cidr"
nbo=$(mktemp -d)
bash modules/protect.sh --panel-ip 203.0.113.5 --node-port 2222 --ssh-from 100.92.13.5/16 --out "$nbo" >/dev/null 2>&1
if grep -q 'tcp dport [0-9]* ip saddr 100.92.0.0/16 accept' "$nbo/firewall.nft" 2>/dev/null \
   && grep -q 'from 100.92.0.0/16 to any port' "$nbo/firewall-ufw.sh" 2>/dev/null; then
    ok "SSH из подсети в nft и ufw (хост-биты обнулены)"
else
    bad "SSH из подсети: нет правила 100.92.0.0/16 в nft/ufw"
fi
if command -v nft >/dev/null 2>&1 && [ "$(id -u)" -eq 0 ]; then
    nft -c -f "$nbo/firewall.nft" >/dev/null 2>&1 && ok "nft -c (SSH по подсети)" || bad "nft -c (SSH по подсети)"
fi
bash modules/protect.sh --ssh-from bogus --out "$nbo" >/dev/null 2>&1 && bad "--ssh-from мусор принят" || ok "--ssh-from отвергает мусор"

echo "== protect: HY2 / trusted / порт мостов =="
n6=$(bash -c 'source lib/common.sh; echo "$(ip6_norm 2001:DB8::1/32) $(ip6_norm 2001:0db8:0:0:1:0:0:1) $(net_norm 192.0.2.7/24)"
    ip6_norm 1::2::3 >/dev/null || ip6_norm 2001:db8::/129 >/dev/null || echo rej' 2>/dev/null | tr '\n' ' ')
[ "$n6" = "2001:db8::/32 2001:db8::1:0:0:1 192.0.2.0/24 rej " ] && ok "ip6_norm / net_norm" || bad "ip6_norm / net_norm: $n6"
# по умолчанию (без --hy2) — как раньше: 443/udp открыт; пустые set'ы trusted/bridge, порта мостов нет
if grep -q 'udp dport 443 accept' "$out/firewall.nft" && grep -q 'ufw allow 443/udp' "$out/firewall-ufw.sh" \
   && grep -q 'set trusted6' "$out/firewall.nft" && grep -q 'set bridge4' "$out/firewall.nft" \
   && ! grep -q '"nd:bridge"' "$out/firewall.nft"; then
    ok "protect: дефолт — HY2 да, set'ы trusted/bridge пустые, порт мостов закрыт"
else
    bad "protect: дефолт HY2/trusted/bridge"
fi
hb=$(mktemp -d)
bash modules/protect.sh --panel-ip 203.0.113.5 --node-port 2222 --ssh-from 198.51.100.2 --hy2 n \
    --trust 192.0.2.7/24 --trust 2001:DB8::/32 --bridge-port 8443 --bridge-from 198.51.100.9 \
    --bridge-from 2001:db8:1::5 --out "$hb" >/dev/null 2>&1
if ! grep -q 'udp dport 443' "$hb/firewall.nft" && ! grep -q '443/udp' "$hb/firewall-ufw.sh" \
   && grep -q 'ufw allow 443/tcp' "$hb/firewall-ufw.sh"; then
    ok "protect --hy2 n: 443/udp закрыт в nft и ufw"
else
    bad "protect --hy2 n: остался 443/udp"
fi
if grep -A4 'set trusted4' "$hb/firewall.nft" | grep -q 'elements = { 192.0.2.0/24 }' \
   && grep -A4 'set trusted6' "$hb/firewall.nft" | grep -q 'elements = { 2001:db8::/32 }' \
   && grep -A4 'set bridge4' "$hb/firewall.nft" | grep -q 'elements = { 198.51.100.9/32 }' \
   && grep -A4 'set bridge6' "$hb/firewall.nft" | grep -q 'elements = { 2001:db8:1::5 }'; then
    ok "protect: --trust/--bridge-from по семействам (v4/v6, канон)"
else
    bad "protect: элементы trusted/bridge"
fi
# trusted — раньше лимитов 443, порт мостов — раньше финального drop
lt=$(grep -n '"nd:trusted"' "$hb/firewall.nft" | head -1 | cut -d: -f1)
lc=$(grep -n 'add @conn443_4' "$hb/firewall.nft" | cut -d: -f1)
lb=$(grep -n 'tcp dport 8443 ip saddr @bridge4 counter accept comment "nd:bridge"' "$hb/firewall.nft" | cut -d: -f1)
ld=$(grep -n 'node_protect drop' "$hb/firewall.nft" | cut -d: -f1)
[ -n "$lt" ] && [ -n "$lc" ] && [ "$lt" -lt "$lc" ] && [ -n "$lb" ] && [ "$lb" -lt "$ld" ] \
    && grep -q 'from 198.51.100.9/32 to any port 8443 proto tcp' "$hb/firewall-ufw.sh" \
    && ok "protect: порядок trusted < conn443, bridge < drop; ufw с пулом" || bad "protect: порядок правил trusted/bridge"
# повтор без флагов — всё из protect.conf
bash modules/protect.sh --out "$hb" >/dev/null 2>&1
grep -q 'HY2="n"' "$hb/protect.conf" && ! grep -q 'udp dport 443' "$hb/firewall.nft" \
    && grep -q 'tcp dport 8443 ip6 saddr @bridge6' "$hb/firewall.nft" \
    && grep -A4 'set trusted4' "$hb/firewall.nft" | grep -q '192.0.2.0/24' \
    && grep -q 'tcp dport 22 ip saddr 198.51.100.2 accept' "$hb/firewall.nft" \
    && ok "protect: повтор без флагов берёт protect.conf" || bad "protect: повтор потерял параметры"
bash modules/protect.sh --trust bogus --out "$hb" >/dev/null 2>&1 && bad "--trust мусор принят" || ok "--trust отвергает мусор"
bash modules/protect.sh --bridge-port 443 --out "$hb" >/dev/null 2>&1 && bad "--bridge-port 443 принят" || ok "--bridge-port 443 отвергнут"
bash modules/protect.sh --hy2 maybe --out "$hb" >/dev/null 2>&1 && bad "--hy2 мусор принят" || ok "--hy2 отвергает мусор"
# живые команды без живой таблицы: правят conf и перегенерируют firewall.nft
PROTECT_PERSIST="$hb/persist.nft" bash modules/protect.sh trust add 203.0.113.0/25 2001:db8:2::/48 --out "$hb" >/dev/null 2>&1
PROTECT_PERSIST="$hb/persist.nft" bash modules/protect.sh bridge port 9443 --out "$hb" >/dev/null 2>&1
PROTECT_PERSIST="$hb/persist.nft" bash modules/protect.sh bridge del 198.51.100.9 --out "$hb" >/dev/null 2>&1
grep -q 'TRUST_NETS="192.0.2.0/24 2001:db8::/32 203.0.113.0/25 2001:db8:2::/48"' "$hb/protect.conf" \
    && grep -q 'BRIDGE_PORT="9443"' "$hb/protect.conf" && grep -q 'BRIDGE_NETS="2001:db8:1::5"' "$hb/protect.conf" \
    && grep -q 'tcp dport 9443 ip saddr @bridge4' "$hb/firewall.nft" && ! grep -q 'dport 8443' "$hb/firewall.nft" \
    && ! grep -A4 'set bridge4' "$hb/firewall.nft" | grep -q elements \
    && ok "protect trust/bridge: conf + перегенерация" || bad "protect trust/bridge: conf/перегенерация"
PROTECT_PERSIST="$hb/persist.nft" bash modules/protect.sh bridge port off --out "$hb" >/dev/null 2>&1
grep -q 'BRIDGE_PORT=""' "$hb/protect.conf" && ! grep -q '"nd:bridge"' "$hb/firewall.nft" \
    && grep -A4 'set bridge6' "$hb/firewall.nft" | grep -q '2001:db8:1::5' \
    && ok "protect bridge port off: правило снято, пул сохранён" || bad "protect bridge port off"
bash modules/protect.sh bridge port 22 --out "$hb" >/dev/null 2>&1 && bad "bridge port 22 принят" || ok "bridge port: отказ на порт SSH"
# несколько портов мостов: запятая/пробел, канон по возрастанию без дублей, nft-множество, ufw через запятую
PROTECT_PERSIST="$hb/persist.nft" bash modules/protect.sh bridge port 8444,8443 8444 --out "$hb" >/dev/null 2>&1
grep -q 'BRIDGE_PORT="8443 8444"' "$hb/protect.conf" \
    && grep -q 'tcp dport { 8443, 8444 } ip saddr @bridge4 counter accept comment "nd:bridge"' "$hb/firewall.nft" \
    && grep -q 'tcp dport { 8443, 8444 } ip6 saddr @bridge6' "$hb/firewall.nft" \
    && grep -q 'to any port 8443,8444 proto tcp' "$hb/firewall-ufw.sh" \
    && ok "protect bridge port 8443,8444: оба порта в conf/nft/ufw" || bad "protect bridge port: несколько портов"
if command -v nft >/dev/null 2>&1 && [ "$(id -u)" -eq 0 ]; then
    sed -e 's/<PANEL_IP>/198.51.100.1/g' -e 's/<YOUR_SSH_IP>/198.51.100.2/g' \
        -e 's/<NODE_PORT>/2222/g' "$hb/firewall.nft" > "$hb/fw.checked.nft"
    nft -c -f "$hb/fw.checked.nft" >/dev/null 2>&1 && ok "nft -c: firewall с несколькими портами мостов валиден" \
        || bad "nft -c отверг firewall с несколькими портами мостов"
fi
bash modules/protect.sh bridge port 8443,443 --out "$hb" >/dev/null 2>&1 && bad "bridge port 8443,443 принят" || ok "bridge port: отказ, если в списке 443"
bash modules/protect.sh bridge port 8443,x --out "$hb" >/dev/null 2>&1 && bad "bridge port 8443,x принят" || ok "bridge port: отказ на мусор в списке"
grep -q 'BRIDGE_PORT="8443 8444"' "$hb/protect.conf" && ok "bridge port: отказ не трогает conf" || bad "bridge port: отказ изменил conf"
bash modules/protect.sh --bridge-port 9443,9444 --out "$hb" >/dev/null 2>&1
grep -q 'BRIDGE_PORT="9443 9444"' "$hb/protect.conf" && grep -q 'tcp dport { 9443, 9444 }' "$hb/firewall.nft" \
    && ok "protect --bridge-port 9443,9444" || bad "protect --bridge-port со списком"
PROTECT_PERSIST="$hb/persist.nft" bash modules/protect.sh bridge port off --out "$hb" >/dev/null 2>&1
bash modules/protect.sh trust add nope --out "$hb" >/dev/null 2>&1 && bad "trust add мусор принят" || ok "trust add отвергает мусор"
# без прошлой генерации: только conf, BAN_NETS не затирается пустым
ng=$(mktemp -d)
bash modules/protect.sh trust add 192.0.2.1 --out "$ng" >/dev/null 2>&1
grep -q 'TRUST_NETS="192.0.2.1/32"' "$ng/protect.conf" && grep -q 'BAN_NETS="185.224.228.0/22' "$ng/protect.conf" \
    && [ ! -e "$ng/firewall.nft" ] && ok "protect trust без генерации: conf, бан не потерян" || bad "protect trust без генерации"
if command -v nft >/dev/null 2>&1 && [ "$(id -u)" -eq 0 ]; then
    bash modules/protect.sh --bridge-port 8443 --hy2 y --out "$hb" >/dev/null 2>&1
    nft -c -f "$hb/firewall.nft" >/dev/null 2>&1 && ok "nft -c (HY2 + trusted v4/v6 + мосты)" || bad "nft -c (HY2 + trusted + мосты)"
fi
rm -rf "$hb" "$ng"

echo "== protect: лимиты (set'ы с timeout, /64), флаги TCP, banned6, SSH any, балансер =="
lm=$(mktemp -d)
BAN_NETS="185.224.228.0/22 2001:db8:dead::/48" bash modules/protect.sh --panel-ip 203.0.113.5 --node-port 2222 \
    --ssh-from any --hy2 y --bridge-port 8443 --bridge-from 80.79.117.98 --out "$lm" >/dev/null 2>&1
f="$lm/firewall.nft"
# ни одного meter'а: у всех лимитов set с size, у rate-лимитов ещё и timeout
! grep -q 'meter ' "$f" \
    && grep -q 'set syn443_4 { type ipv4_addr; size 131072; flags dynamic,timeout; timeout 30s; }' "$f" \
    && grep -q 'set conn443_6 { type ipv6_addr; size 65536; flags dynamic; }' "$f" \
    && grep -q 'set udp443_4 { type ipv4_addr; size 131072; flags dynamic,timeout; timeout 30s; }' "$f" \
    && ok "protect: лимиты в set'ах с size/timeout, без meter" || bad "protect: meter/set'ы лимитов"
[ "$(grep -c 'ip6 saddr and ffff:ffff:ffff:ffff::' "$f")" -ge 5 ] && ! grep -qE '@(syn443|conn443|udp443|icmp)6 \{ ip6 saddr limit|\{ ip6 saddr ct count' "$f" \
    && ok "protect: v6-лимиты по /64" || bad "protect: v6-лимиты не по /64"
# каждый лимитирующий drop — со счётчиком
! grep -E 'limit rate over|ct count over' "$f" | grep -v 'counter drop' | grep -q 'drop' \
    && [ "$(grep -cE '(limit rate over|ct count over).*counter drop' "$f")" -ge 10 ] \
    && ok "protect: счётчики на лимитирующих drop" || bad "protect: drop лимита без counter"
grep -q 'udp dport 443 meta nfproto ipv4 ct state untracked @th,64,1 1' "$f" \
    && grep -q 'udp dport 443 meta nfproto ipv4 ct state new' "$f" \
    && ok "protect: HY2 под guard — лимит только QUIC Long Header" || bad "protect: udp443 под NOTRACK"
ln=$(grep -n 'icmpv6 type { nd-neighbor-solicit, nd-neighbor-advert, nd-router-solicit, nd-router-advert } ip6 hoplimit 255 accept' "$f" | cut -d: -f1)
li=$(grep -n 'update @icmp6' "$f" | cut -d: -f1)
[ -n "$ln" ] && [ -n "$li" ] && [ "$ln" -lt "$li" ] \
    && ok "protect: NDP (hoplimit 255) до /64-лимита icmp6" || bad "protect: NDP под лимитом icmp6"
grep -A4 'set banned6' "$f" | grep -q 'elements = { 2001:db8:dead::/48 }' \
    && [ "$(grep -c 'ip6 saddr @banned6 counter drop' "$f")" = 2 ] \
    && ok "protect: banned6 (input + forward)" || bad "protect: banned6"
lf=$(grep -n 'tcp flags & (fin|syn) == (fin|syn) counter drop' "$f" | cut -d: -f1)
le=$(grep -n 'ct state established,related accept' "$f" | cut -d: -f1)
[ -n "$lf" ] && [ "$lf" -gt "$le" ] && grep -q 'tcp flags & (fin|syn|rst|psh|ack|urg) == 0x0 counter drop' "$f" \
    && ok "protect: невозможные TCP-флаги после established" || bad "protect: фильтр TCP-флагов"
grep -q 'tcp dport 22 ct state new meta nfproto ipv6' "$f" && grep -qE '^        tcp dport 22 accept$' "$f" \
    && ! grep -q 'tcp dport 22 ip saddr' "$f" && grep -q 'ufw allow 22/tcp' "$lm/firewall-ufw.sh" \
    && grep -q 'SSH_FROM="any"' "$lm/protect.conf" && grep -q 'с ЛЮБОГО адреса' "$lm/APPLY.txt" \
    && ok "protect --ssh-from any: SSH всем + rate-limit v4/v6" || bad "protect --ssh-from any"
bash modules/protect.sh --trust 0.0.0.0/0 --out "$lm" </dev/null >/dev/null 2>&1 && bad "--trust 0.0.0.0/0 принят" || ok "--trust /0 отвергнут"
bash modules/protect.sh trust add 10.0.0.0/4 --out "$lm" </dev/null >/dev/null 2>&1 && bad "trust add /4 без подтверждения принят" || ok "trust add: широкий префикс без подтверждения отвергнут"
ND_WIDE_OK=1 bash modules/protect.sh bridge add 10.0.0.0/7 --out "$lm" </dev/null >/dev/null 2>&1 \
    && grep -q '10.0.0.0/7' "$lm/protect.conf" && ok "ND_WIDE_OK=1 пропускает широкий префикс" || bad "ND_WIDE_OK"
ba=$(mktemp -d)
bash modules/protect.sh --role balancer --ssh-from 198.51.100.2 --hy2 y --bridge-port 8443 --out "$ba" >/dev/null 2>&1
! grep -qE 'panel_ip|udp dport|dport 8443|dport 2222|<NODE_PORT>|<PANEL_IP>' "$ba/firewall.nft" \
    && grep -q 'tcp dport 443 accept' "$ba/firewall.nft" && grep -q 'tcp dport 80 accept' "$ba/firewall.nft" \
    && grep -q '"nd:trusted"' "$ba/firewall.nft" && ! grep -q 'control-API' "$ba/firewall-ufw.sh" \
    && grep -q 'ROLE="balancer"' "$ba/protect.conf" && grep -q 'HY2="n"' "$ba/protect.conf" \
    && ok "protect --role balancer: 443/80/SSH, без панели/UDP/мостов" || bad "protect --role balancer"
bash modules/protect.sh bridge add 192.0.2.1 --out "$ba" >/dev/null 2>&1 && bad "bridge на балансере принят" || ok "bridge на балансере отвергнут"
if command -v nft >/dev/null 2>&1 && [ "$(id -u)" -eq 0 ]; then
    nft -c -f "$f" >/dev/null 2>&1 && ok "nft -c (SSH any + HY2 + мосты + banned6)" \
        || { bad "nft -c (SSH any + HY2 + мосты + banned6)"; nft -c -f "$f" 2>&1 | head -5 | sed 's/^/      /'; }
    nft -c -f "$ba/firewall.nft" >/dev/null 2>&1 && ok "nft -c (балансер)" \
        || { bad "nft -c (балансер)"; nft -c -f "$ba/firewall.nft" 2>&1 | head -5 | sed 's/^/      /'; }
fi
rm -rf "$lm" "$ba"

echo "== rollback --dry-run =="
bash modules/rollback.sh --dry-run >/dev/null 2>&1 && ok "rollback dry-run" || bad "rollback dry-run"

echo "== bbr3 --status =="
# статус возвращает 0 (BBRv3 активен) или 1 (нет) — оба валидны; 2+/127 = падение
bash modules/bbr3.sh --status >/dev/null 2>&1; rc=$?
[ "$rc" -le 1 ] && ok "bbr3 status (rc=$rc)" || bad "bbr3 status crash (rc=$rc)"

echo "== bbr3 --install --dry-run (без установки) =="
# на контейнере bbr3 должен КОРРЕКТНО отказаться (не x86 kernel-capable) либо показать план
bash modules/bbr3.sh --install --dry-run >/dev/null 2>&1
rc=$?
if [ "$rc" = "0" ] || [ "$rc" = "1" ]; then
    ok "bbr3 install dry-run (rc=$rc)"
else
    bad "bbr3 install dry-run упал (rc=$rc)"
fi

echo "== install (диспетчер, без сайд-эффектов) =="
# help — безопасно (ничего не ставит); неизвестная сабкоманда → rc=2
bash modules/install.sh help >/dev/null 2>&1 && ok "install help" || bad "install help"
bash modules/install.sh bogus >/dev/null 2>&1; [ "$?" = "2" ] && ok "install отвергает мусор (rc=2)" || bad "install bogus rc"
# crowdsec известна диспетчеру (не rc=2) и без TTY отказывает ДО любых изменений
bash modules/install.sh crowdsec </dev/null >/dev/null 2>&1; [ "$?" = "1" ] && ok "install crowdsec без TTY → отказ (rc=1)" || bad "install crowdsec rc"
bash modules/sshport.sh help >/dev/null 2>&1 && ok "ssh-port help" || bad "ssh-port help"
bash modules/sshport.sh 70000 >/dev/null 2>&1; [ "$?" = "2" ] && ok "ssh-port отвергает мусор (rc=2)" || bad "ssh-port bogus rc"
# без TTY — отказ ДО любых изменений sshd (смена порта ждёт подтверждения входа)
bash modules/sshport.sh 2222 </dev/null >/dev/null 2>&1; rc=$?
if [ "$rc" = "1" ] && [ ! -e /etc/ssh/sshd_config.d/99-node-diagnostic-port.conf ]; then
    ok "ssh-port без TTY → отказ, sshd не тронут"
else
    bad "ssh-port без TTY (rc=$rc)"
fi
# ssh-keys: add/list/del на временном файле (--file), без root и без трогания ~/.ssh
bash modules/sshkeys.sh help >/dev/null 2>&1 && ok "ssh-keys help" || bad "ssh-keys help"
bash modules/sshkeys.sh bogus >/dev/null 2>&1; [ "$?" = "2" ] && ok "ssh-keys отвергает мусор (rc=2)" || bad "ssh-keys bogus rc"
if command -v ssh-keygen >/dev/null 2>&1; then
    skd=$(mktemp -d); skf="$skd/authorized_keys"
    ssh-keygen -q -t ed25519 -N '' -C 'k1@test' -f "$skd/k1" && ssh-keygen -q -t ed25519 -N '' -C 'k2@test' -f "$skd/k2"
    export BACKUP_DIR="$skd/bk" FIX_LOG="$skd/fix.log"
    sk() { bash modules/sshkeys.sh --file "$skf" "$@"; }
    sk add "$(cat "$skd/k1.pub")" </dev/null >/dev/null 2>&1 && [ "$(grep -c ssh-ed25519 "$skf")" = 1 ] && ok "ssh-keys add" || bad "ssh-keys add"
    sk add "$(cat "$skd/k1.pub")" </dev/null >/dev/null 2>&1; [ "$(grep -c ssh-ed25519 "$skf")" = 1 ] && ok "ssh-keys add: дубликат пропущен" || bad "ssh-keys дубликат"
    cat "$skd/k2.pub" | sk add >/dev/null 2>&1; [ "$(grep -c ssh-ed25519 "$skf")" = 2 ] && ok "ssh-keys add из stdin" || bad "ssh-keys stdin"
    sk add "ssh-ed25519 мусор" </dev/null >/dev/null 2>&1; rc=$?
    [ "$rc" != 0 ] && [ "$(grep -c ssh-ed25519 "$skf")" = 2 ] && ok "ssh-keys: битый ключ отвергнут, файл цел" || bad "ssh-keys битый ключ"
    sk list </dev/null 2>&1 | grep -q 'k2@test' && ok "ssh-keys list" || bad "ssh-keys list"
    sk del k1@test </dev/null >/dev/null 2>&1; { grep -q 'k1@test' "$skf" || ! grep -q 'k2@test' "$skf"; } && bad "ssh-keys del по комментарию" || ok "ssh-keys del по комментарию"
    # последний ключ без TTY/--yes не удаляется
    sk del 1 </dev/null >/dev/null 2>&1; [ "$(grep -c ssh-ed25519 "$skf")" = 1 ] && ok "ssh-keys: последний ключ защищён" || bad "ssh-keys последний ключ"
    sk --yes del 1 </dev/null >/dev/null 2>&1; [ "$(grep -c ssh-ed25519 "$skf")" = 0 ] && ok "ssh-keys del --yes последнего" || bad "ssh-keys del --yes"
    unset BACKUP_DIR FIX_LOG; rm -rf "$skd"
fi
# selfsteal от DigneZzZ убран — теперь часть install node
bash modules/install.sh selfsteal >/dev/null 2>&1; [ "$?" = "2" ] && ok "install selfsteal → указатель на install node (rc=2)" || bad "install selfsteal rc"

echo "== нода / сертификаты / WARP / IPv6 (диспетчеры) =="
for m in node certs warp ipv6; do
    bash "modules/$m.sh" help >/dev/null 2>&1 && ok "$m help" || bad "$m help"
    bash "modules/$m.sh" bogus >/dev/null 2>&1; [ "$?" = "2" ] && ok "$m отвергает мусор (rc=2)" || bad "$m bogus rc"
done
for a in "update bogus" "domain bogus" "domain add" "xray bogus"; do
    # shellcheck disable=SC2086  # сабкоманда и аргумент через пробел
    bash modules/node.sh $a </dev/null >/dev/null 2>&1; [ "$?" = "2" ] && ok "node $a → rc=2" || bad "node $a rc"
done
bash node-diagnostic.sh node help 2>/dev/null | grep -q 'domain add' && bash node-diagnostic.sh help | grep -q 'node     {update' \
    && ok "dispatcher node + help" || bad "dispatcher node / help"
# без TTY (или без root) — отказ ДО любых изменений
bash modules/node.sh install </dev/null >/dev/null 2>&1; [ "$?" = "1" ] && ok "node install без TTY → отказ (rc=1)" || bad "node install rc"
bash modules/certs.sh issue </dev/null >/dev/null 2>&1; [ "$?" = "1" ] && ok "certs issue без TTY → отказ (rc=1)" || bad "certs issue rc"
bash modules/warp.sh install </dev/null >/dev/null 2>&1; [ "$?" = "1" ] && ok "warp install без TTY → отказ (rc=1)" || bad "warp install rc"
bash modules/warp.sh status >/dev/null 2>&1 && ok "warp status" || bad "warp status"
# статус: 0 (включён) или 1 (выключен) — оба валидны; 2+/127 = падение
bash modules/ipv6.sh status >/dev/null 2>&1; rc=$?
[ "$rc" -le 1 ] && ok "ipv6 status (rc=$rc)" || bad "ipv6 status crash (rc=$rc)"
bash node-diagnostic.sh help 2>/dev/null | grep -q 'certs' && ok "help: certs/warp/ipv6" || bad "help без certs"

# M3: certs HTTP-01 standalone при guard вариант 1 — guard hook pre, certbot, hook post (и при
# провале certbot); без GEO=ru — certbot без хуков. certbot и guard.sh — фейки, лог вызовов в $cg/log
cg=$(mktemp -d)
printf '#!/bin/sh\necho "certbot $*" >>"%s/log"\nexit "${CERTBOT_RC:-0}"\n' "$cg" >"$cg/certbot"
chmod +x "$cg/certbot"
printf 'echo "guard $*" >>"%s/log"\n' "$cg" >"$cg/guard.sh"
mkdir -p "$cg/gd" && printf 'GEO=ru\nPORTS=443,80\n' >"$cg/gd/guard.conf"
cs() {   # cs RC → «rc=N» certs_standalone_certbot с фейками
    PATH="$cg:$PATH" ND_GUARD_SH="$cg/guard.sh" GUARD_DIR="$cg/gd" CERTBOT_RC=$1 bash -c \
        'source lib/common.sh; source modules/certs.sh; certs_standalone_certbot certonly --standalone -d x >/dev/null; echo "rc=$?"' 2>/dev/null
}
r1=$(cs 1); l1=$(tr '\n' '|' <"$cg/log" 2>/dev/null); rm -f "$cg/log"
printf 'GEO=off\n' >"$cg/gd/guard.conf"
r2=$(cs 0); l2=$(tr '\n' '|' <"$cg/log" 2>/dev/null)
if [ "$r1" = rc=1 ] && [ "$l1" = "guard hook pre|certbot certonly --standalone -d x|guard hook post|" ] \
   && [ "$r2" = rc=0 ] && [ "$l2" = "certbot certonly --standalone -d x|" ] \
   && grep -q 'certs_standalone_certbot certonly --standalone' modules/certs.sh; then
    ok "certs: HTTP-01 standalone под guard вариант 1 — hook pre/post и при провале certbot"
else
    bad "certs: хуки guard вокруг standalone ($r1 [$l1]; $r2 [$l2])"
fi

echo "== сертификаты: ссылки live/ → archive/ относительные (их разрешает nginx в контейнере) =="
le=$(mktemp -d)
mkdir -p "$le/live/ex.com" "$le/archive/ex.com" "$le/renewal" "$le/live/old.com" "$le/archive/old.com"
for f in cert chain fullchain privkey; do
    echo 1 >"$le/archive/ex.com/${f}1.pem"; echo 2 >"$le/archive/ex.com/${f}2.pem"
    echo 1 >"$le/live/ex.com/$f.pem"                       # копия файлом — certbot её не продлит
    echo o >"$le/archive/old.com/${f}1.pem"
    ln -s "$le/archive/old.com/${f}1.pem" "$le/live/old.com/$f.pem"   # абсолютная — от прежних версий
done
printf 'archive_dir = %s\ncert = x\nchain = x\nfullchain = x\nprivkey = x\nauthenticator = webroot\n' "$le/archive/ex.com" >"$le/renewal/ex.com.conf"
LE_LIVE="$le/live" LE_RENEWAL="$le/renewal" bash -c 'source lib/common.sh; source modules/certs.sh
    fix_letsencrypt_structure ex.com && le_relativize_links old.com' >/dev/null 2>&1
if [ "$(readlink "$le/live/ex.com/fullchain.pem")" = "../../archive/ex.com/fullchain2.pem" ] \
   && [ "$(cat "$le/live/ex.com/privkey.pem")" = 2 ] \
   && [ "$(readlink "$le/live/old.com/privkey.pem")" = "../../archive/old.com/privkey1.pem" ] \
   && [ "$(cat "$le/live/old.com/cert.pem")" = o ] \
   && grep -q "^fullchain = $le/live/ex.com/fullchain.pem" "$le/renewal/ex.com.conf"; then
    ok "fix_letsencrypt_structure / le_relativize_links: ../../archive/<lineage>/…"
else
    bad "ссылки live/ → archive/ ($(readlink "$le/live/ex.com/fullchain.pem"); $(readlink "$le/live/old.com/privkey.pem"))"
fi
rm -rf "$le"

echo "== DNS: A-запись меняется только с согласия =="
cdns() {   # cdns ОТВЕТ → «rc=N[ API]»: check_domain при чужом IP, ключ провайдера «сохранён»
    printf '%s\n' "$1" | bash -c 'source lib/common.sh; source modules/certs.sh
        public_ipv4() { echo 203.0.113.5; }; domain_a_record() { echo 198.51.100.7; }
        ip_is_cloudflare() { return 1; }
        CLOUDFLARE_API_KEY=Tok; ensure_dns_record() { echo API >&3; return 0; }
        check_domain node.example.com false >/dev/null 2>&1; echo "rc=$?"' 3>&1 2>/dev/null | tr '\n' ' '
}
d1=$(cdns ""); d2=$(cdns 1); d3=$(cdns 0)
if [ "$d1" = "rc=1 " ] && [ "$d2" = "API rc=0 " ] && [ "$d3" = "rc=2 " ]; then
    ok "check_domain: Enter — оставить (API не зовётся), 1 — через API, 0 — отмена"
else
    bad "check_domain: согласие на смену A-записи (Enter: $d1; 1: $d2; 0: $d3)"
fi

echo "== rr: актуальная версия при каждом запуске, без сети — локальная =="
if command -v git >/dev/null 2>&1; then
    rt=$(mktemp -d)
    gc() { git -C "$rt/src" -c user.name=t -c user.email=t@t.invalid "$@" >/dev/null 2>&1; }
    mkdir -p "$rt/src/lib" "$rt/fk" "$rt/home"
    printf 'echo "nd v1 $*"\n' >"$rt/src/node-diagnostic.sh"
    printf 'ND_VERSION="9.9.1"\n' >"$rt/src/lib/common.sh"
    git init -q "$rt/src" && git -C "$rt/src" checkout -q -b main && gc add -A && gc commit -qm v1
    # фейки: id -u — 1000, пока «sudo» не выставил FAKE_ROOT; sudo — env (обёртка перезапускает себя)
    printf '#!/bin/sh\nexec env FAKE_ROOT=1 "$@"\n' >"$rt/fk/sudo"
    printf '#!/bin/sh\nif [ "$1" = -u ]; then [ -n "${FAKE_ROOT:-}" ] && echo 0 || echo 1000; exit 0; fi\nexec /usr/bin/id "$@"\n' >"$rt/fk/id"
    chmod +x "$rt/fk/sudo" "$rt/fk/id"
    HOME="$rt/home" ND_REPO="file://$rt/src" ND_REF=main ND_DEST="$rt/dest" ND_BIN_DIR="$rt/bin" \
        bash install.sh </dev/null >/dev/null 2>&1
    rrun() { PATH="$rt/fk:$PATH" timeout 60 bash "$rt/bin/rr" "$@" 2>&1; }
    o1=$(rrun a)
    printf 'echo "nd v2 $*"\n' >"$rt/src/node-diagnostic.sh"; gc commit -qam v2
    o2=$(rrun b)
    printf 'echo "nd v3 $*"\n' >"$rt/src/node-diagnostic.sh"; gc commit -qam v3
    o3=$(ND_NO_PULL=1 rrun c)
    mv "$rt/src" "$rt/src.gone"
    o4=$(rrun d); r4=$?
    if [ "$o1" = "nd v1 a" ] && [[ "$o2" == *"обновлён"*"nd v2 b" ]] && [ "$o3" = "nd v2 c" ] \
       && [ "$r4" = 0 ] && [[ "$o4" == *"не подтянулась"*"v9.9.1"*"nd v2 d" ]]; then
        ok "rr: подтягивает новую версию; ND_NO_PULL=1 через sudo; нет origin — локальная + предупреждение"
    else
        bad "rr: подтягивание ($o1 | $o2 | $o3 | $r4 $o4)"
    fi
    rm -rf "$rt"
else
    echo "  ~ git нет — пропускаю проверку rr"
fi

echo "== нода: домены, покрытие сертификатом =="
fn=$(bash -c 'source lib/common.sh; source modules/node.sh
    [ "$(extract_domain node.example.com)" = example.com ] || exit 1
    [ "$(extract_domain a.b.example.com.ru)" = example.com.ru ] || exit 1
    [ "$(extract_domain Node.Example.CO.UK)" = example.co.uk ] || exit 1
    cert_covers_domain node.example.com "*.example.com" || exit 1
    cert_covers_domain example.com "$(printf "example.com\n*.example.com")" || exit 1
    ! cert_covers_domain deep.node.example.com "*.example.com" || exit 1
    ! cert_covers_domain example.org "*.example.com" || exit 1
    is_domain node.example.com && ! is_domain "bad domain" && ! is_domain localhost || exit 1
    is_ipv4 203.0.113.5 && ! is_ipv4 256.1.1.1 || exit 1
    echo yes' 2>/dev/null)
[ "$fn" = "yes" ] && ok "extract_domain / cert_covers_domain / is_domain" || bad "extract_domain / cert_covers_domain / is_domain"

echo "== нода: рендер docker-compose.yml / .env / nginx.conf / nginx-main.conf =="
nd=$(mktemp -d)
bash -c 'source lib/common.sh; source modules/node.sh
    node_render_env "$1" 2222 eyJhbGciOiJIUzI1NiJ9.dGVzdC1zZWNyZXQ
    node_render_compose "$1"
    node_render_nginx "$1" node.example.com example.com
    node_render_nginx_main "$1"
    mkdir -p "$1/x" && node_render_compose "$1/x" xray' _ "$nd" >/dev/null 2>&1
if grep -qx 'NODE_PORT=2222' "$nd/.env" 2>/dev/null && grep -q '^SECRET_KEY=eyJ' "$nd/.env" \
   && [ "$(stat -c %a "$nd/.env" 2>/dev/null)" = "600" ]; then
    ok ".env (NODE_PORT, SECRET_KEY, 600)"
else
    bad ".env"
fi
if grep -q 'env_file:' "$nd/docker-compose.yml" 2>/dev/null \
   && grep -qxF '      - /etc/letsencrypt/live:/etc/nginx/ssl:ro' "$nd/docker-compose.yml" \
   && grep -qxF '      - /etc/letsencrypt/archive:/etc/nginx/archive:ro' "$nd/docker-compose.yml" \
   && ! grep -q 'fullchain.pem' "$nd/docker-compose.yml" \
   && grep -qxF '    image: nginx:alpine' "$nd/docker-compose.yml" \
   && grep -qF "rm -f /dev/shm/nginx.sock && exec nginx" "$nd/docker-compose.yml" \
   && grep -qF './nginx-main.conf:/etc/nginx/nginx.conf:ro' "$nd/docker-compose.yml" \
   && grep -qF './nginx.conf:/etc/nginx/conf.d/default.conf:ro' "$nd/docker-compose.yml" \
   && ! grep -q 'xray' "$nd/docker-compose.yml" \
   && ! grep -qiE 'caddy|ufw' "$nd/docker-compose.yml"; then
    ok "docker-compose.yml (nginx:alpine, сертификаты каталогами live/archive, без Caddy)"
else
    bad "docker-compose.yml"
fi
if [ "$(tail -n1 "$nd/x/docker-compose.yml" 2>/dev/null)" = "      - /opt/xray-core/xray:/usr/local/bin/xray:ro" ] \
   && [ "$(python3 modules/node_conf.py compose-xray "$nd/x/docker-compose.yml" status 2>/dev/null)" = "on /opt/xray-core/xray" ] \
   && [ "$(python3 modules/node_conf.py compose-migrate "$nd/docker-compose.yml" --out "$nd/m.yml" 2>/dev/null)" = same ]; then
    ok "compose со своим ядром: том xray у remnanode; свежий compose миграции не требует"
else
    bad "compose: том xray / миграция свежего"
fi
if grep -q 'server_name node.example.com;' "$nd/nginx.conf" 2>/dev/null \
   && grep -q 'listen unix:/dev/shm/nginx.sock ssl proxy_protocol;' "$nd/nginx.conf" \
   && grep -qF 'ssl_certificate "/etc/nginx/ssl/example.com/fullchain.pem";' "$nd/nginx.conf" \
   && grep -qF 'map $http_upgrade $connection_upgrade' "$nd/nginx.conf" \
   && grep -qF 'try_files $uri $uri/ /index.html;' "$nd/nginx.conf" \
   && grep -qF 'access_log /var/log/nginx/access.log proxy_protocol;' "$nd/nginx.conf" \
   && grep -q 'ssl_reject_handshake on;' "$nd/nginx.conf" \
   && grep -q 'listen 80 default_server;' "$nd/nginx.conf" \
   && grep -qF 'return 301 https://$host$request_uri;' "$nd/nginx.conf" \
   && ! grep -qE 'ssl_stapling|resolver' "$nd/nginx.conf"; then
    ok "nginx.conf (selfsteal на unix-сокете, reject неизвестных SNI, :80 → https, без OCSP)"
else
    bad "nginx.conf"
fi
if grep -qF "log_format proxy_protocol '\$proxy_protocol_addr" "$nd/nginx-main.conf" 2>/dev/null \
   && grep -q 'worker_rlimit_nofile 131072;' "$nd/nginx-main.conf" \
   && grep -q 'worker_connections 4096;' "$nd/nginx-main.conf" \
   && grep -q 'server_tokens off;' "$nd/nginx-main.conf" \
   && grep -qF 'include /etc/nginx/conf.d/*.conf;' "$nd/nginx-main.conf"; then
    ok "nginx-main.conf (log_format proxy_protocol для сайта, include conf.d)"
else
    bad "nginx-main.conf"
fi
if command -v docker >/dev/null 2>&1 && docker info >/dev/null 2>&1; then
    if docker compose version >/dev/null 2>&1; then
        (cd "$nd" && docker compose config -q) >/dev/null 2>&1 && ok "docker compose config" || bad "docker compose config"
    fi
    # оба конфига целиком через nginx -t в том же образе, что ставит нода; сертификаты —
    # как у certbot: live/<lineage>/*.pem — относительные ссылки на ../../archive/<lineage>/*1.pem,
    # каталоги смонтированы как в compose. Второй домен добавлен node_conf.py add (другой lineage)
    if command -v openssl >/dev/null 2>&1; then
        img=$(bash -c 'source lib/common.sh; source modules/node.sh; echo "$NGINX_IMAGE"')
        for l in example.com two.example.org; do
            mkdir -p "$nd/le/archive/$l" "$nd/le/live/$l"
            openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:secp384r1 -nodes -days 1 \
                -subj "/CN=$l" -keyout "$nd/le/archive/$l/privkey1.pem" \
                -out "$nd/le/archive/$l/fullchain1.pem" >/dev/null 2>&1
            ln -s "../../archive/$l/fullchain1.pem" "$nd/le/live/$l/fullchain.pem"
            ln -s "../../archive/$l/privkey1.pem" "$nd/le/live/$l/privkey.pem"
        done
        python3 modules/node_conf.py add "$nd/nginx.conf" two.example.org two.example.org --out "$nd/nginx2.conf" 2>/dev/null
        if nt=$(docker run --rm -v "$nd/nginx-main.conf:/etc/nginx/nginx.conf:ro" \
                -v "$nd/nginx2.conf:/etc/nginx/conf.d/default.conf:ro" \
                -v "$nd/le/live:/etc/nginx/ssl:ro" -v "$nd/le/archive:/etc/nginx/archive:ro" "$img" nginx -t 2>&1); then
            ok "nginx -t ($img): nginx-main.conf + nginx.conf на 2 домена, live/archive каталогами"
        else
            bad "nginx -t ($img)"; printf '%s\n' "$nt" | tail -n 5 | sed 's/^/      /'
        fi
    fi
fi

echo "== balancer (nginx stream: SNI → upstream) =="
bc=$(mktemp -d); export BALANCER_CONF="$bc/balancer.conf"
bash modules/balancer.sh add sni-eu.example.com 80.79.117.98:8443 >/dev/null 2>&1
bash modules/balancer.sh add SNI-US.example.com '203.0.113.10:8443,[2001:DB8::1]:8443' >/dev/null 2>&1
bash modules/balancer.sh add '*.example.org' 198.51.100.1:8443 >/dev/null 2>&1
BAL_IPV6=1 BAL_USER=nginx bash modules/balancer.sh render > "$bc/nginx.conf" 2>/dev/null
if grep -qF 'map $ssl_preread_server_name $backend {' "$bc/nginx.conf" \
   && grep -q '^        hostnames;' "$bc/nginx.conf" \
   && grep -qE '^ +sni-eu\.example\.com +up1_sni_eu_example_com;' "$bc/nginx.conf" \
   && grep -qE '^ +sni-us\.example\.com +up2_sni_us_example_com;' "$bc/nginx.conf" \
   && grep -qE '^ +\*\.example\.org +up3_example_org;' "$bc/nginx.conf" \
   && grep -qE '^ +default +up1_sni_eu_example_com;' "$bc/nginx.conf" \
   && grep -q 'server 80.79.117.98:8443;' "$bc/nginx.conf" \
   && grep -qF 'server [2001:db8::1]:8443;' "$bc/nginx.conf" \
   && grep -q 'ssl_preread on;' "$bc/nginx.conf" && grep -qF 'proxy_pass $backend;' "$bc/nginx.conf" \
   && grep -q 'proxy_protocol on;' "$bc/nginx.conf" && grep -q 'preread_timeout 5s;' "$bc/nginx.conf" \
   && grep -qF 'listen [::]:443 reuseport backlog=65535 so_keepalive=30s:10s:3;' "$bc/nginx.conf" \
   && ! grep -q 'deferred' "$bc/nginx.conf" \
   && grep -q 'worker_rlimit_nofile 70000;' "$bc/nginx.conf" && grep -q 'worker_connections 65535;' "$bc/nginx.conf"; then
    ok "balancer: рендер (map hostnames, маска, IPv6-upstream, ssl_preread, proxy_protocol)"
else
    bad "balancer: рендер"
fi
BAL_IPV6=0 bash modules/balancer.sh render 2>/dev/null | grep -qF 'listen [::]' && bad "balancer: listen [::] без IPv6" || ok "balancer: без IPv6 — без listen [::]"
bash modules/balancer.sh add 'bad_sni!' 1.2.3.4:8443 >/dev/null 2>&1 && bad "balancer: мусорный SNI принят" || ok "balancer: отказ на мусорный SNI"
bash modules/balancer.sh add a.example.com 1.2.3.4:99999 >/dev/null 2>&1 && bad "balancer: порт 99999 принят" || ok "balancer: отказ на плохой upstream"
bash modules/balancer.sh del sni-eu.example.com >/dev/null 2>&1
grep -q '^default sni-us.example.com$' "$BALANCER_CONF" && ! grep -q 'sni-eu' "$BALANCER_CONF" \
    && ok "balancer: del default-маршрута → default на первый оставшийся" || bad "balancer: del default"
bash modules/balancer.sh add sni-us.example.com 203.0.113.11:8443 >/dev/null 2>&1
[ "$(grep -c '^route sni-us.example.com' "$BALANCER_CONF")" = 1 ] && grep -q '^route sni-us.example.com 203.0.113.11:8443$' "$BALANCER_CONF" \
    && ok "balancer: add существующего SNI заменяет upstream'ы" || bad "balancer: add существующего SNI"
grep -q '^access_log off$' "$BALANCER_CONF" && ! grep -q 'log_format' "$bc/nginx.conf" \
    && ok "balancer: access-лог по умолчанию выключен" || bad "balancer: access-лог включён по умолчанию"
bash modules/balancer.sh log on >/dev/null 2>&1
BAL_IPV6=1 BAL_USER=nginx bash modules/balancer.sh render > "$bc/nginx-log.conf" 2>/dev/null
if grep -q '^access_log on$' "$BALANCER_CONF" \
   && sed -n '/^stream {/,/map /p' "$bc/nginx-log.conf" | grep -qF "log_format sni '\$remote_addr [\$time_local] sni=\"\$ssl_preread_server_name\" '" \
   && sed -n '/^stream {/,/map /p' "$bc/nginx-log.conf" | grep -qF 'access_log /var/log/nginx/stream.log sni buffer=64k flush=5s;' \
   && grep -qF 'up=$upstream_addr st=$status in=$bytes_received out=$bytes_sent t=$session_time' "$bc/nginx-log.conf" \
   && bash modules/balancer.sh list 2>/dev/null | grep -q 'access-лог:.* on' \
   && bash modules/balancer.sh add sni-x.example.com 192.0.2.9:8443 >/dev/null 2>&1 && grep -q '^access_log on$' "$BALANCER_CONF"; then
    ok "balancer log on: log_format + access_log в stream, переживает add"
else
    bad "balancer log on"
fi
bash modules/balancer.sh log off >/dev/null 2>&1
grep -q '^access_log off$' "$BALANCER_CONF" && ! bash modules/balancer.sh render 2>/dev/null | grep -q 'log_format' \
    && ok "balancer log off: строки из stream убраны" || bad "balancer log off"
bash modules/balancer.sh log maybe >/dev/null 2>&1 && bad "balancer log: мусорный аргумент принят" || ok "balancer log: отказ на мусорный аргумент"
bash modules/balancer.sh help 2>/dev/null | grep -q 'ssl_preread' && bash node-diagnostic.sh help | grep -q 'balancer' \
    && ok "balancer: help + dispatcher" || bad "balancer: help/dispatcher"
if command -v docker >/dev/null 2>&1 && docker info >/dev/null 2>&1; then
    # тот же рендер — nginx -t в образе последней stable (stream + ssl_preread собраны статически)
    # рендер с access-логом: log_format/access_log в stream (каталог /var/log/nginx в образе есть)
    if nt=$(docker run --rm -v "$bc/nginx-log.conf:/etc/nginx/nginx.conf:ro" nginx:stable-alpine nginx -t 2>&1); then
        ok "balancer: nginx -t (nginx:stable-alpine)"
    else
        bad "balancer: nginx -t (nginx:stable-alpine)"; printf '%s\n' "$nt" | tail -n 5 | sed 's/^/      /'
    fi
fi
unset BALANCER_CONF; rm -rf "$bc"

echo "== protect: NODE_PORT из docker-compose.yml ноды =="
rn=$(mktemp -d); po=$(mktemp -d)
printf 'services:\n  remnanode:\n    environment:\n      - NODE_PORT=2345\n' > "$rn/docker-compose.yml"
REMNANODE_DIR="$rn" bash modules/protect.sh --panel-ip 203.0.113.5 --out "$po" >/dev/null 2>&1
grep -q 'tcp dport 2345 ' "$po/firewall.nft" 2>/dev/null && ok "detect_node_port: compose environment" || bad "detect_node_port: compose environment"

bash modules/shape.sh help >/dev/null 2>&1 && ok "shape help" || bad "shape help"
bash modules/shape.sh bogus >/dev/null 2>&1; [ "$?" = "2" ] && ok "shape отвергает мусор (rc=2)" || bad "shape bogus rc"
python3 -c 'import ast; ast.parse(open("modules/shape_ctrl.py").read())' 2>/dev/null && ok "shape_ctrl.py синтаксис" || bad "shape_ctrl.py syntax"
if ! grep -q 'qdisc del dev "$iface" clsact' modules/shape.sh \
   && [ "$(grep -c 'pref "$ND_TC_PREF_SHAPER"' modules/shape.sh)" -ge 2 ] \
   && [ "$(grep -c 'tc_filter_put .*"$ND_TC_PREF_SHAPER"' modules/shape.sh)" -ge 2 ]; then
    ok "shape: свои фильтры по pref, clsact не сносится"
else bad "shape: сносит clsact целиком"; fi

echo "== diagnose --no-net --json → валидный JSON =="
if command -v python3 >/dev/null 2>&1; then
    js=$(bash modules/diagnose.sh --no-net --json 2>/dev/null | tail -n1)
    if [ -n "$js" ] && printf '%s' "$js" | python3 -m json.tool >/dev/null 2>&1; then
        ok "diagnose --json валиден"
    else
        bad "diagnose --json невалиден/пуст"
    fi
else
    echo "  ~ python3 нет — пропускаю проверку JSON"
fi

echo "== guard: гео-список и чистые тесты guard_ctrl (без root) =="
if command -v python3 >/dev/null 2>&1; then
    if python3 -m unittest tests/test_guard_geo.py >/dev/null 2>&1; then
        ok "guard_geo unittest"
    else
        bad "guard_geo unittest"
    fi
    if python3 -m unittest tests.guard_xdp_test.GuardCtrlPureTest >/dev/null 2>&1; then
        ok "guard_ctrl чистые тесты"
    else
        bad "guard_ctrl чистые тесты"
    fi
    if python3 -m unittest tests/test_node_conf.py >/dev/null 2>&1; then
        ok "node_conf unittest (nginx.conf: add/del домена; compose: миграция, том xray)"
    else
        bad "node_conf unittest"
    fi
else
    echo "  ~ python3 нет — пропускаю guard-тесты"
fi

echo "== guard: чистые функции и диспетчер (source modules/guard.sh) =="
# последним блоком: source подключает и lib/common.sh в этот shell
# shellcheck source=../modules/guard.sh
source modules/guard.sh 2>/dev/null || bad "source modules/guard.sh"
_guard_port_ok 443 10000 && ! _guard_port_ok 20000 10000 && ok "_guard_port_ok" || bad "_guard_port_ok"
[ "$(_guard_rcv_wscale 6291456)" = 7 ] && [ "$(_guard_rcv_wscale 134217728)" = 12 ] \
  && [ "$(_guard_rcv_wscale 65535)" = 0 ] && [ "$(_guard_rcv_wscale 1099511627776)" = 14 ] && ok "rcv_wscale" || bad "rcv_wscale"
# rc 1, а не «не 0»: иначе отсутствующая функция (rc 127) прошла бы
_guard_need_xdp off auto 0 2>/dev/null; [ "$?" = 1 ] && ok "вариант 2 без kfunc — XDP не нужен" || bad "need_xdp off/auto/0"
_guard_need_xdp ru off 0 && _guard_need_xdp off auto 1 && ok "need_xdp" || bad "need_xdp"
[ "$(_guard_effective_cookies auto 0 2>/dev/null)" = off ] && [ "$(_guard_effective_cookies always 1)" = always ] \
  && ok "effective_cookies (без kfunc — off)" || bad "effective_cookies"
GUARD_FORCE_KFUNC=1 _guard_has_kfunc && { GUARD_FORCE_KFUNC=0 _guard_has_kfunc 2>/dev/null; [ "$?" = 1 ]; } \
  && ok "has_kfunc: GUARD_FORCE_KFUNC" || bad "has_kfunc: GUARD_FORCE_KFUNC"
# R11: на veth XDP_TX (cookie SYN-ACK) native не доходит до peer'а → с cookies generic; без cookies и не veth — drv
[ "$(_guard_xdp_mode_plan veth 1 2>/dev/null)" = generic ] && [ "$(_guard_xdp_mode_plan veth 0)" = drv ] \
  && [ "$(_guard_xdp_mode_plan virtio_net 1)" = drv ] && [ "$(_guard_xdp_mode_plan "" 1)" = drv ] \
  && ok "xdp_mode_plan: veth+cookies → generic; veth без cookies, virtio_net → drv" || bad "xdp_mode_plan"
gr=$(_guard_nft_render eth0 443,80 2>/dev/null)
if command -v nft >/dev/null 2>&1; then
    if [ -n "$gr" ] && printf '%s\n' "$gr" | nft -c -f - >/dev/null 2>&1; then
        ok "nft render валиден"
    elif [ "$(id -u)" -eq 0 ]; then
        bad "nft render"
    else
        echo "  ~ nft -c (guard) не прошёл (без root netlink недоступен) — не блокирую"
    fi
fi
printf '%s\n' "$gr" | grep -q 'udp sport { 443, 80 } notrack' && ok "notrack udp out" || bad "notrack udp out"
# F5: ICMP-ошибки о потоках guard — мимо conntrack (иначе ct state invalid → drop раньше accept ICMP)
printf '%s\n' "$gr" | grep -qF 'iifname "eth0" icmp type { destination-unreachable, time-exceeded, parameter-problem } @th,224,16 { 443, 80 } notrack' \
  && printf '%s\n' "$gr" | grep -qF 'iifname "eth0" icmpv6 type { destination-unreachable, packet-too-big, time-exceeded, parameter-problem } @th,384,16 { 443, 80 } notrack' \
  && ok "notrack ICMP/ICMPv6-ошибок по внутреннему sport (PMTU)" || bad "нет notrack ICMP-ошибок"
# F4: порт SSH в --ports — отказ; печатается сам порт
[ "$(_guard_ports_conflict_ssh 443,22 22 2>/dev/null)" = 22 ] && ! _guard_ports_conflict_ssh 443,80 22 \
  && [ "$(_guard_ports_conflict_ssh 443,80 0443)" = 443 ] && ! _guard_ports_conflict_ssh 443,80 "" \
  && ok "ports_conflict_ssh" || bad "ports_conflict_ssh"
# M4: XDP/tc guard разбирают Ethernet — tun/wg (link/none) и ppp — отказ
_guard_iface_ether '2: eth0: <BROADCAST,MULTICAST,UP,LOWER_UP> mtu 1500 qdisc fq state UP mode DEFAULT group default qlen 1000\    link/ether 52:54:00:12:34:56 brd ff:ff:ff:ff:ff:ff' 2>/dev/null \
  && ! _guard_iface_ether '5: wg0: <POINTOPOINT,NOARP,UP,LOWER_UP> mtu 1420 qdisc noqueue state UNKNOWN mode DEFAULT group default qlen 1000\    link/none ' \
  && ! _guard_iface_ether '7: ppp0: <POINTOPOINT,MULTICAST,NOARP,UP,LOWER_UP> mtu 1492 qdisc fq state UNKNOWN qlen 3\    link/ppp ' \
  && ok "iface_ether: link/ether — да; link/none, link/ppp — нет" || bad "iface_ether"
# F8: cookie_sent ≥ 100 при cookie_ok = 0 и assign_err = 0 — драйвер теряет XDP_TX; assign_err ≥ 10
# и больше cookie_ok — соединения по cookie отвергает ядро (не XDP_TX: ACK-то пришли)
[ "$(_guard_cookie_diag 100 0 0 2>/dev/null)" = txlost ] && [ -z "$(_guard_cookie_diag 99 0 0)" ] \
  && [ -z "$(_guard_cookie_diag 5000 1 0)" ] && [ -z "$(_guard_cookie_diag "" 0 0)" ] \
  && [ "$(_guard_cookie_diag 3324 0 6029)" = assign ] && [ "$(_guard_cookie_diag 50 0 10)" = assign ] \
  && [ -z "$(_guard_cookie_diag 50 0 9)" ] && [ -z "$(_guard_cookie_diag 5000 400 300)" ] \
  && ok "cookie_diag: txlost 100/0/0; assign 3324/0/6029, 50/0/10; иначе пусто" || bad "cookie_diag"
# MPTCP-listener'ы на портах guard — по `ss -MlnH` (с колонкой Netid и без): 4430 — не 443
ss_m='LISTEN 0      4096   *:443   *:*
LISTEN 0      4096   [::]:4430   [::]:*
mptcp LISTEN 0 128 0.0.0.0:80 0.0.0.0:*'
[ "$(_guard_mptcp_ports 443,80,8443 "$ss_m" 2>/dev/null)" = 443,80 ] && [ -z "$(_guard_mptcp_ports 8443 "$ss_m")" ] \
  && [ -z "$(_guard_mptcp_ports 443 "")" ] \
  && ok "mptcp_ports: 443 и 80 — MPTCP, 4430 ≠ 443" || bad "mptcp_ports"
_guard_mptcp_hint 443 2>/dev/null | grep -q "net.mptcp.enabled=0" \
  && _guard_mptcp_hint 443,8443 | grep -q "^порты 443,8443" \
  && ok "mptcp_hint: как включить cookies" || bad "mptcp_hint"
[ "$(_guard_cookies_off_cmd ru 443,80 eth0 eth0 2>/dev/null)" = "rr guard on --geo ru --cookies off" ] \
  && [ "$(_guard_cookies_off_cmd off 443 ens3 eth0)" = "rr guard on --ports 443 --iface ens3 --cookies off" ] \
  && ok "cookies_off_cmd: вариант, порты и интерфейс сохраняются" || bad "cookies_off_cmd"
# D2: ядро без kfunc — на Ubuntu 24.04 сначала HWE (6.11+), XanMod — альтернатива; иначе — XanMod
osr=$(mktemp -d)
printf 'NAME="Ubuntu"\nVERSION_ID="24.04"\nID=ubuntu\n' >"$osr/u2404"
printf 'NAME="Ubuntu"\nVERSION_ID="26.04"\nID=ubuntu\n' >"$osr/u2604"
printf 'ID=debian\nVERSION_ID="12"\n' >"$osr/deb12"
h24=$(_guard_kernel_hint "$osr/u2404" 2>/dev/null)
case "$h24" in *"apt install --install-recommends linux-generic-hwe-24.04"*"reboot"*"rr bbr3 --install"*) k24=1 ;; *) k24=0 ;; esac
[ "$k24" = 1 ] && [ "$(_guard_kernel_hint "$osr/u2604")" = "rr bbr3 --install (XanMod)" ] \
  && [ "$(_guard_kernel_hint "$osr/deb12")" = "rr bbr3 --install (XanMod)" ] \
  && [ "$(_guard_kernel_hint "$osr/нет")" = "rr bbr3 --install (XanMod)" ] \
  && ok "kernel_hint: Ubuntu 24.04 → HWE, затем XanMod; 26.04, Debian, без os-release → XanMod" || bad "kernel_hint ($h24)"
rm -rf "$osr"
printf '%s\n' "$gr" | grep -q 'iifname "eth0" tcp dport { 443, 80 } notrack' && printf '%s\n' "$gr" | grep -q 'priority raw' \
  && ok "notrack tcp in, priority raw" || bad "notrack tcp in"
# фейковый docker в PATH: опубликованный :443 → конфликт (печать имени); host-сеть и :8443->443 — нет
fk=$(mktemp -d)
printf '#!/bin/sh\necho "nginx 0.0.0.0:443->443/tcp, [::]:443->443/tcp"\n' >"$fk/docker"
chmod +x "$fk/docker"
dc=$(PATH="$fk:$PATH" _guard_docker_conflict 443,80 2>/dev/null) && [ "$dc" = nginx ] \
  && ok "docker: опубликованный :443 → конфликт ($dc)" || bad "docker: конфликт не найден ($dc)"
printf '#!/bin/sh\nprintf "remnanode \\nweb 0.0.0.0:8443->443/tcp\\n"\n' >"$fk/docker"
PATH="$fk:$PATH" _guard_docker_conflict 443,80 >/dev/null 2>&1; [ "$?" = 1 ] \
  && ok "docker: host-сеть и :8443->443 — не конфликт" || bad "docker: ложный конфликт"
bash modules/guard.sh bogus >/dev/null 2>&1; [ "$?" = 2 ] && ok "guard rc=2 на мусор" || bad "guard bogus rc"
bash modules/guard.sh help >/dev/null 2>&1 && ok "guard help (rc 0)" || bad "guard help"
bash modules/guard.sh status >/dev/null 2>&1 && ok "guard status (выключен) rc 0" || bad "guard status"

bash node-diagnostic.sh help | grep -q 'guard' && ok "help: guard" || bad "help: guard"
bash node-diagnostic.sh guard help >/dev/null 2>&1 && ok "dispatcher guard" || bad "dispatcher guard"
[ "$(grep -c 'tcp flags & (fin|syn|rst|ack) == syn' "$out/firewall.nft")" = 2 ] \
  && ! grep -B1 'update @syn443_' "$out/firewall.nft" | grep -q 'ct state new' \
  && ok "protect: SYN-rate работает и под NOTRACK" || bad "protect: syn443 на ct state new"

echo
if [ "$fail" = "0" ]; then echo "SMOKE OK"; exit 0; else echo "SMOKE FAIL"; exit 1; fi
