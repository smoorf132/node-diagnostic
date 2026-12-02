#!/usr/bin/env bash
# modules/sshkeys.sh — редактирование SSH authorized_keys через тулкит.
# Просмотр с отпечатками, добавление ключа (аргумент / stdin / вставка), удаление по номеру,
# отпечатку или комментарию, правка в $EDITOR. Каждый ключ проверяется ssh-keygen, запись атомарна
# с бэкапом, права и владелец сохраняются; удалить последний ключ — только с явным подтверждением
# (иначе лок-аут, если вход по паролю выключен).
#
#   sudo bash node-diagnostic.sh ssh-keys [list|add|del|edit|menu] [--user ИМЯ] [--file ПУТЬ]
set -u
_self="$(cd "$(dirname "${BASH_SOURCE[0]:-$0}")" && pwd)"
# shellcheck source=../lib/common.sh
source "$_self/../lib/common.sh" 2>/dev/null || { echo "ssh-keys: не найден lib/common.sh" >&2; exit 1; }

SK_USER=""      # чьи ключи правим (по умолчанию — пользователь, запустивший sudo, иначе текущий)
SK_FILE=""      # явный путь к authorized_keys (тесты, нестандартный AuthorizedKeysFile)
SK_YES=0        # --yes: не спрашивать подтверждений (скрипты)

_sk_usage() {
    cat <<HELP
ssh-keys — редактирование SSH authorized_keys.
  sudo bash node-diagnostic.sh ssh-keys [list]                 # ключи с отпечатками
  sudo bash node-diagnostic.sh ssh-keys add "ssh-ed25519 AAAA… комментарий"
  echo "ssh-ed25519 AAAA…" | sudo bash node-diagnostic.sh ssh-keys add   # из stdin (можно несколько строк)
  sudo bash node-diagnostic.sh ssh-keys del <№|отпечаток|часть комментария>
  sudo bash node-diagnostic.sh ssh-keys edit                   # открыть в \$EDITOR, проверить, записать
Опции: --user ИМЯ (чей файл; по умолчанию — SUDO_USER или текущий), --file ПУТЬ, --yes.
Ключ проверяется ssh-keygen; запись атомарна, прежний файл — в $BACKUP_DIR.
Последний ключ удаляется только с подтверждением: при выключенном входе по паролю это лок-аут.
HELP
}

_sk_resolve() {
    local home
    if [ -z "$SK_FILE" ]; then
        [ -n "$SK_USER" ] || SK_USER="${SUDO_USER:-$(id -un)}"
        home=$(getent passwd "$SK_USER" 2>/dev/null | cut -d: -f6)
        [ -n "$home" ] && [ -d "$home" ] || die "пользователь $SK_USER не найден или без домашнего каталога"
        SK_FILE="$home/.ssh/authorized_keys"
    fi
}

# строка — ключ? (пустые и комментарии пропускаются отдельно)
_sk_is_comment() { [[ "$1" =~ ^[[:space:]]*(#|$) ]]; }

# проверить одну строку ключа; stdout — отпечаток «256 SHA256:… комментарий (ED25519)»
_sk_fp() {
    local t out rc
    t=$(mktemp) || return 1
    printf '%s\n' "$1" > "$t"
    out=$(ssh-keygen -l -f "$t" 2>/dev/null); rc=$?
    rm -f "$t"
    [ "$rc" -eq 0 ] && [ -n "$out" ] || return 1
    printf '%s\n' "$out" | head -1
}

# проверить весь файл; rc=1 и сообщение — на первой плохой строке
_sk_validate() {   # _sk_validate <файл>
    local line n=0
    while IFS= read -r line || [ -n "$line" ]; do
        n=$((n+1))
        line=${line%$'\r'}
        _sk_is_comment "$line" && continue
        _sk_fp "$line" >/dev/null || { msg_err "строка $n — не SSH-ключ: ${line:0:60}…"; return 1; }
    done < "$1"
}

_sk_keys_count() {   # число ключей в файле
    local line n=0
    [ -f "$1" ] || { echo 0; return; }
    while IFS= read -r line || [ -n "$line" ]; do
        _sk_is_comment "${line%$'\r'}" || n=$((n+1))
    done < "$1"
    echo "$n"
}

_sk_backup() {
    [ -f "$SK_FILE" ] || return 0
    mkdir -p "$BACKUP_DIR" || die "не создал $BACKUP_DIR"
    local bk; bk="$BACKUP_DIR/authorized_keys-$(date +%Y%m%d-%H%M%S)"
    cp -a "$SK_FILE" "$bk" || die "не скопировал $SK_FILE в бэкап"
    chmod 600 "$bk"
    msg_info "бэкап: $bk"
}

# записать новое содержимое (файл $1) в authorized_keys: каталог .ssh 700, файл 600,
# владелец — владелец домашнего каталога; запись через cat >, сохраняет inode/права
_sk_install() {
    local src=$1 dir; dir=$(dirname "$SK_FILE")
    if [ ! -d "$dir" ]; then
        mkdir -p "$dir" && chmod 700 "$dir" || die "не создал $dir"
        [ -n "$SK_USER" ] && chown "$SK_USER": "$dir" 2>/dev/null
    fi
    if [ -f "$SK_FILE" ]; then
        cat "$src" > "$SK_FILE" || die "не записал $SK_FILE"
    else
        : > "$SK_FILE" && chmod 600 "$SK_FILE" || die "не создал $SK_FILE"
        [ -n "$SK_USER" ] && chown "$SK_USER": "$SK_FILE" 2>/dev/null
        cat "$src" > "$SK_FILE" || die "не записал $SK_FILE"
    fi
}

sk_list() {
    local line n=0 fp
    ui_head "SSH authorized_keys" "$SK_FILE"
    if [ ! -f "$SK_FILE" ]; then msg_info "файла нет — ключей ноль"; return 0; fi
    while IFS= read -r line || [ -n "$line" ]; do
        line=${line%$'\r'}
        _sk_is_comment "$line" && continue
        n=$((n+1))
        if fp=$(_sk_fp "$line"); then
            printf '    %s%2d%s  %s\n' "$BOLD" "$n" "$NC" "$fp"
        else
            printf '    %s%2d%s  %s%s — не распознан%s\n' "$BOLD" "$n" "$NC" "$Y" "${line:0:50}" "$NC"
        fi
    done < "$SK_FILE"
    [ "$n" -gt 0 ] || msg_info "ключей нет"
}

sk_add() {   # sk_add [ключ…]; без аргументов — stdin или интерактивная вставка
    local tmp new line added=0 dup=0 fp
    tmp=$(mktemp) && new=$(mktemp) || die "mktemp"
    # shellcheck disable=SC2064
    trap "rm -f '$tmp' '$new'" RETURN
    if [ $# -gt 0 ]; then
        printf '%s\n' "$*" > "$new"
    elif [ ! -t 0 ]; then
        cat > "$new"
    else
        printf '  %sПубличный ключ%s %s[ssh-ed25519 AAAA… комментарий]%s: ' "$BOLD" "$NC" "$DIM" "$NC"
        read -r line || return 1
        printf '%s\n' "$line" > "$new"
    fi
    sed -i 's/\r$//' "$new"
    [ -s "$new" ] || die "ключ не передан"
    _sk_validate "$new" || die "ничего не записано — исправь ключ"
    [ -f "$SK_FILE" ] && cp -a "$SK_FILE" "$tmp" || : > "$tmp"
    # файл без завершающего перевода строки — иначе новый ключ склеится с последним
    [ -s "$tmp" ] && [ -n "$(tail -c1 "$tmp")" ] && echo >> "$tmp"
    while IFS= read -r line; do
        _sk_is_comment "$line" && continue
        # дубликат — по самому блобу ключа (тип + base64), опции и комментарий не важны
        local blob; blob=$(awk '{for(i=1;i<=NF;i++) if($i ~ /^(ssh-|ecdsa-|sk-)/){print $i" "$(i+1); exit}}' <<< "$line")
        if [ -n "$blob" ] && grep -qF -- "$blob" "$tmp"; then
            dup=$((dup+1)); msg_warn "уже есть: $(_sk_fp "$line")"; continue
        fi
        printf '%s\n' "$line" >> "$tmp"; added=$((added+1))
        msg_ok "добавлен: $(_sk_fp "$line")"
    done < "$new"
    [ "$added" -gt 0 ] || { msg_info "нечего добавлять"; return 0; }
    _sk_backup
    _sk_install "$tmp"
    record_fix "ssh-keys add $added ($SK_FILE)"
}

sk_del() {   # sk_del <№|отпечаток|часть комментария>
    local q=${1:-} tmp line n=0 hit=0 fp keep_total=0 hits=()
    [ -n "$q" ] || die "укажи номер, отпечаток или часть комментария (ssh-keys list)"
    [ -f "$SK_FILE" ] || die "$SK_FILE не существует"
    tmp=$(mktemp) || die "mktemp"
    # shellcheck disable=SC2064
    trap "rm -f '$tmp'" RETURN
    while IFS= read -r line || [ -n "$line" ]; do
        line=${line%$'\r'}
        if _sk_is_comment "$line"; then printf '%s\n' "$line" >> "$tmp"; continue; fi
        n=$((n+1))
        fp=$(_sk_fp "$line" || echo "")
        if { [[ "$q" =~ ^[0-9]+$ ]] && [ "$q" -eq "$n" ]; } \
           || { [ -n "$fp" ] && [[ "$q" == SHA256:* ]] && [[ "$fp" == *"$q"* ]]; } \
           || { ! [[ "$q" =~ ^[0-9]+$ ]] && [[ "$q" != SHA256:* ]] && [[ "$line" == *"$q"* ]]; }; then
            hit=$((hit+1)); hits+=("${fp:-$line}"); continue
        fi
        printf '%s\n' "$line" >> "$tmp"; keep_total=$((keep_total+1))
    done < "$SK_FILE"
    [ "$hit" -gt 0 ] || die "ключ «$q» не найден (ssh-keys list)"
    if [ "$hit" -gt 1 ] && ! [[ "$q" =~ ^[0-9]+$ ]] && [ "$SK_YES" != 1 ]; then
        printf '    %s\n' "${hits[@]}"
        confirm "Под «$q» подходит $hit ключей — удалить все?" || { msg_info "отменено"; return 1; }
    fi
    if [ "$keep_total" -eq 0 ]; then
        msg_warn "это ПОСЛЕДНИЙ ключ: если вход по паролю выключен, зайти на сервер будет нельзя"
        [ "$SK_YES" = 1 ] || [ -t 0 ] || die "нужен интерактивный терминал или --yes"
        [ "$SK_YES" = 1 ] || confirm "Удалить всё равно?" || { msg_info "отменено"; return 1; }
    fi
    _sk_backup
    _sk_install "$tmp"
    for line in "${hits[@]}"; do msg_ok "удалён: $line"; done
    record_fix "ssh-keys del $hit ($SK_FILE)"
}

sk_edit() {
    local tmp ed before after
    [ -t 0 ] || die "нужен интерактивный терминал"
    ed="${VISUAL:-${EDITOR:-}}"
    [ -n "$ed" ] || for ed in nano vim vi; do have "$ed" && break; ed=""; done
    [ -n "$ed" ] || die "редактор не найден — задай EDITOR"
    tmp=$(mktemp) || die "mktemp"
    # shellcheck disable=SC2064
    trap "rm -f '$tmp'" RETURN
    [ -f "$SK_FILE" ] && cp -a "$SK_FILE" "$tmp" || : > "$tmp"
    before=$(sha256sum "$tmp" | cut -d' ' -f1)
    while true; do
        # shellcheck disable=SC2086  # EDITOR может быть с аргументами («code -w»)
        $ed "$tmp" || die "редактор завершился с ошибкой — файл не тронут"
        after=$(sha256sum "$tmp" | cut -d' ' -f1)
        [ "$before" != "$after" ] || { msg_info "без изменений"; return 0; }
        _sk_validate "$tmp" && break
        confirm "Открыть редактор снова (n — отменить, файл не тронут)?" || { msg_info "отменено"; return 1; }
    done
    if [ "$(_sk_keys_count "$tmp")" -eq 0 ]; then
        msg_warn "в файле не осталось ключей — вход по ключу станет невозможен"
        confirm "Записать пустой файл?" || { msg_info "отменено"; return 1; }
    fi
    _sk_backup
    _sk_install "$tmp"
    msg_ok "записано: $SK_FILE ($(_sk_keys_count "$SK_FILE") ключ.)"
    record_fix "ssh-keys edit ($SK_FILE)"
}

sk_menu() {
    local c k
    [ -t 0 ] || { sk_list; return 0; }
    sk_list
    echo
    echo -e "    ${C}${BOLD}[1]${NC} Добавить ключ"
    echo -e "    ${C}${BOLD}[2]${NC} Удалить ключ ${DIM}по номеру${NC}"
    echo -e "    ${C}${BOLD}[3]${NC} Править в редакторе"
    echo -e "    ${C}${BOLD}[0]${NC} Назад"
    printf "  ${BOLD}Выбор${NC} ${DIM}[0-3]${NC}: "; read -r c; echo
    case "$c" in
        1) sk_add ;;
        2) printf "  Номер (или отпечаток / часть комментария): "; read -r k; [ -n "$k" ] && sk_del "$k" ;;
        3) sk_edit ;;
        *) return 0 ;;
    esac
}

sk_main() {
    local sub="" args=()
    while [ $# -gt 0 ]; do
        case "$1" in
            -h|--help|help) _sk_usage; return 0 ;;
            --user) [ $# -ge 2 ] || { _sk_usage >&2; exit 2; }; SK_USER=$2; shift 2 ;;
            --file) [ $# -ge 2 ] || { _sk_usage >&2; exit 2; }; SK_FILE=$2; shift 2 ;;
            --yes|-y) SK_YES=1; shift ;;
            *) if [ -z "$sub" ]; then sub=$1; else args+=("$1"); fi; shift ;;
        esac
    done
    case "${sub:-menu}" in list|ls|add|del|rm|edit|menu) ;; *) _sk_usage >&2; exit 2 ;; esac
    have ssh-keygen || ensure_pkg ssh-keygen openssh-client openssh-clients openssh || die "нужен ssh-keygen"
    # свой файл (--file) правится без root; чужие домашние каталоги — только от root
    if [ -z "$SK_FILE" ] && [ -n "$SK_USER" ] && [ "$SK_USER" != "$(id -un)" ]; then
        need_root || die "для чужого пользователя нужен root"
    fi
    _sk_resolve
    case "${sub:-menu}" in
        list|ls) sk_list ;;
        add)     sk_add "${args[@]+"${args[@]}"}" ;;
        del|rm)  sk_del "${args[*]:-}" ;;
        edit)    sk_edit ;;
        menu)    sk_menu ;;
    esac
}

if [ "${BASH_SOURCE[0]:-$0}" = "${0}" ]; then
    sk_main "$@"
fi
