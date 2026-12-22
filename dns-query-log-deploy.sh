#!/usr/bin/env bash
# ============================================================================
#  dns-query-log-deploy.sh  v3.0
#  Логирует все доменные имена, которые резолвит машина, в текстовый файл,
#  доступный только root. Это список сайтов, куда ходили пользователи.
#
#  КАК РАБОТАЕТ (способ выбирается сам, --method задаёт вручную):
#    resolved  Ubuntu 24.04+ (systemd 252+). Служба читает `resolvectl monitor`
#              и пишет имена в файл. Настройки DNS НЕ меняются вообще: если
#              служба упадёт, пропадёт только запись, а не интернет.
#    dnsmasq   22.04 и старше, где monitor ещё нет. dnsmasq встаёт перед
#              системным резолвером. Если после включения имена перестали
#              резолвиться, скрипт сам возвращает всё как было.
#
#  ЧТО ИСПРАВЛЕНО В v3.0 (найдено прогонами на 22.04, 24.04 и 26.04):
#    * после первой ночной ротации лог переставал пополняться (запись шла в
#      старый файл, который затем сжимался)
#    * адрес DNS-сервера запоминался навсегда: в другой сети или после смены
#      DNS машина оставалась без интернета. То же при падении dnsmasq
#    * при установленном ubuntu-fan (приходит с docker.io) dnsmasq не
#      запускался: конфликт bind-interfaces и bind-dynamic
#    * чужой, уже работающий dnsmasq (DHCP, роутер) молча перенастраивался
#    * без systemd-resolved лог оставался пустым
#    * неудачный запуск оставлял включённую упавшую службу
#
#  ЧЕГО ЭТО НЕ ДАЁТ (важно понимать заранее):
#    * НЕ пишет полные URL и пути (/wallet/withdraw?...): в HTTPS они
#      зашифрованы, на уровне DNS их нет. Только домены.
#    * не говорит, КТО из пользователей сделал запрос: на уровне DNS это
#      неизвестно.
#    * не видит то, что идёт мимо системного резолвера: браузер с DoH,
#      контейнеры Docker, программы со своим DNS, прокси и VPN-клиенты.
#    * пользователь с root может лог стереть или выключить.
#
#  Использование:
#    sudo ./dns-query-log-deploy.sh --dry-run     # показать план
#    sudo ./dns-query-log-deploy.sh               # включить
#    sudo ./dns-query-log-deploy.sh --retain 90   # хранить 90 дней (обычно 30)
#    sudo ./dns-query-log-deploy.sh --show        # состояние + последние записи
#    sudo ./dns-query-log-deploy.sh --tail        # следить в реальном времени
#    sudo ./dns-query-log-deploy.sh --verify      # прогнать самопроверку ещё раз
#    sudo ./dns-query-log-deploy.sh --remove      # выключить и вернуть как было
#    sudo ./dns-query-log-deploy.sh --method dnsmasq   # выбрать способ вручную
#    sudo ./dns-query-log-deploy.sh --force       # не останавливаться на
#                                                 # предупреждениях способа dnsmasq
#
#  ЮРИДИЧЕСКОЕ: слежение за трафиком сотрудников почти везде требует их
#  письменного уведомления. Это ваша ответственность, не скрипта.
# ============================================================================
set -uo pipefail

VER="3.0"
DRY=0; REMOVE=0; SHOW=0; TAIL=0; VERIFY=0; FORCE=0; METHOD="auto"; RETAIN_DAYS=30
LOG_DIR="/var/log/dns-queries"
LOG_FILE="${LOG_DIR}/queries.log"
TS="$(date +%Y%m%d-%H%M%S)"
STATE_DIR="/var/backups/dns-query-log"
BACKUP_DIR="${STATE_DIR}/${TS}"
ROLLBACK="${BACKUP_DIR}/rollback.sh"
MASK="managed by dns-query-log-deploy"
# способ resolved
UNIT_NAME="zavetsec-dns-log.service"
UNIT="/etc/systemd/system/${UNIT_NAME}"
COLLECTOR="/usr/local/lib/zavetsec/dns-query-log.py"
# способ dnsmasq
DNSMASQ_CFG="/etc/dnsmasq.d/99-dns-log.conf"
RESOLVED_DROPIN="/etc/systemd/resolved.conf.d/50-zavetsec-no-stub.conf"
UPLINK_FILE="/run/systemd/resolve/resolv.conf"
STATIC_UPSTREAM="/etc/zavetsec-dns-upstream.conf"
DNSMASQ_RESTART="/etc/systemd/system/dnsmasq.service.d/50-zavetsec-restart.conf"
RC_ORIG="${STATE_DIR}/resolv.conf.orig"
PKG_MARK="${STATE_DIR}/dnsmasq-installed-by-us"

if [[ -t 1 && -z "${NO_COLOR:-}" ]]; then
    R=$'\e[0m'; G=$'\e[38;5;48m'; Y=$'\e[38;5;221m'; C=$'\e[38;5;80m'
    E=$'\e[38;5;203m'; D=$'\e[2m'; B=$'\e[1m'
else R=''; G=''; Y=''; C=''; E=''; D=''; B=''; fi
ok()   { printf '%s[OK]%s   %s\n' "$G" "$R" "$*"; }
info() { printf '%s[INFO]%s %s\n' "$C" "$R" "$*"; }
warn() { printf '%s[WARN]%s %s\n' "$Y" "$R" "$*"; }
err()  { printf '%s[ERR]%s  %s\n' "$E" "$R" "$*" >&2; }
dry()  { printf '%s[DRY]%s  %s\n' "$D" "$R" "$*"; }
die()  { err "$*"; exit 1; }

while [[ $# -gt 0 ]]; do case "$1" in
    --dry-run)   DRY=1;;
    --remove)    REMOVE=1;;
    --show)      SHOW=1;;
    --tail)      TAIL=1;;
    --verify)    VERIFY=1;;
    --force)     FORCE=1;;
    --method)    [[ -n "${2:-}" ]] || die "--method требует auto|resolved|dnsmasq"; METHOD="$2"; shift;;
    --method=*)  METHOD="${1#*=}";;
    --retain)    [[ -n "${2:-}" ]] || die "--retain требует число дней"; RETAIN_DAYS="$2"; shift;;
    --retain=*)  RETAIN_DAYS="${1#*=}";;
    --no-color)  export NO_COLOR=1; R=''; G=''; Y=''; C=''; E=''; D=''; B='';;
    -h|--help)   awk 'NR>1{ if(/^#/){sub(/^# ?/,"");print} else exit }' "$0"; exit 0;;
    --version)   echo "$VER"; exit 0;;
    *) die "неизвестный аргумент: $1 (см. --help)";;
esac; shift; done
[[ "$RETAIN_DAYS" =~ ^[1-9][0-9]{0,3}$ ]] || die "--retain требует целое число дней от 1 (получено: ${RETAIN_DAYS})"
[[ "$METHOD" =~ ^(auto|resolved|dnsmasq)$ ]] || die "--method принимает auto, resolved или dnsmasq (получено: ${METHOD})"

printf '%s%s  DNS query log deploy v%s%s\n\n' "$B" "$G" "$VER" "$R"

svc_on()  { systemctl is-active --quiet "$1" 2>/dev/null; }
ours()    { [[ -f "$1" ]] && grep -q "$MASK" "$1" 2>/dev/null; }

HAS_RESOLVED="no"; svc_on systemd-resolved && HAS_RESOLVED="yes"
# идёт ли обычный резолв (glibc) через systemd-resolved
RC_LINK="$(readlink -f /etc/resolv.conf 2>/dev/null)"
VIA_RESOLVED="no"
if [[ "$HAS_RESOLVED" == "yes" ]]; then
    [[ "$RC_LINK" == /run/systemd/resolve/* || "$RC_LINK" == /usr/lib/systemd/resolv.conf ]] && VIA_RESOLVED="yes"
    grep -qsE '^nameserver[[:space:]]+127\.0\.0\.5[34]' /etc/resolv.conf && VIA_RESOLVED="yes"
fi

can_monitor() {
    [[ "$VIA_RESOLVED" == "yes" ]] || return 1
    command -v python3 >/dev/null 2>&1 || return 1
    local v; v="$(resolvectl --version 2>/dev/null | awk 'NR==1{print $2+0}')"
    [[ "${v:-0}" -ge 252 ]]
}
current_method() {
    if ours "$UNIT"; then echo resolved; elif ours "$DNSMASQ_CFG"; then echo dnsmasq; else echo none; fi
}

proxy_warning() {
    local p="" v
    for v in http_proxy https_proxy all_proxy HTTP_PROXY HTTPS_PROXY ALL_PROXY; do
        [[ -n "${!v:-}" ]] && p="${v}"
    done
    [[ -z "$p" ]] && grep -qs -iE '^[[:space:]]*(https?|all)_proxy=' /etc/environment && p="/etc/environment"
    [[ -z "$p" ]] && [[ -f /etc/privoxy/config ]] && grep -qs '^forward-socks' /etc/privoxy/config && p="privoxy-релей"
    if [[ -n "$p" ]]; then
        warn "обнаружен прокси (${p})."
        warn "Если браузеры ходят через него, имена резолвит ПРОКСИ, а не эта машина,"
        warn "и DNS-лог останется пустым. Тогда логировать нужно на стороне прокси."
    fi
}

# резолвится ли хоть что-то снаружи
dns_works() {
    local h; for h in archive.ubuntu.com cloudflare.com ya.ru; do
        timeout 10 getent ahostsv4 "$h" >/dev/null 2>&1 && return 0
    done; return 1
}

verify_logging() {
    local probe; probe="selftest-$(date +%s)-$$.zavetsec.test"
    info "самопроверка: резолвлю пробный домен и ищу его в логе..."
    timeout 10 getent hosts "$probe" >/dev/null 2>&1
    for _ in 1 2 3 4 5 6 7 8; do
        grep -qs "$probe" "$LOG_FILE" && { ok "запросы попадают в ${LOG_FILE} — логирование работает"; return 0; }
        sleep 1
    done
    return 1
}

if [[ "$SHOW" == "1" ]]; then
    case "$(current_method)" in
        resolved) ok "способ: resolved (настройки DNS не изменены)"
                  if svc_on "$UNIT_NAME"; then ok "служба ${UNIT_NAME} запущена"; else warn "служба ${UNIT_NAME} НЕ запущена"; fi;;
        dnsmasq)  ok "способ: dnsmasq"
                  if svc_on dnsmasq; then ok "служба dnsmasq запущена"; else warn "служба dnsmasq НЕ запущена"; fi;;
        *)        info "логирование не включено";;
    esac
    if [[ "$(id -u)" -ne 0 ]]; then info "содержимое лога видно только root: sudo $0 --show"
    elif [[ -e "$LOG_FILE" ]]; then
        printf '  %s: права %s, размер %s\n' "$LOG_FILE" "$(stat -c '%a' "$LOG_FILE")" "$(du -h "$LOG_FILE" 2>/dev/null | cut -f1)"
        printf '  запросов в текущем файле: %s\n\n' "$(grep -c 'query\[' "$LOG_FILE" 2>/dev/null)"
        info "последние 15 запросов:"
        grep 'query\[' "$LOG_FILE" 2>/dev/null | tail -15 | sed 's/^/    /'
    else info "файл ${LOG_FILE} ещё не создан"; fi
    exit 0
fi

[[ "$(id -u)" -eq 0 ]] || die "нужен root. Запустите через sudo."

if [[ "$TAIL" == "1" ]]; then
    [[ -e "$LOG_FILE" ]] || die "лог ещё не создан: ${LOG_FILE}"
    info "слежу за запросами в ${LOG_FILE}, Ctrl+C для выхода"
    tail -n 5 -F "$LOG_FILE" 2>/dev/null | grep --line-buffered 'query\['
    exit 0
fi
if [[ "$VERIFY" == "1" ]]; then
    verify_logging && exit 0
    err "запросы НЕ попадают в лог. Состояние: sudo $0 --show"; exit 1
fi

# --- выключение: одна функция для --remove, отката и неудачного запуска ------
undo_dnsmasq() {
    local was=0
    if ours "$RESOLVED_DROPIN"; then
        rm -f "$RESOLVED_DROPIN"; rmdir "$(dirname "$RESOLVED_DROPIN")" 2>/dev/null
        systemctl restart systemd-resolved 2>/dev/null; was=1
        ok "systemd-resolved возвращён к прежним настройкам"
    fi
    if [[ -e "$RC_ORIG" ]]; then
        cp -a --remove-destination "$RC_ORIG" /etc/resolv.conf && rm -f "$RC_ORIG"; was=1
        ok "/etc/resolv.conf возвращён"
    fi
    if ours "$DNSMASQ_CFG"; then
        rm -f "$DNSMASQ_CFG" "$STATIC_UPSTREAM" "$DNSMASQ_RESTART"; was=1
        rmdir "$(dirname "$DNSMASQ_RESTART")" 2>/dev/null; systemctl daemon-reload
        if [[ -e "$PKG_MARK" ]]; then
            systemctl disable --now dnsmasq >/dev/null 2>&1; systemctl reset-failed dnsmasq 2>/dev/null
            env DEBIAN_FRONTEND=noninteractive apt-get purge -y dnsmasq >/dev/null 2>&1 && ok "пакет dnsmasq удалён (его ставил этот скрипт)"
            rm -f "$PKG_MARK"
        elif [[ -e "${STATE_DIR}/dnsmasq-was-active" ]]; then
            rm -f "${STATE_DIR}/dnsmasq-was-active"; systemctl restart dnsmasq 2>/dev/null
            ok "dnsmasq перезапущен с прежними настройками"
        else
            systemctl disable --now dnsmasq >/dev/null 2>&1; systemctl reset-failed dnsmasq 2>/dev/null
            ok "dnsmasq остановлен"
        fi
    fi
    [[ $was == 1 ]]
}
undo_resolved() {
    ours "$UNIT" || return 1
    systemctl disable --now "$UNIT_NAME" >/dev/null 2>&1
    rm -f "$UNIT" "$COLLECTOR"; rmdir "$(dirname "$COLLECTOR")" 2>/dev/null
    systemctl daemon-reload; systemctl reset-failed "$UNIT_NAME" 2>/dev/null
    ok "служба ${UNIT_NAME} удалена (настройки DNS она не меняла)"
}

if [[ "$REMOVE" == "1" ]]; then
    [[ "$DRY" == "1" ]] && { dry "выключил бы способ: $(current_method)"; exit 0; }
    a=0; undo_resolved && a=1; undo_dnsmasq && a=1
    rm -f /etc/logrotate.d/dns-queries
    [[ $a == 0 ]] && info "логирование не было включено"
    [[ -e "$LOG_FILE" ]] && { info "собранные логи НЕ удалены и больше не ротируются: ${LOG_DIR}"
                              info "удалить вручную: sudo rm -rf ${LOG_DIR}"; }
    if dns_works; then ok "имена резолвятся"; else warn "проверка резолва не прошла — есть ли сеть? getent hosts ya.ru"; fi
    exit 0
fi

# --- выбор способа -----------------------------------------------------------
if [[ "$METHOD" == "auto" ]]; then
    if can_monitor; then METHOD="resolved"; else METHOD="dnsmasq"; fi
elif [[ "$METHOD" == "resolved" ]] && ! can_monitor; then
    die "способ resolved здесь невозможен: нужны systemd 252+, python3 и /etc/resolv.conf, ведущий в systemd-resolved"
fi

proxy_warning
if [[ "$METHOD" == "resolved" ]]; then info "способ: resolved — служба читает resolvectl monitor, настройки DNS не меняются"
else info "способ: dnsmasq — встанет перед системным резолвером"; fi

# --- проверки, которые для dnsmasq решают, можно ли вообще начинать -----------
if [[ "$METHOD" == "dnsmasq" ]]; then
    if [[ "$VIA_RESOLVED" == "yes" ]]; then
        # Раздельный DNS (VPN, вторая сеть): resolved знает, какой домен куда
        # спрашивать, dnsmasq — нет. Внутренние имена могут перестать работать.
        n="$(resolvectl dns 2>/dev/null | grep -cE '^Link .*: *[0-9a-fA-F]')"
        if [[ "${n:-0}" -gt 1 && "$FORCE" != 1 ]]; then
            die "DNS настроен на нескольких интерфейсах (VPN?): внутренние имена могут перестать резолвиться. Всё равно продолжить: --force"
        fi
    elif [[ -L /etc/resolv.conf ]] || grep -qsi 'NetworkManager' /etc/resolv.conf; then
        [[ "$FORCE" == 1 ]] || ours "$DNSMASQ_CFG" || die "/etc/resolv.conf перезаписывает другая программа (${RC_LINK}) — мои настройки не удержатся. Продолжить: --force"
    fi
    if svc_on dnsmasq && ! ours "$DNSMASQ_CFG" && [[ "$FORCE" != 1 ]]; then
        die "dnsmasq уже работает на этой машине (DHCP, роутер?). Я ограничил бы его адресом 127.0.0.1. Продолжить: --force"
    fi
fi

if [[ "$DRY" == "1" ]]; then
    dry "создал бы ${LOG_FILE} (root, каталог 700) и ротацию: ежедневно, ${RETAIN_DAYS} дней"
    if [[ "$METHOD" == "resolved" ]]; then
        [[ "$(current_method)" == "dnsmasq" ]] && dry "снял бы способ dnsmasq от прежней версии и вернул бы DNS к исходному"
        dry "записал бы ${COLLECTOR} и ${UNIT}, включил бы службу"
    else
        dpkg -s dnsmasq >/dev/null 2>&1 || dry "установил бы dnsmasq"
        dry "записал бы ${DNSMASQ_CFG} (127.0.0.1:53) и проверил бы, что dnsmasq отвечает"
        if [[ "$VIA_RESOLVED" == "yes" ]]; then dry "записал бы ${RESOLVED_DROPIN}: весь DNS через 127.0.0.1"
        else dry "добавил бы nameserver 127.0.0.1 первым в /etc/resolv.conf"; fi
        dry "проверил бы резолв и при сбое вернул бы всё как было"
    fi
    printf '\n%s  Dry-run — ничего не изменено.%s\n\n' "$D" "$R"; exit 0
fi

DNS_BEFORE=0; dns_works && DNS_BEFORE=1
[[ "$DNS_BEFORE" == 1 ]] || warn "имена не резолвятся ещё ДО изменений — проверьте сеть"

mkdir -p "$BACKUP_DIR"; chmod 700 "$STATE_DIR" "$BACKUP_DIR"
install -m 700 "$0" "${BACKUP_DIR}/dns-query-log-deploy.sh"
printf '#!/usr/bin/env bash\n# Откат DNS-лога, прогон %s\nexec bash "%s" --remove\n' "$TS" "${BACKUP_DIR}/dns-query-log-deploy.sh" > "$ROLLBACK"
chmod 700 "$ROLLBACK"

mkdir -p "$LOG_DIR"; chown root:root "$LOG_DIR"; chmod 700 "$LOG_DIR"
[[ -e "$LOG_FILE" ]] || (umask 077; : > "$LOG_FILE")
ok "лог-файл ${LOG_FILE} (доступен только root)"

# copytruncate: пишущий процесс держит файл открытым на дозапись. Без этого
# после ротации он продолжал бы писать в переименованный queries.log.1.
cat > /etc/logrotate.d/dns-queries <<EOF
${LOG_FILE} {
    daily
    rotate ${RETAIN_DAYS}
    missingok
    notifempty
    compress
    delaycompress
    copytruncate
    su root root
}
EOF
chmod 644 /etc/logrotate.d/dns-queries
ok "ротация: ежедневно, хранение ${RETAIN_DAYS} дней, сжатие"

deploy_resolved() {
    if undo_dnsmasq; then info "способ dnsmasq от прежней версии снят"; fi
    chown root:root "$LOG_FILE"; chmod 600 "$LOG_FILE"
    mkdir -p "$(dirname "$COLLECTOR")"
    cat > "$COLLECTOR" <<'EOF'
#!/usr/bin/python3
# managed by dns-query-log-deploy
"""Пишет имена из `resolvectl monitor` по одной строке на запрос."""
import json, subprocess, sys, time

TYPES = {1: "A", 2: "NS", 5: "CNAME", 6: "SOA", 12: "PTR", 15: "MX", 16: "TXT",
         28: "AAAA", 33: "SRV", 43: "DS", 48: "DNSKEY", 64: "SVCB", 65: "HTTPS", 255: "ANY"}

p = subprocess.Popen(["resolvectl", "--json=short", "monitor"], stdout=subprocess.PIPE,
                     text=True, encoding="utf-8", errors="replace")
for line in p.stdout:
    try:
        d = json.loads(line)
        questions = d.get("question") or []
        for q in questions:
            name = "".join(c if c.isprintable() and c != " " else "?" for c in str(q.get("name", "")))
            t = q.get("type")
            print(f"{time.strftime('%Y-%m-%dT%H:%M:%S%z')} query[{TYPES.get(t, t)}] {name or '.'} {d.get('state', '')}".rstrip(),
                  flush=True)
    except (ValueError, AttributeError, TypeError):
        continue
sys.exit(p.wait() or 1)   # monitor завершается при перезапуске resolved: systemd поднимет снова
EOF
    chmod 755 "$COLLECTOR"
    cat > "$UNIT" <<EOF
# ${MASK}
[Unit]
Description=DNS query log (reads systemd-resolved, changes nothing in DNS)
After=systemd-resolved.service
StartLimitIntervalSec=0

[Service]
ExecStart=/usr/bin/python3 -I ${COLLECTOR}
StandardOutput=append:${LOG_FILE}
StandardError=journal
UMask=0077
Restart=always
RestartSec=1
MemoryMax=128M
NoNewPrivileges=yes
ProtectSystem=strict
ProtectHome=yes
PrivateTmp=yes
PrivateNetwork=yes
RestrictAddressFamilies=AF_UNIX
# сокет monitor принадлежит systemd-resolve: без этого права root его не откроет
CapabilityBoundingSet=CAP_DAC_OVERRIDE

[Install]
WantedBy=multi-user.target
EOF
    chmod 644 "$UNIT"
    systemctl daemon-reload
    systemctl enable "$UNIT_NAME" >/dev/null 2>&1
    systemctl reset-failed "$UNIT_NAME" 2>/dev/null; systemctl restart "$UNIT_NAME"; sleep 4
    # Restart=always прячет сбой: смотрим и на число перезапусков
    svc_on "$UNIT_NAME" && [[ "$(systemctl show "$UNIT_NAME" -p NRestarts --value)" == 0 ]] && { ok "служба ${UNIT_NAME} запущена"; return 0; }
    err "служба не запустилась:"; journalctl -u "$UNIT_NAME" -n 10 --no-pager 2>/dev/null | sed 's/^/      /' >&2
    undo_resolved; return 1
}

deploy_dnsmasq() {
    undo_resolved >/dev/null
    local bind="bind-dynamic" src="$UPLINK_FILE" up=0
    # два режима привязки несовместимы: подстраиваемся под чужие файлы
    if grep -rqsE '^[[:space:]]*bind-interfaces' --exclude="$(basename "$DNSMASQ_CFG")" /etc/dnsmasq.conf /etc/dnsmasq.d; then bind="bind-interfaces"; fi
    if [[ "$VIA_RESOLVED" != "yes" ]]; then
        src="$STATIC_UPSTREAM"
        grep -E '^nameserver' "$([[ -e "$RC_ORIG" ]] && echo "$RC_ORIG" || echo /etc/resolv.conf)" 2>/dev/null | grep -v '127\.0\.0\.1$' > "$STATIC_UPSTREAM"
        [[ -s "$STATIC_UPSTREAM" ]] || { err "в /etc/resolv.conf нет DNS-серверов"; rm -f "$STATIC_UPSTREAM"; return 1; }
        chmod 644 "$STATIC_UPSTREAM"
    fi
    svc_on dnsmasq && ! ours "$DNSMASQ_CFG" && : > "${STATE_DIR}/dnsmasq-was-active"
    # конфиг пишем ДО установки: иначе пакет сразу займёт :53 на всех адресах
    mkdir -p /etc/dnsmasq.d
    cat > "$DNSMASQ_CFG" <<EOF
# ${MASK}
log-queries
log-facility=${LOG_FILE}
listen-address=127.0.0.1
${bind}
cache-size=1000
no-hosts
# живой список DNS-серверов: обновляется при смене сети
resolv-file=${src}
EOF
    chmod 644 "$DNSMASQ_CFG"
    # через dnsmasq идёт весь DNS: после падения он должен подняться сам
    mkdir -p "$(dirname "$DNSMASQ_RESTART")"
    printf '# %s\n[Unit]\nStartLimitIntervalSec=0\n[Service]\nRestart=on-failure\nRestartSec=1\n' "$MASK" > "$DNSMASQ_RESTART"
    chmod 644 "$DNSMASQ_RESTART"; systemctl daemon-reload
    if ! dpkg -s dnsmasq >/dev/null 2>&1; then
        info "ставлю dnsmasq"; : > "$PKG_MARK"
        env DEBIAN_FRONTEND=noninteractive apt-get install -y -o Dpkg::Options::=--force-confold dnsmasq >/dev/null 2>&1 \
            || { apt-get update >/dev/null 2>&1
                 env DEBIAN_FRONTEND=noninteractive apt-get install -y -o Dpkg::Options::=--force-confold dnsmasq >/dev/null 2>&1; } \
            || { err "не удалось установить dnsmasq"; undo_dnsmasq; return 1; }
        ok "dnsmasq установлен"
    fi
    systemctl enable dnsmasq >/dev/null 2>&1
    if ! dnsmasq --test >/dev/null 2>&1 || ! systemctl restart dnsmasq 2>/dev/null; then
        err "dnsmasq не запустился:"; { dnsmasq --test 2>&1; journalctl -u dnsmasq -n 8 --no-pager 2>/dev/null; } | sed 's/^/      /' >&2
        undo_dnsmasq; return 1
    fi
    for _ in 1 2 3 4 5; do
        [[ -n "$(ss -Hulnp 'sport = :53' 2>/dev/null | grep '127\.0\.0\.1:53' | grep dnsmasq)" ]] && { up=1; break; }; sleep 1
    done
    [[ $up == 1 ]] || { err "dnsmasq не слушает 127.0.0.1:53"; undo_dnsmasq; return 1; }
    ok "dnsmasq слушает 127.0.0.1:53"

    if [[ "$VIA_RESOLVED" == "yes" ]]; then
        #   DNSStubListener=no — /etc/resolv.conf начинает указывать на 127.0.0.1
        #   DNS= и Domains=~.  — и сам resolved спрашивает dnsmasq
        mkdir -p "$(dirname "$RESOLVED_DROPIN")"
        printf '# %s\n[Resolve]\nDNS=127.0.0.1\nDomains=~.\nDNSStubListener=no\n' "$MASK" > "$RESOLVED_DROPIN"
        chmod 644 "$RESOLVED_DROPIN"; systemctl restart systemd-resolved
        ok "весь DNS направлен через dnsmasq"
    elif [[ ! -e "$RC_ORIG" ]]; then
        cp -a /etc/resolv.conf "$RC_ORIG"
        { echo "# ${MASK}: первым стоит dnsmasq, дальше прежние серверы"; echo "nameserver 127.0.0.1"; cat "$RC_ORIG"; } > "${BACKUP_DIR}/rc.new"
        cat "${BACKUP_DIR}/rc.new" > /etc/resolv.conf
        ok "/etc/resolv.conf: первым указан 127.0.0.1"
    fi
    sleep 1
    if [[ "$DNS_BEFORE" == 1 ]] && ! dns_works; then
        err "после включения имена перестали резолвиться — возвращаю всё как было"
        undo_dnsmasq; return 1
    fi
    ok "имена резолвятся"
}

if ! "deploy_${METHOD}"; then
    rm -f /etc/logrotate.d/dns-queries
    if dns_works; then ok "DNS работает как до запуска"; fi
    die "логирование НЕ включено, изменения отменены"
fi

echo
if verify_logging; then STATUS="работает"; RC=0
else
    STATUS="НЕ подтверждено"; RC=1
    warn "самопроверка не увидела запрос в логе. Диагностика: sudo $0 --show"
fi
info "браузер попадёт в лог, только если в нём выключен DoH:"
info "  Chrome:  chrome-policy-deploy.sh --doh off"
info "  Firefox: firefox-policy-deploy.sh --doh off"
warn "предупредите пользователей: журнал посещений почти везде требует их уведомления"

echo
printf '%s  ГОТОВО%s\n' "${B}${G}" "$R"
printf '  Логирование: %s (способ %s)\n' "$STATUS" "$METHOD"
printf '  Лог (только root): %s\n' "$LOG_FILE"
printf '  Хранение: %s дней\n' "$RETAIN_DAYS"
printf '  Откат: sudo bash %s\n' "$ROLLBACK"
echo
printf '  %sСмотреть:%s       sudo %s --show\n' "$C" "$R" "$0"
printf '  %sСледить вживую:%s sudo %s --tail\n' "$C" "$R" "$0"
printf '  %sПерепроверить:%s  sudo %s --verify\n' "$C" "$R" "$0"
echo
exit "$RC"
