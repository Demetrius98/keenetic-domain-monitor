#!/opt/bin/sh
# One-shot bootstrap for a NEW ARM64 Entware installation.
# The final call is deliberately last so a truncated download cannot start installation.
set +x
set -eu
umask 077
PATH=/opt/sbin:/opt/bin:/opt/usr/sbin:/opt/usr/bin:/usr/sbin:/usr/bin:/sbin:/bin
export PATH
repo=Demetrius98/keenetic-domain-monitor
version=0.5.1
archive_sha=16b212c2417351ce544b157a014ab3b260a90f957bcb3d480242c82d3d6ac576
base=/opt
data=$base/var/lib/domain-monitor
state=$base/var/lib/dm-updater
monitor=$base/bin/domain-monitor
updater=$base/bin/dm-updater
svc=$base/etc/init.d/S95domain-monitor
agent=$base/etc/init.d/S96dm-updater
stage=
installed=no
cleanup() {
    rc=$?
    trap - EXIT HUP INT TERM
    if [ "$installed" = no ] && [ -n "$stage" ]; then
        # Only remove files created in this transaction, in reverse order.
        if [ -f "$stage/new-agent" ]; then "$agent" stop >/dev/null 2>&1 || :; rm -f "$agent"; fi
        if [ -f "$stage/new-svc" ]; then "$svc" stop >/dev/null 2>&1 || :; rm -f "$svc"; fi
        if [ -f "$stage/new-updater" ]; then rm -f "$updater"; fi
        if [ -f "$stage/new-monitor" ]; then rm -f "$monitor"; fi
        if [ -f "$stage/new-state" ]; then mv "$state" "$stage/failed-state" || :; fi
        if [ -f "$stage/new-data" ]; then mv "$data" "$stage/failed-data" || :; fi
    fi
    if [ -n "$stage" ]; then rm -rf "$stage"; fi
    exit "$rc"
}
fail() { printf 'Domain Monitor: %s\n' "$*" >&2; exit 1; }
private_ip() {
    printf '%s\n' "$1" | awk -F. '
    NR!=1 || NF!=4 {bad=1}
    {for(i=1;i<=4;i++) if ($i !~ /^[0-9]+$/ || $i>255 || $i ~ /^0[0-9]/) bad=1}
    END {exit !(!bad && NR==1 && ($1==10 || ($1==192 && $2==168) || ($1==172 && $2>=16 && $2<=31)))}'
}
lan_ip() {
    if [ -n "${DM_LAN:-}" ]; then printf '%s\n' "$DM_LAN"; return; fi
    local_ip=$(printf '%s\n' "${SSH_CONNECTION:-}" | awk '{print $3}')
    if private_ip "$local_ip"; then printf '%s\n' "$local_ip"; return; fi
    if command -v ip >/dev/null 2>&1; then
        local_ip=$(ip -4 addr show dev br0 2>/dev/null | awk '$1=="inet"{split($2,x,"/");print x[1];exit}')
        if private_ip "$local_ip"; then printf '%s\n' "$local_ip"; return; fi
    fi
    printf '192.168.1.1\n'
}
install_monitor() {
    [ "$(id -u)" = 0 ] || fail 'Запустите через SSH от root в Entware.'
    case "$(uname -m)" in aarch64|arm64) ;; *) fail 'Требуется Linux ARM64 (aarch64).' ;; esac
    [ "$(uname -s)" = Linux ] && [ -x "$base/bin/sh" ] && [ -d "$base/etc/init.d" ] && [ -w "$base" ] || fail 'Нужна установленная Entware с доступным для записи /opt.'
    for tool in curl sha256sum tar mktemp awk sed df ln chown chmod start-stop-daemon; do
        command -v "$tool" >/dev/null 2>&1 || fail "Отсутствует команда $tool."
    done
    for dest in "$monitor" "$updater" "$svc" "$agent" "$data" "$state" "$base/etc/domain-monitor.pub" "$base/var/run/domain-monitor.pid" "$base/var/run/dm-updater.pid"; do
        if [ -e "$dest" ] || [ -L "$dest" ]; then fail "Уже существует $dest. Это установщик только для нового роутера. Файлы оставлены без изменений."; fi
    done
    for db in /etc/passwd /etc/group "$base/etc/passwd" "$base/etc/group"; do
        if [ -f "$db" ] && awk -F: '$3==38687 || $4==38687{busy=1} END{exit !busy}' "$db"; then fail 'UID или GID 38687 занят.'; fi
    done
    [ -z "${DM_LAN:-}" ] || { case "$DM_LAN" in *[!0-9.]*) fail 'Недопустимый DM_LAN.';; esac; }
    lan=$(lan_ip)
    private_ip "$lan" || fail 'Укажите адрес домашней сети через DM_LAN.'
    free=$(df -Pk "$base" | awk 'END{print $4+0}')
    [ "$free" -ge 65536 ] || fail 'Нужно не менее 64 МиБ свободного места на /opt.'
    stage=$(mktemp -d "$base/.domain-monitor.XXXXXX") || fail 'Не удалось создать временный каталог.'
    trap cleanup EXIT
    trap 'exit 1' HUP INT TERM
    unset DM_TUNNEL_ONLY DM_PREVIEW DM_KEENDNS_HOST DM_SMTP DM_PROVIDER DM_DNS DM_LOGIN DM_FROM DM_TO DM_SMTP_PORT
    printf 'Загружаю Domain Monitor %s для Linux ARM64…\n' "$version"
    curl -qfsSL --proto '=https' --proto-redir '=https' --connect-timeout 15 --retry 2 --max-time 150 --max-filesize 33554432 \
        "https://github.com/$repo/releases/download/v$version/domain-monitor-linux-arm64.tar.gz" -o "$stage/release.tgz" ||
        fail 'Ошибка HTTPS. Проверьте подключение, время и корневые сертификаты Entware.'
    sha=$(sha256sum "$stage/release.tgz" | awk '{print $1}')
    [ "$sha" = "$archive_sha" ] || fail 'Контрольная сумма архива не совпадает.'
    tar -xzf "$stage/release.tgz" -C "$stage"
    pkg=$stage/domain-monitor-$version
    [ "$("$pkg/bin/domain-monitor" --version)" = "Domain Monitor $version" ] || fail 'Неверная версия программы.'
    [ "$("$pkg/bin/dm-updater" --version)" = "dm-updater $version" ] || fail 'Неверная версия службы обновлений.'
    printf 'Архив проверен. Локальный адрес %s\n' "$lan"
    (umask 022; mkdir -p "$base/var/lib" "$base/var/log" "$base/var/run")
    mkdir "$state" && : > "$stage/new-state" || fail 'Каталог службы уже существует.'
    mkdir "$state/private"
    printf '%s\n' "$repo" > "$state/github-v1"
    chmod 755 "$state"; chmod 700 "$state/private"; chmod 644 "$state/github-v1"
    mkdir "$data" && : > "$stage/new-data" || fail 'Каталог монитора уже существует.'
    chmod 700 "$data"; chown 38687:38687 "$data"
    password=$(DM_DATA="$data" DM_LAN="$lan" DM_PORT=8787 "$pkg/bin/domain-monitor" init-new) ||
        fail 'Не удалось создать учётную запись. Проверьте адрес и порт 8787.'
    [ "${#password}" -eq 28 ] || fail 'Не удалось сформировать начальный пароль.'
    sed "s/^export DM_LAN=.*/export DM_LAN=$lan/" "$pkg/deploy/S95domain-monitor" > "$stage/monitor-init"
    chmod 755 "$pkg/bin/domain-monitor" "$pkg/bin/dm-updater" "$stage/monitor-init" "$pkg/deploy/S96dm-updater"
    # Hard links cannot clobber an existing executable, even during concurrent setup.
    ln "$pkg/bin/domain-monitor" "$monitor"; : > "$stage/new-monitor"
    ln "$pkg/bin/dm-updater" "$updater"; : > "$stage/new-updater"
    ln "$stage/monitor-init" "$svc"; : > "$stage/new-svc"
    ln "$pkg/deploy/S96dm-updater" "$agent"; : > "$stage/new-agent"
    "$svc" start
    "$agent" start
    "$svc" status
    "$agent" status
    [ -s "$state/status.json" ] && [ -f "$state/running" ] || fail 'Служба обновлений не ответила.'
    result=$(curl -qfsS --noproxy '*' --max-time 5 http://127.0.0.1:8787/health) || fail 'Проверка запуска не пройдена.'
    [ "$result" = "$version" ] || fail 'Версия запущенной службы не совпадает.'
    installed=yes
    printf '\nУстановлен Domain Monitor %s\nПанель https://%s:8787/\nЛогин monitor\nПароль %s\n' "$version" "$lan" "$password"
    unset password
    printf 'Сохраните пароль. Повторно он не выводится.\nАвтообновление Stable каждые 6 часов, установка с 03:00 до 05:00 UTC+3.\n'
    printf 'SHA-256 локального сертификата DER\n'
    sha256sum "$data/panel.der"
}
install_monitor
