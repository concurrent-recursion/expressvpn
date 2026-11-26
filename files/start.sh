#!/bin/bash
set -euo pipefail

log() {
    echo "[start] $*"
}

CONNECT_TIMEOUT=120
PAUSE_FLAG="/tmp/expressvpn/paused"
REGION_FILE="/tmp/expressvpn/region"
DEFAULT_CODE_FILE="/run/secrets/expressvpn_code"
CONTROL_USER="expressvpn-api"
SOCKS_RUN_USER="expressvpn-socks"
METRICS_RUN_USER="expressvpn-metrics"
METRICS_STATE_FILE="/tmp/expressvpn-metrics.state"
METRICS_STATE_LOCK="/tmp/expressvpn-metrics.lock"
FAILURE_FLAG="/tmp/expressvpn/reconnect-failure.flag"
APP_DIR="/expressvpn"
VPN_INTERFACE_DIR="/sys/class/net/tun0"
UNPRIVILEGED_PORT_FILE="/proc/sys/net/ipv4/ip_unprivileged_port_start"

as_user() {
    local user="$1"
    shift
    setpriv "--reuid=${user}" "--regid=${user}" --init-groups --no-new-privs "$@"
}

warn_if_privileged_port() {
    local port="$1" name="$2" unprivileged_start
    unprivileged_start=$(cat "${UNPRIVILEGED_PORT_FILE}" 2>/dev/null || echo 1024)
    if (( port < unprivileged_start )); then
        log "Warning: ${name} port ${port} is below ${unprivileged_start}, the lowest port an unprivileged process may bind here; it will fail to start. Use a port of ${unprivileged_start} or higher."
    fi
}

trim() {
    sed 's/^[[:space:]]*//;s/[[:space:]]*$//'
}

has_ctl() {
    command -v expressvpnctl >/dev/null 2>&1
}

restore_resolver() {
    local resolv="/etc/resolv.conf"

    if [[ -f "$resolv" ]]; then
        cp "$resolv" "${resolv}.bak"
        umount "$resolv" &>/dev/null || true
        cp "${resolv}.bak" "$resolv"
        rm -f "${resolv}.bak"
    fi
}

restart_service() {
    local service_name=""
    if [[ -f /etc/init.d/expressvpn-service ]]; then
        service_name="expressvpn-service"
    elif [[ -f /etc/init.d/expressvpn ]]; then
        service_name="expressvpn"
    fi

    if [[ -z "$service_name" ]]; then
        log "Unable to locate expressvpn init script"
        exit 1
    fi

    service "$service_name" stop >/dev/null 2>&1 || true
    if service_output=$(service "$service_name" start 2>&1); then
        log "$service_output"
    else
        log "$service_output"
        log "Service ${service_name} start failed!"
        exit 1
    fi
}

wait_for_daemon() {
    wait_for_condition 60 2 check_daemon
}

resolve_activation_code() {
    local secret_file="${CODE_FILE:-${DEFAULT_CODE_FILE}}"
    local from_file

    if [[ -f "${secret_file}" && -r "${secret_file}" ]]; then
        from_file=$(trim < "${secret_file}")
        if [[ -n "${from_file}" ]]; then
            log "Using the activation code from ${secret_file}." >&2
            printf '%s' "${from_file}"
            return 0
        fi
        log "Activation code file ${secret_file} is empty; falling back to CODE." >&2
    elif [[ -n "${CODE_FILE:-}" ]]; then
        log "CODE_FILE is set to ${CODE_FILE}, but that file can't be read; falling back to CODE." >&2
    fi

    printf '%s' "${CODE:-}"
}

activate_account() {
    local output code
    code=$(resolve_activation_code)
    if [[ -z ${code} ]]; then
        log "Activation code is required: mount a secret at ${CODE_FILE:-${DEFAULT_CODE_FILE}} or set CODE."
        exit 1
    fi
    if ! wait_for_daemon; then
        log "ExpressVPN daemon not responding; activation aborted."
        exit 1
    fi
    local code_file
    code_file=$(mktemp)
    printf '%s' "${code}" >"${code_file}"
    if ! output=$(expressvpnctl --timeout 60 login "${code_file}" 2>&1); then
        rm -f "${code_file}"
        if grep -qi "Already logged into account" <<<"$output"; then
            log "$output"
            log "Already logged in; skipping activation."
            return
        fi
        log "$output"
        log "Activation command failed!"
        exit 1
    fi
    rm -f "${code_file}"
    if ! expressvpnctl background enable >/dev/null 2>&1; then
        log "Unable to enable expressvpnctl background mode."
    fi
}

set_protocol() {
    local value="$1"
    if [[ -z "$value" ]]; then
        value="auto"
    fi
    value="${value,,}"
    case "$value" in
        auto|lightwayudp|lightwaytcp|openvpnudp|openvpntcp|wireguard) ;;
        *)
            log "Unsupported PROTOCOL value: ${value}"
            exit 1
            ;;
    esac
    if ! expressvpnctl set protocol "$value" 2>/dev/null; then
        log "Unable to set protocol to ${value}"
        exit 1
    fi
}

wait_for_smart_location() {
    local attempts=15
    local delay=2
    local initial
    local current

    initial=$(timeout 5s expressvpnctl get smart 2>/dev/null || true)
    [[ -z "$initial" ]] && return 0

    for _ in $(seq 1 "$attempts"); do
        sleep "$delay"
        current=$(timeout 5s expressvpnctl get smart 2>/dev/null || true)
        if [[ -n "$current" && "$current" != "$initial" ]]; then
            log "Smart location updated from ${initial} to ${current}"
            return 0
        fi
    done

    log "Smart location stayed at ${initial}; connecting anyway"
}

wait_for_condition() {
    local attempts="$1"
    local delay="$2"
    local check_fn="$3"

    for _ in $(seq 1 "$attempts"); do
        if "$check_fn"; then
            return 0
        fi
        sleep "$delay"
    done

    return 1
}

check_daemon() {
    timeout 5s expressvpnctl status >/dev/null 2>&1
}

check_connected() {
    [[ "$(timeout 5s expressvpnctl get connectionstate 2>/dev/null || true)" == "Connected" ]]
}

region_candidates() {
    local region="$1"
    local normalized

    normalized=$(printf '%s' "$region" | trim | tr '[:upper:] _' '[:lower:]--' | sed 's/--*/-/g;s/^-//;s/-$//')
    [[ -z "$normalized" ]] && normalized="smart"

    printf '%s\n' "$normalized"
    if [[ "$normalized" != "smart" && ! "$normalized" =~ -[0-9]+$ ]]; then
        printf '%s-1\n' "$normalized"
    fi
}

connect_region() {
    local region="$1"
    local candidate output status last_output=""

    while IFS= read -r candidate; do
        status=0
        output=$(timeout "${CONNECT_TIMEOUT}s" expressvpnctl connect "$candidate" 2>&1) || status=$?
        if (( status == 0 )); then
            if [[ "$candidate" != "$region" ]]; then
                log "Resolved SERVER ${region} to ${candidate}"
            fi
            return 0
        fi
        if (( status == 124 )); then
            last_output="expressvpnctl connect ${candidate} did not finish within ${CONNECT_TIMEOUT}s"
            break
        fi
        last_output="$output"
    done < <(region_candidates "$region")

    [[ -n "$last_output" ]] && log "$last_output"
    return 1
}

configure_preferences() {
    set_protocol "${PROTOCOL:-lightwayudp}"
    bash "${APP_DIR}/uname.sh"
    if ! expressvpnctl set allowlan "${ALLOW_LAN:-true}" >/dev/null 2>&1; then
        log "Unable to set allowlan to ${ALLOW_LAN:-true}"
    fi
    if ! expressvpnctl set autoconnect false >/dev/null 2>&1; then
        log "Unable to set autoconnect to false"
    fi

    expressvpnctl disconnect >/dev/null 2>&1 || true
    if [[ "${SERVER:-smart}" == "smart" ]]; then
        wait_for_smart_location
    fi
    if ! connect_region "${SERVER:-smart}"; then
        log "Unable to connect to ${SERVER:-smart}"
        exit 1
    fi
    wait_for_connection
    if ! expressvpnctl set autoconnect true >/dev/null 2>&1; then
        log "Unable to set autoconnect to true"
    fi
    apply_lan_routes
}

apply_dns_whitelist() {
    local dns_list="${WHITELIST_DNS:-}"
    [[ -z "$dns_list" ]] && return

    if ! command -v iptables >/dev/null 2>&1; then
        log "iptables not available; skipping DNS whitelist."
        return
    fi

    local chain="xvpn_dns_ip_exceptions"
    for _ in $(seq 1 10); do
        if iptables -S "$chain" >/dev/null 2>&1; then
            break
        fi
        sleep 1
    done

    if ! iptables -S "$chain" >/dev/null 2>&1; then
        if iptables -N "$chain" >/dev/null 2>&1; then
            log "Created DNS whitelist chain ${chain} (network lock not ready yet)."
        fi
    fi

    if ! iptables -S "$chain" >/dev/null 2>&1; then
        log "DNS whitelist chain ${chain} not available; skipping DNS whitelist."
        return
    fi

    if ! iptables -C OUTPUT -j "$chain" >/dev/null 2>&1; then
        if ! iptables -I OUTPUT 1 -j "$chain" >/dev/null 2>&1; then
            log "Failed to attach DNS whitelist chain ${chain} to OUTPUT."
        fi
    fi

    dns_list="${dns_list//,/ }"
    local proto
    for addr in $dns_list; do
        for proto in udp tcp; do
            iptables -C xvpn_dns_ip_exceptions -d "${addr}"/32 -p "${proto}" -m "${proto}" --dport 53 -j ACCEPT >/dev/null 2>&1 \
                || iptables -A xvpn_dns_ip_exceptions -d "${addr}"/32 -p "${proto}" -m "${proto}" --dport 53 -j ACCEPT
        done
        log "Allowing DNS server traffic (UDP and TCP port 53) in iptables: ${addr}"
    done
}

ensure_dns_whitelist_position() {
    local chain="xvpn_dns_ip_exceptions"
    [[ -z "${WHITELIST_DNS:-}" ]] && return 0
    command -v iptables >/dev/null 2>&1 || return 0
    iptables -S "$chain" >/dev/null 2>&1 || return 0

    while iptables -C OUTPUT -j "$chain" >/dev/null 2>&1; do
        iptables -D OUTPUT -j "$chain" >/dev/null 2>&1 || break
    done
    iptables -I OUTPUT 1 -j "$chain" >/dev/null 2>&1 \
        || log "Failed to re-position DNS whitelist chain ${chain} at OUTPUT 1."
    return 0
}

start_socks_proxy() {
    if [[ ${SOCKS:-off} != "on" ]]; then
        return
    fi

    # Normalise legacy "NONE" sentinel values used in older configs.
    local socks_user="${SOCKS_USER:-}"
    local socks_pass="${SOCKS_PASS:-}"
    [[ "${socks_user,,}" == "none" ]] && socks_user=""
    [[ "${socks_pass,,}" == "none" ]] && socks_pass=""

    if { [[ -n ${socks_user} ]] && [[ -z ${socks_pass} ]]; } || \
       { [[ -z ${socks_user} ]] && [[ -n ${socks_pass} ]]; }; then
        log "Error: Both SOCKS_USER and SOCKS_PASS must be set, or neither."
        exit 1
    fi

    local args=()
    if [[ ${SOCKS_LOGS:-true} == "false" ]]; then
        args+=("-q")
    fi
    if [[ ${SOCKS_AUTH_ONCE:-false} == "true" ]]; then
        args+=("-1")
    fi
    if [[ -n ${SOCKS_WHITELIST:-} ]]; then
        args+=("-w" "${SOCKS_WHITELIST}")
    fi
    if [[ -n ${socks_user} ]]; then
        args+=("-u" "${socks_user}" "-P" "${socks_pass}")
    fi

    args+=("-i" "${SOCKS_IP:-0.0.0.0}" "-p" "${SOCKS_PORT:-1080}")
    warn_if_privileged_port "${SOCKS_PORT:-1080}" "SOCKS"
    log "Starting microsocks on ${SOCKS_IP:-0.0.0.0}:${SOCKS_PORT:-1080} as ${SOCKS_RUN_USER}"
    as_user "${SOCKS_RUN_USER}" microsocks "${args[@]}" &
}

start_metrics_fallback() {
    local port="$1"
    local path="$2"
    local listen_addr="TCP-LISTEN:${port},reuseaddr,fork,max-children=16"
    local exec_cmd
    printf -v exec_cmd 'env METRICS_EXPECTED_PATH=%q bash %q' "$path" "${APP_DIR}/metrics-server.sh"
    log "Starting metrics fallback server on port ${port} via socat as ${METRICS_RUN_USER}"
    as_user "${METRICS_RUN_USER}" socat -T30 "${listen_addr}" EXEC:"${exec_cmd}",pipes >>/tmp/metrics-socat.log 2>&1 &
    local socat_pid=$!
    sleep 1
    if ! kill -0 "${socat_pid}" 2>/dev/null; then
        log "Unable to launch metrics fallback server, see /tmp/metrics-socat.log for details"
    fi
}

start_metrics_exporter() {
    if [[ ${METRICS_PROMETHEUS:-off} != "on" ]]; then
        return
    fi

    local port="${METRICS_PORT:-9797}"
    local path="${METRICS_PATH:-/metrics.cgi}"

    if [[ "${path}" != /* ]]; then
        log "METRICS_PATH must be absolute (received: ${path})"
        exit 1
    fi

    if [[ "${path}" != *.cgi ]]; then
        log "METRICS_PATH must end with .cgi (received: ${path})"
        exit 1
    fi

    local www="${APP_DIR}/www"
    local dest="${www}${path}"
    local dest_dir
    dest_dir="$(dirname "$dest")"

    mkdir -p "${dest_dir}"
    cp "${APP_DIR}/metrics.cgi" "${dest}"
    chmod +x "${dest}"

    cat <<'EOF' >"${www}/httpd.conf"
*.cgi:/bin/bash
EOF

    # /tmp survives `docker restart`, so state from an older root-run exporter must be handed over.
    rmdir "${METRICS_STATE_LOCK}" 2>/dev/null || true
    if [[ -e "${METRICS_STATE_FILE}" ]]; then
        chown "${METRICS_RUN_USER}:${METRICS_RUN_USER}" "${METRICS_STATE_FILE}"
    fi

    warn_if_privileged_port "${port}" "Metrics"
    log "Starting metrics exporter on port ${port} path ${path} as ${METRICS_RUN_USER}"
    local err_log="/tmp/metrics-httpd.log"
    rm -f "${err_log}"
    as_user "${METRICS_RUN_USER}" busybox httpd -f -p "0.0.0.0:${port}" -h "${www}" -c "${www}/httpd.conf" >"${err_log}" 2>&1 &
    local httpd_pid=$!
    sleep 1
    if ! kill -0 "${httpd_pid}" 2>/dev/null; then
        log "Metrics exporter failed to start (see ${err_log}): $(cat "${err_log}" 2>/dev/null)"
        log "Hint: if this is a seccomp or port problem, start the container with '--security-opt seccomp=unconfined' or pick another METRICS_PORT."
        start_metrics_fallback "${port}" "${path}"
    fi
    allow_inbound_port "${port}"
}

start_control_server() {
    if [[ ${CONTROL_SERVER:-off} != "on" ]]; then
        return
    fi

    local auth_config="${AUTH_CONFIG:-${APP_DIR}/config.toml}"
    local as_api_user=(setpriv "--reuid=${CONTROL_USER}" "--regid=${CONTROL_USER}" --init-groups --no-new-privs)

    # The API writes the pause flag here; the sticky bit stops it removing root's failure flag.
    mkdir -p "$(dirname "${PAUSE_FLAG}")"
    chgrp "${CONTROL_USER}" "$(dirname "${PAUSE_FLAG}")"
    chmod 1775 "$(dirname "${PAUSE_FLAG}")"

    if [[ -e "${auth_config}" ]] && ! "${as_api_user[@]}" test -r "${auth_config}"; then
        log "Warning: ${auth_config} is not readable by ${CONTROL_USER} (uid $(id -u "${CONTROL_USER}")); every control API request will fail until it is. Make it readable, for example with chmod 0644, or chown it to that uid on the host."
    fi

    log "Starting ExpressVPN control server on ${CONTROL_IP:-0.0.0.0}:${CONTROL_PORT:-8000} as ${CONTROL_USER}"
    "${as_api_user[@]}" env HOME="$(getent passwd "${CONTROL_USER}" | cut -d: -f6)" \
        python3 "${APP_DIR}/control-server.py" &
    allow_inbound_port "${CONTROL_PORT:-8000}"
}

allow_inbound_port() {
    local port="$1"
    if command -v iptables >/dev/null 2>&1; then
        iptables -C INPUT ! -i tun+ -p tcp --dport "${port}" -j ACCEPT >/dev/null 2>&1 || \
            iptables -I INPUT ! -i tun+ -p tcp --dport "${port}" -j ACCEPT
    fi
}

apply_lan_routes() {
    if [[ ${ALLOW_LAN:-true} != "true" ]]; then
        return
    fi
    if [[ -z ${LAN_CIDR:-} ]]; then
        return
    fi
    local gateway
    gateway=$(ip route show default 2>/dev/null | awk 'NR==1 {print $3}')
    if [[ -z "$gateway" ]]; then
        log "Unable to determine default gateway for LAN routes."
        return
    fi
    local default_iface
    default_iface=$(ip route show default 2>/dev/null | awk 'NR==1 {print $5}')
    if [[ -z "$default_iface" ]]; then
        log "Unable to determine default network interface for LAN routes."
        return
    fi
    local cidr_list="${LAN_CIDR//,/ }"
    for cidr in $cidr_list; do
        ip route replace "$cidr" via "$gateway" dev "$default_iface"
        log "Added LAN route for ${cidr} via ${gateway} on ${default_iface}"
    done
}

wait_for_connection() {
    if ! wait_for_condition 15 2 check_connected; then
        log "Timed out waiting for VPN connection."
    fi
    ensure_dns_whitelist_position
}

reconnect_region() {
    local region=""
    if [[ -r "${REGION_FILE}" ]]; then
        IFS= read -r region < "${REGION_FILE}" || true
    fi
    if [[ "${region}" =~ ^[a-z0-9][a-z0-9-]*$ ]]; then
        printf '%s' "${region}"
    else
        printf '%s' "${SERVER:-smart}"
    fi
}

supervise_connection_loop() {
    local interval="${CONNECTION_CHECK_INTERVAL:-30}"
    local target
    local failure_threshold="${RECONNECT_FAILURE_THRESHOLD:-3}"
    local failure_flag="${FAILURE_FLAG}"
    local failure_count=0
    mkdir -p "$(dirname "${failure_flag}")"

    clear_failure_flag() {
        if [[ -f "${failure_flag}" ]]; then
            rm -f "${failure_flag}"
            log "Cleared persistent failure flag at ${failure_flag}."
        fi
    }

    mark_failure_flag() {
        if [[ ! -f "${failure_flag}" ]]; then
            touch "${failure_flag}"
            log "Marked failure flag at ${failure_flag}; healthcheck will report unhealthy."
        fi
    }

    local paused=false
    log "Entering supervision loop (interval ${interval}s) to keep the VPN connected."
    while true; do
        if [[ -f "${PAUSE_FLAG}" ]]; then
            if [[ "${paused}" == false ]]; then
                log "VPN paused through the control API; not reconnecting until it is resumed."
                paused=true
            fi
            failure_count=0
            clear_failure_flag
            sleep "${interval}"
            continue
        fi
        if [[ "${paused}" == true ]]; then
            log "VPN resumed; supervising the connection again."
            paused=false
        fi

        if ! check_connected || [[ ! -d "${VPN_INTERFACE_DIR}" ]]; then
            target=$(reconnect_region)
            log "VPN down (missing tun0 or not connected). Attempting reconnect to ${target}..."
            if connect_region "${target}" >/dev/null 2>&1; then
                wait_for_connection
                failure_count=0
                clear_failure_flag
            else
                log "Reconnection attempt to ${target} failed. Will retry in ${interval}s."
                failure_count=$((failure_count + 1))
                if [[ "${failure_threshold}" -gt 0 && "${failure_count}" -ge "${failure_threshold}" ]]; then
                    log "Exceeded ${failure_threshold} consecutive reconnect failures; flagging unhealthy."
                    mark_failure_flag
                fi
            fi
        else
            failure_count=0
            clear_failure_flag
        fi
        sleep "${interval}"
    done
}

supervisor_pid=""

start_supervisor() {
    supervise_connection_loop &
    supervisor_pid=$!
    log "Started supervision loop (PID ${supervisor_pid})."
}

stop_supervisor() {
    if [[ -z "${supervisor_pid:-}" ]]; then
        return
    fi
    log "Stopping supervision loop (PID ${supervisor_pid})."
    kill "${supervisor_pid}" 2>/dev/null || true
    wait "${supervisor_pid}" 2>/dev/null || true
    supervisor_pid=""
}

main() {
    if ! has_ctl; then
        log "expressvpnctl not found; installation failed."
        exit 1
    fi
    if [[ -f "${PAUSE_FLAG}" ]]; then
        rm -f "${PAUSE_FLAG}"
        log "Cleared a pause left over from before the restart; connecting as usual."
    fi
    rm -f "${REGION_FILE}"
    restore_resolver
    restart_service
    activate_account
    unset CODE CODE_FILE
    start_metrics_exporter
    configure_preferences
    apply_dns_whitelist
    start_socks_proxy
    start_control_server

    start_supervisor
    trap 'stop_supervisor' EXIT

    if [[ $# -gt 0 ]]; then
        "$@"
        exit_code=$?
        stop_supervisor
        exit "$exit_code"
    fi

    wait "${supervisor_pid}"
    stop_supervisor
}

# Sourcing (as the tests do) defines the functions without starting the container.
if [[ "${BASH_SOURCE[0]}" == "$0" ]]; then
    main "$@"
fi
