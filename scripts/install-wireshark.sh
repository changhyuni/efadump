#!/usr/bin/env bash
# Installs only for the current desktop user. No capabilities or privilege changes.
set -euo pipefail
cd "$(dirname "$0")/.."
action=${1:-install}
case "$action" in install|uninstall) ;; *) echo "usage: $0 [install|uninstall]" >&2;exit 2;; esac
if [[ $(id -u) == 0 ]]; then echo 'Run as your desktop user without sudo.' >&2;exit 2;fi
base="$HOME/.local/lib/wireshark"
place(){
    local src=$1 dir=$2 mode=$3 dest="$2/$(basename "$1")"
    if [[ -L "$dest" ]] || { [[ -e "$dest" ]] && ! cmp -s "$src" "$dest"; }; then
        printf 'Leaving existing different file untouched: %s\n' "$dest" >&2
        return 1
    fi
    if [[ "$action" == install ]];then
        mkdir -p "$dir";install -m "$mode" "$src" "$dest"
        printf 'Installed %s\n' "$dest"
    elif [[ -f "$dest" ]];then
        rm -- "$dest";printf 'Removed %s\n' "$dest"
    fi
}
place wireshark/efadump.lua "${WS_PLUGIN_DIR:-$base/plugins}" 0644
if [[ "$(uname -s)-$(uname -m)" == Linux-x86_64 && -x bin/efadump ]];then
    place bin/efadump "${WS_EXTCAP_DIR:-$base/extcap}" 0755
fi
printf 'Restart Wireshark. Folder locations are listed in About > Folders.\n'
