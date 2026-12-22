#!/usr/bin/env bash
# Install CrabbyFiles (and optionally Crabby suite apps) for the
# current user, no sudo:
#   binaries -> ~/.local/bin/<binary>
#   desktop  -> ~/.local/share/applications/<binary>.desktop
#   icons    -> ~/.local/share/icons/hicolor/{scalable,<size>x<size>}/apps/
#
# Usage:
#   packaging/linux/install.sh [path-to-crabbyfiles] [--context-menus]
#   packaging/linux/install.sh --suite[=full|all|apps|tools|shell]
#                              [--bin-dir=DIR] [--context-menus]
#   packaging/linux/install.sh --apps=terminal,text-editor,task-manager
#                              [--bin-dir=DIR]
#   packaging/linux/install.sh --list-apps
#   packaging/linux/install.sh --uninstall [--apps=ID,...|--suite=...]
#
# CrabbyFiles core is always installed. --suite (full) adds the
# everyday apps + system tools; the Crabby Shell layer (shell
# plus its launcher/notifications/quicksettings/search/widgets/
# wm/lock/login surfaces, installed NoDisplay) is only in
# --suite=all / --suite=shell / --apps=<id>, mirroring the
# Windows installer's opt-in shell component. The app list is
# packaging/suite-apps.tsv, the single catalog for every
# platform installer (see packaging/check-suite-catalog.py).
# Optional binaries are looked up in
# --bin-dir, else beside the positional core binary, else
# target/release/ in this repo; every selected binary must exist
# before anything is installed.
#
# --context-menus also installs "Open in CrabbyFiles" entries
# for Nautilus / Dolphin / Nemo. Making CrabbyFiles the
# default file manager is opt-in inside the app
# (Settings -> System) or via `crabbyfiles --register-shell`.
# --uninstall with no selection removes core, every known suite
# app, icons and context menus (settings are left alone); with
# --apps/--suite it removes only that selection.
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "$SCRIPT_DIR/../.." && pwd)"
CATALOG="$REPO_ROOT/packaging/suite-apps.tsv"
# Arguments are parsed (and --help/--list-apps answered) before
# the CRABBY_PREFIX guard below: a bad prefix must not break
# read-only queries that never touch the prefix.
usage() { sed -n '2,33p' "${BASH_SOURCE[0]}" | sed 's/^# \{0,1\}//'; }

# --help must not touch the tree: the catalog load below used
# to run first, so a fifo suite-apps.tsv hung even --help
# forever. --help is only meaningful alone; mixed with other
# arguments it would silently ignore them.
if [[ "$#" -eq 1 && ( "$1" == --help || "$1" == -h ) ]]; then
    usage; exit 0
fi
if [[ "$#" -gt 1 ]]; then
    for arg in "$@"; do
        case "$arg" in
            --help|-h)
                echo "error: --help takes no other arguments" >&2; exit 1 ;;
        esac
    done
fi

refresh_caches() {
    command -v update-desktop-database >/dev/null 2>&1 &&
        update-desktop-database "$APP_DIR" 2>/dev/null || true
    command -v gtk-update-icon-cache >/dev/null 2>&1 &&
        gtk-update-icon-cache -q "$ICON_BASE" 2>/dev/null || true
}

# Desktop-entry Exec quoting: an unquoted path containing spaces
# (e.g. a prefix under "My Files") splits into bogus arguments.
# Quote when needed, escaping the reserved characters per the
# desktop entry spec (" ` $ \ inside double quotes).
exec_quote() { # path -> Exec-safe form
    local p="$1"
    if [[ "$p" =~ ^[A-Za-z0-9_/.:+-]+$ ]]; then
        printf '%s' "$p"
    else
        # % starts a desktop field code (%f, %U, ...); a literal
        # % in the path must be doubled or the launcher expands
        # it into bogus arguments.
        p="${p//%/%%}"
        p="${p//\\/\\\\}"; p="${p//\"/\\\"}"
        p="${p//\`/\\\`}"; p="${p//\$/\\\$}"
        printf '"%s"' "$p"
    fi
}
# Escape a string for use as a sed replacement with | delimiter
# (& and \ are special there; an unescaped & in a prefix would
# splice the matched text into the Exec line).
sed_replacement() { # string -> escaped
    local s="$1"
    s="${s//\\/\\\\}"; s="${s//&/\\&}"; s="${s//|/\\|}"
    printf '%s' "$s"
}
# Rewrite "Exec=<bare> ..." lines in a desktop file to the
# installed absolute path, preserving trailing arguments.
rewrite_exec() { # desktop-file bare-name installed-path
    local esc
    esc="$(sed_replacement "$(exec_quote "$3")")"
    sed -i "s|^Exec=$2\$|Exec=$esc|; s|^Exec=$2 |Exec=$esc |" "$1"
}


# Bounded, regular-file-only read: a fifo catalog/manifest
# would hang the installer forever and a huge one would load
# whole. Oversize refuses outright instead of parsing a
# truncated prefix (a catalog row or manifest id past the cap
# must not silently disappear). Symlink-to-regular is followed,
# as before; the manifest symlink itself is refused by the
# prefix-component guard above.
bounded_read() { # path cap -> stdout; rc1 unusable/oversize
    [[ -f "$1" ]] || return 1
    local size
    size="$(wc -c < "$1" 2>/dev/null | tr -d ' \t')"
    case "$size" in ''|*[!0-9]*) return 1 ;; esac
    [[ "$size" -le "$2" ]] || return 1
    head -c "$2" "$1" 2>/dev/null
}
# An existing manifest this run will read (install union,
# selective-uninstall prune) must be bounded-readable before
# anything is installed or removed.
check_manifest() {
    [[ -e "$MANIFEST" || -L "$MANIFEST" ]] || return 0
    # Selective uninstall rewrites the manifest in place: a
    # hardlinked manifest would truncate the other link.
    if [[ -f "$MANIFEST" && "$(stat -c %h -- "$MANIFEST" 2>/dev/null || echo 1)" != 1 ]]; then
        echo "error: refusing hardlinked manifest '$MANIFEST'" >&2
        exit 1
    fi
    bounded_read "$MANIFEST" 65536 >/dev/null || {
        echo "error: refusing manifest '$MANIFEST' (not a regular file or over 65536 bytes)" >&2
        exit 1
    }
}

# Manifest lines are only ever catalog ids; anything else in a
# hand-edited/planted manifest is dropped on the next union or
# prune instead of being carried forever as a phantom install.
filter_known_ids() { # stdin ids -> stdout, catalog ids only
    grep -xF -f <(printf '%s\n' "${IDS[@]}") || true
}
# Catalog rows, parallel arrays indexed alike.
IDS=() BINARIES=() DISPLAYS=() APP_GROUPS=() CATEGORIES=() COMMENTS=()
NODISPLAY=() GENERICS=() MIMETYPES=() KEYWORDS=() EXECARGS=()
PACKAGES=() TERMINALS=()
CATALOG_TEXT="$(bounded_read "$CATALOG" 262144)" || {
    echo "error: cannot read catalog '$CATALOG' (missing, not a regular file, or over 262144 bytes)" >&2
    exit 1
}
# Tab is IFS whitespace and would collapse the catalog's empty
# MimeType/ExecArgs fields; translate to \037 (unit separator)
# so empty fields survive the read.
SEEN_HEADER=0 CORE_ROWS=0
while IFS=$'\037' read -r id binary display group categories comment \
        nodisplay generic mimetype keywords execargs package terminal; do
    case "$id" in ''|'#'*) continue ;; esac
    # The header is the first data line and names every column
    # in order: a renamed/duplicated/second header means this
    # is not the catalog shape the positional parse assumes.
    if [[ "$SEEN_HEADER" == 0 ]]; then
        if [[ "$id" != id || "$binary" != binary || "$display" != display \
                || "$group" != group || "$categories" != categories \
                || "$comment" != comment || "$nodisplay" != nodisplay \
                || "$generic" != generic || "$mimetype" != mimetype \
                || "$keywords" != keywords || "$execargs" != execargs \
                || "$package" != package || "$terminal" != terminal ]]; then
            echo "error: catalog header must be id/binary/display/group/categories/comment/nodisplay/generic/mimetype/keywords/execargs/package/terminal" >&2
            exit 1
        fi
        SEEN_HEADER=1
        continue
    fi
    if [[ "$id" == id ]]; then
        echo "error: catalog has a second header row" >&2; exit 1
    fi
    # Ids/binaries become path components under the prefix on
    # install AND uninstall (rm): a catalog row spelling
    # ../../etc/cron.d/x must refuse here, not aim those writes
    # and removals outside the prefix. Groups/booleans are the
    # catalog's closed vocabularies; duplicates would make
    # selection and the manifest ambiguous.
    if [[ ! "$id" =~ ^[a-z0-9][a-z0-9-]*$ \
            || ! "$binary" =~ ^[a-z0-9][a-z0-9-]*$ ]]; then
        echo "error: catalog row has unsafe id/binary '$id'/'$binary'" >&2
        exit 1
    fi
    case "$group" in core|apps|tools|shell) ;; *)
        echo "error: catalog row '$id' has unknown group '$group'" >&2
        exit 1 ;;
    esac
    case "$nodisplay" in true|false) ;; *)
        echo "error: catalog row '$id' has bad nodisplay '$nodisplay'" >&2
        exit 1 ;;
    esac
    case "$terminal" in true|false) ;; *)
        echo "error: catalog row '$id' has bad terminal '$terminal'" >&2
        exit 1 ;;
    esac
    # Remaining fields land verbatim in generated .desktop
    # entries (Name/GenericName/Comment/Categories/MimeType/
    # Keywords/Exec): closed shapes only, no control chars,
    # no display that is not a plain shortcut name, execargs
    # only the field codes the catalog checker allows.
    if [[ -z "$display" || -z "$comment" || -z "$generic" \
            || "$display" == *[[:cntrl:]/\\:\*\?\"\<\>\|]* \
            || "$display" == .* || "$display" == *. \
            || "$display" == ' '* || "$display" == *' ' \
            || "$comment" == *[[:cntrl:]]* \
            || "$generic" == *[[:cntrl:]]* ]]; then
        echo "error: catalog row '$id' has unsafe display/comment/generic" >&2
        exit 1
    fi
    if [[ ! "$categories" =~ ^([A-Za-z]+\;)+$ \
            || ! "$keywords" =~ ^([a-z0-9][a-z0-9\ -]*\;)*$ \
            || ! "$mimetype" =~ ^([a-z0-9][a-z0-9+.-]*/[a-z0-9][a-z0-9+.-]*\;)*$ \
            || ! "$package" =~ ^[a-z0-9][a-z0-9-]*$ ]]; then
        echo "error: catalog row '$id' has malformed categories/keywords/mimetype/package" >&2
        exit 1
    fi
    case "$execargs" in ''|%F|%U) ;; *)
        echo "error: catalog row '$id' has bad execargs '$execargs'" >&2
        exit 1 ;;
    esac
    [[ "$group" == core ]] && CORE_ROWS=$((CORE_ROWS + 1))
    for seen in "${IDS[@]:-}"; do
        if [[ "$seen" == "$id" ]]; then
            echo "error: catalog has duplicate id '$id'" >&2; exit 1
        fi
    done
    for seen in "${BINARIES[@]:-}"; do
        if [[ "$seen" == "$binary" ]]; then
            echo "error: catalog has duplicate binary '$binary'" >&2; exit 1
        fi
    done
    for seen in "${DISPLAYS[@]:-}"; do
        if [[ "${seen,,}" == "${display,,}" ]]; then
            echo "error: catalog has duplicate display '$display'" >&2; exit 1
        fi
    done
    IDS+=("$id") BINARIES+=("$binary") DISPLAYS+=("$display")
    APP_GROUPS+=("$group") CATEGORIES+=("$categories") COMMENTS+=("$comment")
    NODISPLAY+=("$nodisplay") GENERICS+=("$generic")
    MIMETYPES+=("$mimetype") KEYWORDS+=("$keywords") EXECARGS+=("$execargs")
    PACKAGES+=("$package") TERMINALS+=("$terminal")
done < <(printf '%s\n' "$CATALOG_TEXT" | tr '\t' '\037')
[[ "${#IDS[@]}" -gt 0 ]] || {
    echo "error: catalog '$CATALOG' has no app rows" >&2; exit 1; }
[[ "$CORE_ROWS" == 1 ]] || {
    echo "error: catalog '$CATALOG' must have exactly one core row (got $CORE_ROWS)" >&2; exit 1; }

icon_asset_name() { # binary -> suite SVG basename (no ext)
    # Per-app icons live in assets/icons/suite/; a few asset names
    # differ from the binary/desktop Icon name they serve.
    case "$1" in
        crabby-devmgr) echo crabby-device-manager ;;
        crabby-diskmgr) echo crabby-disk-management ;;
        crabby-eventviewer) echo crabby-event-viewer ;;
        crabby-wm) echo crabby-window-management ;;
        *) echo "$1" ;;
    esac
}
icon_asset_for() { # binary -> suite SVG basename (no ext), or empty
    local asset
    asset="$(icon_asset_name "$1")"
    [[ -f "$REPO_ROOT/assets/icons/suite/$asset.svg" ]] && echo "$asset"
    return 0
}

index_of() { # id -> index, or fail
    local i
    for i in "${!IDS[@]}"; do
        [[ "${IDS[$i]}" == "$1" ]] && { echo "$i"; return 0; }
    done
    return 1
}

CONTEXT_MENUS=0 UNINSTALL=0 LIST=0 SELECTION="" SELECTED=() POSITIONAL="" SOURCE_DIR=""
add_group() { # group name -> append its ids to SELECTED
    local i
    for i in "${!IDS[@]}"; do
        [[ "${APP_GROUPS[$i]}" == "$1" ]] && SELECTED+=("${IDS[$i]}")
    done
    return 0
}
# Repeated flags/selections are refused rather than silently
# last-won or unioned: a duplicated flag usually means the
# caller spelled a different install than they intended.
seen_selection() {
    [[ -z "$SELECTION" ]] || {
        echo "error: give only one of --suite/--apps" >&2; exit 1; }
}
for arg in "$@"; do
    case "$arg" in
        --context-menus)
            [[ "$CONTEXT_MENUS" == 0 ]] || {
                echo "error: repeated --context-menus" >&2; exit 1; }
            CONTEXT_MENUS=1 ;;
        --uninstall)
            [[ "$UNINSTALL" == 0 ]] || {
                echo "error: repeated --uninstall" >&2; exit 1; }
            UNINSTALL=1 ;;
        --list-apps)
            [[ "$LIST" == 0 ]] || {
                echo "error: repeated --list-apps" >&2; exit 1; }
            LIST=1 ;;
        --help|-h) usage; exit 0 ;;
        --suite|--suite=full)
            seen_selection; SELECTION=suite; add_group apps; add_group tools ;;
        --suite=all)
            seen_selection; SELECTION=suite
            add_group apps; add_group tools; add_group shell ;;
        --suite=apps|--suite=tools|--suite=shell)
            seen_selection; SELECTION=suite; add_group "${arg#--suite=}" ;;
        --apps=*)
            seen_selection; SELECTION=apps
            [[ -n "${arg#--apps=}" ]] || {
                echo "error: --apps needs at least one app id (see --list-apps)" >&2; exit 1; }
            IFS=',' read -ra wanted <<< "${arg#--apps=}"
            for id in "${wanted[@]}"; do
                [[ -n "$id" ]] || {
                    echo "error: empty app id in --apps list" >&2; exit 1; }
                index_of "$id" >/dev/null || {
                    echo "error: unknown app id '$id' (see --list-apps)" >&2; exit 1; }
                SELECTED+=("$id")
            done ;;
        --bin-dir=*)
            [[ -z "$SOURCE_DIR" ]] || {
                echo "error: repeated --bin-dir" >&2; exit 1; }
            SOURCE_DIR="${arg#--bin-dir=}"
            [[ -n "$SOURCE_DIR" ]] || {
                echo "error: --bin-dir needs a directory" >&2; exit 1; } ;;
        --bin-dir) echo "error: use --bin-dir=DIR" >&2; exit 1 ;;
        --*) echo "error: unknown option $arg (see --help)" >&2; exit 1 ;;
        *) [[ -z "$POSITIONAL" ]] || {
               echo "error: unexpected argument $arg" >&2; exit 1; }
           POSITIONAL="$arg" ;;
    esac
done

# Reject combinations that would silently ignore an argument.
if [[ "$UNINSTALL" == 1 && "$LIST" == 1 ]]; then
    echo "error: --uninstall and --list-apps cannot be combined" >&2; exit 1
fi
if [[ -n "$POSITIONAL" && ( "$UNINSTALL" == 1 || "$LIST" == 1 ) ]]; then
    echo "error: a binary path only applies to install, not --uninstall/--list-apps" >&2; exit 1
fi
if [[ "$CONTEXT_MENUS" == 1 && ( "$UNINSTALL" == 1 || "$LIST" == 1 ) ]]; then
    echo "error: --context-menus only applies to install" >&2; exit 1
fi
if [[ -n "$SOURCE_DIR" && ( "$UNINSTALL" == 1 || "$LIST" == 1 ) ]]; then
    echo "error: --bin-dir only applies to install" >&2; exit 1
fi
if [[ -n "$SELECTION" && "$LIST" == 1 ]]; then
    echo "error: --suite/--apps only apply to install/uninstall, not --list-apps" >&2; exit 1
fi

if [[ "$LIST" == 1 ]]; then
    printf '%-14s %-24s %-6s %s\n' ID BINARY GROUP NAME
    for i in "${!IDS[@]}"; do
        printf '%-14s %-24s %-6s %s\n' \
            "${IDS[$i]}" "${BINARIES[$i]}" "${APP_GROUPS[$i]}" "${DISPLAYS[$i]}"
    done
    exit 0
fi

PREFIX="${CRABBY_PREFIX:-$HOME/.local}"
# Uninstall rm's paths under $PREFIX, so refuse prefixes that
# would aim it at system dirs or the caller's cwd: the prefix
# must be absolute, not "/", and free of control characters
# (a newline cannot be represented in a desktop Exec line).
while [[ "$PREFIX" == */ && "$PREFIX" != / ]]; do PREFIX="${PREFIX%/}"; done
case "$PREFIX" in
    /*) ;;
    *) echo "error: CRABBY_PREFIX must be an absolute path (got '$PREFIX')" >&2; exit 1 ;;
esac
# Dot components or doubled slashes could spell a system dir
# past the check below (/tmp/../usr/local, //usr/local).
case "$PREFIX" in
    *//*|*/./*|*/.|*/../*|*/..)
        echo "error: CRABBY_PREFIX must be a plain absolute path (got '$PREFIX')" >&2; exit 1 ;;
esac
refuse_system_prefix() { # path
    case "$1" in
        ""|/|/home|/var|/usr|/usr/*|/etc|/etc/*|/bin|/bin/*|/sbin|/sbin/*|\
/boot|/boot/*|/sys|/sys/*|/proc|/proc/*|/dev|/dev/*|/root|/root/*)
            echo "error: refusing system prefix '$PREFIX' (per-user install; use ~/.local)" >&2; exit 1 ;;
    esac
}
refuse_system_prefix "$PREFIX"
if [[ "$PREFIX" == *[$'\001'-$'\037'$'\177']* ]]; then
    echo "error: CRABBY_PREFIX contains control characters" >&2; exit 1
fi
# A symlinked prefix (or symlinked ancestor of a not-yet-created
# prefix) spells past the check above: a link to /usr/local is
# accepted as spelled, and uninstall then rm's through it into
# the target. Resolve the nearest existing ancestor physically,
# re-check the system list on the resolved path, and refuse an
# existing prefix component that is not a directory.
probe="$PREFIX" suffix=""
while [[ ! -d "$probe" ]]; do
    if [[ -e "$probe" || -L "$probe" ]]; then
        echo "error: CRABBY_PREFIX '$PREFIX' is not a directory" >&2; exit 1
    fi
    suffix="/${probe##*/}$suffix"
    probe="${probe%/*}"
    [[ -n "$probe" ]] || probe="/"
done
resolved="$(cd "$probe" 2>/dev/null && pwd -P)" || resolved=""
if [[ -z "$resolved" ]]; then
    echo "error: cannot resolve CRABBY_PREFIX '$PREFIX'" >&2; exit 1
fi
[[ "$resolved" == / ]] && resolved=""
refuse_system_prefix "$resolved$suffix"
BIN_DIR="$PREFIX/bin"
APP_DIR="$PREFIX/share/applications"
ICON_BASE="$PREFIX/share/icons/hicolor"
MANIFEST="$PREFIX/share/crabbyfiles/installed-apps.txt"
SIZES="16 24 32 48 64 128 256 512"
# The same write/remove-through-a-link aim one level down: a
# symlinked bin/share/... component redirects installs and
# uninstall rm's outside the prefix the user named. Refuse any
# existing symlinked component this script writes or removes
# under (the manifest and its .tmp are truncated/moved over).
for sub in bin share share/applications share/icons \
        share/icons/hicolor share/icons/hicolor/scalable \
        share/icons/hicolor/scalable/apps share/crabbyfiles \
        share/nautilus share/nautilus/scripts share/kio \
        share/kio/servicemenus share/nemo share/nemo/actions; do
    if [[ -L "$PREFIX/$sub" ]]; then
        echo "error: refusing symlinked prefix component '$PREFIX/$sub'" >&2; exit 1
    fi
    # An existing non-directory component (regular file, fifo)
    # would fail mid-install after earlier apps landed.
    if [[ -e "$PREFIX/$sub" && ! -d "$PREFIX/$sub" ]]; then
        echo "error: refusing non-directory prefix component '$PREFIX/$sub'" >&2; exit 1
    fi
done
for sub in share/crabbyfiles/installed-apps.txt \
        share/crabbyfiles/installed-apps.txt.tmp; do
    if [[ -L "$PREFIX/$sub" ]]; then
        echo "error: refusing symlinked prefix component '$PREFIX/$sub'" >&2; exit 1
    fi
done
for size in $SIZES; do
    for sub in "share/icons/hicolor/${size}x${size}" \
            "share/icons/hicolor/${size}x${size}/apps"; do
        if [[ -L "$PREFIX/$sub" ]]; then
            echo "error: refusing symlinked prefix component '$PREFIX/$sub'" >&2; exit 1
        fi
        if [[ -e "$PREFIX/$sub" && ! -d "$PREFIX/$sub" ]]; then
            echo "error: refusing non-directory prefix component '$PREFIX/$sub'" >&2; exit 1
        fi
    done
done

# Dedupe SELECTED, preserving order.
DEDUPED=()
for id in "${SELECTED[@]:-}"; do
    [[ -n "$id" ]] || continue
    case " ${DEDUPED[*]:-} " in *" $id "*) ;; *) DEDUPED+=("$id") ;; esac
done
SELECTED=("${DEDUPED[@]:-}")
# Drop the empty placeholder when nothing was selected.
[[ "${#SELECTED[@]}" == 1 && -z "${SELECTED[0]}" ]] && SELECTED=()

if [[ "$UNINSTALL" == 1 ]]; then
    if [[ -z "$SELECTION" ]]; then
        SELECTED=("${IDS[@]}") # everything known, core included
    fi
    # A selective uninstall reads the manifest to prune it;
    # refuse an unusable one before removing anything. (When
    # core is removed the manifest is deleted unread.)
    case " ${SELECTED[*]} " in
        *" files "*) ;;
        *) check_manifest ;;
    esac
    removed_core=0
    for id in "${SELECTED[@]}"; do
        i="$(index_of "$id")"
        rm -f "$BIN_DIR/${BINARIES[$i]}" "$APP_DIR/${BINARIES[$i]}.desktop"
        [[ "${BINARIES[$i]}" == crabbyfiles ]] ||
            rm -f "$ICON_BASE/scalable/apps/${BINARIES[$i]}.svg"
        [[ "$id" == files ]] && removed_core=1
        echo "removed ${DISPLAYS[$i]}"
    done
    if [[ "$removed_core" == 0 ]]; then
        # Keep the manifest truthful after a selective uninstall:
        # it survives while any suite app (or core) remains
        # installed, even if the old manifest only listed the
        # apps just removed or was missing entirely. Remaining
        # ids = old manifest minus selection, union catalog ids
        # whose binary is still in $BIN_DIR.
        remaining=""
        if [[ -f "$MANIFEST" ]]; then
            manifest_text="$(bounded_read "$MANIFEST" 65536)" || {
                echo "error: cannot read manifest '$MANIFEST'" >&2; exit 1; }
            remaining="$(printf '%s\n' "$manifest_text" \
                | grep -vxF -f <(printf '%s\n' "${SELECTED[@]}") || true)"
        fi
        for i in "${!IDS[@]}"; do
            case " ${SELECTED[*]} " in
                *" ${IDS[$i]} "*) continue ;;
            esac
            if [[ -f "$BIN_DIR/${BINARIES[$i]}" ]]; then
                remaining="${remaining:+$remaining$'\n'}${IDS[$i]}"
            fi
        done
        remaining="$(printf '%s\n' "$remaining" | filter_known_ids | sort -u || true)"
        if [[ -n "$remaining" ]]; then
            mkdir -p "$(dirname "$MANIFEST")"
            printf '%s\n' "$remaining" > "$MANIFEST"
        else
            rm -f "$MANIFEST"
        fi
    fi
    if [[ "$removed_core" == 1 ]]; then
        rm -f "$PREFIX/share/nautilus/scripts/Open in CrabbyFiles"
        rm -f "$PREFIX/share/kio/servicemenus/crabbyfiles.desktop"
        rm -f "$PREFIX/share/nemo/actions/crabbyfiles.nemo_action"
        rm -f "$ICON_BASE/scalable/apps/crabbyfiles.svg"
        for size in $SIZES; do
            rm -f "$ICON_BASE/${size}x${size}/apps/crabbyfiles.png"
        done
        rm -f "$MANIFEST"
        rmdir "$PREFIX/share/crabbyfiles" 2>/dev/null || true
    fi
    refresh_caches
    echo "Uninstalled selection from $PREFIX (settings left alone)"
    exit 0
fi

# Install: core always, plus the selection.
CORE_BINARY="${POSITIONAL:-$REPO_ROOT/target/release/crabbyfiles}"
if [[ -z "$SOURCE_DIR" ]]; then
    if [[ -n "$POSITIONAL" ]]; then
        SOURCE_DIR="$(cd "$(dirname "$POSITIONAL")" && pwd)"
    else
        SOURCE_DIR="$REPO_ROOT/target/release"
    fi
fi
missing=()
# Regular file AND executable: a directory passes -x, and
# install -Dm755 of a directory/fifo would fail or hang after
# earlier apps were already installed (partial install).
[[ -f "$CORE_BINARY" && -x "$CORE_BINARY" ]] ||
    missing+=("crabbyfiles ($CORE_BINARY)")
for id in "${SELECTED[@]:-}"; do
    [[ -n "$id" && "$id" != files ]] || continue
    i="$(index_of "$id")"
    [[ -f "$SOURCE_DIR/${BINARIES[$i]}" && -x "$SOURCE_DIR/${BINARIES[$i]}" ]] ||
        missing+=("${BINARIES[$i]} ($SOURCE_DIR/${BINARIES[$i]})")
done
if [[ "${#missing[@]}" -gt 0 ]]; then
    echo "error: missing binaries, nothing installed:" >&2
    printf '  %s\n' "${missing[@]}" >&2
    echo "Build them first:  cargo build --release" >&2
    echo "Or point at prebuilt binaries with --bin-dir=DIR." >&2
    exit 1
fi

# Source preflight: every file this install copies from must
# be a regular file before anything is installed. A directory
# or fifo desktop/icon/context-menu source would otherwise
# fail or hang mid-install, leaving a partial install. Icons
# that simply do not exist stay optional (shared icon /
# generated PNGs); existing-but-not-regular refuses.
SOURCES=("$SCRIPT_DIR/crabbyfiles.desktop"
         "$REPO_ROOT/assets/icon.svg")
for size in $SIZES; do
    icon="$REPO_ROOT/assets/icons/crabbyfiles-${size}.png"
    if [[ -e "$icon" || -L "$icon" ]]; then
        SOURCES+=("$icon")
    fi
done
for id in "${SELECTED[@]:-}"; do
    [[ -n "$id" && "$id" != files ]] || continue
    i="$(index_of "$id")"
    suite_icon="$REPO_ROOT/assets/icons/suite/$(icon_asset_name "${BINARIES[$i]}").svg"
    if [[ -e "$suite_icon" || -L "$suite_icon" ]]; then
        SOURCES+=("$suite_icon")
    fi
    if [[ "$id" == shell ]]; then
        SOURCES+=("$SCRIPT_DIR/crabby-shell.desktop")
    fi
done
if [[ "$CONTEXT_MENUS" == 1 ]]; then
    SOURCES+=("$SCRIPT_DIR/shell/Open in CrabbyFiles"
              "$SCRIPT_DIR/shell/crabbyfiles-servicemenu.desktop"
              "$SCRIPT_DIR/shell/crabbyfiles.nemo_action")
fi
for src in "${SOURCES[@]}"; do
    if [[ ! -f "$src" ]]; then
        echo "error: install source missing or not a regular file: $src (nothing installed)" >&2
        exit 1
    fi
done

# Destination files: the component guard above covers the
# directories, but a planted symlink at a destination file
# itself (e.g. share/applications/crabby-terminal.desktop)
# would be written through by the generated-desktop redirect
# and the sed -i rewrites. Preflight every file this install
# writes and refuse a symlinked or non-regular destination
# before anything is installed. (Uninstall needs no such
# guard: rm removes the link itself, never its target.)
DESTS=("$BIN_DIR/crabbyfiles" "$APP_DIR/crabbyfiles.desktop"
       "$ICON_BASE/scalable/apps/crabbyfiles.svg"
       "$MANIFEST" "$MANIFEST.tmp")
for size in $SIZES; do
    # Always, not only when the source PNG exists now: missing
    # icons are generated below, after this preflight, and a
    # symlinked destination must refuse before that generation
    # makes the install write through it.
    DESTS+=("$ICON_BASE/${size}x${size}/apps/crabbyfiles.png")
done
for id in "${SELECTED[@]:-}"; do
    [[ -n "$id" && "$id" != files ]] || continue
    i="$(index_of "$id")"
    DESTS+=("$BIN_DIR/${BINARIES[$i]}" "$APP_DIR/${BINARIES[$i]}.desktop")
    [[ -n "$(icon_asset_for "${BINARIES[$i]}")" ]] &&
        DESTS+=("$ICON_BASE/scalable/apps/${BINARIES[$i]}.svg")
done
if [[ "$CONTEXT_MENUS" == 1 ]]; then
    DESTS+=("$PREFIX/share/nautilus/scripts/Open in CrabbyFiles"
            "$PREFIX/share/kio/servicemenus/crabbyfiles.desktop"
            "$PREFIX/share/nemo/actions/crabbyfiles.nemo_action")
fi
for dest in "${DESTS[@]}"; do
    if [[ -L "$dest" || ( -e "$dest" && ! -f "$dest" ) ]]; then
        echo "error: refusing install destination '$dest' (symlink or not a regular file)" >&2
        exit 1
    fi
    # Generated desktops/manifest are written by redirect,
    # which truncates a hardlinked destination's other link
    # outside the prefix.
    if [[ -f "$dest" && "$(stat -c %h -- "$dest" 2>/dev/null || echo 1)" != 1 ]]; then
        echo "error: refusing hardlinked install destination '$dest'" >&2
        exit 1
    fi
done
# The manifest union below reads any previous manifest;
# refuse an oversized one before installing anything.
check_manifest

# Generate PNG icons if they are missing (stdlib-only script).
if [[ ! -f "$REPO_ROOT/assets/icons/crabbyfiles-256.png" ]]; then
    python3 "$REPO_ROOT/tools/make-icon.py"
fi

install -Dm755 "$CORE_BINARY" "$BIN_DIR/crabbyfiles"
install -Dm644 "$SCRIPT_DIR/crabbyfiles.desktop" "$APP_DIR/crabbyfiles.desktop"
# Per-user prefix may not be on the GUI session PATH; point Exec
# (main entry + new-window action) at the installed binary.
rewrite_exec "$APP_DIR/crabbyfiles.desktop" crabbyfiles "$BIN_DIR/crabbyfiles"
install -Dm644 "$REPO_ROOT/assets/icon.svg" "$ICON_BASE/scalable/apps/crabbyfiles.svg"
for size in $SIZES; do
    icon="$REPO_ROOT/assets/icons/crabbyfiles-${size}.png"
    if [[ -f "$icon" ]]; then
        install -Dm644 "$icon" "$ICON_BASE/${size}x${size}/apps/crabbyfiles.png"
    fi
done
echo "installed CrabbyFiles (core)"

for id in "${SELECTED[@]:-}"; do
    [[ -n "$id" && "$id" != files ]] || continue
    i="$(index_of "$id")"
    binary="${BINARIES[$i]}"
    install -Dm755 "$SOURCE_DIR/$binary" "$BIN_DIR/$binary"
    # Per-app icon from assets/icons/suite/ when one exists,
    # installed under the binary name the desktop entry uses;
    # otherwise the shared CrabbyFiles icon.
    icon_asset="$(icon_asset_for "$binary")"
    icon_name=crabbyfiles
    if [[ -n "$icon_asset" ]]; then
        install -Dm644 "$REPO_ROOT/assets/icons/suite/$icon_asset.svg" \
            "$ICON_BASE/scalable/apps/$binary.svg"
        icon_name="$binary"
    fi
    if [[ "$id" == shell && -f "$SCRIPT_DIR/crabby-shell.desktop" ]]; then
        install -Dm644 "$SCRIPT_DIR/crabby-shell.desktop" "$APP_DIR/$binary.desktop"
        rewrite_exec "$APP_DIR/$binary.desktop" crabby-shell "$BIN_DIR/crabby-shell"
        sed -i "s|^Icon=.*|Icon=$icon_name|" "$APP_DIR/$binary.desktop"
    else
        mkdir -p "$APP_DIR"
        {
            echo "[Desktop Entry]"
            echo "Type=Application"
            echo "Version=1.0"
            echo "Name=${DISPLAYS[$i]}"
            echo "GenericName=${GENERICS[$i]}"
            echo "Comment=${COMMENTS[$i]}"
            if [[ -n "${EXECARGS[$i]}" ]]; then
                echo "Exec=$(exec_quote "$BIN_DIR/$binary") ${EXECARGS[$i]}"
            else
                echo "Exec=$(exec_quote "$BIN_DIR/$binary")"
            fi
            echo "Icon=$icon_name"
            echo "Terminal=${TERMINALS[$i]}"
            echo "Categories=${CATEGORIES[$i]}"
            [[ -n "${MIMETYPES[$i]}" ]] && echo "MimeType=${MIMETYPES[$i]}"
            echo "Keywords=crabby;${KEYWORDS[$i]}"
            echo "StartupNotify=true"
            echo "StartupWMClass=$binary"
            # Shell surfaces and headless agent tools are not
            # launched from app menus.
            [[ "${NODISPLAY[$i]}" == true ]] && echo "NoDisplay=true"
            true
        } > "$APP_DIR/$binary.desktop"
    fi
    echo "installed ${DISPLAYS[$i]}"
done

mkdir -p "$(dirname "$MANIFEST")"
# Union with any previous install's manifest: a second selective
# install must not erase the record of the first.
{ echo files; printf '%s\n' "${SELECTED[@]:-}"
  [[ -f "$MANIFEST" ]] && bounded_read "$MANIFEST" 65536; true
} | filter_known_ids | sort -u > "$MANIFEST.tmp"
mv "$MANIFEST.tmp" "$MANIFEST"

if [[ "$CONTEXT_MENUS" == "1" ]]; then
    install -Dm755 "$SCRIPT_DIR/shell/Open in CrabbyFiles" \
        "$PREFIX/share/nautilus/scripts/Open in CrabbyFiles"
    install -Dm644 "$SCRIPT_DIR/shell/crabbyfiles-servicemenu.desktop" \
        "$PREFIX/share/kio/servicemenus/crabbyfiles.desktop"
    install -Dm644 "$SCRIPT_DIR/shell/crabbyfiles.nemo_action" \
        "$PREFIX/share/nemo/actions/crabbyfiles.nemo_action"
    # Point the installed copies at the installed binary (the
    # prefix may not be on the GUI session PATH); the packaged
    # templates stay byte-pinned to shell.rs generation.
    rewrite_exec "$PREFIX/share/kio/servicemenus/crabbyfiles.desktop" \
        crabbyfiles "$BIN_DIR/crabbyfiles"
    nemo_esc="$(sed_replacement "$(exec_quote "$BIN_DIR/crabbyfiles")")"
    sed -i "s|^Exec=\"crabbyfiles\" |Exec=$nemo_esc |" \
        "$PREFIX/share/nemo/actions/crabbyfiles.nemo_action"
    nautilus_path="${BIN_DIR//\'/\'\\\'\'}/crabbyfiles"
    nautilus_esc="$(sed_replacement "$nautilus_path")"
    sed -i "s|exec 'crabbyfiles'|exec '$nautilus_esc'|g" \
        "$PREFIX/share/nautilus/scripts/Open in CrabbyFiles"
    echo "  context menus: Nautilus / Dolphin / Nemo"
fi
refresh_caches

echo "Installed to $PREFIX (manifest: $MANIFEST)"
case ":$PATH:" in
    *":$BIN_DIR:"*) ;;
    *) echo "note: $BIN_DIR is not on your PATH; add it or launch from your app menu." ;;
esac
