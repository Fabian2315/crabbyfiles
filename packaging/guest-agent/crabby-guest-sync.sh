#!/bin/sh
# crabby-guest-sync — guest-side seam sync loop for
# crabby-guest-agent (Leap 8 compat).
#
# The agent binary itself never spawns a display tool: it
# serves operator-maintained seam files. This script is that
# operator, packaged: it runs the agent's native X11/EWMH
# or Wayland enumerators or pipes real enumerator output
# (wmctrl/swaymsg/hyprctl) into `crabby-guest-agent feed`,
# reads the clipboard natively over X11/Wayland or pipes
# real clipboard-reader output (xclip/xsel/wl-paste) into
# `crabby-guest-agent clipboard --from`, and applies
# host-originated seam changes with the matching clipboard
# writer (for x11/wayland, a background agent process owns
# the selection and serves the seam bytes, replaced
# whenever the seam changes, like `xclip -i` staying
# resident). All parsing, caps, and atomic 0600 seam writes stay
# in the Rust producers; this script only moves bytes between
# fixed argv commands (no eval, no shell-quoted plans are
# executed — the apply plan is validated, then the writer is
# invoked directly with fixed arguments).
#
# Window control: host focus/close requests land in
# $state_dir/window-control.seam (daemon-written, seq-numbered
# under a session header). Each cycle applies new requests
# natively via the agent for the x11 feed (EWMH client
# messages, no wmctrl needed), with wmctrl for the wmctrl
# feed (both ids are the X window id), or with swaymsg
# (sway feed, id is the con_id). Native Wayland handle ids
# are connection-local, so wayland-feed requests apply
# title-matched instead: the id is resolved to its exact
# title in the windows feed and the agent activates/closes
# only a unique exact title match (zero/duplicate matches
# refused inside the agent, still rc0; an id absent from
# the feed or with an empty title is counted unapplied,
# never guessed at). Hyprland feed ids are folded 64-bit
# addresses, so hyprland-feed requests apply title-matched
# the same way: the id is resolved to its exact feed title
# and the agent re-reads `hyprctl clients -j`, acting only
# on a unique exact title match (dispatching by address;
# zero/duplicate matches refused inside the agent, still
# rc0; absent id / empty title counted unapplied, never
# guessed at). Best effort: the host confirms via the
# focus/close announcements that follow; live Hyprland
# guest proof is still owed.
#
# Drag-drop is names only: each cycle the agent syncs the
# watched drop dir ($state_dir/drag-drop/drop — files placed
# there are offered to the host by base name) into the seam
# outbox and writes host offers to
# $state_dir/drag-drop/received.names. No real file-manager
# drag events are captured or claimed; file contents never
# move through this seam, and names are never printed here.
#
# Echo safety: a private copy of the last applied seam is
# kept in the state dir. A seam that differs from it was
# written by the host and is applied; clipboard intake that
# merely reproduces the last applied bytes is not written
# back to the seam, so host -> guest -> host cannot loop.
#
# Dry run is the default for a single cycle report; --once
# performs one sync cycle, --loop repeats. Clipboard
# contents are never printed (byte counts only).
set -u
umask 077

usage() {
    cat <<'EOF'
usage: crabby-guest-sync.sh [--once | --loop] [--state-dir DIR]
                            [--feed wayland|x11|wmctrl|sway|hyprland|none]
                            [--clipboard wayland|x11|xclip|xsel|wl|none]
                            [--drag-drop watch|none] [--window-control apply|none]
                            [--interval-ms N] [--agent-bin PATH]
                            [--execute]

  --once           one sync cycle (default)
  --loop           repeat until SIGTERM/SIGINT
  --state-dir DIR  seam state (default $XDG_RUNTIME_DIR/crabby-guest,
                   else /tmp/crabby-guest-$USER); created 0700,
                   symlinked state dirs are refused
  --feed SRC       enumerator (default: auto-detect sway/hyprland/
                   wayland/x11 from the session environment;
                   wayland and x11 are the agent's native
                   enumerators, no swaymsg/wmctrl needed, and
                   report real focus)
  --clipboard TOOL clipboard source (default: wayland native
                   data-control client on Wayland, x11 native
                   selection client on X11, else xclip,
                   else xsel; wl pipes wl-paste/wl-copy)
  --drag-drop MODE watch (default): sync the watched drop dir
                   drag-drop/drop into the drag-drop seam by
                   name each cycle; none disables it
  --window-control MODE
                   apply (default): apply host focus/close
                   requests from window-control.seam;
                   x11 feed applies natively via the
                   agent (EWMH client messages, no
                   wmctrl needed), wayland feed applies
                   natively title-matched (handle ids
                   are connection-local; duplicates
                   refused by the agent), hyprland feed
                   applies title-matched via the agent
                   (feed ids are folded addresses; the
                   agent re-reads hyprctl clients and
                   dispatches by address on a unique
                   exact title match), wmctrl feed
                   via wmctrl, sway via swaymsg;
                   absent id / empty title counted
                   unapplied, never guessed;
                   none disables it
  --interval-ms N  loop interval, 100..60000 (default 1000)
  --agent-bin PATH crabby-guest-agent binary (default: PATH lookup)
  --execute        actually sync; without it, print the plan only

Tool binary overrides (absolute paths, for non-standard guests
and tests): CRABBY_GUEST_WMCTRL_BIN, CRABBY_GUEST_SWAYMSG_BIN,
CRABBY_GUEST_HYPRCTL_BIN, CRABBY_GUEST_XCLIP_BIN,
CRABBY_GUEST_XSEL_BIN, CRABBY_GUEST_WL_PASTE_BIN,
CRABBY_GUEST_WL_COPY_BIN.
EOF
}

# Log text carries paths, CLI arguments, and bounded
# excerpts of tool stderr: none of it may inject terminal
# escapes or forged log lines into the journal.
sanitize() { printf '%s' "$1" | tr '\000-\010\012-\037\177' '?'; }
die() { echo "crabby-guest-sync: $(sanitize "$*")" >&2; exit 1; }
usage_die() { echo "crabby-guest-sync: $(sanitize "$*")" >&2; exit 2; }
log() { echo "crabby-guest-sync: $(sanitize "$*")" >&2; }

# Canonical absolute paths only: empty, dot, and dot-dot
# components let a named root escape to a different one
# (/tmp/a/../state, //state), and a shallow root would
# chmod a directory the operator never meant to privatize.
path_die() {
    if [ "$1" = usage ]; then usage_die "$2"; else die "$2"; fi
}
check_path_components() {
    # $1 = path, $2 = label, $3 = min depth, $4 = usage|die
    case $1 in /*) ;; *) path_die "$4" "$2 must be an absolute path" ;; esac
    case $1 in */) path_die "$4" "$2 has a trailing slash: $1" ;; esac
    rest=${1#/}; depth=0
    while [ -n "$rest" ]; do
        case $rest in
            */*) comp=${rest%%/*}; rest=${rest#*/} ;;
            *) comp=$rest; rest= ;;
        esac
        case $comp in
            ''|.|..)
                path_die "$4" "$2 has a non-canonical component: $1" ;;
        esac
        depth=$((depth + 1))
    done
    [ "$depth" -ge "$3" ] || path_die "$4" "$2 is too shallow: $1"
}
# No component may be a symlink: checking only the leaf
# lets a planted parent link redirect the state dir or a
# tool binary outside the named root.
check_no_symlink_components() {
    # $1 = path, $2 = label
    rest=${1#/}; acc=
    while [ -n "$rest" ]; do
        case $rest in
            */*) comp=${rest%%/*}; rest=${rest#*/} ;;
            *) comp=$rest; rest= ;;
        esac
        acc=$acc/$comp
        if [ -L "$acc" ]; then
            die "$2 component $acc is a symlink; refusing"
        fi
    done
}

mode=once
state_dir=
feed_src=
clip_tool=
drag_drop=watch
window_control=apply
interval_ms=1000
agent_bin=${CRABBY_GUEST_AGENT_BIN:-}
execute=0
help=0
seen=
while [ $# -gt 0 ]; do
    arg=$1; shift
    case " $seen " in *" $arg "*) usage_die "$arg given twice" ;; esac
    case $arg in
        --once|--loop|--execute|--help|-h)
            seen="$seen $arg"
            case $arg in
                --once) mode=once ;;
                --loop) mode=loop ;;
                --execute) execute=1 ;;
                --help|-h) help=1 ;;
            esac
            ;;
        --state-dir|--feed|--clipboard|--drag-drop|--window-control|--interval-ms|--agent-bin)
            seen="$seen $arg"
            [ $# -ge 1 ] || usage_die "$arg needs a value"
            val=$1; shift
            case $arg in
                --state-dir) state_dir=$val ;;
                --feed) feed_src=$val ;;
                --clipboard) clip_tool=$val ;;
                --drag-drop) drag_drop=$val ;;
                --window-control) window_control=$val ;;
                --interval-ms) interval_ms=$val ;;
                --agent-bin) agent_bin=$val ;;
            esac
            ;;
        *) usage_die "unknown argument $arg" ;;
    esac
done
case " $seen " in *" --once "*)
    case " $seen " in *" --loop "*) usage_die "--once and --loop are mutually exclusive" ;; esac ;;
esac
case $interval_ms in
    ''|*[!0-9]*|0*)
        usage_die "--interval-ms needs an integer 100..60000" ;;
esac
[ ${#interval_ms} -le 5 ] \
    || usage_die "--interval-ms needs an integer 100..60000"
[ "$interval_ms" -ge 100 ] && [ "$interval_ms" -le 60000 ] \
    || usage_die "--interval-ms needs an integer 100..60000"
case $feed_src in ''|wayland|x11|wmctrl|sway|hyprland|none) ;; *)
    usage_die "--feed needs wayland, x11, wmctrl, sway, hyprland, or none" ;; esac
case $clip_tool in ''|wayland|x11|xclip|xsel|wl|none) ;; *)
    usage_die "--clipboard needs wayland, x11, xclip, xsel, wl, or none" ;; esac
case $drag_drop in watch|none) ;; *)
    usage_die "--drag-drop needs watch or none" ;; esac
case $window_control in apply|none) ;; *)
    usage_die "--window-control needs apply or none" ;; esac
# Help is honored only after every argument validated:
# --help --bogus and --once --loop --help are usage errors,
# not a successful help print masking them.
if [ "$help" -eq 1 ]; then usage; exit 0; fi

# Auto-detect from the session environment. Detection only
# picks which fixed command runs; nothing from the
# environment is ever executed as a command string.
if [ -z "$feed_src" ]; then
    if [ -n "${SWAYSOCK:-}" ]; then feed_src=sway
    elif [ -n "${HYPRLAND_INSTANCE_SIGNATURE:-}" ]; then feed_src=hyprland
    elif [ -n "${WAYLAND_DISPLAY:-}" ]; then feed_src=wayland
    elif [ -n "${DISPLAY:-}" ]; then feed_src=x11
    else feed_src=none; fi
fi
if [ -z "$clip_tool" ]; then
    if [ -n "${WAYLAND_DISPLAY:-}" ]; then clip_tool=wayland
    elif [ -n "${DISPLAY:-}" ]; then clip_tool=x11
    elif command -v xclip >/dev/null 2>&1; then clip_tool=xclip
    elif command -v xsel >/dev/null 2>&1; then clip_tool=xsel
    else clip_tool=none; fi
fi
if [ -z "$state_dir" ]; then
    if [ -n "${XDG_RUNTIME_DIR:-}" ]; then
        state_dir=$XDG_RUNTIME_DIR/crabby-guest
    else
        state_dir=/tmp/crabby-guest-${USER:-guest}
    fi
fi
check_path_components "$state_dir" "--state-dir" 2 usage
if [ -z "$agent_bin" ]; then
    agent_bin=$(command -v crabby-guest-agent 2>/dev/null || true)
fi

feed_file=$state_dir/windows.feed
seam_file=$state_dir/clipboard.seam
applied_file=$state_dir/clipboard.applied
refused_file=$state_dir/clipboard.refused
intake_file=$state_dir/clipboard.intake
drag_dir=$state_dir/drag-drop
control_file=$state_dir/window-control.seam
control_applied_file=$state_dir/window-control.applied
drop_dir=$drag_dir/drop

if [ "$execute" -eq 0 ]; then
    echo "dry run: state dir $state_dir"
    echo "feed: $feed_src -> $feed_file"
    echo "clipboard: $clip_tool <-> $seam_file"
    echo "drag-drop: $drag_drop <-> $drag_dir (drop dir $drop_dir, names only)"
    echo "window-control: $window_control <- $control_file (feed $feed_src)"
    echo "agent binary: ${agent_bin:-not found on PATH}"
    echo "mode: $mode (interval ${interval_ms}ms)"
    echo "re-run with --execute to sync"
    exit 0
fi

[ -n "$agent_bin" ] || die "crabby-guest-agent not found (pass --agent-bin)"
check_path_components "$agent_bin" "--agent-bin" 2 die
check_no_symlink_components "$agent_bin" "agent binary"
[ -f "$agent_bin" ] && [ -x "$agent_bin" ] \
    || die "agent binary $agent_bin is not an executable file"

# State dir: private, never through a symlink. The
# component walk runs before mkdir/chmod: creating and
# privatizing a directory through a planted parent link
# first and refusing afterwards still wrote outside the
# named root.
check_no_symlink_components "$state_dir" "state dir"
if [ -e "$state_dir" ] && [ ! -d "$state_dir" ]; then
    die "state dir $state_dir is not a directory; refusing"
fi
if [ ! -d "$state_dir" ]; then
    mkdir -p "$state_dir" 2>/dev/null || die "cannot create state dir $state_dir"
fi
check_no_symlink_components "$state_dir" "state dir"
chmod 700 "$state_dir" 2>/dev/null || die "cannot chmod 700 $state_dir"
for f in "$feed_file" "$seam_file" "$applied_file" "$refused_file" "$intake_file" \
         "$state_dir/.feed.raw" "$state_dir/.feed.err" "$state_dir/.apply.err" \
         "$state_dir/.clip.raw" "$state_dir/.clip.err" \
         "$state_dir/.drag.err" "$control_file" "$control_applied_file" \
         "$control_applied_file.tmp" "$state_dir/.control.snapshot" \
         "$state_dir/.serve.err"; do
    if [ -L "$f" ]; then die "$f is a symlink; refusing"; fi
    if [ -e "$f" ] && [ ! -f "$f" ]; then die "$f is not a regular file; refusing"; fi
done

# Drag-drop seam + watched drop dir: same private,
# never-through-a-symlink rules as the state dir. The state
# dir component walk above covers every parent; check the
# two components below it (seam, then drop) explicitly.
if [ "$drag_drop" = watch ]; then
    for d in "$drag_dir" "$drop_dir"; do
        if [ -L "$d" ]; then
            die "drag-drop dir $d is a symlink; refusing"
        fi
        if [ -e "$d" ] && [ ! -d "$d" ]; then
            die "drag-drop dir $d is not a directory; refusing"
        fi
        if [ ! -d "$d" ]; then
            mkdir "$d" 2>/dev/null || die "cannot create drag-drop dir $d"
            [ ! -L "$d" ] \
                || die "drag-drop dir $d became a symlink; refusing"
        fi
        chmod 700 "$d" 2>/dev/null || die "cannot chmod 700 $d"
    done
fi

tool_bin() {
    # $1 = override value, $2 = default name. Overrides must
    # be absolute executable regular files (never symlinks);
    # defaults resolve through PATH at exec time.
    if [ -n "$1" ]; then
        check_path_components "$1" "tool override" 2 die
        check_no_symlink_components "$1" "tool override"
        [ -f "$1" ] && [ -x "$1" ] \
            || die "tool override $1 is not an executable regular file"
        printf '%s' "$1"
    else
        printf '%s' "$2"
    fi
}
wmctrl_bin=$(tool_bin "${CRABBY_GUEST_WMCTRL_BIN:-}" wmctrl)
swaymsg_bin=$(tool_bin "${CRABBY_GUEST_SWAYMSG_BIN:-}" swaymsg)
hyprctl_bin=$(tool_bin "${CRABBY_GUEST_HYPRCTL_BIN:-}" hyprctl)
xclip_bin=$(tool_bin "${CRABBY_GUEST_XCLIP_BIN:-}" xclip)
xsel_bin=$(tool_bin "${CRABBY_GUEST_XSEL_BIN:-}" xsel)
wl_paste_bin=$(tool_bin "${CRABBY_GUEST_WL_PASTE_BIN:-}" wl-paste)
wl_copy_bin=$(tool_bin "${CRABBY_GUEST_WL_COPY_BIN:-}" wl-copy)

# Startup checks do not cover a loop: a seam/temp path
# swapped for a symlink or FIFO mid-loop would be followed
# by redirections, cp, and cmp (clipboard seam symlink =
# file contents served to the host). Re-check every cycle
# and refuse the cycle, keeping last state.
check_seam_files() {
    for f in "$feed_file" "$seam_file" "$applied_file" \
             "$refused_file" "$intake_file" \
             "$state_dir/.feed.raw" "$state_dir/.feed.err" \
             "$state_dir/.apply.err" "$state_dir/.clip.raw" \
             "$state_dir/.clip.err" "$state_dir/.drag.err" \
             "$control_file" "$control_applied_file" \
             "$control_applied_file.tmp" \
             "$state_dir/.control.snapshot" \
             "$state_dir/.serve.err"; do
        if [ -L "$f" ]; then
            log "$f is a symlink; refusing cycle"
            return 1
        fi
        if [ -e "$f" ] && [ ! -f "$f" ]; then
            log "$f is not a regular file; refusing cycle"
            return 1
        fi
    done
    if [ "$drag_drop" = watch ]; then
        for d in "$drag_dir" "$drop_dir"; do
            if [ -L "$d" ]; then
                log "drag-drop dir $d is a symlink; refusing cycle"
                return 1
            fi
            if [ -e "$d" ] && [ ! -d "$d" ]; then
                log "drag-drop dir $d is not a directory; refusing cycle"
                return 1
            fi
        done
    fi
    return 0
}

# Atomic private copy: cp onto a destination swapped for a
# symlink truncates the link target, and a crash mid-cp
# leaves a truncated echo-suppression copy. Copy to a
# private temp, chmod, rename over the destination (a
# symlink destination is replaced, never followed; a
# directory destination is refused, not copied into).
copy_private() {
    if [ -L "$1" ] || [ ! -f "$1" ]; then return 1; fi
    if [ -d "$2" ] && [ ! -L "$2" ]; then return 1; fi
    copy_tmp=$2.tmp.$$
    if [ -L "$copy_tmp" ]; then return 1; fi
    if [ -e "$copy_tmp" ] && [ ! -f "$copy_tmp" ]; then
        return 1
    fi
    rm -f "$copy_tmp" || return 1
    cp "$1" "$copy_tmp" && chmod 600 "$copy_tmp" \
        && mv "$copy_tmp" "$2" \
        || { rm -f "$copy_tmp"; return 1; }
}

sync_feed() {
    [ "$feed_src" = none ] && return 0
    if [ "$feed_src" = x11 ] || [ "$feed_src" = wayland ]; then
        # Native enumeration: the agent reads the display
        # itself; no enumerator output to pipe.
        "$agent_bin" feed --from "$feed_src" --out "$feed_file" --execute \
            >/dev/null 2>"$state_dir/.feed.err"
        rc=$?
        if [ $rc -ne 0 ]; then
            log "feed sync failed (rc=$rc), keeping last feed: $(head -c 200 "$state_dir/.feed.err" 2>/dev/null)"
            rm -f "$state_dir/.feed.err"
            return 1
        fi
        rm -f "$state_dir/.feed.err"
        return 0
    fi
    case $feed_src in
        wmctrl)   "$wmctrl_bin" -l ;;
        sway)     "$swaymsg_bin" -t get_tree ;;
        hyprland) "$hyprctl_bin" clients -j ;;
    esac >"$state_dir/.feed.raw" 2>/dev/null
    if [ $? -ne 0 ]; then
        log "enumerator failed, keeping last feed"
        rm -f "$state_dir/.feed.raw"
        return 1
    fi
    "$agent_bin" feed --from "$feed_src" --input "$state_dir/.feed.raw" \
        --out "$feed_file" --execute >/dev/null 2>"$state_dir/.feed.err"
    rc=$?
    rm -f "$state_dir/.feed.raw"
    if [ $rc -ne 0 ]; then
        # Keep the last good feed; the daemon keeps announcing
        # it. Report the producer's first error line only.
        log "feed sync failed (rc=$rc), keeping last feed: $(head -c 200 "$state_dir/.feed.err" 2>/dev/null)"
        rm -f "$state_dir/.feed.err"
        return 1
    fi
    rm -f "$state_dir/.feed.err"
    return 0
}

serve_pid=
stop_serve() {
    if [ -n "$serve_pid" ]; then
        kill "$serve_pid" 2>/dev/null || true
        serve_pid=
    fi
}

seam_is_png() {
    # PNG magic, first 8 bytes. Anything else is treated as
    # text; the Rust apply-plan validation has already
    # refused binary/control payloads before we get here.
    magic=$(head -c 8 "$seam_file" 2>/dev/null | od -An -tx1 | tr -d ' \n')
    [ "$magic" = 89504e470d0a1a0a ]
}

apply_seam() {
    # Validate through the Rust bridge first (caps, format,
    # xsel+PNG refusal); its printed plan is never executed.
    if ! "$agent_bin" clipboard --apply "$clip_tool" --seam "$seam_file" \
            >/dev/null 2>"$state_dir/.apply.err"; then
        log "clipboard apply refused, seam kept: $(head -c 200 "$state_dir/.apply.err" 2>/dev/null)"
        rm -f "$state_dir/.apply.err"
        copy_private "$seam_file" "$refused_file" \
            || log "cannot record refused seam; will retry"
        return 1
    fi
    rm -f "$state_dir/.apply.err"
    case $clip_tool in
        x11|wayland)
            # Native apply: a background agent process owns
            # the selection and serves the seam bytes
            # (bounded window; replaced on the next seam
            # change, and stopped when guest intake takes
            # the clipboard back). In --once mode it
            # outlives this script, like xclip -i forking
            # into the background.
            stop_serve
            "$agent_bin" clipboard --apply "$clip_tool" --seam "$seam_file" \
                --serve-secs 86400 --execute \
                >/dev/null 2>"$state_dir/.serve.err" &
            serve_pid=$!
            sleep 0.2 2>/dev/null || sleep 1
            if ! kill -0 "$serve_pid" 2>/dev/null; then
                log "clipboard serve failed to start: $(head -c 200 "$state_dir/.serve.err" 2>/dev/null)"
                serve_pid=
                return 1
            fi
            ;;
        xclip)
            if seam_is_png; then
                "$xclip_bin" -selection clipboard -t image/png -i <"$seam_file"
            else
                "$xclip_bin" -selection clipboard -i <"$seam_file"
            fi
            ;;
        xsel)
            "$xsel_bin" --clipboard --input <"$seam_file"
            ;;
        wl)
            if seam_is_png; then
                "$wl_copy_bin" --type image/png <"$seam_file"
            else
                "$wl_copy_bin" <"$seam_file"
            fi
            ;;
    esac
    rc=$?
    if [ $rc -ne 0 ]; then
        log "clipboard writer failed (rc=$rc); will retry next cycle"
        return 1
    fi
    copy_private "$seam_file" "$applied_file" || {
        log "cannot record applied seam; will retry next cycle"
        return 1
    }
    rm -f "$refused_file"
    return 0
}

publish_intake() {
    # Publish a validated intake file to the seam only on
    # real change that is not our own echo.
    if [ -f "$applied_file" ] && cmp -s "$intake_file" "$applied_file"; then
        : # echo of what we just applied; do not write back
    elif [ -f "$seam_file" ] && cmp -s "$intake_file" "$seam_file"; then
        : # unchanged
    else
        # The guest took the clipboard: our serve process
        # must release CLIPBOARD before the seam moves on.
        stop_serve
        if [ -d "$seam_file" ] && [ ! -L "$seam_file" ]; then
            log "clipboard seam is a directory; refusing publish"
            rc=1
            return 1
        fi
        if [ "$clip_tool" = x11 ] || [ "$clip_tool" = wayland ]; then
            # Intake was already validated by the native
            # read; publish by rename within the state dir.
            mv "$intake_file" "$seam_file" \
                && chmod 600 "$seam_file" \
                || { rc=1; return 1; }
        else
            "$agent_bin" clipboard --from "$clip_tool" \
                --input "$intake_file" --out "$seam_file" --execute \
                >/dev/null 2>&1 || { rc=1; return 1; }
        fi
        # Our own intake is now the known seam content. A
        # failed applied-copy loses echo suppression, so it
        # is a cycle failure, never silent success.
        copy_private "$seam_file" "$applied_file" || {
            log "cannot record published seam as applied"
            rc=1
            return 1
        }
        rm -f "$refused_file"
    fi
}

native_intake() {
    # Guest -> host for the native tools: intake current
    # clipboard to a private temp seam via the Rust bridge
    # (validation + caps), publish only on real change.
    if "$agent_bin" clipboard --from "$clip_tool" \
            --out "$intake_file" --execute \
            >/dev/null 2>"$state_dir/.clip.err"; then
        publish_intake || rc=1
    elif grep -q "no CLIPBOARD\|no Wayland selection\|refused the conversion\|intake is empty" \
            "$state_dir/.clip.err" 2>/dev/null; then
        : # nothing copied / no owner: not an error
    else
        log "clipboard intake refused, seam kept: $(head -c 200 "$state_dir/.clip.err" 2>/dev/null)"
        rc=1
    fi
    rm -f "$state_dir/.clip.err"
}

sync_clipboard() {
    [ "$clip_tool" = none ] && return 0
    rc=0
    # Serve liveness (native tools): if the background serve
    # process died after a successful apply (display
    # disconnect, owner race), the seam bytes silently stop
    # being served. Intake first in that case — if the guest
    # copied something new, that wins and clears the pid;
    # only re-apply when intake shows echo/empty/no-owner.
    if { [ "$clip_tool" = x11 ] || [ "$clip_tool" = wayland ]; } \
            && [ -n "$serve_pid" ] \
            && ! kill -0 "$serve_pid" 2>/dev/null \
            && [ -f "$seam_file" ] && [ -f "$applied_file" ] \
            && cmp -s "$seam_file" "$applied_file"; then
        log "clipboard serve process exited; checking guest clipboard before re-applying seam"
        native_intake
        if [ -n "$serve_pid" ]; then
            serve_pid=
            apply_seam || rc=1
        fi
        return $rc
    fi
    # Host -> guest first: a seam differing from the last
    # applied copy (and not already refused) is host-written.
    if [ -f "$seam_file" ]; then
        if [ ! -f "$applied_file" ] || ! cmp -s "$seam_file" "$applied_file"; then
            if [ ! -f "$refused_file" ] || ! cmp -s "$seam_file" "$refused_file"; then
                apply_seam || rc=1
            fi
        fi
    fi
    if [ "$clip_tool" = x11 ] || [ "$clip_tool" = wayland ]; then
        native_intake
        return $rc
    fi
    case $clip_tool in
        xclip) "$xclip_bin" -selection clipboard -o ;;
        xsel)  "$xsel_bin" --clipboard --output ;;
        wl)    "$wl_paste_bin" --no-newline ;;
    esac >"$state_dir/.clip.raw" 2>/dev/null
    reader_rc=$?
    if [ $reader_rc -ne 0 ]; then
        if [ -s "$state_dir/.clip.raw" ] \
                || [ $reader_rc -ge 126 ]; then
            log "clipboard reader failed (rc=$reader_rc); seam kept"
            rm -f "$state_dir/.clip.raw"
            return 1
        fi
        # Empty + failure: no selection owner, not an error.
        rm -f "$state_dir/.clip.raw"
        return $rc
    fi
    if [ ! -s "$state_dir/.clip.raw" ]; then
        rm -f "$state_dir/.clip.raw"
        return $rc
    fi
    if "$agent_bin" clipboard --from "$clip_tool" \
            --input "$state_dir/.clip.raw" --out "$intake_file" --execute \
            >/dev/null 2>"$state_dir/.clip.err"; then
        publish_intake || rc=1
    else
        log "clipboard intake refused, seam kept: $(head -c 200 "$state_dir/.clip.err" 2>/dev/null)"
        rc=1
    fi
    rm -f "$state_dir/.clip.raw" "$state_dir/.clip.err"
    return $rc
}

sync_drag_drop() {
    [ "$drag_drop" = watch ] || return 0
    # Re-check per cycle: a seam/drop dir swapped for a
    # symlink mid-loop must not be followed; keep the last
    # offer and let the loop continue.
    if [ -L "$drag_dir" ] || [ -L "$drop_dir" ] \
            || [ ! -d "$drag_dir" ] || [ ! -d "$drop_dir" ]; then
        log "drag-drop dir is not a plain directory; refusing, keeping last offer"
        return 1
    fi
    # One names-only pass in the Rust producer: drop dir
    # names -> seam outbox offer/clear, seam inbox ->
    # received.names. Its stdout is counts only and is
    # discarded; names/contents are never printed here.
    "$agent_bin" drag-drop --dir "$drag_dir" \
        --sync-drop "$drop_dir" --execute \
        >/dev/null 2>"$state_dir/.drag.err"
    rc=$?
    if [ $rc -ne 0 ]; then
        log "drag-drop sync failed (rc=$rc), keeping last offer: $(head -n 1 "$state_dir/.drag.err" 2>/dev/null | head -c 200)"
        rm -f "$state_dir/.drag.err"
        return 1
    fi
    rm -f "$state_dir/.drag.err"
    return 0
}


sync_window_control() {
    [ "$window_control" = apply ] || return 0
    if [ ! -e "$control_file" ] && [ ! -L "$control_file" ]; then
        return 0
    fi
    # Present but not a plain regular file (symlink, FIFO,
    # directory swapped in mid-loop) is not "absent".
    if [ -L "$control_file" ] || [ ! -f "$control_file" ]; then
        log "window-control seam is a symlink; refusing"
        return 1
    fi
    # Snapshot once, privately: validating pass 1 and
    # applying pass 2 against the live file lets a rewrite
    # between passes apply unvalidated requests, or apply
    # a new session while recording the old one (replay).
    snapshot_file=$state_dir/.control.snapshot
    size=$(wc -c <"$control_file" 2>/dev/null | tr -d ' ')
    case $size in ''|*[!0-9]*) log "window-control seam unreadable"; return 1 ;; esac
    if [ "$size" -gt 16384 ]; then
        log "window-control seam over size cap; refusing whole"
        return 1
    fi
    copy_private "$control_file" "$snapshot_file" || {
        log "window-control seam unreadable; refusing whole"
        return 1
    }
    size=$(wc -c <"$snapshot_file" 2>/dev/null | tr -d ' ')
    case $size in ''|*[!0-9]*) log "window-control seam unreadable"; rm -f "$snapshot_file"; return 1 ;; esac
    if [ "$size" -gt 16384 ]; then
        log "window-control seam over size cap; refusing whole"
        rm -f "$snapshot_file"
        return 1
    fi
    sync_window_control_snapshot "$snapshot_file"
    snapshot_rc=$?
    rm -f "$snapshot_file"
    return $snapshot_rc
}

sync_window_control_snapshot() {
    applied_session=; applied_seq=0
    if [ -e "$control_applied_file" ] \
            || [ -L "$control_applied_file" ]; then
        # Malformed applied state fails closed: resetting
        # it to zero replays focus/close requests, and an
        # oversized seq silently skips every request rc0.
        applied_extra=; applied_extra_line=
        if [ -L "$control_applied_file" ] \
                || [ ! -f "$control_applied_file" ]; then
            log "window-control applied state malformed; refusing whole"
            return 1
        fi
        applied_size=$(wc -c <"$control_applied_file" 2>/dev/null | tr -d ' ')
        case $applied_size in
            ''|*[!0-9]*)
                log "window-control applied state malformed; refusing whole"
                return 1 ;;
        esac
        if [ "$applied_size" -gt 128 ]; then
            log "window-control applied state malformed; refusing whole"
            return 1
        fi
        { read -r applied_session applied_seq applied_extra || true
          if read -r applied_extra_line; then
              applied_extra=extra
          fi
        } <"$control_applied_file"
        case $applied_session in
            ''|*[!A-Za-z0-9-]*)
                log "window-control applied state malformed; refusing whole"
                return 1 ;;
        esac
        case $applied_seq in
            ''|*[!0-9]*|0?*)
                log "window-control applied state malformed; refusing whole"
                return 1 ;;
        esac
        if [ -n "$applied_extra" ] \
                || [ ${#applied_session} -gt 64 ] \
                || [ ${#applied_seq} -gt 9 ]; then
            log "window-control applied state malformed; refusing whole"
            return 1
        fi
    fi
    # Pass 1 validates the whole seam; nothing is applied
    # from a malformed file. Pass 2 applies new requests.
    session=; last_seq=0; applied=0; unapplied=0; failed=0
    for pass in 1 2; do
        seen_session=; seen_seq=0
        while IFS= read -r line || [ -n "$line" ]; do
            case $line in
                '#session '*)
                    [ -z "$seen_session" ] || { log "window-control seam malformed; refusing whole"; return 1; }
                    seen_session=${line#'#session '}
                    case $seen_session in ''|*[!A-Za-z0-9-]*) log "window-control seam malformed; refusing whole"; return 1 ;; esac
                    [ ${#seen_session} -le 64 ] || { log "window-control seam malformed; refusing whole"; return 1; }
                    ;;
                '')
                    log "window-control seam malformed; refusing whole"; return 1 ;;
                *)
                    [ -n "$seen_session" ] || { log "window-control seam malformed; refusing whole"; return 1; }
                    seq=${line%%	*}; rest=${line#*	}
                    action=${rest%%	*}; wid=${rest#*	}
                    case $seq in ''|*[!0-9]*|0*) log "window-control seam malformed; refusing whole"; return 1 ;; esac
                    case $wid in ''|*[!0-9]*|0*) log "window-control seam malformed; refusing whole"; return 1 ;; esac
                    [ ${#seq} -le 9 ] && [ ${#wid} -le 10 ] || { log "window-control seam malformed; refusing whole"; return 1; }
                    [ "$wid" -le 4294967295 ] || { log "window-control seam malformed; refusing whole"; return 1; }
                    case $action in focus|close) ;; *) log "window-control seam malformed; refusing whole"; return 1 ;; esac
                    [ "$seq" -gt "$seen_seq" ] || { log "window-control seam malformed; refusing whole"; return 1; }
                    seen_seq=$seq
                    [ "$pass" -eq 2 ] || continue
                    [ "$seq" -gt "$applied_seq" ] || continue
                    case $feed_src in
                        x11)
                            # Native apply: the agent sends
                            # the EWMH client message itself.
                            # rc0 counts applied even when
                            # the agent refused an unknown
                            # window id inside (still rc0);
                            # the host confirms via the
                            # announcements that follow.
                            "$agent_bin" window-control --apply x11 --request "$action:$wid" --execute >/dev/null 2>&1
                            ;;
                        wmctrl)
                            hex=$(printf '0x%x' "$wid")
                            if [ "$action" = focus ]; then
                                "$wmctrl_bin" -i -a "$hex" >/dev/null 2>&1
                            else
                                "$wmctrl_bin" -i -c "$hex" >/dev/null 2>&1
                            fi
                            ;;
                        sway)
                            if [ "$action" = focus ]; then
                                "$swaymsg_bin" "[con_id=$wid] focus" >/dev/null 2>&1
                            else
                                "$swaymsg_bin" "[con_id=$wid] kill" >/dev/null 2>&1
                            fi
                            ;;
                        wayland)
                            # Native apply, title-matched:
                            # handle ids are connection-
                            # local, so resolve wid to its
                            # exact feed title (id<TAB>title
                            # [<TAB>focused]; titles carry
                            # spaces but no tabs) and let
                            # the agent match a unique exact
                            # title. Absent id / empty title
                            # is counted unapplied, never
                            # guessed; rc0 counts applied
                            # even when the agent refused a
                            # zero/duplicate title match.
                            title=
                            if [ -f "$feed_file" ] && [ ! -L "$feed_file" ]; then
                                title=$(awk -F '\t' -v wid="$wid" \
                                    '($1 "") == (wid "") { count++; found = $2 } END { if (count == 1) print found }' \
                                    "$feed_file" 2>/dev/null)
                            fi
                            if [ -z "$title" ]; then
                                unapplied=$((unapplied + 1)); continue
                            fi
                            "$agent_bin" window-control --apply wayland --request "$action:$wid" --title "$title" --execute >/dev/null 2>&1
                            ;;
                        hyprland)
                            # Title-matched apply via the
                            # agent: feed ids are folded
                            # 64-bit addresses, so resolve
                            # wid to its exact feed title
                            # (id<TAB>title [<TAB>focused];
                            # titles carry spaces but no
                            # tabs) and let the agent
                            # re-read `hyprctl clients -j`
                            # and dispatch focuswindow/
                            # closewindow by address only
                            # on a unique exact title
                            # match. Absent id / empty
                            # title is counted unapplied,
                            # never guessed; rc0 counts
                            # applied even when the agent
                            # refused a zero/duplicate
                            # title match.
                            title=
                            if [ -f "$feed_file" ] && [ ! -L "$feed_file" ]; then
                                title=$(awk -F '\t' -v wid="$wid" \
                                    '($1 "") == (wid "") { count++; found = $2 } END { if (count == 1) print found }' \
                                    "$feed_file" 2>/dev/null)
                            fi
                            if [ -z "$title" ]; then
                                unapplied=$((unapplied + 1)); continue
                            fi
                            "$agent_bin" window-control --apply hyprland --request "$action:$wid" --title "$title" --hyprctl-bin "$hyprctl_bin" --execute >/dev/null 2>&1
                            ;;
                        *)
                            unapplied=$((unapplied + 1)); continue ;;
                    esac
                    if [ $? -eq 0 ]; then
                        applied=$((applied + 1))
                    else
                        failed=$((failed + 1))
                    fi
                    ;;
            esac
        done <"$1"
        [ -n "$seen_session" ] || { log "window-control seam malformed; refusing whole"; return 1; }
        if [ "$pass" -eq 1 ]; then
            session=$seen_session; last_seq=$seen_seq
            if [ "$session" != "$applied_session" ]; then
                applied_seq=0
            fi
        elif [ "$seen_session" != "$session" ] \
                || [ "$seen_seq" -ne "$last_seq" ]; then
            log "window-control seam changed during apply; refusing whole"
            return 1
        fi
    done
    # Advance past everything seen this cycle (best effort:
    # failed/unapplied requests are counted and logged, not
    # retried forever; the host confirms via announcements).
    if [ "$session" != "$applied_session" ] || [ "$last_seq" -gt "$applied_seq" ]; then
        applied_tmp=$control_applied_file.tmp.$$
        if [ -L "$applied_tmp" ] \
                || { [ -e "$applied_tmp" ] && [ ! -f "$applied_tmp" ]; } \
                || { [ -d "$control_applied_file" ] \
                     && [ ! -L "$control_applied_file" ]; }; then
            log "window-control applied-state write failed"
            return 1
        fi
        rm -f "$applied_tmp"
        printf '%s %s\n' "$session" "$last_seq" >"$applied_tmp" \
            && chmod 600 "$applied_tmp" \
            && mv "$applied_tmp" "$control_applied_file" \
            || { rm -f "$applied_tmp"; log "window-control applied-state write failed"; return 1; }
    fi
    if [ "$unapplied" -gt 0 ]; then
        log "window-control: $unapplied request(s) unapplied (feed $feed_src: id does not map to a control target)"
    fi
    if [ "$failed" -gt 0 ]; then
        log "window-control: $failed request(s) failed in control tool"
        return 1
    fi
    return 0
}

cycle() {
    rc=0
    check_seam_files || return 1
    sync_feed || rc=1
    sync_clipboard || rc=1
    sync_drag_drop || rc=1
    sync_window_control || rc=1
    return $rc
}

if [ "$mode" = once ]; then
    cycle
    exit $?
fi

trap 'stop_serve; exit 0' TERM INT
interval_s=$(printf '%d.%03d' $((interval_ms / 1000)) $((interval_ms % 1000)))
while :; do
    cycle || true
    sleep "$interval_s" &
    wait $! 2>/dev/null || exit 0
done
