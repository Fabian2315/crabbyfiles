#!/bin/sh
# Verify a release directory against its SHA256SUMS.txt.
# Usage: verify-release.sh <release-dir> [SHA256SUMS.txt name]
# Checks every listed file exists and hashes match, and warns about
# files present but not listed. Read-only.
set -u

# Exactly one or two arguments, never silently ignored: a typoed
# extra argument must not verify a different thing than asked.
if [ "$#" -lt 1 ] || [ "$#" -gt 2 ]; then
  echo "usage: verify-release.sh <release-dir> [sums-file]" >&2
  exit 2
fi
dir=$1
# A symlinked release dir verifies some other directory than the
# one named; refuse it (strip trailing slashes first, which
# would make -L follow the link).
while [ "$dir" != "/" ] && [ "${dir%/}" != "$dir" ]; do dir=${dir%/}; done
if [ -L "$dir" ]; then
  echo "verify-release: $dir is a symlink; verify the real release dir" >&2
  exit 2
fi
if [ -z "$dir" ] || [ ! -d "$dir" ]; then
  echo "usage: verify-release.sh <release-dir> [sums-file]" >&2
  exit 2
fi
sums_name=${2:-SHA256SUMS.txt}
# The sums file lives inside the release dir: a path-shaped name
# (../, sub/dir, absolute) would read outside it.
case "$sums_name" in
  ''|.|..|*/*|*\\*|*[[:cntrl:]]*)
    echo "verify-release: sums-file must be a bare filename inside the release dir" >&2
    exit 2 ;;
esac
sums="$dir/$sums_name"
# The sums file must be a regular file inside the release dir: a
# symlinked sums file would verify against content outside it.
if [ -L "$sums" ] || [ ! -f "$sums" ]; then
  echo "verify-release: $sums not found or not a regular file" >&2
  exit 2
fi
# Bounded read, at parity with generate-sha256sums.py
# (MAX_SUMS_BYTES): prove the sums file fits the 1 MiB cap by
# reading cap+1 bytes before the parse loop reads it whole. An
# oversized sums file (or one huge line) must refuse whole,
# never parse a truncated prefix that could hide a mismatched
# or unlisted asset past the cap.
sums_bytes=$(head -c 1048577 "$sums" 2>/dev/null | wc -c | tr -d ' \t')
case "$sums_bytes" in ''|*[!0-9]*) sums_bytes=1048577 ;; esac
if [ "$sums_bytes" -gt 1048576 ]; then
  echo "verify-release: $sums is larger than 1048576 bytes; refusing" >&2
  exit 2
fi

if command -v sha256sum >/dev/null 2>&1; then
  hash_cmd="sha256sum"
elif command -v shasum >/dev/null 2>&1; then
  hash_cmd="shasum -a 256"
else
  echo "verify-release: neither sha256sum nor shasum found" >&2
  exit 2
fi

fail=0
listed=""
listed_lower=""
entries=0
# Parse strictly, at parity with generate-sha256sums.py: a sums
# file that generator would refuse to write or --check must not
# verify here. CRLF endings and uppercase hashes (Windows
# tooling) are normalized; everything else malformed fails.
cr=$(printf '\r')
while IFS= read -r line || [ -n "$line" ]; do
  # Strip one trailing CR (CRLF from Windows tooling) only:
  # deleting every CR laundered a CR inside the hash/name
  # into a valid-looking line the generator would refuse.
  line=${line%"$cr"}
  case "$line" in ''|'#'*) continue ;; esac
  expected=$(printf '%s' "$line" | cut -c1-64 | tr 'A-F' 'a-f')
  sep=$(printf '%s' "$line" | cut -c65-66)
  name=$(printf '%s' "$line" | cut -c67-)
  case "$expected" in *[!0-9a-f]*|'')
    echo "MALFORMED (unparseable sums line)"; fail=1; continue ;;
  esac
  [ ${#expected} -eq 64 ] || { echo "MALFORMED (unparseable sums line)"; fail=1; continue; }
  case "$sep" in '  '|' *') ;; *)
    echo "MALFORMED (unparseable sums line)"; fail=1; continue ;;
  esac
  # Closed charset, at parity with the generator: a glob-shaped
  # listed name (*.zip) is a pattern in the duplicate/unlisted
  # case scans below and would hide stray assets. The sums file
  # listing itself is likewise malformed, never a self-proof.
  case "$name" in ''|.|..|-*|*[!A-Za-z0-9._+-]*)
    echo "MALFORMED (bad asset name)"; fail=1; continue ;;
  esac
  if [ "$name" = "$sums_name" ]; then
    echo "MALFORMED (sums file lists itself)"; fail=1; continue
  fi
  # Entry cap before the duplicate scan: a release lists dozens
  # of assets, and the listed-set scan is quadratic in entries.
  entries=$((entries + 1))
  if [ "$entries" -gt 1024 ]; then
    echo "verify-release: $sums lists more than 1024 assets; refusing" >&2
    fail=1
    break
  fi
  case " $listed " in
    *" $name "*) echo "DUPLICATE $name"; fail=1; continue ;;
  esac
  # Case-folded duplicates collide on the case-insensitive
  # filesystems most downloaders extract on; the generator
  # refuses them, so the verifier must not pass them either.
  name_lower=$(printf '%s' "$name" | tr 'A-Z' 'a-z')
  case " $listed_lower " in
    *" $name_lower "*)
      echo "DUPLICATE $name (differs only by case)"; fail=1; continue ;;
  esac
  listed="$listed $name"
  listed_lower="$listed_lower $name_lower"
  # A symlinked (or non-regular) asset is not in the release dir:
  # hashing through the link would pass a dir that ships dangling.
  if [ -L "$dir/$name" ]; then
    echo "SYMLINK  $name"
    fail=1
    continue
  fi
  if [ ! -f "$dir/$name" ]; then
    echo "MISSING  $name"
    fail=1
    continue
  fi
  # A zero-byte asset hashes to the well-known empty digest and
  # would verify cleanly; the generator refuses empty assets.
  if [ ! -s "$dir/$name" ]; then
    echo "EMPTY    $name (zero-byte release asset)"
    fail=1
    continue
  fi
  actual=$($hash_cmd "$dir/$name" | awk '{print $1}')
  if [ "$actual" = "$expected" ]; then
    echo "OK       $name"
  else
    echo "MISMATCH $name (expected $expected, got $actual)"
    fail=1
  fi
done < "$sums"

if [ "$entries" -eq 0 ]; then
  echo "verify-release: $sums lists no assets; refusing vacuous pass" >&2
  fail=1
fi

# Dotfiles too: an unlisted .hidden file or .fifo in the release
# dir is present-but-unaccounted, exactly like a visible stray.
for path in "$dir"/* "$dir"/.[!.]* "$dir"/..?*; do
  # Never echo a control-char filename raw into the report
  # (terminal escape injection from a planted asset name).
  base=${path##*/}
  case "$base" in
    *[[:cntrl:]]*)
      echo "UNLISTED (control-char filename not in $sums_name)"
      fail=1; continue ;;
  esac
  # Symlinks (even dangling) and non-regular entries are present in
  # the dir and must be accounted for, never silently skipped.
  if [ -L "$path" ]; then
    [ "$base" = "$sums_name" ] && continue
    case " $listed " in
      *" $base "*) ;;
      *) echo "UNLISTED $base (symlink not in $sums_name)"; fail=1 ;;
    esac
    continue
  fi
  [ -e "$path" ] || continue
  if [ ! -f "$path" ]; then
    echo "UNLISTED $base (not a regular file)"
    fail=1
    continue
  fi
  [ "$base" = "$sums_name" ] && continue
  case " $listed " in
    *" $base "*) ;;
    *) echo "UNLISTED $base (present but not in $sums_name)"; fail=1 ;;
  esac
done

if [ "$fail" -ne 0 ]; then
  echo "verify-release: FAILED for $dir" >&2
  exit 1
fi
echo "verify-release: all listed assets match $sums_name in $dir"
