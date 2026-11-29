# Spike T-200 (docs/spikes/factory.md): shared by spike-worklist and
# spike-stub. Sourced, not run: it is not a script step.
#
# State lives in a private directory outside this checkout:
#   SPIKE_STATE_DIR if the caller sets it, else
#   ${XDG_RUNTIME_DIR:-${TMPDIR:-/tmp}}/spike-t200-<uid>, created mode 0700.
# Either way it must resolve outside the checkout these scripts live in, and be
# a real directory (not a symlink), owned by this user, with no group or other
# access; anything else is refused.
# Counters are plain decimals from 0 to SPIKE_COUNTER_MAX, stored as exactly
# those bytes (no newline); anything else in a state file is refused, not
# guessed at. A caller holds the directory lock (spike_lock) across its read
# and write, and each write stages in a fresh mktemp file before the rename.

SPIKE_COUNTER_MAX=1000
SPIKE_CHECKOUT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../../../.." && pwd -P)"

spike_fail() {
    echo "spike: $*" >&2
    exit 1
}

# Prints the private state directory, creating the default one if needed.
spike_state_dir() {
    local dir real
    if [ -n "${SPIKE_STATE_DIR:-}" ]; then
        dir="$SPIKE_STATE_DIR"
    else
        dir="${XDG_RUNTIME_DIR:-${TMPDIR:-/tmp}}/spike-t200-$(id -u)"
    fi
    # Checked before anything is created: nothing is ever made inside the checkout.
    real="$(realpath -m -- "$dir")" || spike_fail "cannot resolve state directory $dir"
    case "$real/" in
        "$SPIKE_CHECKOUT/"*) spike_fail "state directory $dir is inside the checkout $SPIKE_CHECKOUT" ;;
    esac
    if [ -z "${SPIKE_STATE_DIR:-}" ] && [ ! -e "$dir" ] && [ ! -L "$dir" ]; then
        # A concurrent call may create it first; whoever made it, the checks below decide.
        (umask 077 && mkdir -- "$dir" 2>/dev/null) || [ -e "$dir" ] || spike_fail "cannot create state directory $dir"
    fi
    [ -d "$dir" ] && [ ! -L "$dir" ] || spike_fail "state directory $dir is not a real directory"
    [ -O "$dir" ] || spike_fail "state directory $dir is not owned by this user"
    local mode
    mode="$(stat -c '%a' -- "$dir")" || spike_fail "cannot stat state directory $dir"
    [ "$((8#$mode & 8#077))" -eq 0 ] || spike_fail "state directory $dir is open to others (mode $mode)"
    printf '%s\n' "$dir"
}

# Takes an exclusive lock on the state directory for the rest of this process,
# so concurrent calls read and write counters one at a time. Run it in the
# script's own shell, not in a command substitution.
spike_lock() {
    local dir
    dir="$(spike_state_dir)" || exit 1
    exec {SPIKE_LOCK_FD}<"$dir" || spike_fail "cannot open state directory $dir"
    flock "$SPIKE_LOCK_FD" || spike_fail "cannot lock state directory $dir"
}

# Prints the state file for this run and step: spike_state_file <kind>.
spike_state_file() {
    local run="${PLAYBOOK_RUN_ID:?}" step="${PLAYBOOK_STEP_ID:?}" dir
    [[ "$run" =~ ^[A-Za-z0-9_.-]+$ && "$run" != .* ]] || spike_fail "unexpected run id"
    [[ "$step" =~ ^[A-Za-z0-9_.-]+$ && "$step" != .* ]] || spike_fail "unexpected step id"
    dir="$(spike_state_dir)" || exit 1
    printf '%s/spike-%s-%s-%s\n' "$dir" "$1" "$run" "$step"
}

# Prints the counter in a state file: 0 if the file does not exist.
# The file's raw bytes must be the counter and nothing else: the byte count is
# taken from the file itself, so a trailing newline, a NUL or extra content
# (which a command substitution would drop) makes the counts differ.
spike_read_counter() {
    local file="$1" size value
    if [ ! -e "$file" ] && [ ! -L "$file" ]; then
        echo 0
        return
    fi
    [ -f "$file" ] && [ ! -L "$file" ] || spike_fail "state file $file is not a regular file"
    size="$(stat -c '%s' -- "$file")" || spike_fail "cannot stat state file $file"
    [ "$size" -ge 1 ] && [ "$size" -le 4 ] || spike_fail "state file $file does not hold a counter ($size bytes)"
    value="$(head -c 5 -- "$file")" || spike_fail "cannot read state file $file"
    # A dropped byte shortens the value; a non-digit byte fails the pattern below.
    [ "${#value}" -eq "$size" ] || spike_fail "state file $file does not hold a counter"
    [[ "$value" =~ ^(0|[1-9][0-9]{0,3})$ ]] || spike_fail "state file $file does not hold a counter"
    [ "$value" -le "$SPIKE_COUNTER_MAX" ] || spike_fail "state file $file counter $value is above $SPIKE_COUNTER_MAX"
    echo "$value"
}

# Writes a counter to a state file, replacing it atomically. The staging file
# is a fresh mktemp file (created exclusively, mode 0600) next to the target,
# so no fixed staging path exists to be raced or pre-planted.
spike_write_counter() {
    local file="$1" value="$2" staging
    [ "$value" -le "$SPIKE_COUNTER_MAX" ] || spike_fail "counter $value is above $SPIKE_COUNTER_MAX"
    staging="$(mktemp -- "$file.XXXXXXXX")" || spike_fail "cannot stage state file $file"
    if ! printf '%s' "$value" >"$staging" || ! mv -f -- "$staging" "$file"; then
        rm -f -- "$staging"
        spike_fail "cannot write state file $file"
    fi
}

# Prints the step report line: spike_report <outcome> <summary> <output name> <output value>.
# JSON is built by an encoder, never by pasting strings together.
spike_report() {
    python3 -I -c 'import json, sys
outcome, summary, name, value = sys.argv[1:5]
print(json.dumps({"outcome": outcome, "summary": summary, "outputs": {name: value}}))' "$@"
}
