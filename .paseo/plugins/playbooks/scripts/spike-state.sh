# Spike T-200 (docs/spikes/factory.md): shared by spike-worklist and
# spike-stub. Sourced, not run: it is not a script step.
#
# State lives in a private directory, never in the checkout:
#   SPIKE_STATE_DIR if the caller sets it, else
#   ${XDG_RUNTIME_DIR:-${TMPDIR:-/tmp}}/spike-t200-<uid>, created mode 0700.
# Either way it must be a real directory (not a symlink), owned by this user,
# with no group or other access; anything else is refused.
# Counters are plain decimals from 0 to SPIKE_COUNTER_MAX; anything else in a
# state file is refused, not guessed at.

SPIKE_COUNTER_MAX=1000

spike_fail() {
    echo "spike: $*" >&2
    exit 1
}

# Prints the private state directory, creating the default one if needed.
spike_state_dir() {
    local dir
    if [ -n "${SPIKE_STATE_DIR:-}" ]; then
        dir="$SPIKE_STATE_DIR"
    else
        dir="${XDG_RUNTIME_DIR:-${TMPDIR:-/tmp}}/spike-t200-$(id -u)"
        if [ ! -e "$dir" ] && [ ! -L "$dir" ]; then
            (umask 077 && mkdir -- "$dir") || spike_fail "cannot create state directory $dir"
        fi
    fi
    [ -d "$dir" ] && [ ! -L "$dir" ] || spike_fail "state directory $dir is not a real directory"
    [ -O "$dir" ] || spike_fail "state directory $dir is not owned by this user"
    local mode
    mode="$(stat -c '%a' -- "$dir")" || spike_fail "cannot stat state directory $dir"
    [ "$((8#$mode & 8#077))" -eq 0 ] || spike_fail "state directory $dir is open to others (mode $mode)"
    printf '%s\n' "$dir"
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
spike_read_counter() {
    local file="$1" value
    if [ ! -e "$file" ] && [ ! -L "$file" ]; then
        echo 0
        return
    fi
    [ -f "$file" ] && [ ! -L "$file" ] || spike_fail "state file $file is not a regular file"
    value="$(head -c 16 -- "$file")" || spike_fail "cannot read state file $file"
    [[ "$value" =~ ^(0|[1-9][0-9]{0,3})$ ]] || spike_fail "state file $file does not hold a counter"
    [ "$value" -le "$SPIKE_COUNTER_MAX" ] || spike_fail "state file $file counter $value is above $SPIKE_COUNTER_MAX"
    echo "$value"
}

# Writes a counter to a state file, replacing it atomically.
spike_write_counter() {
    local file="$1" value="$2"
    [ "$value" -le "$SPIKE_COUNTER_MAX" ] || spike_fail "counter $value is above $SPIKE_COUNTER_MAX"
    (umask 077 && printf '%s' "$value" >"$file.new") || spike_fail "cannot write state file $file"
    mv -f -- "$file.new" "$file" || spike_fail "cannot write state file $file"
}

# Prints the step report line: spike_report <outcome> <summary> <output name> <output value>.
# JSON is built by an encoder, never by pasting strings together.
spike_report() {
    python3 -I -c 'import json, sys
outcome, summary, name, value = sys.argv[1:5]
print(json.dumps({"outcome": outcome, "summary": summary, "outputs": {name: value}}))' "$@"
}
