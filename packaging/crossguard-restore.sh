#!/bin/sh
# Restore the last ruleset that ConfirmApply persisted. This is a boot helper, not
# a second policy-apply API: it refuses without a matching checksum and asks the
# kernel parser before loading.
#
# If the artifact is missing or invalid, the helper installs a minimal fail-closed
# table instead of leaving the host unfiltered. The emergency table keeps SSH and
# loopback management reachable, drops all forwarding, and lets an operator fix
# the artifact from the console.
set -u
umask 077

NFT="${1:-/usr/sbin/nft}"
FILE="${2:-/var/lib/crossguard/applied.nft}"
SUM="$FILE.sha256"
NEXT="$FILE.next"
NEXT_SUM="$FILE.sha256.next"
NEXT_CONFIRMED="$FILE.confirmed"
TARGET="$FILE"
TARGET_SUM="$SUM"
RECOVER=""

hash_of() {
    sha256sum "$1" | awk '{print $1}'
}

fail_closed() {
    reason="$1"
    echo "crossguard-restore: FAIL-CLOSED: $reason" >&2
    tmp=$(mktemp /tmp/cg-restore-emergency.XXXXXX) || exit 2
    cat >"$tmp" <<'EOF'
destroy table inet cg
table inet cg {
    chain input {
        type filter hook input priority filter; policy drop;
        iifname "lo" accept
        ct state established,related accept
        tcp dport 22 accept
        icmp type echo-request accept
    }
    chain forward {
        type filter hook forward priority filter; policy drop;
    }
    chain output {
        type filter hook output priority filter; policy accept;
    }
}
EOF
    if ! "$NFT" --check --file "$tmp"; then
        echo "crossguard-restore: emergency ruleset failed nft --check" >&2
        rm -f "$tmp"
        exit 2
    fi
    if ! "$NFT" --file "$tmp"; then
        echo "crossguard-restore: emergency ruleset failed to load" >&2
        rm -f "$tmp"
        exit 2
    fi
    rm -f "$tmp"
    exit 1
}

# A crash after disarm but before promote leaves a fully staged .next pair. It is
# the candidate the kernel was running, and ConfirmApply only stages after the
# probe passed. Prefer it over the older applied.nft on the next boot.
if [ -s "$NEXT" ] && [ -s "$NEXT_SUM" ] && [ -s "$NEXT_CONFIRMED" ]; then
    expected=$(awk '{print $1}' "$NEXT_SUM")
    actual=$(hash_of "$NEXT")
    if [ "$expected" = "$actual" ]; then
        TARGET="$NEXT"
        TARGET_SUM="$NEXT_SUM"
        RECOVER="1"
        echo "crossguard-restore: recovering staged ruleset $NEXT" >&2
    else
        echo "crossguard-restore: staged ruleset checksum mismatch; ignoring $NEXT" >&2
    fi
fi

if [ ! -s "$TARGET" ]; then
    fail_closed "no confirmed ruleset at $TARGET"
fi
if [ ! -s "$TARGET_SUM" ]; then
    fail_closed "checksum missing: $TARGET_SUM"
fi

cd "$(dirname "$TARGET")" || fail_closed "cannot enter $(dirname "$TARGET")"
if [ "$RECOVER" = "1" ]; then
    if ! sha256sum "$TARGET" >/dev/null 2>&1; then
        fail_closed "cannot hash staged ruleset $TARGET"
    fi
    expected=$(awk '{print $1}' "$TARGET_SUM")
    actual=$(hash_of "$TARGET")
    if [ "$expected" != "$actual" ]; then
        fail_closed "staged checksum mismatch for $TARGET"
    fi
else
    if ! sha256sum -c "$(basename "$TARGET_SUM")" >/dev/null; then
        fail_closed "checksum mismatch for $TARGET"
    fi
fi
if ! "$NFT" --check --file "$TARGET"; then
    fail_closed "nft --check rejected $TARGET"
fi
if ! "$NFT" --file "$TARGET"; then
    fail_closed "nft --file failed for $TARGET"
fi
if [ "$RECOVER" = "1" ]; then
    # Make the recovered candidate the next boot's durable artifact. The load has
    # already succeeded; a failed rename is reported but does not undo the live
    # ruleset.
    if mv -f "$TARGET" "$FILE" && printf '%s  %s\n' "$(hash_of "$FILE")" "$(basename "$FILE")" >"$SUM.tmp" && mv -f "$SUM.tmp" "$SUM"; then
        rm -f "$NEXT_SUM" "$NEXT" "$NEXT_CONFIRMED"
    else
        echo "crossguard-restore: WARNING: recovered ruleset was loaded but could not be promoted" >&2
    fi
fi
echo "crossguard-restore: loaded $TARGET"
