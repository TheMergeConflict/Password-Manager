#!/usr/bin/env bash
set -euo pipefail

cd -- "$(dirname -- "${BASH_SOURCE[0]}")"
DB_FILE="${DB_FILE:-vault.db}"
LOG_FILE="${AUDIT_LOG_FILE:-activity.log}"

log_event() {
    local line="$(date '+%Y-%m-%dT%H:%M:%S%z') -- $*"
    umask 077
    if [[ "${AUDIT_QUIET:-0}" == "1" ]]; then
        printf '%s\n' "$line" >> "$LOG_FILE"
    else
        echo "$line" | tee -a "$LOG_FILE"
    fi
    chmod 600 "$LOG_FILE"
}

if [[ "${1:-}" != "watch" ]]; then
    [[ $# -gt 0 ]] || { echo "Usage: bash audit.sh watch | EVENT [DETAILS]" >&2; exit 2; }
    log_event "$@"
    exit
fi

command -v sqlite3 >/dev/null || { echo "sqlite3 is required" >&2; exit 1; }
[[ -f "$DB_FILE" ]] || { echo "Database not found: $DB_FILE" >&2; exit 1; }

sqlite3 -cmd ".timeout 5000" "$DB_FILE" <<'SQL'
CREATE TABLE IF NOT EXISTS __audit (id INTEGER PRIMARY KEY, event TEXT NOT NULL);
DROP TRIGGER IF EXISTS audit_user_i;
DROP TRIGGER IF EXISTS audit_user_u;
DROP TRIGGER IF EXISTS audit_user_d;
DROP TRIGGER IF EXISTS audit_pass_i;
DROP TRIGGER IF EXISTS audit_pass_u;
DROP TRIGGER IF EXISTS audit_pass_d;
CREATE TRIGGER audit_user_i AFTER INSERT ON users BEGIN
 INSERT INTO __audit(event) VALUES('INSERT users '||json_quote(NEW.username)||' '||json_object('salt',NEW.salt,'authHash',NEW.authHash,'epoch',NEW.epoch)); END;
CREATE TRIGGER audit_user_u AFTER UPDATE ON users BEGIN
 INSERT INTO __audit(event) VALUES('UPDATE users '||json_quote(NEW.username)||' old='||json_object('salt',OLD.salt,'authHash',OLD.authHash,'epoch',OLD.epoch)||' new='||json_object('salt',NEW.salt,'authHash',NEW.authHash,'epoch',NEW.epoch)); END;
CREATE TRIGGER audit_user_d AFTER DELETE ON users BEGIN
 INSERT INTO __audit(event) VALUES('DELETE users '||json_quote(OLD.username)||' '||json_object('salt',OLD.salt,'authHash',OLD.authHash,'epoch',OLD.epoch)); END;
CREATE TRIGGER audit_pass_i AFTER INSERT ON passwords BEGIN
 INSERT INTO __audit(event) VALUES('INSERT passwords '||json_quote(NEW.username)||' '||json_quote(NEW.domain)||' '||json_object('encryptedPassword',NEW.encryptedPassword,'iv',NEW.iv,'epoch',NEW.epoch)); END;
CREATE TRIGGER audit_pass_u AFTER UPDATE ON passwords BEGIN
 INSERT INTO __audit(event) VALUES('UPDATE passwords '||json_quote(NEW.username)||' '||json_quote(NEW.domain)||' old='||json_object('encryptedPassword',OLD.encryptedPassword,'iv',OLD.iv,'epoch',OLD.epoch)||' new='||json_object('encryptedPassword',NEW.encryptedPassword,'iv',NEW.iv,'epoch',NEW.epoch)); END;
CREATE TRIGGER audit_pass_d AFTER DELETE ON passwords BEGIN
 INSERT INTO __audit(event) VALUES('DELETE passwords '||json_quote(OLD.username)||' '||json_quote(OLD.domain)||' '||json_object('encryptedPassword',OLD.encryptedPassword,'iv',OLD.iv,'epoch',OLD.epoch)); END;
SQL
chmod 600 "$DB_FILE"

flush_audit() {
    local rows
    rows=$(sqlite3 -cmd ".timeout 5000" -noheader -separator "$(printf '\t')" "$DB_FILE" \
        "DELETE FROM __audit RETURNING id,event;") || return 0
    if [[ -n "$rows" ]]; then
        while IFS=$'\t' read -r id event; do
            log_event "DATABASE_CHANGE -- $event"
        done <<< "$rows"
    fi
}

cleanup_watch() {
    flush_audit
    exit 0
}
trap cleanup_watch TERM INT

while true; do
    flush_audit
    sleep "${POLL_SECONDS:-1}" &
    wait $! 2>/dev/null || true
done
