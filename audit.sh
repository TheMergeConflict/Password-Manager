#!/usr/bin/env bash
set -euo pipefail

cd -- "$(dirname -- "${BASH_SOURCE[0]}")"
DB_FILE="${DB_FILE:-vault.db}"
LOG_FILE="${AUDIT_LOG_FILE:-activity.log}"

log_event() {
    local line="$(date '+%Y-%m-%dT%H:%M:%S%z') -- $*"
    umask 077
    echo "$line" | tee -a "$LOG_FILE"
    chmod 600 "$LOG_FILE"
}

# Preserve the existing event-logging interface used by Makefile/TUI callers.
if [[ "${1:-}" != "watch" ]]; then
    [[ $# -gt 0 ]] || { echo "Usage: bash audit.sh watch | EVENT [DETAILS]" >&2; exit 2; }
    log_event "$@"
    exit
fi

command -v sqlite3 >/dev/null || { echo "sqlite3 is required" >&2; exit 1; }
[[ -f "$DB_FILE" ]] || { echo "Database not found: $DB_FILE" >&2; exit 1; }

# Changes are queued in the database so the watcher can append them to a file.
sqlite3 "$DB_FILE" <<'SQL'
CREATE TABLE IF NOT EXISTS __audit (id INTEGER PRIMARY KEY, event TEXT NOT NULL);
CREATE TRIGGER IF NOT EXISTS audit_user_i AFTER INSERT ON users BEGIN
 INSERT INTO __audit(event) VALUES('INSERT users '||json(NEW.username)||' '||json_object('salt',NEW.salt,'authHash',NEW.authHash,'epoch',NEW.epoch)); END;
CREATE TRIGGER IF NOT EXISTS audit_user_u AFTER UPDATE ON users BEGIN
 INSERT INTO __audit(event) VALUES('UPDATE users '||json(NEW.username)||' old='||json_object('salt',OLD.salt,'authHash',OLD.authHash,'epoch',OLD.epoch)||' new='||json_object('salt',NEW.salt,'authHash',NEW.authHash,'epoch',NEW.epoch)); END;
CREATE TRIGGER IF NOT EXISTS audit_user_d AFTER DELETE ON users BEGIN
 INSERT INTO __audit(event) VALUES('DELETE users '||json(OLD.username)||' '||json_object('salt',OLD.salt,'authHash',OLD.authHash,'epoch',OLD.epoch)); END;
CREATE TRIGGER IF NOT EXISTS audit_pass_i AFTER INSERT ON passwords BEGIN
 INSERT INTO __audit(event) VALUES('INSERT passwords '||json(NEW.username)||' '||json(NEW.domain)||' '||json_object('encryptedPassword',NEW.encryptedPassword,'iv',NEW.iv,'epoch',NEW.epoch)); END;
CREATE TRIGGER IF NOT EXISTS audit_pass_u AFTER UPDATE ON passwords BEGIN
 INSERT INTO __audit(event) VALUES('UPDATE passwords '||json(NEW.username)||' '||json(NEW.domain)||' old='||json_object('encryptedPassword',OLD.encryptedPassword,'iv',OLD.iv,'epoch',OLD.epoch)||' new='||json_object('encryptedPassword',NEW.encryptedPassword,'iv',NEW.iv,'epoch',NEW.epoch)); END;
CREATE TRIGGER IF NOT EXISTS audit_pass_d AFTER DELETE ON passwords BEGIN
 INSERT INTO __audit(event) VALUES('DELETE passwords '||json(OLD.username)||' '||json(OLD.domain)||' '||json_object('encryptedPassword',OLD.encryptedPassword,'iv',OLD.iv,'epoch',OLD.epoch)); END;
SQL
chmod 600 "$DB_FILE"

while true; do
    rows=$(sqlite3 -noheader -separator "$(printf '\t')" "$DB_FILE" \
        "SELECT id,event FROM __audit ORDER BY id;")
    if [[ -n "$rows" ]]; then
        last_id=
        while IFS=$'\t' read -r id event; do
            log_event "DATABASE_CHANGE -- $event"
            last_id="$id"
        done <<< "$rows"
        sqlite3 "$DB_FILE" "DELETE FROM __audit WHERE id <= $last_id;"
    fi
    sleep "${POLL_SECONDS:-1}"
done
