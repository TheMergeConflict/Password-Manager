#!/usr/bin/env bash

set -euo pipefail

SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
DB_FILE="${DB_FILE:-$SCRIPT_DIR/vault.db}"

sql_text() {
    local s="$1"
    local hex="" i byte LC_ALL=C
    for ((i = 0; i < ${#s}; i++)); do
        printf -v byte '%02X' "'${s:i:1}"
        hex+="$byte"
    done
    printf "CAST(X'%s' AS TEXT)" "$hex"
}

init_db() {
    sqlite3 "$DB_FILE" <<'EOF' || return 1
.timeout 5000
PRAGMA foreign_keys = ON;

CREATE TABLE IF NOT EXISTS users (
    username TEXT PRIMARY KEY NOT NULL,
    salt TEXT NOT NULL,
    authHash TEXT NOT NULL,
    epoch INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS passwords (
    username TEXT NOT NULL,
    domain TEXT NOT NULL,
    encryptedPassword TEXT NOT NULL,
    iv TEXT NOT NULL,
    epoch INTEGER NOT NULL,
    PRIMARY KEY (username, domain),
    FOREIGN KEY (username) REFERENCES users(username) ON DELETE CASCADE
);
EOF
    chmod 600 "$DB_FILE"
}

# user functions

addUser() {
    local username="${1:?Username required}"
    local salt="${2:?Salt required}"
    local authHash="${3:?AuthHash required}"
    local epoch="${4:-$(date +%s)}"
    [[ "$epoch" =~ ^[0-9]+$ ]] || { echo "Invalid epoch: $epoch" >&2; return 1; }

    local u_sql s_sql h_sql
    u_sql=$(sql_text "$username")
    s_sql=$(sql_text "$salt")
    h_sql=$(sql_text "$authHash")

    sqlite3 "$DB_FILE" \
        -cmd ".timeout 5000" \
        -cmd "PRAGMA foreign_keys = ON;" \
        "INSERT INTO users (username, salt, authHash, epoch) VALUES ($u_sql, $s_sql, $h_sql, $epoch);"
}

getUser() {
    local username="${1:?Username required}"
    local result u_sql
    u_sql=$(sql_text "$username")

    result=$(sqlite3 "$DB_FILE" \
        -cmd ".timeout 5000" \
        "SELECT salt, authHash FROM users WHERE username = $u_sql;")

    if [[ -z "$result" ]]; then
        return 1
    fi 

    echo "$result"
}

# password functions

addPassword() {
    local username="${1:?Username required}"
    local domain="${2:?Domain required}"
    local encPass="${3:?Encrypted password required}"
    local iv="${4:?IV required}"
    local epoch="${5:-$(date +%s)}"
    [[ "$epoch" =~ ^[0-9]+$ ]] || { echo "Invalid epoch: $epoch" >&2; return 1; }

    local u_sql d_sql p_sql iv_sql
    u_sql=$(sql_text "$username")
    d_sql=$(sql_text "$domain")
    p_sql=$(sql_text "$encPass")
    iv_sql=$(sql_text "$iv")

    sqlite3 "$DB_FILE" \
        -cmd ".timeout 5000" \
        -cmd "PRAGMA foreign_keys = ON;" \
        "INSERT INTO passwords (username, domain, encryptedPassword, iv, epoch)
         VALUES ($u_sql, $d_sql, $p_sql, $iv_sql, $epoch)
         ON CONFLICT(username, domain) DO UPDATE SET
             encryptedPassword = excluded.encryptedPassword,
             iv = excluded.iv,
             epoch = excluded.epoch;"
}

getPassword() {
    local username="${1:?Username required}"
    local domain="${2:?Domain required}"
    local result u_sql d_sql
    u_sql=$(sql_text "$username")
    d_sql=$(sql_text "$domain")

    result=$(sqlite3 "$DB_FILE" \
        -cmd ".timeout 5000" \
        "SELECT encryptedPassword, iv, epoch FROM passwords WHERE username = $u_sql AND domain = $d_sql;")

    if [[ -z "$result" ]]; then
        return 1
    fi 

    echo "$result"
}

listDomains() {
    local username="${1:?Username required}"
    local u_sql
    u_sql=$(sql_text "$username")

    sqlite3 "$DB_FILE" \
        -cmd ".timeout 5000" \
        "SELECT domain FROM passwords WHERE username = $u_sql ORDER BY domain ASC;"
}

# cli entry

if [[ "${BASH_SOURCE[0]}" == "${0}" ]]; then

    cmd="${1:-}"
    shift || true

    case "$cmd" in
        init)
            init_db
            ;;
        add-user)
            # Usage: ./db.sh add-user <username> <salt> <authHash> [epoch]
            addUser "${1:-}" "${2:-}" "${3:-}" "${4:-}"
            ;;
        get-user)
            # Usage: ./db.sh get-user <username>
            getUser "${1:-}"
            ;;
        add-pass)
            # Usage: ./db.sh add-pass <username> <domain> <encPass> <iv> [epoch]
            addPassword "${1:-}" "${2:-}" "${3:-}" "${4:-}" "${5:-}"
            ;;
        get-pass)
            # Usage: ./db.sh get-pass <username> <domain>
            getPassword "${1:-}" "${2:-}"
            ;;
        list-domains)
            # Usage: ./db.sh list-domains <username>
            listDomains "${1:-}"
            ;;
        *)
            echo "Usage: $0 {init|add-user|get-user|add-pass|get-pass|list-domains}" >&2
            exit 1
            ;;
    esac
fi 
