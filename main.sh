#!/bin/bash

SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"

# Source helper scripts directly so secrets/salts/hashes stay in-process
. "$SCRIPT_DIR/database.sh"
. "$SCRIPT_DIR/encryption.sh"

# prevent whiptail exit from crashing
set +e

AUDIT_PID=""
Usnm=""
MASTER_KEY=""

audit_log() {
  AUDIT_QUIET=1 bash "$SCRIPT_DIR/audit.sh" "$@" >/dev/null 2>&1 || true
}

cleanup() {
  if [[ -n "${AUDIT_PID:-}" ]] && kill -0 "$AUDIT_PID" 2>/dev/null; then
    kill "$AUDIT_PID" 2>/dev/null || true
    wait "$AUDIT_PID" 2>/dev/null || true
  fi
  audit_log "APP_EXIT" "user=${Usnm:-none}"
}
trap cleanup EXIT INT TERM

# Initialize database before starting audit watcher (triggers require tables to exist)
if ! init_db; then
  echo "Failed to initialize database." >&2
  exit 1
fi

export DB_FILE
AUDIT_QUIET=1 bash "$SCRIPT_DIR/audit.sh" watch >/dev/null 2>&1 &
AUDIT_PID=$!
audit_log "APP_START"

while true; do
  CHOICE=$(whiptail --title "Password Manager" --menu "Logged in as: ${Usnm:-None}\n\nHow may I be of help today?" 17 60 6 \
    "1." "User Login / Register" \
    "2." "Lookup Domain Password" \
    "3." "Add new Password" \
    "4." "Edit existing password" \
    "5." "List Domains" \
    "6." "Exit" 3>&1 1>&2 2>&3) || continue

  case "$CHOICE" in
    "1.")
      inputUser=$(whiptail --title "User ID input" --inputbox "Please enter your username" 15 60 3>&1 1>&2 2>&3) || continue
      [[ -z "$inputUser" ]] && continue

      Pswd=$(whiptail --title "Password input" --passwordbox "Please enter your password" 15 60 3>&1 1>&2 2>&3) || continue
      [[ -z "$Pswd" ]] && continue

      if user_record=$(getUser "$inputUser" 2>/dev/null) && [[ -n "$user_record" ]]; then
        IFS='|' read -r salt stored_hash <<< "$user_record"
        computed_hash=$(hashMasterKey "$Pswd" "$salt")

        if [[ "$computed_hash" == "$stored_hash" ]]; then
          Usnm="$inputUser"
          MASTER_KEY="$Pswd"
          audit_log "LOGIN_SUCCESS" "user=$Usnm"
          whiptail --title "Login Successful" --msgbox "Welcome back, $Usnm!" 10 50
        else
          audit_log "LOGIN_FAILED" "user=$inputUser"
          whiptail --title "Access Denied" --msgbox "Invalid password for existing user." 10 50
        fi
      else
        salt=$(generateSalt)
        authHash=$(hashMasterKey "$Pswd" "$salt")
        epoch=$(date +%s)

        if addUser "$inputUser" "$salt" "$authHash" "$epoch"; then
          Usnm="$inputUser"
          MASTER_KEY="$Pswd"
          audit_log "USER_REGISTERED" "user=$Usnm"
          whiptail --title "User Registered" --msgbox "Account created successfully for $Usnm!" 10 50
        else
          audit_log "USER_REGISTER_FAILED" "user=$inputUser"
          whiptail --title "Registration Error" --msgbox "Failed to register user $inputUser." 10 50
        fi
      fi
      unset Pswd
      ;;

    "2.")
      if [[ -z "$Usnm" || -z "$MASTER_KEY" ]]; then
        whiptail --title "Master Key Required" --msgbox "Please log in or register in Option 1 first." 10 50
        continue
      fi

      Domain=$(whiptail --title "Domain Lookup" --inputbox "Enter the domain name (e.g., github.com):" 15 60 3>&1 1>&2 2>&3) || continue
      [[ -z "$Domain" ]] && continue

      if ! PassRecord=$(getPassword "$Usnm" "$Domain" 2>/dev/null) || [[ -z "$PassRecord" ]]; then
        audit_log "PASSWORD_LOOKUP_NOT_FOUND" "user=$Usnm domain=$Domain"
        whiptail --title "Not Found" --msgbox "No password found for $Domain under user $Usnm." 10 50
        continue
      fi

      IFS='|' read -r encPass iv epoch <<< "$PassRecord"
      if ! plainPass=$(decrypt "$MASTER_KEY" "$encPass" "$iv" "$epoch" 2>/dev/null); then
        audit_log "PASSWORD_DECRYPT_FAILED" "user=$Usnm domain=$Domain"
        whiptail --title "Decryption Error" --msgbox "Failed to decrypt password for $Domain." 10 50
        continue
      fi

      audit_log "PASSWORD_LOOKUP" "user=$Usnm domain=$Domain"
      whiptail --title "Domain Password" --msgbox "User: $Usnm\nDomain: $Domain\nPassword: $plainPass" 12 60
      unset plainPass
      ;;

    "3.")
      if [[ -z "$Usnm" || -z "$MASTER_KEY" ]]; then
        whiptail --title "Master Key Required" --msgbox "Please log in or register in Option 1 first." 10 50
        continue
      fi

      Domain=$(whiptail --title "Domain" --inputbox "Enter the domain name (e.g., github.com):" 15 60 3>&1 1>&2 2>&3) || continue
      [[ -z "$Domain" ]] && continue

      DomainPswd=$(whiptail --title "Password" --passwordbox "Enter the password to store:" 15 60 3>&1 1>&2 2>&3) || continue
      [[ -z "$DomainPswd" ]] && continue

      if EncryptedOutput=$(encrypt "$MASTER_KEY" "$DomainPswd" 2>/dev/null); then
        IFS='|' read -r encPass iv epoch <<< "$EncryptedOutput"
        if addPassword "$Usnm" "$Domain" "$encPass" "$iv" "$epoch"; then
          audit_log "PASSWORD_ADDED" "user=$Usnm domain=$Domain"
          whiptail --title "Saved" --msgbox "Password stored for $Domain." 10 50
        else
          audit_log "PASSWORD_ADD_FAILED" "user=$Usnm domain=$Domain"
          whiptail --title "Save Error" --msgbox "Failed to save password for $Domain." 10 50
        fi
      else
        audit_log "PASSWORD_ADD_FAILED" "user=$Usnm domain=$Domain reason=encrypt_error"
        whiptail --title "Encryption Error" --msgbox "Failed to encrypt password for $Domain." 10 50
      fi
      unset DomainPswd
      ;;

    "4.")
      if [[ -z "$Usnm" || -z "$MASTER_KEY" ]]; then
        whiptail --title "Master Key Required" --msgbox "Please log in or register in Option 1 first." 10 50
        continue
      fi

      Domain=$(whiptail --title "Edit Password" --inputbox "Enter the domain name to update (e.g., github.com):" 15 60 3>&1 1>&2 2>&3) || continue
      [[ -z "$Domain" ]] && continue

      # Verify the domain exists for this user before asking for a new password
      if ! ExistingRecord=$(getPassword "$Usnm" "$Domain" 2>/dev/null) || [[ -z "$ExistingRecord" ]]; then
        audit_log "PASSWORD_EDIT_NOT_FOUND" "user=$Usnm domain=$Domain"
        whiptail --title "Not Found" --msgbox "No existing password found for $Domain under user $Usnm." 10 50
        continue
      fi

      NewPswd=$(whiptail --title "New Password" --passwordbox "Enter the new password for $Domain:" 15 60 3>&1 1>&2 2>&3) || continue
      [[ -z "$NewPswd" ]] && continue

      if EncryptedOutput=$(encrypt "$MASTER_KEY" "$NewPswd" 2>/dev/null); then
        IFS='|' read -r encPass iv epoch <<< "$EncryptedOutput"
          db_cmd="addPassword"


        if "$db_cmd" "$Usnm" "$Domain" "$encPass" "$iv" "$epoch"; then
          audit_log "PASSWORD_UPDATED" "user=$Usnm domain=$Domain"
          whiptail --title "Updated" --msgbox "Password updated successfully for $Domain." 10 50
        else
          audit_log "PASSWORD_UPDATE_FAILED" "user=$Usnm domain=$Domain"
          whiptail --title "Update Error" --msgbox "Failed to update password for $Domain." 10 50
        fi
      else
        audit_log "PASSWORD_UPDATE_FAILED" "user=$Usnm domain=$Domain reason=encrypt_error"
        whiptail --title "Encryption Error" --msgbox "Failed to encrypt new password for $Domain." 10 50
      fi
      unset NewPswd
      ;;

    "5.")
      if [[ -z "$Usnm" || -z "$MASTER_KEY" ]]; then
        whiptail --title "Master Key Required" --msgbox "Please log in or register in Option 1 first." 10 50
        continue
      fi

      # Check for standard naming conventions in database.sh (listDomains or getDomains)
      if declare -f listDomains >/dev/null; then
        if ! domain_list=$(listDomains "$Usnm" 2>/dev/null); then
          audit_log "LIST_DOMAINS_FAILED" "user=$Usnm"
          whiptail --title "Database Error" --msgbox "Failed to retrieve stored domains for $Usnm." 10 50 || true
          continue
        fi
      elif declare -f getDomains >/dev/null; then
        if ! domain_list=$(getDomains "$Usnm" 2>/dev/null); then
          audit_log "LIST_DOMAINS_FAILED" "user=$Usnm"
          whiptail --title "Database Error" --msgbox "Failed to retrieve stored domains for $Usnm." 10 50 || true
          continue
        fi
      else
        whiptail --title "Configuration Error" --msgbox "No domain listing function found in database.sh." 10 50 || true
        continue
      fi

      audit_log "LIST_DOMAINS" "user=$Usnm"

      if [[ -z "$domain_list" ]]; then
        whiptail --title "Stored Domains" --msgbox "No domains stored yet for user $Usnm." 10 50 || true
      else
        whiptail --title "Stored Domains for $Usnm" --scrolltext --msgbox -- "$domain_list" 18 60 || true
      fi
      ;;

    "6.")
      break
      ;;

    *)
      continue
      ;;
  esac
done
