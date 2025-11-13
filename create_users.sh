#!/usr/bin/env bash
# create_users.sh
# ----------------
# Purpose:
#   Automate creation of Linux user accounts from a simple input file.
#   Each line in the input file has the format:
#       username;group1,group2,group3
#   Lines beginning with '#' or blank lines are ignored. Whitespace is ignored.
#
# Features / design highlights:
#   - Creates a primary group with the same name as the user (if missing).
#   - Creates or reuses any additional groups listed for the user.
#   - Creates a home directory /home/username if missing and sets ownership/permissions.
#   - Generates a random 12-character password for *new* users and sets it.
#   - For existing users it will add missing secondary groups and optionally update home ownership.
#   - Saves username:password pairs to /var/secure/user_passwords.txt (mode 600).
#   - Logs actions, errors and skipped lines to /var/log/user_management.log (mode 600).
#   - Prints clear messages to the terminal as it proceeds.
#
# Security note (short): password file and log are protected with 600 permissions. Run this
#   script as root (it needs user/group management capabilities).
#
# Example usage:
#   sudo ./create_users.sh /path/to/users.txt
#   If no file is provided it uses ./users.txt in the current directory.
#
# Input file example (allowed whitespace):
#   # new hires - format: username;group1,group2
#   light; sudo, dev, www-data
#   siyoni; sudo
#   manoj; dev,www-data
#
# README / Step-by-step explanation (brief):
#   1. Validate running as root, prepare log and secure password file.
#   2. Read input file line-by-line; skip comments and blank lines.
#   3. Parse "username" and comma-separated groups; trim whitespace.
#   4. Ensure groups exist (create as needed).
#   5. If user doesn't exist: create group (primary) if needed and create user with home dir
#      and add to secondary groups; generate random password and set it; record credentials.
#   6. If user exists: add any new secondary groups, ensure home dir exists and ownership is correct.
#   7. Log every success/failure/skip to /var/log/user_management.log.
#
# Security considerations:
#   - Keep /var/secure/user_passwords.txt strictly readable only by root (chmod 600).
#   - Consider delivering passwords to users via a secure channel (not via email or plain chat).
#   - Optionally force password change on first login by adding `chage -d 0 username`.
#   - Running this script requires root privileges; audit and run in a secure environment.
#
# End of header README.

set -o errexit
set -o pipefail
set -o nounset

# -------------------------------
# Configuration (change if needed)
# -------------------------------
INPUT_FILE="${1:-./users.txt}"
PASSWORD_STORE_DIR="/var/secure"
PASSWORD_FILE="$PASSWORD_STORE_DIR/user_passwords.txt"
LOG_FILE="/var/log/user_management.log"
PASSWORD_LENGTH=12
# Characters used for passwords (avoid characters that are problematic for some systems)
PASSWORD_CHARS='A-Za-z0-9@%+_=:,.-'

# -------------------------------
# Helper functions
# -------------------------------
log() {
  local level="$1"; shift
  local msg="$*"
  local ts
  ts=$(date -u +"%Y-%m-%dT%H:%M:%SZ")
  echo "[$ts] [$level] $msg" | tee -a "$LOG_FILE"
}

error() {
  log "ERROR" "$*"
}

info() {
  log "INFO" "$*"
}

# Trim whitespace (leading and trailing)
trim() {
  local var="$*"
  # remove leading whitespace
  var="${var##+([[:space:]])}"
  # remove trailing whitespace
  var="${var%%+([[:space:]])}"
  # the above parameter expansions require extglob; fall back if not available
  echo "$var" | sed -e 's/^\s*//' -e 's/\s*$//'
}

# Generate a random password of length N (uses /dev/urandom)
generate_password() {
  local n=$1
  # tr -dc with a character set; fallback if tr on system doesn't support bracket expression ranges
  tr -dc 'A-Za-z0-9@%+_=:,.-' < /dev/urandom | head -c "$n" || 
    head -c "$n" /dev/urandom | base64 | tr -dc 'A-Za-z0-9' | head -c "$n"
}

# Ensure log and password storage exist with correct permissions
bootstrap_files() {
  if [ ! -d "$(dirname "$PASSWORD_FILE")" ]; then
    mkdir -p "$(dirname "$PASSWORD_FILE")"
  fi
  touch "$PASSWORD_FILE"
  chmod 600 "$PASSWORD_FILE" || true

  if [ ! -d "$(dirname "$LOG_FILE")" ]; then
    mkdir -p "$(dirname "$LOG_FILE")"
  fi
  touch "$LOG_FILE"
  chmod 600 "$LOG_FILE" || true
}

# Ensure we have required tools
require_tools() {
  local missing=()
  for cmd in useradd usermod groupadd id chpasswd chage; do
    if ! command -v "$cmd" >/dev/null 2>&1; then
      missing+=("$cmd")
    fi
  done
  if [ ${#missing[@]} -ne 0 ]; then
    error "Missing required commands: ${missing[*]}. Install them and re-run as root."
    exit 1
  fi
}

# Add/create group if not exists
ensure_group() {
  local g="$1"
  if getent group "$g" >/dev/null 2>&1; then
    info "Group '$g' already exists."
  else
    if groupadd "$g"; then
      info "Created group '$g'."
    else
      error "Failed creating group '$g'."
      return 1
    fi
  fi
}

# Add user to system (or update existing user)
process_user() {
  local user="$1"
  local groups_csv="$2" # comma separated list (may be empty)

  # Build secondary group list by trimming spaces and removing empty entries
  local IFS=','
  # convert groups_csv into array
  read -ra raw_groups <<<"$groups_csv"
  local groups=()
  for g in "${raw_groups[@]:-}"; do
    g_trimmed=$(echo "$g" | sed -e 's/^\s*//' -e 's/\s*$//')
    if [ -n "$g_trimmed" ]; then
      groups+=("$g_trimmed")
    fi
  done

  # First ensure primary group with same name exists
  if ! getent group "$user" >/dev/null 2>&1; then
    if groupadd "$user"; then
      info "Created primary group '$user' for user '$user'."
    else
      error "Failed to create primary group '$user' for user '$user'."
      return 1
    fi
  else
    info "Primary group '$user' already exists."
  fi

  # Ensure additional groups exist
  local final_groups=()
  for g in "${groups[@]}"; do
    if [ "$g" = "" ]; then
      continue
    fi
    if ! getent group "$g" >/dev/null 2>&1; then
      if groupadd "$g"; then
        info "Created group '$g'."
      else
        error "Failed creating group '$g'."
        # continue trying others
      fi
    else
      info "Group '$g' already exists."
    fi
    final_groups+=("$g")
  done

  # Check if user exists
  if id "$user" >/dev/null 2>&1; then
    info "User '$user' already exists. Will update group memberships and home directory ownership."
    # Add to secondary groups (append)
    if [ ${#final_groups[@]} -gt 0 ]; then
      IFS=','; groups_to_add="${final_groups[*]}"; unset IFS
      if usermod -a -G "$groups_to_add" "$user"; then
        info "Added user '$user' to groups: $groups_to_add"
      else
        error "Failed to add user '$user' to groups: $groups_to_add"
      fi
    fi
    # Ensure home dir exists and ownership
    if [ -d "/home/$user" ]; then
      chown "$user:$user" "/home/$user" || error "Failed chown /home/$user"
      chmod 700 "/home/$user" || error "Failed chmod /home/$user"
      info "Ensured /home/$user exists with correct ownership and permissions."
    else
      # If home missing, create it
      mkdir -p "/home/$user"
      usermod -d "/home/$user" -m "$user" || true
      chown "$user:$user" "/home/$user" || error "Failed chown /home/$user"
      chmod 700 "/home/$user" || error "Failed chmod /home/$user"
      info "Created and configured /home/$user for existing user '$user'."
    fi

  else
    # Build comma-separated group list for useradd -G
    local addgroups_arg=""
    if [ ${#final_groups[@]} -gt 0 ]; then
      IFS=','; addgroups_arg="${final_groups[*]}"; unset IFS
    fi

    # Create the new user with primary group set to their own group; create home dir (-m)
    if [ -n "$addgroups_arg" ]; then
      if useradd -m -d "/home/$user" -s /bin/bash -g "$user" -G "$addgroups_arg" "$user"; then
        info "Created user '$user' with secondary groups: $addgroups_arg"
      else
        error "Failed to create user '$user' with groups: $addgroups_arg"
        return 1
      fi
    else
      if useradd -m -d "/home/$user" -s /bin/bash -g "$user" "$user"; then
        info "Created user '$user' (no additional groups)."
      else
        error "Failed to create user '$user'."
        return 1
      fi
    fi

    # Force secure permissions on home
    chown "$user:$user" "/home/$user" || error "Failed chown /home/$user"
    chmod 700 "/home/$user" || error "Failed chmod /home/$user"

    # Generate password and set
    local pw
    pw=$(generate_password "$PASSWORD_LENGTH")
    if echo "$user:$pw" | chpasswd; then
      info "Set password for user '$user'."
      # Save in password store
      echo "$user:$pw" >> "$PASSWORD_FILE"
      # Optionally force password change on first login (commented out by default)
      # chage -d 0 "$user" || true
    else
      error "Failed to set password for user '$user'."
      return 1
    fi
  fi

  return 0
}

# -------------------------------
# Main
# -------------------------------

if [ "$EUID" -ne 0 ]; then
  echo "This script must be run as root. Use sudo or run as root." >&2
  exit 2
fi

require_tools
bootstrap_files

if [ ! -f "$INPUT_FILE" ]; then
  error "Input file '$INPUT_FILE' not found. Provide a file in the format username;group1,group2"
  echo "Usage: sudo $0 /path/to/users.txt"
  exit 1
fi

info "Starting user creation from '$INPUT_FILE'"

# Read file line by line
while IFS= read -r raw_line || [ -n "$raw_line" ]; do
  # Remove BOM if present and trim
  line=$(echo "$raw_line" | sed 's/\xEF\xBB\xBF//g' | sed -e 's/^\s*//' -e 's/\s*$//')
  # Skip blank lines
  if [ -z "$line" ]; then
    continue
  fi
  # Skip comments
  case "$line" in
    \#*)
      info "Skipped comment line: $line"
      continue
      ;;
  esac

  # Expect format username;group1,group2
  if ! echo "$line" | grep -q ";"; then
    error "Skipping invalid line (missing ';'): $line"
    continue
  fi

  username_part=$(echo "$line" | cut -d';' -f1)
  groups_part=$(echo "$line" | cut -d';' -f2-)

  # Trim whitespace around username
  username=$(echo "$username_part" | sed -e 's/^\s*//' -e 's/\s*$//' )
  groups_raw=$(echo "$groups_part" | sed -e 's/^\s*//' -e 's/\s*$//' )

  # Validate username: simple check
  if ! echo "$username" | grep -Eq '^[a-z_][a-z0-9_-]{0,30}$'; then
    error "Invalid username '$username' in line: $line. Skipping."
    continue
  fi

  info "Processing user '$username' with group list: '$groups_raw'"
  if process_user "$username" "$groups_raw"; then
    info "Successfully processed user '$username'"
    echo "Processed: $username"
  else
    error "Failed to process user '$username'"
  fi

done < "$INPUT_FILE"

info "User creation completed. Passwords saved to $PASSWORD_FILE (root-only)."

echo "Done. See $LOG_FILE for details."

exit 0
