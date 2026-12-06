#!/usr/bin/env bash
# Restore from backup produced by scripts/backup.sh (format v1).
# Run as root. Stops the control plane, restores DB + files, optionally applies
# the edge from the console, then starts services.
#
# Usage: sudo bash scripts/restore.sh /path/to/easy-waf-backup-YYYYMMDD-HHMMSS.tar.gz
#        sudo easy-waf-restore /path/to/easy-waf-backup-YYYYMMDD-HHMMSS.tar.gz
# Env: EASY_WAF_STATE_DIR (defaults as in backup.sh)
#      EASY_WAF_ADMIN_BIN — default /usr/sbin/easy-waf-admin
#      EASY_WAF_SKIP_APPLY=1 — do not run easy-waf-admin apply-edge

set -euo pipefail
umask 077

# The package exposes this script through /usr/sbin/easy-waf-restore.
# Resolve that link before locating the adjacent shared environment parser.
SCRIPT_DIR="$(cd "$(dirname "$(readlink -f "${BASH_SOURCE[0]}")")" && pwd)"
# shellcheck source=lib/env-file.sh
source "${SCRIPT_DIR}/lib/env-file.sh"

ARCHIVE="${1:?usage: sudo $0 /path/to/easy-waf-backup-*.tar.gz}"
if [[ "$ARCHIVE" != /* ]]; then
  ARCHIVE="$(cd "$(dirname "$ARCHIVE")" && pwd)/$(basename "$ARCHIVE")"
fi
STATE="${EASY_WAF_STATE_DIR:-/var/lib/easy-waf}"
CFG="/etc/easy-waf"
ADMIN_BIN="${EASY_WAF_ADMIN_BIN:-/usr/sbin/easy-waf-admin}"

if [[ "$(id -u)" -ne 0 ]]; then
  echo "Run as root: sudo bash $0 $ARCHIVE" >&2
  exit 1
fi
if [[ ! -f "$ARCHIVE" ]]; then
  echo "ERROR: archive not found: $ARCHIVE" >&2
  exit 1
fi
if ! command -v pg_restore &>/dev/null; then
  echo "ERROR: pg_restore not found" >&2
  exit 1
fi
if ! command -v flock &>/dev/null; then
  echo "ERROR: flock not found (install util-linux)" >&2
  exit 1
fi
# Backup's timer and manual invocations pause the same writers and capture this
# directory. Keep the shared inode locked through extraction, replacement and
# service startup. Wiping its contents below does not replace the directory.
mkdir -p "$CFG"
exec {RESTORE_LOCK_FD}<"$CFG"
if ! flock -n "$RESTORE_LOCK_FD"; then
  echo "ERROR: cannot acquire backup/restore lock; another backup or restore may be running" >&2
  exit 1
fi

WORKDIR="$(mktemp -d "${TMPDIR:-/tmp}/easy-waf-restore.XXXXXX")"
file_restore_stage=''
cleanup() {
  local status=$?
  if ((status != 0)) && [[ -n "$file_restore_stage" ]]; then
    echo "ERROR: database restored, but $file_restore_stage failed. Keep the archive and finish file recovery before starting appliance services." >&2
  fi
  rm -rf "$WORKDIR"
}
trap cleanup EXIT

echo "[easy-waf-restore] extracting archive…"
# The archive is operator-supplied and this runs as root: refuse absolute paths
# and ".." members, and never restore the archive's own uid/gid.
#
# The listing is materialised and matched with a here-string, never through a
# pipe. Under `set -o pipefail`, `tar … | grep -q` made this guard fail *open*:
# grep exits at the first match, the writer dies of SIGPIPE, the pipeline reports
# failure, the `if` is false, and the malicious archive is extracted. Verified
# against an archive whose first member is "../escaped" followed by enough
# padding to keep tar writing. A here-string keeps the producer out of
# PIPESTATUS, so only grep's own result decides.
archive_members="$(tar -tzf "$ARCHIVE")"
if grep -qE '^/|(^|/)\.\.(/|$)' <<<"$archive_members"; then
  echo "ERROR: archive contains absolute or parent-relative paths — refusing to extract" >&2
  exit 1
fi
unset archive_members
archive_listing="$(tar -tvzf "$ARCHIVE")"
if grep -qE '^[^-d]' <<<"$archive_listing"; then
  echo "ERROR: archive contains unsupported non-file/non-directory member (symlink, hardlink, FIFO, or device) — refusing to extract" >&2
  exit 1
fi
unset archive_listing
# WORKDIR stays 0700. Preserve archived group read/traverse for HAProxy inside
# that private parent, while removing group write and all access for others.
# An extraction-wide 077 mask would permanently strip 0750/0640 edge modes;
# private archived 0700/0600 secrets must remain private as well.
(umask 027; tar --no-same-owner --no-same-permissions -xzf "$ARCHIVE" -C "$WORKDIR")

shopt -s dotglob nullglob
entries=("$WORKDIR"/*)
shopt -u dotglob nullglob
if (( ${#entries[@]} != 1 )) || [[ ! -d "${entries[0]}" || -L "${entries[0]}" ]]; then
  echo "ERROR: expected exactly one backup directory at the root of the archive" >&2
  exit 1
fi
ROOT="${entries[0]}"
manifest="$ROOT/MANIFEST.txt"
if [[ ! -f "$manifest" || -L "$manifest" ]] ||
  ! IFS= read -r format <"$manifest" || [[ "$format" != 'easy-waf-backup-format v1' ]]; then
  echo "ERROR: invalid MANIFEST.txt — expected easy-waf-backup-format v1" >&2
  exit 1
fi
if [[ ! -f "$ROOT/easywaf.dump" ]]; then
  echo "ERROR: missing easywaf.dump under $ROOT" >&2
  exit 1
fi
if [[ ! -d "$ROOT/state" ]] || [[ ! -d "$ROOT/etc" ]]; then
  echo "ERROR: backup must contain state/ and etc/ directories (format v1)" >&2
  exit 1
fi

REST_ENV="$ROOT/etc/easy-waf.env"
if [[ ! -f "$REST_ENV" ]]; then
  echo "ERROR: backup missing etc/easy-waf.env" >&2
  exit 1
fi

DATABASE_URL="$(easy_waf_read_env_value "$REST_ENV" DATABASE_URL)"
if [[ -z "$DATABASE_URL" ]]; then
  echo "ERROR: DATABASE_URL empty in backup env $REST_ENV" >&2
  exit 1
fi
if ! command -v python3 &>/dev/null || [[ ! -r "$SCRIPT_DIR/lib/pg-archive.py" ]]; then
  echo "ERROR: Python 3 or the PostgreSQL archive helper is missing" >&2
  exit 1
fi
if ! pg_restore --list "$ROOT/easywaf.dump" >/dev/null; then
  echo "ERROR: cannot read the PostgreSQL archive table of contents — restore aborted before stopping services" >&2
  exit 1
fi
if ! command -v psql &>/dev/null; then
  echo "ERROR: psql not found (install postgresql client packages)" >&2
  exit 1
fi
if ! python3 -I "$SCRIPT_DIR/lib/pg-archive.py" "$WORKDIR" psql \
  -XwAt -v ON_ERROR_STOP=1 -c 'SELECT 1' <<<"$DATABASE_URL" >/dev/null; then
  echo "ERROR: cannot connect to the database configured in the backup — restore aborted before stopping services" >&2
  exit 1
fi

echo "[easy-waf-restore] stopping control plane and host broker (if running)…"
restore_units=(easy-waf-hostd.service easy-waf-api.service easy-waf-acmed.service)
stop_units=("${restore_units[@]}")
mcp_unit=easy-waf-mcpd.service
mcp_was_running=0
if ! mcp_load="$(systemctl show --property=LoadState --value "$mcp_unit" 2>/dev/null)" &&
  [[ "$mcp_load" != not-found ]]; then
  echo "ERROR: cannot determine whether $mcp_unit is installed — restore aborted before database changes" >&2
  exit 1
fi
case "$mcp_load" in
  not-found) ;;
  loaded|masked) stop_units+=("$mcp_unit") ;;
  *)
    echo "ERROR: unexpected load state for $mcp_unit — restore aborted before database changes" >&2
    exit 1
    ;;
esac
resume_units=()
for unit in "${stop_units[@]}"; do
  if ! state="$(systemctl show --property=ActiveState --value "$unit")"; then
    echo "ERROR: cannot determine initial state of $unit — restore aborted before database changes" >&2
    exit 1
  fi
  case "$state" in
    active|activating|reloading|refreshing)
      resume_units+=("$unit")
      if [[ "$unit" == "$mcp_unit" ]]; then mcp_was_running=1; fi
      ;;
    inactive|failed|deactivating) ;;
    *)
      echo "ERROR: unexpected state for $unit — restore aborted before database changes" >&2
      exit 1
      ;;
  esac
done

# If quiescence fails before database work, the original data is still paired.
# Resume only the services that were running or starting before this attempt.
resume_original_services() {
  local unit
  for unit in "${resume_units[@]}"; do
    if ! systemctl start "$unit"; then
      echo "WARNING: could not resume $unit — check journalctl -u $unit" >&2
    fi
  done
}

if ! systemctl stop "${stop_units[@]}"; then
  echo "ERROR: failed to stop appliance services — restore aborted before database changes" >&2
  resume_original_services
  exit 1
fi
for unit in "${stop_units[@]}"; do
  if ! state="$(systemctl show --property=ActiveState --value "$unit")" ||
    [[ "$state" != inactive && "$state" != failed ]]; then
    echo "ERROR: cannot confirm $unit is stopped — restore aborted before database changes" >&2
    resume_original_services
    exit 1
  fi
done

echo "[easy-waf-restore] pg_restore into configured database (single transaction; drops conflicting objects)…"
# --single-transaction keeps --clean + restore atomic: a mid-restore failure
# rolls back instead of leaving a half-destroyed schema.
if ! python3 -I "$SCRIPT_DIR/lib/pg-archive.py" "$WORKDIR" pg_restore \
  --single-transaction --clean --if-exists --no-owner --no-acl "$ROOT/easywaf.dump" <<<"$DATABASE_URL"; then
  echo "ERROR: pg_restore failed — on-disk state was not replaced. Verify the database outcome before restarting appliance services." >&2
  exit 1
fi

file_restore_stage='replacement of state files'
mkdir -p "$STATE"
# Wipe then replace: extract-over-existing left orphan PEMs, edge tokens, DNS
# env, rollback/staging and mixed old secrets with the restored DB.
echo "[easy-waf-restore] wiping $STATE before restore (replace, not merge)…"
find "$STATE" -mindepth 1 -maxdepth 1 -exec rm -rf {} +
echo "[easy-waf-restore] restoring $STATE from backup…"
tar -C "$ROOT/state" -cf - . | tar --no-same-owner -C "$STATE" -xf -
# The backup's record of which certificates HAProxy had loaded describes the
# backed-up appliance, not the HAProxy running now. Without it the API's
# startup reconcile re-applies, so the restored certificates are loaded even
# when the console apply below is skipped.
rm -f "$STATE/haproxy/.loaded-certs.json"

file_restore_stage='replacement of configuration files'
# Keep group access closed until ownership and secret permissions are set.
chmod 0700 "$CFG"
echo "[easy-waf-restore] wiping $CFG before restore (replace, not merge)…"
find "$CFG" -mindepth 1 -maxdepth 1 -exec rm -rf {} +
echo "[easy-waf-restore] restoring $CFG from backup…"
tar -C "$ROOT/etc" -cf - . | tar --no-same-owner -C "$CFG" --no-overwrite-dir -xf -

file_restore_stage='setting file permissions'
if [[ -L "$STATE" ]]; then
  echo "ERROR: state directory $STATE must not be a symlink" >&2
  exit 1
fi
chown -R easy-waf:easy-waf "$STATE"
chmod 0750 "$STATE"
for subdir in haproxy revisions certs acme staging geoip; do
  if [[ -L "$STATE/$subdir" ]]; then
    echo "ERROR: $STATE/$subdir must not be a symlink" >&2
    exit 1
  fi
  if [[ -d "$STATE/$subdir" ]]; then
    chmod 0750 "$STATE/$subdir"
  fi
done
if [[ -L "$STATE/secrets" ]]; then
  echo "ERROR: $STATE/secrets must not be a symlink" >&2
  exit 1
fi
if [[ -d "$STATE/secrets" ]]; then
  chmod 0700 "$STATE/secrets"
fi
if [[ -L "$STATE/acme/webroot" ]]; then
  echo "ERROR: $STATE/acme/webroot must not be a symlink" >&2
  exit 1
fi
if [[ -d "$STATE/acme/webroot" ]]; then
  chmod 0755 "$STATE/acme/webroot"
fi
find "$CFG" -mindepth 1 -type d -exec chmod 0750 {} +
find "$CFG" -type f ! -name '*.env' -exec chmod 0640 {} +
find "$CFG" -type f -name '*.env' -exec chmod 0600 {} +
chown -R root:easy-waf "$CFG"
# Secrets must not stay readable by group easy-waf, which includes haproxy.
# DNS credential files are opened by easy-waf-acmed itself, so that account owns them.
find "$CFG" -type f -name '*.env' ! -path "$CFG/easy-waf.env" -exec chown easy-waf:easy-waf {} +
if [[ -L "$CFG/easy-waf.env" ]]; then
  echo "ERROR: $CFG/easy-waf.env must not be a symlink" >&2
  exit 1
fi
if [[ -f "$CFG/easy-waf.env" ]]; then
  easy_waf_secure_env_file "$CFG/easy-waf.env"
fi
chmod 0750 "$CFG"

if command -v restorecon &>/dev/null; then
  echo "[easy-waf-restore] restorecon (legacy SELinux hosts only)…"
  restorecon -RF "$STATE" 2>/dev/null || true
  restorecon -RF "$CFG" 2>/dev/null || true
fi

if command -v semanage &>/dev/null && [[ -f "${SCRIPT_DIR}/lib/selinux-easy-waf-haproxy.sh" ]]; then
  EASY_WAF_STATE_DIR="$STATE" bash "${SCRIPT_DIR}/lib/selinux-easy-waf-haproxy.sh" 2>/dev/null || true
fi
file_restore_stage=''

post_restore_failed=0
if [[ "${EASY_WAF_SKIP_APPLY:-0}" == "1" ]]; then
  echo "[easy-waf-restore] EASY_WAF_SKIP_APPLY=1 — skipping console apply"
elif [[ ! -x "$ADMIN_BIN" ]]; then
  echo "ERROR: $ADMIN_BIN is missing or not executable — run easy-waf-admin apply-edge after installing the package" >&2
  post_restore_failed=1
else
  echo "[easy-waf-restore] easy-waf-admin apply-edge (regenerate HAProxy)…"
  if "$ADMIN_BIN" apply-edge -env-file "$CFG/easy-waf.env" -state-dir "$STATE" -label restore; then
    echo "[easy-waf-restore] apply OK"
  else
    echo "ERROR: apply-edge failed — run it manually after fixing the reported problem" >&2
    post_restore_failed=1
  fi
fi

echo "[easy-waf-restore] starting services…"
if ! systemctl daemon-reload; then
  echo "ERROR: systemd daemon-reload failed" >&2
  post_restore_failed=1
fi
for unit in "${restore_units[@]}"; do
  if ! systemctl start "$unit"; then
    echo "ERROR: $unit failed to start — check journalctl -u $unit" >&2
    post_restore_failed=1
  fi
done
if (( mcp_was_running && ! post_restore_failed )); then
  if ! systemctl start "$mcp_unit" || ! systemctl is-active --quiet "$mcp_unit"; then
    echo "ERROR: $mcp_unit did not come back up — check its setup and journalctl -u $mcp_unit" >&2
    post_restore_failed=1
  fi
fi

if ((post_restore_failed)); then
  echo "ERROR: database and files restored, but appliance recovery is incomplete. Keep the backup and inspect the errors above." >&2
  exit 1
fi

echo "[easy-waf-restore] done. Validate: haproxy -c -f $STATE/haproxy/haproxy.cfg (path may differ via settings)"
