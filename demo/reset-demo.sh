#!/usr/bin/env bash
set -euo pipefail

script_dir="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
project_dir="$(cd "$script_dir/.." && pwd)"
demo_dir="$project_dir/.demo"
backup_root="${TMPDIR:-/tmp}/hearsay-demo-backups"

if [[ "$demo_dir" != "$project_dir/.demo" || "$demo_dir" == "/" ]]; then
  echo "Refusing to reset an unexpected demo path: $demo_dir" >&2
  exit 1
fi

if [[ -d "$demo_dir" ]]; then
  install -d -m 700 "$backup_root"
  backup_dir="$backup_root/demo-$(date -u +%Y%m%dT%H%M%SZ)-$$"
  mv -- "$demo_dir" "$backup_dir"
  echo "Moved prior .demo state to recoverable backup: $backup_dir"
fi
install -d -m 700 "$demo_dir"

echo "Reset generated participant state; existing KERIOX Docker volumes were preserved."
