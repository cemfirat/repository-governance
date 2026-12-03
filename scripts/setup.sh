#!/usr/bin/env bash
set -euo pipefail
root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
if [[ "${1:-}" == "--security-audit" ]]; then
  shift
  exec python3 "$root/scripts/security_enrollment.py" "$@"
fi
if [[ "${1:-}" == "--security-drift" ]]; then
  shift
  exec python3 "$root/scripts/security_drift.py" "$@"
fi
if [[ "${1:-}" == "--security-action-pins" ]]; then
  shift
  exec ruby "$root/scripts/security-action-pins.rb" "$@"
fi
exec python3 "$root/scripts/repository_setup.py" "$@"
