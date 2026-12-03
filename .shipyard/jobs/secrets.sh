#!/usr/bin/env bash
set -euo pipefail

.shipyard/bin/install.sh gitleaks
gitleaks git --redact --no-banner .
