#!/usr/bin/env bash
set -euo pipefail

.shipyard/bin/install.sh trivy syft
trivy fs --config trivy.yaml .
trivy config --config trivy.yaml .
syft scan dir:. -c .syft.yaml
ls -l sbom.cdx.json sbom.spdx.json
if grep -nE 'npx|checksums\.txt' .github/workflows/release.yml; then exit 1; fi
if grep -rnE 'npx' --exclude=scan.sh .shipyard lefthook.yml; then exit 1; fi
sh scripts/release-guard.test.sh
python3 -B -m unittest discover -s scripts/shipyard -p test_changed.py
