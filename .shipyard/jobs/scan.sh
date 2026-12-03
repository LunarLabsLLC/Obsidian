#!/usr/bin/env bash
set -euo pipefail

.shipyard/bin/install.sh trivy syft
trivy fs --config trivy.yaml .
trivy config --config trivy.yaml .
syft scan dir:. -c .syft.yaml
ls -l sbom.cdx.json sbom.spdx.json
