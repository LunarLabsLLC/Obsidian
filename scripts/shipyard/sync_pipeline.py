import json
import os
import sys
import urllib.error
import urllib.request
from pathlib import Path

HOST = os.environ.get("SHIPYARD_API_HOST", "https://shipyard.scala.gg").rstrip("/")
TARGETS = [
    (
        "5f5bf5c2-d106-44cb-9788-6b7f396574ee",
        "03974d0a-893c-43e0-95bc-fe65dd92b6aa",
        "lunarlabsllc/obsidian",
    ),
    (
        "5c715c02-6f96-46f5-ab81-314f080f6207",
        "324d8620-05d3-4e8c-a683-5032b326bd13",
        "scala/obsidian",
    ),
]
SLUG = "obsidian-ci"


def main() -> int:
    token = os.environ.get("SHIPYARD_API_TOKEN")
    if not token:
        raise SystemExit("Configure SHIPYARD_API_TOKEN")
    root = Path(__file__).resolve().parents[2]
    path = root / ".shipyard" / "pipeline.yml"
    yaml = path.read_text()
    body = json.dumps({"slug": SLUG, "yaml": yaml}).encode()
    for org, project, label in TARGETS:
        url = f"{HOST}/api/v1/orgs/{org}/projects/{project}/pipelines"
        request = urllib.request.Request(
            url,
            data=body,
            method="POST",
            headers={
                "Authorization": "Bearer " + token,
                "Content-Type": "application/json",
            },
        )
        try:
            with urllib.request.urlopen(request, timeout=60) as response:
                payload = json.load(response)
        except urllib.error.HTTPError as error:
            detail = error.read().decode("utf-8", "replace")
            print(f"{label}: HTTP {error.code} {detail}", file=sys.stderr)
            return 1
        pipeline = payload.get("pipeline") or {}
        print(f"{label}: upserted {pipeline.get('slug')} {pipeline.get('id')}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
