import html
import http.client
import json
import os
import subprocess
from pathlib import Path
from urllib.parse import urlencode
from uuid import UUID

REPO = "ScalaStudios/Obsidian"
PROJECT = "25351663-7ae7-4460-b69b-afe6a7f23e84"
HOST = "plane.scala.gg"
ITEMS = f"/api/v1/workspaces/scala-suite/projects/{PROJECT}/work-items/"


def plane(path, payload=None):
    key = os.environ.get("OBSIDIAN_PLANE_API_KEY")
    if not key:
        raise RuntimeError("Configure the OBSIDIAN_PLANE_API_KEY repository secret")
    method = "GET" if payload is None else "POST"
    connection = http.client.HTTPSConnection(HOST, timeout=30)
    try:
        connection.request(
            method,
            path,
            body=json.dumps(payload) if payload is not None else None,
            headers={"X-API-Key": key, "Content-Type": "application/json"},
        )
        response = connection.getresponse()
        if (method, response.status) in {("GET", 404), ("POST", 409)}:
            return None
        if response.status not in (200, 201):
            raise RuntimeError(f"Plane {method} returned HTTP {response.status}")
        return json.load(response)
    finally:
        connection.close()


def work_item(issue):
    number = int(issue["number"])
    source = {"external_source": "github", "external_id": f"{REPO}#{number}"}
    lookup = ITEMS + "?" + urlencode(source)
    item = plane(lookup)
    if item is None:
        url = f"https://github.com/{REPO}/issues/{number}"
        author = html.escape(issue["user"]["login"])
        date = html.escape(issue["created_at"])
        body = html.escape(issue["body"] or "").replace("\n", "<br>")
        item = plane(
            ITEMS,
            {
                **source,
                "name": issue["title"],
                "description_html": (
                    f'<p><a href="{url}">GitHub #{number}</a> · '
                    f"Opened by @{author} on {date}</p><p>{body}</p>"
                ),
            },
        )
        if item is None:
            item = plane(lookup)
    if not isinstance(item, dict) or item.get("project") != PROJECT or any(
        item.get(key) != value for key, value in source.items()
    ):
        raise RuntimeError("Plane did not return the expected work item")
    return f'[OBS-{int(item["sequence_id"])}](https://{HOST}/scala-suite/projects/{PROJECT}/issues/{UUID(item["id"])})'


def link(issue):
    message = "Tracked in Plane as " + work_item(issue) + "."
    path = f'repos/{REPO}/issues/{int(issue["number"])}/comments'
    gh = ["gh", "api", path]
    env = {key: value for key, value in os.environ.items() if key != "OBSIDIAN_PLANE_API_KEY"}
    replies = subprocess.check_output(
        [*gh, "--paginate", "--jq", '.[] | select(.user.login == "github-actions[bot]") | .body | @json'],
        text=True,
        env=env,
    )
    if not any(json.loads(reply) == message for reply in replies.splitlines()):
        subprocess.run([*gh, "--silent", "-f", "body=" + message], check=True, env=env)


if __name__ == "__main__":
    link(json.loads(Path(os.environ["GITHUB_EVENT_PATH"]).read_text())["issue"])
