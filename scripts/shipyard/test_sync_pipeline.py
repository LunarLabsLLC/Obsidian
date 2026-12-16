import json
import os
import unittest
from pathlib import Path
from unittest import mock
from urllib.error import HTTPError

import sync_pipeline


class SyncPipelineTests(unittest.TestCase):
    def test_posts_yaml_to_each_target(self) -> None:
        yaml = (Path(__file__).resolve().parents[2] / ".shipyard" / "pipeline.yml").read_text()
        posts: list[tuple[str, bytes]] = []

        class Response:
            def __enter__(self):
                return self

            def __exit__(self, *args):
                return False

            def read(self):
                return json.dumps({"pipeline": {"id": "p", "slug": "obsidian-ci"}}).encode()

        def urlopen(request, timeout=0):
            posts.append((request.full_url, request.data))
            return Response()

        with mock.patch.dict(os.environ, {"SHIPYARD_API_TOKEN": "sy_pat_test"}):
            with mock.patch("sync_pipeline.urllib.request.urlopen", side_effect=urlopen):
                self.assertEqual(sync_pipeline.main(), 0)
        self.assertEqual(len(posts), 2)
        for url, data in posts:
            self.assertIn("/pipelines", url)
            self.assertEqual(json.loads(data), {"slug": "obsidian-ci", "yaml": yaml})

    def test_requires_token(self) -> None:
        with mock.patch.dict(os.environ, {}, clear=True):
            with self.assertRaises(SystemExit):
                sync_pipeline.main()

    def test_http_error_fails(self) -> None:
        def urlopen(request, timeout=0):
            raise HTTPError(request.full_url, 403, "no", hdrs=None, fp=mock.Mock(read=lambda: b"denied"))

        with mock.patch.dict(os.environ, {"SHIPYARD_API_TOKEN": "sy_pat_test"}):
            with mock.patch("sync_pipeline.urllib.request.urlopen", side_effect=urlopen):
                self.assertEqual(sync_pipeline.main(), 1)


if __name__ == "__main__":
    unittest.main()
