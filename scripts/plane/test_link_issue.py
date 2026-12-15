import json
import os
import subprocess
import unittest
from unittest.mock import patch

import link_issue

ISSUE = {
    "number": 165,
    "title": "Example",
    "user": {"login": "reporter"},
    "created_at": "2026-12-01T00:00:00Z",
    "body": "<b>example</b>\nsecond line",
}
ITEM = {
    "external_source": "github",
    "external_id": "ScalaStudios/Obsidian#165",
    "sequence_id": 83,
    "project": link_issue.PROJECT,
    "id": "f8a1ded5-dd53-4af6-9f3e-a1ee32ec0533",
}


class LinkIssueTest(unittest.TestCase):
    @patch("link_issue.subprocess.run")
    @patch("link_issue.subprocess.check_output", return_value="")
    @patch("link_issue.plane", side_effect=[None, ITEM, ITEM])
    def test_open_and_reopen_create_one_item_and_one_backlink(self, plane, comments, post):
        with patch.dict(os.environ, {"OBSIDIAN_PLANE_API_KEY": "test", "GH_TOKEN": "test-github"}):
            link_issue.link(ISSUE)
            message = post.call_args.args[0][-1].removeprefix("body=")
            comments.return_value = json.dumps(message) + "\n"
            link_issue.link(ISSUE)
        payload = plane.call_args_list[1].args[1]
        self.assertEqual(payload["external_id"], ITEM["external_id"])
        self.assertIn("https://github.com/ScalaStudios/Obsidian/issues/165", payload["description_html"])
        self.assertIn("Opened by @reporter on 2026-12-01T00:00:00Z", payload["description_html"])
        self.assertIn("&lt;b&gt;example&lt;/b&gt;<br>second line", payload["description_html"])
        self.assertIn("[OBS-83]", message)
        self.assertIn(ITEM["id"], message)
        post.assert_called_once()
        self.assertEqual(plane.call_args_list[0], plane.call_args_list[2])
        for call in [*comments.call_args_list, post.call_args]:
            self.assertNotIn("OBSIDIAN_PLANE_API_KEY", call.kwargs["env"])
            self.assertEqual(call.kwargs["env"]["GH_TOKEN"], "test-github")

    @patch("link_issue.subprocess.run", side_effect=[subprocess.CalledProcessError(1, "gh"), None])
    @patch("link_issue.subprocess.check_output", return_value="")
    @patch("link_issue.plane", side_effect=[None, ITEM, ITEM])
    def test_retry_after_comment_failure_reuses_created_item(self, plane, comments, post):
        with self.assertRaises(subprocess.CalledProcessError):
            link_issue.link(ISSUE)
        link_issue.link(ISSUE)
        self.assertEqual(plane.call_count, 3)
        self.assertEqual(plane.call_args_list[0], plane.call_args_list[2])
        self.assertEqual(post.call_args_list[0], post.call_args_list[1])

    @patch("link_issue.subprocess.run")
    @patch("link_issue.subprocess.check_output", return_value="")
    @patch("link_issue.plane", return_value=ITEM)
    def test_reuses_imported_issue_and_repairs_missing_backlink(self, plane, comments, post):
        link_issue.link(ISSUE)
        plane.assert_called_once()
        self.assertIn("external_source=github&external_id=ScalaStudios%2FObsidian%23165", plane.call_args.args[0])
        post.assert_called_once()

    @patch("link_issue.plane", side_effect=[None, None, ITEM])
    def test_create_conflict_reuses_matching_item(self, plane):
        self.assertIn("[OBS-83]", link_issue.work_item(ISSUE))
        self.assertEqual(plane.call_args_list[0], plane.call_args_list[2])

    @patch("link_issue.subprocess.check_output")
    @patch("link_issue.plane")
    def test_reject_unrelated_work_items(self, plane, comments):
        for bad_item in [
            {**ITEM, "external_id": "another issue"},
            {**ITEM, "project": "another project"},
            {"results": [ITEM]},
        ]:
            with self.subTest(item=bad_item), self.assertRaisesRegex(RuntimeError, "expected work item"):
                plane.return_value = bad_item
                link_issue.link(ISSUE)
        comments.assert_not_called()

    @patch("link_issue.http.client.HTTPSConnection")
    def test_failed_lookup_does_not_create(self, connection):
        with patch.dict(os.environ, {"OBSIDIAN_PLANE_API_KEY": "test"}):
            for status in (307, 403, 429, 503):
                with self.subTest(status=status), self.assertRaisesRegex(RuntimeError, f"HTTP {status}"):
                    connection.return_value.getresponse.return_value.status = status
                    link_issue.work_item(ISSUE)
                connection.return_value.request.assert_called_once()
                self.assertEqual(connection.return_value.request.call_args.args[0], "GET")
                connection.reset_mock()

    @patch("link_issue.http.client.HTTPSConnection")
    def test_plane_recognizes_only_lookup_miss_and_create_conflict(self, connection):
        response = connection.return_value.getresponse.return_value
        with patch.dict(os.environ, {"OBSIDIAN_PLANE_API_KEY": "test"}):
            response.status = 404
            self.assertIsNone(link_issue.plane(link_issue.ITEMS))
            with self.assertRaisesRegex(RuntimeError, "POST returned HTTP 404"):
                link_issue.plane(link_issue.ITEMS, ITEM)
            response.status = 409
            self.assertIsNone(link_issue.plane(link_issue.ITEMS, ITEM))
            with self.assertRaisesRegex(RuntimeError, "GET returned HTTP 409"):
                link_issue.plane(link_issue.ITEMS)
