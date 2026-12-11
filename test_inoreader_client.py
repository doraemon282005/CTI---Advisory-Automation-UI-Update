import unittest
from unittest import mock

import requests

from src.inoreader_client import InoreaderClient
from tests_support import FakeResponse, FakeSession


def client(session, **cfg):
    base = {"email": "", "password": "", "app_id": "id", "app_key": "key", "token": "",
            "stream_id": "user/-/state/com.google/reading-list", "fetch_full_web": True, "verify_ssl": True,
            "use_mock_if_missing": False}
    base.update(cfg)
    return InoreaderClient({"inoreader": base} and _Cfg(base), session=session)


class _Cfg:
    def __init__(self, data):
        self.data = data

    def get(self, *keys, default=None):
        return self.data if keys == ("inoreader",) else default


def item(i, **extra):
    data = {"id": "tag:google.com,2005:reader/item/%d" % i, "title": "Item %d" % i,
            "canonical": [{"href": "https://c/%d" % i}], "alternate": [{"href": "https://a/%d" % i}],
            "origin": {"title": "Feed %d" % i}, "summary": {"content": "<p>Summary %d</p>" % i},
            "published": 1700000000 + i, "timestampUsec": str((1700000100 + i) * 1000000)}
    data.update(extra)
    return data


class InoreaderClientTests(unittest.TestCase):
    def test_token_authenticates_without_login(self):
        self.assertTrue(client(FakeSession(), token="tok").authenticate())

    def test_client_login_parses_auth(self):
        session = FakeSession(post=[FakeResponse(200, text="SID=x\nLSID=y\nAuth=ABC123\n")])
        c = client(session, email="e@x", password="p")
        self.assertTrue(c.authenticate())
        self.assertEqual(c.token, "ABC123")
        call = session.post_calls[0]
        self.assertEqual(call["headers"], {"AppId": "id", "AppKey": "key"})
        self.assertEqual(call["data"]["service"], "reader")
        self.assertEqual(call["timeout"], 15)
        self.assertEqual(c._headers()["Authorization"], "GoogleLogin auth=ABC123")

    def test_missing_credentials_raise_and_never_substitute_samples(self):
        with self.assertRaises(RuntimeError):
            client(FakeSession()).fetch_articles()

    def test_pagination_follows_continuation_without_cap(self):
        pages = [FakeResponse(200, {"items": [item(1), item(2)], "continuation": "c1"}),
                 FakeResponse(200, {"items": [item(3)], "continuation": "c2"}),
                 FakeResponse(200, {"items": [item(4)]})]
        session = FakeSession(get=pages)
        articles = client(session, token="t").fetch_articles(since_timestamp=1699999999)
        self.assertEqual([a["title"] for a in articles], ["Item 1", "Item 2", "Item 3", "Item 4"])
        self.assertEqual(session.get_calls[0]["params"]["n"], 100)
        self.assertEqual(session.get_calls[0]["params"]["ot"], 1699999999)
        self.assertEqual(session.get_calls[1]["params"]["c"], "c1")
        self.assertEqual(session.get_calls[0]["headers"]["Authorization"], "Bearer t")

    def test_count_limits_page_size(self):
        session = FakeSession(get=[FakeResponse(200, {"items": [item(1), item(2), item(3)], "continuation": "x"})])
        articles = client(session, token="t").fetch_articles(count=2)
        self.assertEqual(len(articles), 2)
        self.assertEqual(session.get_calls[0]["params"]["n"], 2)

    def test_repeated_continuation_raises(self):
        pages = [FakeResponse(200, {"items": [item(1)], "continuation": "same"}),
                 FakeResponse(200, {"items": [item(2)], "continuation": "same"})]
        with self.assertRaises(RuntimeError):
            client(FakeSession(get=pages), token="t").fetch_articles()

    @mock.patch("src.inoreader_client.time.sleep")
    def test_retries_connection_errors_then_succeeds(self, sleep):
        pages = [requests.ConnectionError("x"), requests.Timeout("y"), FakeResponse(200, {"items": [item(1)]})]
        articles = client(FakeSession(get=pages), token="t").fetch_articles()
        self.assertEqual(len(articles), 1)
        self.assertEqual([c.args[0] for c in sleep.call_args_list], [1, 2])

    @mock.patch("src.inoreader_client.time.sleep")
    def test_gives_up_after_three_attempts(self, sleep):
        pages = [requests.ConnectionError("x")] * 3
        with self.assertRaises(RuntimeError):
            client(FakeSession(get=pages), token="t").fetch_articles()

    def test_401_refreshes_login_once(self):
        session = FakeSession(get=[FakeResponse(401), FakeResponse(200, {"items": [item(1)]})],
                              post=[FakeResponse(200, text="Auth=FIRST"), FakeResponse(200, text="Auth=SECOND")])
        c = client(session, email="e", password="p")
        self.assertEqual(len(c.fetch_articles()), 1)
        self.assertEqual(c.token, "SECOND")

    def test_403_without_refresh_raises(self):
        with self.assertRaises(RuntimeError):
            client(FakeSession(get=[FakeResponse(403)]), token="t").fetch_articles()

    def test_clean_html_removes_scripts_and_youtube_noise(self):
        raw = ("<div>Hello<script>var a=1;</script></div><style>.x{}</style>"
               "<p>window.ytcfg.set({});</p><p>Para&nbsp;two &amp; more</p><template>t</template>")
        cleaned = InoreaderClient._clean_html(raw)
        self.assertIn("Hello", cleaned)
        self.assertIn("Para two & more", cleaned)
        for bad in ("var a", ".x{}", "ytcfg", "<"):
            self.assertNotIn(bad, cleaned)

    def test_normalize_item_link_source_and_timestamps(self):
        c = client(FakeSession(), token="t")
        a = c._normalize_item(item(5))
        self.assertEqual(a["link"], "https://c/5")
        self.assertEqual(a["source_name"], "Feed 5")
        self.assertEqual(a["scan_timestamp"], 1700000105)
        b = c._normalize_item({"id": "x", "title": "t", "alternate": [{"href": "https://alt"}], "author": "Bob",
                               "published": 100, "crawlTimeMsec": "200000"})
        self.assertEqual((b["link"], b["source_name"], b["scan_timestamp"]), ("https://alt", "Bob", 200))
        d = c._normalize_item({"id": "y", "title": "t", "href": "https://h", "published": 50})
        self.assertEqual((d["link"], d["source_name"], d["scan_timestamp"]), ("https://h", "Inoreader Feed", 50))

    def test_enrich_short_content_fetches_paragraphs(self):
        html = "<html><p>%s</p><p>short</p></html>" % ("Detailed vulnerability description " * 5)
        session = FakeSession(get=[FakeResponse(200, text=html)])
        c = client(session, token="t")
        art = {"link": "https://x", "content": "tiny", "_full_page_fetched": False}
        c.enrich_article_content(art)
        self.assertIn("Detailed vulnerability description", art["content"])
        self.assertTrue(art["_full_page_fetched"])
        self.assertEqual(session.get_calls[0]["timeout"], 4)

    def test_enrich_failure_counts_and_long_content_skipped(self):
        c = client(FakeSession(get=[requests.ConnectionError("down")]), token="t")
        c.enrich_article_content({"link": "https://x", "content": "short"})
        self.assertEqual(c.web_fetch_failures, 1)
        long_article = {"link": "https://x", "content": "y" * 400}
        c.enrich_article_content(long_article)  # no HTTP call queued -> would raise if fetched
        self.assertEqual(c.web_fetch_failures, 1)


if __name__ == "__main__":
    unittest.main()
