"""
test_routes.py — Unit and integration tests for the Honeypot System.
Covers TC-01 through TC-10 from Chapter 12 of the project report.
Uses a temporary SQLite database so real event records are not modified.
"""

import os
import sys
import tempfile
import unittest

# allow importing from parent directory
sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), '..')))

import app as honeypot_app
import database
from honeypot import sanitize_input, classify_event


class HoneypotUnitTests(unittest.TestCase):
    """Unit tests for sanitization and rule-based classification."""

    def test_sanitize_input_handles_none_and_null_bytes(self):
        self.assertEqual(sanitize_input(None), "N/A")
        self.assertEqual(sanitize_input("  hello\x00world  "), "helloworld")

    def test_sanitize_input_truncates_long_values(self):
        long_text = "A" * 300
        cleaned = sanitize_input(long_text, max_length=50)
        self.assertEqual(len(cleaned), 53)  # 50 chars + "..."
        self.assertTrue(cleaned.endswith("..."))

    def test_classify_route_probe(self):
        category, _ = classify_event("/decoy-admin", "GET", "Mozilla/5.0")
        self.assertEqual(category, "Route probe")

    def test_classify_suspicious_input(self):
        category, _ = classify_event("/decoy-login", "POST", "Mozilla/5.0", "user=<script>alert(1)</script>")
        self.assertEqual(category, "Suspicious input")

    def test_classify_method_anomaly(self):
        category, _ = classify_event("/decoy-api", "DELETE", "Mozilla/5.0")
        self.assertEqual(category, "Method anomaly")

    def test_classify_bot_scanner(self):
        category, _ = classify_event("/decoy-admin", "GET", "sqlmap/1.7")
        self.assertEqual(category, "Bot/Scanner")


class HoneypotIntegrationTests(unittest.TestCase):
    """Integration tests covering TC-01 through TC-10."""

    def setUp(self):
        # create a temporary database file for each test run
        self.db_fd, self.temp_db_path = tempfile.mkstemp(suffix=".db")
        database.DATABASE_PATH = self.temp_db_path
        database.DATABASE_DIR = os.path.dirname(self.temp_db_path)
        database.init_db()

        honeypot_app.app.config['TESTING'] = True
        self.client = honeypot_app.app.test_client()

    def tearDown(self):
        os.close(self.db_fd)
        if os.path.exists(self.temp_db_path):
            os.remove(self.temp_db_path)

    def _login_as_admin(self):
        return self.client.post(
            '/login',
            data={'username': 'admin', 'password': 'admin123'},
            follow_redirects=True
        )

    def test_tc01_home_page_loads(self):
        """TC-01: Open the home page -> loads without server error."""
        res = self.client.get('/')
        self.assertEqual(res.status_code, 200)
        self.assertIn(b"Honeypot Monitoring System", res.data)

    def test_tc02_get_decoy_route_stores_event(self):
        """TC-02: Send GET request to a decoy route -> event is stored."""
        res = self.client.get('/decoy-admin', headers={'User-Agent': 'TestBrowser/1.0'})
        self.assertEqual(res.status_code, 200)
        self.assertEqual(database.get_event_count(), 1)
        events = database.get_all_events()
        self.assertEqual(events[0]['request_path'], '/decoy-admin')
        self.assertEqual(events[0]['http_method'], 'GET')

    def test_tc03_post_decoy_route_safe(self):
        """TC-03: Send POST request with harmless test data -> handled safely."""
        res = self.client.post('/decoy-login', data={'username': 'test', 'password': '123'})
        self.assertEqual(res.status_code, 200)
        self.assertEqual(database.get_event_count(), 1)

    def test_tc04_long_header_truncated(self):
        """TC-04: Send unusually long header value -> safely limited."""
        long_ua = "X" * 1000
        res = self.client.get('/decoy-admin', headers={'User-Agent': long_ua})
        self.assertEqual(res.status_code, 200)
        events = database.get_all_events()
        self.assertLessEqual(len(events[0]['user_agent']), 515)

    def test_tc05_dashboard_requires_login(self):
        """TC-05: Open dashboard without login -> redirected to login."""
        res = self.client.get('/dashboard', follow_redirects=False)
        self.assertEqual(res.status_code, 302)
        self.assertIn('/login', res.headers['Location'])

    def test_tc06_login_valid_admin(self):
        """TC-06: Login with valid admin credentials -> dashboard accessible."""
        res = self._login_as_admin()
        self.assertEqual(res.status_code, 200)
        self.assertIn(b"Security Dashboard", res.data)

    def test_tc07_filter_events(self):
        """TC-07: Search/filter event records -> only matching records displayed."""
        self.client.get('/decoy-admin', headers={'User-Agent': 'Mozilla/5.0'})
        self.client.delete('/decoy-api', headers={'User-Agent': 'Mozilla/5.0'})
        self._login_as_admin()

        res = self.client.get('/events?event_type=Method+anomaly')
        self.assertEqual(res.status_code, 200)
        self.assertIn(b'/decoy-api', res.data)
        self.assertNotIn(b'/decoy-admin', res.data)

    def test_tc08_html_characters_escaped(self):
        """TC-08: Submit text containing HTML characters -> displayed as text, not executable markup."""
        payload = "<script>alert('xss')</script>"
        self.client.post('/decoy-login', data={'input': payload}, headers={'User-Agent': payload})
        self._login_as_admin()

        res = self.client.get('/events')
        self.assertEqual(res.status_code, 200)
        # raw unescaped script tag should NOT appear in the HTML output
        self.assertNotIn(b"<script>alert('xss')</script>", res.data)
        self.assertIn(b"&lt;script&gt;", res.data)

    def test_tc09_records_persist(self):
        """TC-09: Re-initializing DB keeps stored SQLite records available."""
        self.client.get('/decoy-admin')
        self.assertEqual(database.get_event_count(), 1)
        database.init_db()  # simulate app restart
        self.assertEqual(database.get_event_count(), 1)

    def test_tc10_unknown_route_404(self):
        """TC-10: Use an unknown route -> safe 404 response returned."""
        res = self.client.get('/non-existent-page-xyz')
        self.assertEqual(res.status_code, 404)
        self.assertIn(b"Page Not Found", res.data)

    def test_no_preloaded_data_on_startup(self):
        """Fresh database starts with zero events until a decoy route is hit."""
        self.assertEqual(database.get_event_count(), 0)
        self.client.get('/')
        self.assertEqual(database.get_event_count(), 0)

    def test_only_admin_can_delete_or_clear_events(self):
        """Unauthenticated users cannot delete events; logged-in admin can."""
        self.client.get('/decoy-admin')
        self.client.get('/decoy-login')
        self.assertEqual(database.get_event_count(), 2)

        events = database.get_all_events()
        first_id = events[0]['id']

        # unauthenticated delete/clear must redirect to login and keep records
        res = self.client.post(f'/events/delete/{first_id}', follow_redirects=False)
        self.assertEqual(res.status_code, 302)
        self.assertIn('/login', res.headers['Location'])
        self.assertEqual(database.get_event_count(), 2)

        res = self.client.post('/events/clear', follow_redirects=False)
        self.assertEqual(res.status_code, 302)
        self.assertIn('/login', res.headers['Location'])
        self.assertEqual(database.get_event_count(), 2)

        # authenticated admin can delete one event and clear the rest
        self._login_as_admin()
        res = self.client.post(f'/events/delete/{first_id}', follow_redirects=True)
        self.assertEqual(res.status_code, 200)
        self.assertEqual(database.get_event_count(), 1)

        res = self.client.post('/events/clear', follow_redirects=True)
        self.assertEqual(res.status_code, 200)
        self.assertEqual(database.get_event_count(), 0)


if __name__ == '__main__':
    unittest.main(verbosity=2)
