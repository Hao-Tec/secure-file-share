
import unittest
from unittest.mock import MagicMock, patch
import sys
import datetime
import json

# Mock psycopg2 before importing database or app
mock_psycopg2 = MagicMock()
mock_psycopg2.extras = MagicMock()
sys.modules["psycopg2"] = mock_psycopg2
sys.modules["psycopg2.extras"] = mock_psycopg2.extras

# Now we can import app and database
import app
import database

class TestFileSorting(unittest.TestCase):
    def setUp(self):
        self.app = app.app.test_client()
        self.app.testing = True

    @patch('database.list_files')
    @patch('database.cleanup_expired')
    def test_list_files_sorting(self, mock_cleanup, mock_list_files):
        # Setup mock data
        # File A: Expires in 10 days (Longest)
        # File B: Expires in 2 days (Medium)
        # File C: Expires in 5 minutes (Shortest)

        now = datetime.datetime.utcnow()

        file_a_expiry = (now + datetime.timedelta(days=10)).isoformat() + "Z"
        file_b_expiry = (now + datetime.timedelta(days=2)).isoformat() + "Z"
        file_c_expiry = (now + datetime.timedelta(minutes=5)).isoformat() + "Z"

        # Return in Correct Semantic Order (DB should do this)
        # Longest Remaining Time -> Shortest Remaining Time
        mock_list_files.return_value = [
            ("file_a.enc", {"original_name": "A.txt", "expires_at": file_a_expiry, "_file_size": 200}),
            ("file_b.enc", {"original_name": "B.txt", "expires_at": file_b_expiry, "_file_size": 100}),
            ("file_c.enc", {"original_name": "C.txt", "expires_at": file_c_expiry, "_file_size": 50}),
        ]

        response = self.app.get('/api/files')
        data = json.loads(response.data)

        self.assertTrue(data['success'])
        files = data['files']

        # Verify app passed through the order correctly
        self.assertEqual([f['name'] for f in files], ["A.txt", "B.txt", "C.txt"])

if __name__ == '__main__':
    unittest.main()
