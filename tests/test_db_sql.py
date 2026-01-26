
import unittest
from unittest.mock import MagicMock, call, patch
import sys
import os

# Mock psycopg2
mock_psycopg2 = MagicMock()
mock_psycopg2.extras = MagicMock()
sys.modules["psycopg2"] = mock_psycopg2
sys.modules["psycopg2.extras"] = mock_psycopg2.extras

# Import database after mocking
import database

class TestDBSQL(unittest.TestCase):
    def setUp(self):
        # Reset mocks
        mock_psycopg2.reset_mock()

    def test_list_files_sql_has_order_by(self):
        # Setup the mock cursor context manager
        mock_conn = MagicMock()
        mock_cursor = MagicMock()

        # database.db_cursor() -> yields mock_cursor
        mock_psycopg2.connect.return_value = mock_conn
        mock_conn.cursor.return_value = mock_cursor

        # Mock fetchall to return empty list so it doesn't crash
        mock_cursor.fetchall.return_value = []

        # Patch the module-level DATABASE_URL variable
        with patch('database.DATABASE_URL', "postgres://fake"):
            database.list_files()

        # Verify execute was called
        self.assertTrue(mock_cursor.execute.called)

        # Get the query string
        args, _ = mock_cursor.execute.call_args
        query = args[0]

        # Normalize whitespace for comparison
        query_normalized = " ".join(query.split())

        print(f"\nDEBUG: Executed Query: {query_normalized}")

        # Assert ORDER BY clause is present and correct
        self.assertIn("ORDER BY metadata->>'expires_at' DESC", query_normalized)

if __name__ == '__main__':
    unittest.main()
