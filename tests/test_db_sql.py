import sys
import unittest
from unittest.mock import MagicMock, call

# Mock psycopg2 before importing database
sys.modules["psycopg2"] = MagicMock()
sys.modules["psycopg2.extras"] = MagicMock()
sys.modules["psycopg2.extras"].RealDictCursor = MagicMock()

import database

class TestDatabaseSQL(unittest.TestCase):
    def test_list_files_sql(self):
        # Setup mock cursor
        mock_conn = MagicMock()
        mock_cur = MagicMock()
        # Mock fetchall to return empty list so function completes
        mock_cur.fetchall.return_value = []

        # Setup context manager for db_cursor
        database.psycopg2.connect.return_value = mock_conn
        mock_conn.cursor.return_value = mock_cur

        # Must set DATABASE_URL env var or mock os.environ
        # But database.py reads os.environ at module level for DATABASE_URL variable.
        # But inside db_cursor(), it checks `if not DATABASE_URL:` where DATABASE_URL is the global.
        # Since we imported database, that global is set to whatever os.environ was.
        # If it was unset, it's None.

        # We need to monkeypatch the module level variable
        database.DATABASE_URL = "postgres://fake"

        # Call the function
        database.list_files()

        # Assert SQL
        args, _ = mock_cur.execute.call_args
        sql = args[0]

        # Normalize whitespace
        sql = " ".join(sql.split())

        expected_part = "ORDER BY metadata->>'expires_at' DESC"
        self.assertIn(expected_part, sql)
        self.assertIn("SELECT file_id, metadata, LENGTH(encrypted_data) as file_size", sql)

if __name__ == "__main__":
    unittest.main()
