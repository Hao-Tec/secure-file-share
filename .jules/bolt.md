## 2024-05-23 - DOM Manipulation Bottlenecks
**Learning:** Appending elements to the DOM individually inside a loop triggers a reflow/repaint for each iteration, which is a major performance bottleneck for lists.
**Action:** Use `DocumentFragment` to batch DOM updates. Build the entire subtree in the fragment and append it to the DOM once.

## 2024-05-23 - Ephemeral Testing
**Learning:** Creating temporary mock servers and verification scripts is excellent for isolating and testing frontend logic without backend dependencies, but these files MUST be deleted before submission.
**Action:** Always clean up `tests/mock_*.py` and `tests/verify_*.py` files before the final commit.

## 2026-02-05 - Indexing JSONB for Cleanup
**Learning:** Frequent cleanup queries on JSONB fields (like `DELETE WHERE metadata->>'expires_at' < now`) cause full table scans if not indexed, which is a major bottleneck as data grows.
**Action:** Always add functional indexes on JSONB fields used in WHERE clauses (e.g., `CREATE INDEX ... ON table((json_col->>'field'))`).

## 2026-02-05 - Mocking Missing DB Drivers
**Learning:** When verifying database logic (like schema generation) in an environment without the actual DB driver (e.g., `psycopg2`) installed, standard mocking isn't enough because the import itself fails.
**Action:** Patch `sys.modules['psycopg2']` with a `MagicMock` *before* importing the module under test.
