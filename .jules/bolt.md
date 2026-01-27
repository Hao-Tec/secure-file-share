## 2024-05-23 - DOM Manipulation Bottlenecks
**Learning:** Appending elements to the DOM individually inside a loop triggers a reflow/repaint for each iteration, which is a major performance bottleneck for lists.
**Action:** Use `DocumentFragment` to batch DOM updates. Build the entire subtree in the fragment and append it to the DOM once.

## 2024-05-23 - Ephemeral Testing
**Learning:** Creating temporary mock servers and verification scripts is excellent for isolating and testing frontend logic without backend dependencies, but these files MUST be deleted before submission.
**Action:** Always clean up `tests/mock_*.py` and `tests/verify_*.py` files before the final commit.

## 2024-05-24 - Database-Side Sorting
**Learning:** Fetching all records to sort them in Python is inefficient (O(N) transfer + O(N log N) sort) and can lead to incorrect results if sorting by formatted strings.
**Action:** Offload sorting to the database using `ORDER BY` and support it with an appropriate index (`CREATE INDEX`). This utilizes the DB's optimized query planner and ensures correctness.
