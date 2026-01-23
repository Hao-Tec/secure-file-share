## 2024-05-23 - DOM Manipulation Bottlenecks
**Learning:** Appending elements to the DOM individually inside a loop triggers a reflow/repaint for each iteration, which is a major performance bottleneck for lists.
**Action:** Use `DocumentFragment` to batch DOM updates. Build the entire subtree in the fragment and append it to the DOM once.

## 2024-05-23 - Ephemeral Testing
**Learning:** Creating temporary mock servers and verification scripts is excellent for isolating and testing frontend logic without backend dependencies, but these files MUST be deleted before submission.
**Action:** Always clean up `tests/mock_*.py` and `tests/verify_*.py` files before the final commit.

## 2024-05-23 - Sorting Optimization and Correctness
**Learning:** Sorting formatted time strings (e.g., "10m" vs "2d") in Python is functionally incorrect and computationally expensive (O(N log N) on the web server). Database sorting using indexes on ISO 8601 strings or timestamps is both faster (O(1) with index) and correct.
**Action:** Always prefer `ORDER BY` in SQL queries over application-side sorting for paginated or large lists, especially when sorting by date/time. Ensure necessary indexes exist.
