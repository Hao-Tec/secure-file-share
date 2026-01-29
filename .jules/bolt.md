## 2024-05-23 - DOM Manipulation Bottlenecks
**Learning:** Appending elements to the DOM individually inside a loop triggers a reflow/repaint for each iteration, which is a major performance bottleneck for lists.
**Action:** Use `DocumentFragment` to batch DOM updates. Build the entire subtree in the fragment and append it to the DOM once.

## 2024-05-23 - Ephemeral Testing
**Learning:** Creating temporary mock servers and verification scripts is excellent for isolating and testing frontend logic without backend dependencies, but these files MUST be deleted before submission.
**Action:** Always clean up `tests/mock_*.py` and `tests/verify_*.py` files before the final commit.

## 2025-05-23 - Sorting Formatted Strings
**Learning:** Sorting files by "time remaining" using formatted strings (e.g., "10m", "2d") led to incorrect order because lexicographical string sorting ('5' > '1') contradicted chronological duration.
**Action:** Always perform sorting on raw timestamps (e.g., ISO 8601) in the database using `ORDER BY`, which also leverages indexes for performance.
