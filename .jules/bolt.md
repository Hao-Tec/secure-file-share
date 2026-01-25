## 2024-05-23 - DOM Manipulation Bottlenecks
**Learning:** Appending elements to the DOM individually inside a loop triggers a reflow/repaint for each iteration, which is a major performance bottleneck for lists.
**Action:** Use `DocumentFragment` to batch DOM updates. Build the entire subtree in the fragment and append it to the DOM once.

## 2024-05-23 - Ephemeral Testing
**Learning:** Creating temporary mock servers and verification scripts is excellent for isolating and testing frontend logic without backend dependencies, but these files MUST be deleted before submission.
**Action:** Always clean up `tests/mock_*.py` and `tests/verify_*.py` files before the final commit.

## 2024-05-24 - Sorting Logic Pitfalls
**Learning:** Sorting by "time remaining" strings (e.g. "2d", "10d") in Python creates incorrect lexicographical order ("10d" < "2d").
**Action:** Always offload sorting to the database using the underlying timestamp (e.g. `ORDER BY expires_at DESC`) and add a supporting index to avoid N log N application processing and incorrect results.
