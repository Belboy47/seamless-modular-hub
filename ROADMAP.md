# Roadmap

These milestones describe experiments and outcomes. Their order can change as we learn.

## 1. Rebuild the everyday BRC workflow in Rust

- Set up a Rust workspace for the server and client. Document how to build both from a clean checkout.
- Pair two machines, exchange a health request and recover from a dropped connection.
- Let one AI assistant list files in an approved folder. Verify that access outside it is denied and that revocation takes effect.
- Reproduce small BRC problems before fixing them. Start with unclear startup errors and stale connection status. Keep a regression test for each confirmed issue.
- Test shared hosting early. Record what survives idle periods and worker restarts on cPanel.

## 2. Introduce plugins

Move one working capability behind a plugin interface. Disable it and verify that the device stays connected. Try adding a second capability before committing to an SDK design.

## 3. Expand connectivity and choice

Test another connection method on a network where the first struggles. Compare setup effort, latency and recovery. Connect a second AI assistant without pairing the device again.

## How we decide

For significant decisions, record the problem, alternatives, evidence and reasons to revisit the choice. Keep BRC available as a working reference throughout development.
