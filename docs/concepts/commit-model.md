# Commit model & versions

Vixia follows the **candidate / commit** model of Palo Alto and Check Point firewalls
instead of applying every click immediately.

```mermaid
stateDiagram-v2
  [*] --> Running
  Running --> Candidate: edit (UI / CLI / API)
  Candidate --> Candidate: more edits (validated)
  Candidate --> Running: discard
  Candidate --> Applying: commit
  Applying --> Running: success (no confirm)
  Applying --> Pending: success + commit-confirmed
  Applying --> Running: failure → previous config re-applied
  Pending --> Running: confirm
  Pending --> Rollback: timeout / "roll back now"
  Rollback --> Running
```

## Candidate configuration

- Every edit is validated as a whole: a change that would leave the configuration
  inconsistent (unknown object, overlapping ports, a deleted address still used by a
  policy…) is rejected with precise field errors.
- The **change journal** records who changed what.
- An optional **lock** (`POST /api/v1/commit/lock`) prevents other administrators from
  editing the candidate; super admins can break it.
