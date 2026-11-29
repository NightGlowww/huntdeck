package store

// Only a currently live scope entry is authority to recommend a target. A
// cached target score alone must not survive a scope removal or reclassification.
const queueTargetLiveSQL = `(
 EXISTS (SELECT 1 FROM scope_targets st JOIN scope_entries e ON e.id = st.scope_entry_id
   WHERE st.program_id = ts.program_id AND st.kind = ts.kind AND st.value = ts.value
     AND e.in_scope = 1 AND e.removed_at IS NULL)
 OR (ts.kind IN ('android', 'ios') AND EXISTS (
   SELECT 1 FROM scope_entries e WHERE e.program_id = ts.program_id
     AND e.asset_type = ts.kind AND e.identifier = ts.value
     AND e.in_scope = 1 AND e.removed_at IS NULL)))`

const queueProgramLiveSQL = `p.state = 'open' AND p.removed_at IS NULL AND p.ignored = 0
 AND COALESCE(p.invite_pending, 0) = 0 AND p.scope_unavailable_at IS NULL`

// Derive the current gate at read time. This closes the interval between a
// program/scope change and the next queue rebuild, including the counted total.
const queueGateSQL = `CASE
 WHEN p.removed_at IS NOT NULL THEN 'removed'
 WHEN p.ignored <> 0 THEN 'ignored'
 WHEN p.state <> 'open' THEN 'paused_or_closed'
 WHEN COALESCE(p.invite_pending, 0) <> 0 THEN 'invite_pending'
 WHEN q.gate <> '' THEN q.gate
 WHEN p.scope_unavailable_at IS NOT NULL OR ts.program_id IS NULL OR NOT ` + queueTargetLiveSQL + ` THEN 'scope_unavailable'
 ELSE '' END`

const queueFromSQL = ` FROM hunt_queue q JOIN programs p ON p.id = q.program_id
 LEFT JOIN target_scores ts ON ts.program_id = q.program_id AND ts.kind = q.kind AND ts.value = q.value`

// Eligibility for the Paying filter is live evidence too; a stale target_scores
// flag must not keep a target after its scope entry stops offering a bounty.
const queueTargetPaidSQL = `(
 EXISTS (SELECT 1 FROM scope_targets st JOIN scope_entries e ON e.id=st.scope_entry_id
  WHERE st.program_id=ts.program_id AND st.kind=ts.kind AND st.value=ts.value
    AND e.in_scope=1 AND e.removed_at IS NULL AND e.bounty_eligible=1)
 OR (ts.kind IN ('android','ios') AND EXISTS (
  SELECT 1 FROM scope_entries e WHERE e.program_id=ts.program_id AND e.asset_type=ts.kind AND e.identifier=ts.value
    AND e.in_scope=1 AND e.removed_at IS NULL AND e.bounty_eligible=1)))`
