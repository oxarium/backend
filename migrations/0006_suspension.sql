-- Iteration 4, slice 2: suspension (compute.md "The HTTP router", failure
-- mapping: "environment or project suspended: 503").
--
-- A suspended project or environment keeps its rows and instances; its
-- routed services appear as `suspended` in the HTTP routes snapshot. Nothing
-- in the public API sets these columns yet (billing and operators will).
ALTER TABLE projects ADD COLUMN suspended_at timestamptz;
ALTER TABLE environments ADD COLUMN suspended_at timestamptz;
