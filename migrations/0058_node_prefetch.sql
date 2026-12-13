-- Image prefetch (iteration 8, fleet-protocol.md "Image prefetch"): the digest
-- of the prefetch list a node was last sent, so a change re-sends its desired
-- state (generation bump) and an unchanged list costs nothing.
CREATE TABLE node_prefetch (
    node_id uuid PRIMARY KEY REFERENCES nodes (id) ON DELETE CASCADE,
    digest  text NOT NULL
);
