-- Admin console (contract admin.md "Users"): an operator can disable a console account.
-- A disabled account has no sessions, its API tokens stop working and sign-in answers
-- `403 account_disabled`; its workspaces, memberships and data stay.
ALTER TABLE accounts ADD COLUMN disabled_at timestamptz;
