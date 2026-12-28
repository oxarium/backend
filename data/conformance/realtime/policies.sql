-- Who may do what in the private channels that compare.mjs joins, written as Supabase's guide shows it, and a trigger
-- that sends messages: both servers have it.
CREATE TABLE public.members (
    person uuid, topic text, extension text, writes boolean NOT NULL, PRIMARY KEY (person, topic, extension)
);
ALTER TABLE public.members ENABLE ROW LEVEL SECURITY;
CREATE POLICY own ON public.members FOR SELECT TO authenticated USING ((SELECT auth.uid()) = person);
INSERT INTO public.members VALUES
    ('00000000-0000-4000-8000-000000000001', 'hall', 'broadcast', true),
    ('00000000-0000-4000-8000-000000000001', 'hall', 'presence', true),
    ('00000000-0000-4000-8000-000000000002', 'hall', 'broadcast', false),
    ('00000000-0000-4000-8000-000000000001', 'desk', 'presence', true),
    ('00000000-0000-4000-8000-000000000002', 'desk', 'presence', false),
    ('00000000-0000-4000-8000-000000000001', 'own', 'broadcast', true);

CREATE POLICY "members read" ON realtime.messages FOR SELECT TO authenticated USING (EXISTS (
    SELECT FROM public.members m WHERE m.person = (SELECT auth.uid()) AND m.topic = (SELECT realtime.topic())
        AND m.extension = realtime.messages.extension));
CREATE POLICY "members write" ON realtime.messages FOR INSERT TO authenticated WITH CHECK (EXISTS (
    SELECT FROM public.members m WHERE m.person = (SELECT auth.uid()) AND m.topic = (SELECT realtime.topic())
        AND m.extension = realtime.messages.extension AND m.writes));
CREATE POLICY "everybody hears the square" ON realtime.messages FOR SELECT TO anon, authenticated
    USING ((SELECT realtime.topic()) = 'square' AND extension = 'broadcast');

CREATE FUNCTION public.fails(topic text) RETURNS boolean LANGUAGE plpgsql AS $$
BEGIN
    IF topic = 'broken' THEN RAISE EXCEPTION 'this policy does not work'; END IF;
    RETURN false;
END$$;
CREATE POLICY "fails to read" ON realtime.messages FOR SELECT USING (public.fails(realtime.topic()));
CREATE POLICY "fails to write" ON realtime.messages FOR INSERT WITH CHECK (public.fails(realtime.topic()));

CREATE TABLE public.letters (id bigint PRIMARY KEY, topic text, title text, at timestamptz, tags text[]);
CREATE FUNCTION public.letters_changed() RETURNS trigger SECURITY DEFINER LANGUAGE plpgsql AS $$
BEGIN
    PERFORM realtime.broadcast_changes(coalesce(NEW.topic, OLD.topic), TG_OP, TG_OP, TG_TABLE_NAME, TG_TABLE_SCHEMA, NEW, OLD);
    RETURN NULL;
END$$;
CREATE TRIGGER letters_changed AFTER INSERT OR UPDATE OR DELETE ON public.letters
    FOR EACH ROW EXECUTE FUNCTION public.letters_changed();
