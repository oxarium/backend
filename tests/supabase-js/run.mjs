// Drives the sign-in host's /auth/v1 adapter with the real supabase-js
// client, as an app moved from Supabase would: only the URL and the key
// change. Run by tests/supabase_js.rs, which serves the sign-in host on
// SB_URL and exposes the captured mail at SB_URL/__test/mail?to=.
// Prints one JSON line of the steps it passed; exits 1 on the first failure.
import { createClient } from '@supabase/supabase-js';

const { SB_URL, SB_KEY, CALLBACK, PASSWORD, EMAIL_PW, EMAIL_LINK, EMAIL_CODE, EMAIL_IMPLICIT } = process.env;
const steps = [];

function check(cond, step, detail) {
	if (!cond) {
		console.error(JSON.stringify({ failed: step, detail }, null, 1));
		process.exit(1);
	}
	steps.push(step);
}

function memory() {
	const items = new Map();
	return {
		getItem: (k) => items.get(k) ?? null,
		setItem: (k, v) => void items.set(k, v),
		removeItem: (k) => void items.delete(k)
	};
}

const client = (flowType) =>
	createClient(SB_URL, SB_KEY, {
		auth: { flowType, storage: memory(), autoRefreshToken: false, detectSessionInUrl: false }
	});

async function mail(to) {
	const r = await fetch(`${SB_URL}/__test/mail?to=${encodeURIComponent(to)}`);
	return r.json();
}

// Opens a magic link as a browser would: the confirmation page, then its form.
async function follow(link) {
	const url = new URL(link);
	const page = await fetch(SB_URL + url.pathname + url.search);
	const cookie = page.headers
		.getSetCookie()
		.map((c) => c.split(';')[0])
		.join('; ');
	const html = await page.text();
	const field = (name) => html.match(new RegExp(`name="${name}" value="([^"]*)"`))?.[1]?.replaceAll('&amp;', '&');
	const done = await fetch(`${SB_URL}/auth/v1/verify/link`, {
		method: 'POST',
		redirect: 'manual',
		// A browser sends the page's origin with its form: the mailed link's.
		headers: { 'content-type': 'application/x-www-form-urlencoded', cookie, origin: url.origin },
		body: new URLSearchParams({ csrf: field('csrf'), token: field('token') })
	});
	// The app's end is a page of ours that refreshes to it (auth.md "Pages"): a browser follows it as a redirect.
	const body = await done.text();
	const refresh = body.match(/http-equiv="refresh" content="0;url=([^"]*)"/)?.[1]?.replaceAll('&amp;', '&');
	return { status: done.status, location: refresh ?? null, csp: page.headers.get('content-security-policy') };
}

// 1. Email + password.
let sb = client('implicit');
let r = await sb.auth.signInWithPassword({ email: EMAIL_PW, password: 'not the right password' });
check(r.error?.code === 'invalid_credentials' && r.error.status === 400, 'wrong password is invalid_credentials', r.error);

r = await sb.auth.signInWithPassword({ email: EMAIL_PW, password: PASSWORD });
check(!r.error && r.data.session?.access_token && r.data.user?.email === EMAIL_PW, 'password sign-in', r.error);
const first = r.data.session;
check(first.token_type === 'bearer' && first.expires_in === 600 && first.expires_at > Date.now() / 1000, 'session shape', first);
check(first.user.aud === 'authenticated' && first.user.email_confirmed_at, 'user shape', first.user);

r = await sb.auth.getUser();
check(!r.error && r.data.user.id === first.user.id, 'getUser', r.error);

r = await sb.auth.refreshSession();
check(!r.error && r.data.session.refresh_token !== first.refresh_token, 'refreshSession rotates', r.error);
const refreshed = r.data.session;
check(refreshed.user.id === first.user.id, 'refreshed session has the user', refreshed.user);

r = await sb.auth.signOut();
check(!r.error, 'signOut', r.error);
r = await sb.auth.getUser(refreshed.access_token);
check(r.error && !r.data?.user, 'token of a signed-out session is refused', r.data);
const again = client('implicit');
r = await again.auth.refreshSession({ refresh_token: refreshed.refresh_token });
check(r.error?.code === 'refresh_token_not_found', 'refresh token of a signed-out session is refused', r.error);

// 2. Magic link, PKCE: the link ends at the app with ?code=, exchanged with the stored verifier.
sb = client('pkce');
r = await sb.auth.signInWithOtp({ email: EMAIL_LINK, options: { emailRedirectTo: CALLBACK } });
check(!r.error, 'signInWithOtp (pkce)', r.error);
let m = await mail(EMAIL_LINK);
check(m.link?.startsWith('https://') && m.link.includes('/auth/v1/verify?token='), 'mail has the link', m);
let back = await follow(m.link);
const callback = new URL(CALLBACK);
check(back.csp?.includes("form-action 'self';") && !back.csp.includes(callback.origin), 'form-action names only self', back.csp);
check(back.status === 200 && back.location?.startsWith(`${CALLBACK}?code=`), 'link refreshes to the app with a code', back);
const code = new URL(back.location).searchParams.get('code');
r = await sb.auth.exchangeCodeForSession(code);
check(!r.error && r.data.session?.user?.email === EMAIL_LINK, 'exchangeCodeForSession (new user)', r.error);
r = await sb.auth.exchangeCodeForSession(code);
check(r.error, 'a code is used once', r.data);

// 3. Email code: verifyOtp with the 6-digit code of the same mail.
sb = client('implicit');
r = await sb.auth.signInWithOtp({ email: EMAIL_CODE });
check(!r.error, 'signInWithOtp without a redirect', r.error);
m = await mail(EMAIL_CODE);
r = await sb.auth.verifyOtp({ email: EMAIL_CODE, token: m.code === '000000' ? '111111' : '000000', type: 'email' });
check(r.error?.code === 'otp_expired', 'wrong code is otp_expired', r.error);
r = await sb.auth.verifyOtp({ email: EMAIL_CODE, token: m.code, type: 'email' });
check(!r.error && r.data.session?.user?.email === EMAIL_CODE, 'verifyOtp', r.error);
r = await sb.auth.getUser();
check(!r.error && r.data.user.email === EMAIL_CODE, 'getUser after verifyOtp', r.error);
r = await sb.auth.signOut({ scope: 'local' });
check(!r.error, 'signOut local', r.error);

// 4. Magic link, implicit (supabase-js's default): the tokens come in the fragment.
sb = client('implicit');
r = await sb.auth.signInWithOtp({ email: EMAIL_IMPLICIT, options: { emailRedirectTo: CALLBACK } });
check(!r.error, 'signInWithOtp (implicit)', r.error);
m = await mail(EMAIL_IMPLICIT);
back = await follow(m.link);
check(back.status === 200 && back.location?.startsWith(`${CALLBACK}#`), 'implicit link puts tokens in the fragment', back);
const fragment = new URLSearchParams(new URL(back.location).hash.slice(1));
r = await sb.auth.setSession({ access_token: fragment.get('access_token'), refresh_token: fragment.get('refresh_token') });
check(!r.error && r.data.user?.email === EMAIL_IMPLICIT, 'setSession from the fragment', r.error);

// 5. A key that names no project.
const stranger = createClient(SB_URL, 'nosuchproj', { auth: { storage: memory(), autoRefreshToken: false } });
r = await stranger.auth.signInWithPassword({ email: EMAIL_PW, password: PASSWORD });
check(r.error?.status === 401, 'unknown key is refused', r.error);

console.log(JSON.stringify({ ok: true, steps }));
