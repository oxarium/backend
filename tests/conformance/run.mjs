// Auth conformance: one supabase-js script, run against GoTrue and against
// the sign-in host's /auth/v1 adapter. Every HTTP exchange of every step is
// recorded as status, error code and JSON shape (keys and value types, never
// values), so two runs can be compared call by call.
//
//   record:  node run.mjs              (env below; writes OUT)
//   compare: node run.mjs --compare <gotrue.json> <ours.json> [known.json]
//
// Environment of a recording:
//   TARGET       gotrue | oxarium (GoTrue serves at the root, ours under /auth/v1)
//   SB_URL       base URL given to createClient
//   SB_KEY       the public key (GoTrue: an anon JWT; ours: the client id)
//   SERVICE_KEY  the admin key (GoTrue: a service_role JWT; ours: the project's oxs_ key)
//   MAIL_URL     GET MAIL_URL?to=<email> answers { code, link } of the newest mail
//   CALLBACK     a registered redirect URI
//   PASSWORD     the password of EMAIL_PW, a confirmed user that exists before the run
//   EMAIL_PW     see PASSWORD
//   EMAIL_CODE   a confirmed user without a password that exists before the run
//                (GoTrue mails a new address a link only, an existing one a code)
//   RUN          a label added to every other address (default "1")
//   OUT          where the recording goes (default stdout)
//
// No secret, token or address is written to the recording: only shapes.
import { createClient } from '@supabase/supabase-js';
import { createHmac } from 'node:crypto';
import { readFileSync, writeFileSync } from 'node:fs';
import { Device } from './device.mjs';

const UUID = /[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}/gi;
const KEPT_QUERY = new Set(['grant_type', 'type', 'scope', 'provider']);

/** Keys and value types of a JSON value; an array by its first element. */
export function shape(v) {
	if (v === null || v === undefined) return 'null';
	if (Array.isArray(v)) return v.length ? [shape(v[0])] : [];
	if (typeof v === 'object') {
		const out = {};
		for (const k of Object.keys(v).sort()) out[k] = shape(v[k]);
		return out;
	}
	return typeof v;
}

/** `a.b[].c` → type, for comparing two shapes path by path. */
export function flatten(s, prefix = '', out = {}) {
	if (Array.isArray(s)) {
		if (s.length === 0) out[prefix + '[]'] = 'empty';
		else flatten(s[0], prefix + '[]', out);
	} else if (s && typeof s === 'object') {
		const keys = Object.keys(s);
		if (keys.length === 0) out[prefix || '.'] = 'object';
		for (const k of keys) flatten(s[k], prefix ? `${prefix}.${k}` : k, out);
	} else out[prefix || '.'] = s;
	return out;
}

/** Method and path without the /auth/v1 prefix, ids, or query values (but a few). */
export function normalize(method, url) {
	const u = new URL(url);
	const path = u.pathname.replace(/^\/auth\/v1/, '').replace(UUID, '{id}') || '/';
	const query = [...u.searchParams.keys()]
		.sort()
		.map((k) => (KEPT_QUERY.has(k) ? `${k}=${u.searchParams.get(k)}` : k))
		.join('&');
	return `${method} ${path}${query ? '?' + query : ''}`;
}

/** What an authenticator app shows for a secret, `steps` half minutes from now (RFC 6238). */
export function totp(secret, steps = 0) {
	const letters = [...(secret ?? '')].map((c) => 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567'.indexOf(c));
	const bits = letters.map((n) => n.toString(2).padStart(5, '0')).join('');
	const key = Buffer.from((bits.match(/.{8}/g) ?? []).map((byte) => parseInt(byte, 2)));
	const counter = Buffer.alloc(8);
	counter.writeBigUInt64BE(BigInt(Math.floor(Date.now() / 30000) + steps));
	const mac = createHmac('sha1', key).update(counter).digest();
	return String((mac.readUInt32BE(mac[19] & 15) & 0x7fffffff) % 1000000).padStart(6, '0');
}

function errorCode(body) {
	if (!body || typeof body !== 'object') return null;
	if (typeof body.code === 'string') return body.code;
	return body.error_code ?? body.error ?? null;
}

// ------------------------------------------------------------------ recording

async function record() {
	const env = process.env;
	const target = env.TARGET;
	if (target !== 'gotrue' && target !== 'oxarium') throw new Error('TARGET must be gotrue or oxarium');
	const run = env.RUN ?? '1';
	const addr = (name) => `${name}.${run}@example.test`;
	const steps = [];
	let current = null;
	const realFetch = globalThis.fetch;

	/** Every call of supabase-js and of the steps goes through here. */
	async function recording(input, init = {}) {
		let url = typeof input === 'string' ? input : input.url;
		if (target === 'gotrue') url = url.replace('/auth/v1/', '/').replace(/\/auth\/v1$/, '/');
		const method = (init.method ?? (typeof input === 'string' ? 'GET' : input.method) ?? 'GET').toUpperCase();
		const res = await realFetch(url, init);
		if (current) {
			const text = await res.clone().text();
			let body = null;
			try {
				body = text ? JSON.parse(text) : null;
			} catch {
				body = { not_json: res.headers.get('content-type') ?? '' };
			}
			current.exchanges.push({
				call: normalize(method, url),
				status: res.status,
				code: errorCode(body),
				api_version: res.headers.has('x-supabase-api-version'),
				shape: shape(body)
			});
		}
		return res;
	}

	const memory = () => {
		const items = new Map();
		return {
			getItem: (k) => items.get(k) ?? null,
			setItem: (k, v) => void items.set(k, v),
			removeItem: (k) => void items.delete(k)
		};
	};
	const client = (key, flowType = 'implicit') =>
		createClient(env.SB_URL, key, {
			global: { fetch: recording },
			auth: {
				flowType,
				storage: memory(),
				autoRefreshToken: false,
				detectSessionInUrl: false,
				persistSession: true,
				experimental: { recoveryCodes: true }
			}
		});

	/** What a step needs and another one compares: not recorded. */
	async function quietly(fn) {
		const step = current;
		current = null;
		try {
			return await fn();
		} finally {
			current = step;
		}
	}

	/** The newest mail to an address (not recorded). */
	async function mail(to) {
		for (let i = 0; i < 20; i++) {
			const m = await realFetch(`${env.MAIL_URL}?to=${encodeURIComponent(to)}`).then((r) => r.json());
			if (m.code || m.link) return m;
			await new Promise((r) => setTimeout(r, 250));
		}
		return {};
	}

	/** Opens a mailed link as a browser would; follows a confirmation form once. */
	async function follow(link) {
		const url = new URL(link);
		const page = await recording(env.SB_URL + url.pathname + url.search, { redirect: 'manual' });
		if (page.status !== 200) return page.headers.get('location');
		const cookie = page.headers
			.getSetCookie()
			.map((c) => c.split(';')[0])
			.join('; ');
		const html = await page.text();
		const field = (name) => html.match(new RegExp(`name="${name}" value="([^"]*)"`))?.[1]?.replaceAll('&amp;', '&');
		const action = html.match(/<form[^>]*action="([^"]*)"/)?.[1] ?? '/auth/v1/verify/link';
		const done = await recording(new URL(action, env.SB_URL + url.pathname).href, {
			method: 'POST',
			redirect: 'manual',
			// A browser sends the page's origin with its form: the mailed link's.
			headers: { 'content-type': 'application/x-www-form-urlencoded', cookie, origin: url.origin },
			body: new URLSearchParams({ csrf: field('csrf') ?? '', token: field('token') ?? '' })
		});
		// Ours ends a form at the app with a page that refreshes to it, which a browser follows
		// as it does GoTrue's 303.
		if (done.status === 200) {
			const refresh = (await done.text()).match(/http-equiv="refresh" content="0;url=([^"]*)"/)?.[1];
			return refresh ? refresh.replaceAll('&amp;', '&').replaceAll('&#39;', "'") : null;
		}
		return done.headers.get('location');
	}

	/** Where a redirect leads, as a shape: the kind of answer, never its values. */
	const landing = (location) => {
		if (!location) return { location: null };
		const u = new URL(location);
		const fragment = new URLSearchParams(u.hash.slice(1));
		return {
			location: u.origin + u.pathname === env.CALLBACK ? 'callback' : 'elsewhere',
			query: [...u.searchParams.keys()].sort(),
			fragment: [...fragment.keys()].sort()
		};
	};

	const claimsOf = (token) => (token ? JSON.parse(Buffer.from(token.split('.')[1], 'base64url').toString()) : null);

	const ctx = {};
	const anon = () => client(env.SB_KEY);
	const admin = client(env.SERVICE_KEY);
	const NIL = '00000000-0000-0000-0000-000000000000';

	/** A session of the account with a second step, that has its password only. */
	async function withPassword() {
		const s = anon();
		await quietly(() => s.auth.signInWithPassword({ email: addr('mfa'), password: env.PASSWORD }));
		return s;
	}

	/** One code for a challenge of its own. Each is of a later step than the one before: ours take a code once. */
	async function answer(s, factor, code) {
		const c = await quietly(() => s.auth.mfa.challenge({ factorId: factor?.id ?? NIL }));
		return s.auth.mfa.verify({ factorId: factor?.id ?? NIL, challengeId: c.data?.id ?? NIL, code });
	}

	/** The levels and methods in the name of a key: they are compared, not only their types. */
	async function level(s) {
		const { data, error } = await s.auth.mfa.getAuthenticatorAssuranceLevel();
		// By name: GoTrue sorts them by whole seconds, so two of one second stand either way round.
		const methods = (data?.currentAuthenticationMethods ?? []).map((m) => m.method).sort().join(' ');
		return { note: { [`${data?.currentLevel} of ${data?.nextLevel}: ${methods}`]: true }, error };
	}

	// Where a browser would ask a device for a passkey, one in software answers.
	const device = new Device(new URL(env.CALLBACK).origin);
	const said = (asked, credential) => ({
		challengeId: asked?.challenge_id ?? NIL,
		credential: asked ? credential() : {}
	});
	const makes = (asked, by = device) => said(asked, () => by.create(asked.options));
	const signs = (asked, by = device) => said(asked, () => by.get(asked.options));

	/** A question for whoever comes with a passkey (not recorded). */
	const question = async () => (await quietly(() => anon().auth.passkey.startAuthentication())).data;

	/** Six digits that are not the code of any step near now. */
	function noCode(secret) {
		const near = [-2, -1, 0, 1, 2].map((steps) => totp(secret, steps));
		return ['000000', '111111', '222222', '333333', '444444', '555555'].find((code) => !near.includes(code));
	}

	// Each step returns what supabase-js returned ({ data, error }) or a
	// value of its own; `note` is a client-side value compared by shape.
	const STEPS = [
		// ---- served today
		['password: wrong password', 'served', async () => {
			ctx.pw = anon();
			return ctx.pw.auth.signInWithPassword({ email: env.EMAIL_PW, password: 'not the right password' });
		}],
		['password: unknown email', 'served', () => anon().auth.signInWithPassword({ email: addr('nobody'), password: env.PASSWORD })],
		['password: sign-in', 'served', async () => {
			const r = await ctx.pw.auth.signInWithPassword({ email: env.EMAIL_PW, password: env.PASSWORD });
			ctx.first = r.data?.session;
			return r;
		}],
		['token claims', 'served', async () => ({ note: claimsOf(ctx.first?.access_token) })],
		['getUser', 'served', () => ctx.pw.auth.getUser()],
		['getClaims', 'served', () => ctx.pw.auth.getClaims()],
		['refreshSession', 'served', async () => {
			const r = await ctx.pw.auth.refreshSession();
			ctx.refreshed = r.data?.session;
			return r;
		}],
		['refresh: the rotated token again at once', 'served', () =>
			anon().auth.refreshSession({ refresh_token: ctx.first?.refresh_token ?? 'none' })],
		['mfa.getAuthenticatorAssuranceLevel', 'served', async () => {
			const r = await ctx.pw.auth.mfa.getAuthenticatorAssuranceLevel();
			return { note: r.data, error: r.error };
		}],
		['signOut others', 'served', () => ctx.pw.auth.signOut({ scope: 'others' })],
		['signOut global', 'served', () => ctx.pw.auth.signOut({ scope: 'global' })],
		['getUser: signed-out token', 'served', () => anon().auth.getUser(ctx.refreshed?.access_token ?? 'x.y.z')],
		['refresh: signed-out token', 'served', () => anon().auth.refreshSession({ refresh_token: ctx.refreshed?.refresh_token ?? 'none' })],
		['otp (pkce): send', 'served', async () => {
			ctx.link = client(env.SB_KEY, 'pkce');
			return ctx.link.auth.signInWithOtp({ email: addr('link'), options: { emailRedirectTo: env.CALLBACK } });
		}],
		['otp (pkce): open the link', 'served', async () => {
			const m = await mail(addr('link'));
			const location = m.link ? await follow(m.link) : null;
			ctx.code = location ? new URL(location).searchParams.get('code') : null;
			return { note: landing(location) };
		}],
		['exchangeCodeForSession', 'served', () => ctx.link.auth.exchangeCodeForSession(ctx.code ?? 'none')],
		['exchangeCodeForSession: used code', 'served', () => ctx.link.auth.exchangeCodeForSession(ctx.code ?? 'none')],
		['otp (code): send', 'served', async () => {
			ctx.otp = anon();
			return ctx.otp.auth.signInWithOtp({ email: env.EMAIL_CODE });
		}],
		['verifyOtp email: wrong code', 'served', async () => {
			ctx.mail = await mail(env.EMAIL_CODE);
			return ctx.otp.auth.verifyOtp({ email: env.EMAIL_CODE, token: ctx.mail.code === '000000' ? '111111' : '000000', type: 'email' });
		}],
		['verifyOtp email', 'served', () => ctx.otp.auth.verifyOtp({ email: env.EMAIL_CODE, token: ctx.mail.code ?? '', type: 'email' })],
		['signOut local', 'served', () => ctx.otp.auth.signOut({ scope: 'local' })],
		['otp (implicit): send and open the link', 'served', async () => {
			ctx.implicit = anon();
			await ctx.implicit.auth.signInWithOtp({ email: addr('implicit'), options: { emailRedirectTo: env.CALLBACK } });
			const m = await mail(addr('implicit'));
			const location = m.link ? await follow(m.link) : null;
			ctx.fragment = location ? new URLSearchParams(new URL(location).hash.slice(1)) : new URLSearchParams();
			return { note: landing(location) };
		}],
		['setSession', 'served', () =>
			ctx.implicit.auth.setSession({
				access_token: ctx.fragment.get('access_token') ?? 'x.y.z',
				refresh_token: ctx.fragment.get('refresh_token') ?? 'none'
			})],
		['otp: unknown email, no sign-up', 'served', () =>
			anon().auth.signInWithOtp({ email: addr('stranger'), options: { shouldCreateUser: false } })],
		['jwks', 'served', () => recording(`${env.SB_URL}/auth/v1/.well-known/jwks.json`)],

		// ---- phase A
		['settings', 'A', () => recording(`${env.SB_URL}/auth/v1/settings`, { headers: { apikey: env.SB_KEY } })],
		['health', 'A', () => recording(`${env.SB_URL}/auth/v1/health`, { headers: { apikey: env.SB_KEY } })],
		['signUp', 'A', async () => {
			ctx.signup = anon();
			return ctx.signup.auth.signUp({ email: addr('signup'), password: env.PASSWORD, options: { data: { plan: 'free' } } });
		}],
		['signUp: the same address again', 'A', () => anon().auth.signUp({ email: addr('signup'), password: env.PASSWORD })],
		['signUp: weak password', 'A', () => anon().auth.signUp({ email: addr('weak'), password: 'short' })],
		['resend signup at once', 'A', () => anon().auth.resend({ type: 'signup', email: addr('signup') })],
		['signUp: confirm', 'A', async () => {
			const m = await mail(addr('signup'));
			if (m.code) return ctx.signup.auth.verifyOtp({ email: addr('signup'), token: m.code, type: 'signup' });
			const location = m.link ? await follow(m.link) : null;
			const f = location ? new URLSearchParams(new URL(location).hash.slice(1)) : new URLSearchParams();
			await ctx.signup.auth.setSession({ access_token: f.get('access_token') ?? 'x.y.z', refresh_token: f.get('refresh_token') ?? 'none' });
			return { note: landing(location) };
		}],
		['updateUser data', 'A', () => ctx.signup.auth.updateUser({ data: { plan: 'pro' } })],
		['updateUser password', 'A', () => ctx.signup.auth.updateUser({ password: `${env.PASSWORD} two` })],
		['reauthenticate', 'A', () => ctx.signup.auth.reauthenticate()],
		['updateUser email', 'A', () => ctx.signup.auth.updateUser({ email: addr('changed') })],
		['getUserIdentities', 'A', () => ctx.signup.auth.getUserIdentities()],
		['linkIdentity github', 'A', () =>
			ctx.signup.auth.linkIdentity({ provider: 'github', options: { skipBrowserRedirect: true, redirectTo: env.CALLBACK } })],
		['unlinkIdentity: the only one', 'A', async () => {
			const r = await ctx.signup.auth.getUserIdentities();
			const only = r.data?.identities?.[0] ?? { identity_id: '00000000-0000-0000-0000-000000000000', provider: 'email' };
			return ctx.signup.auth.unlinkIdentity(only);
		}],
		['resetPasswordForEmail', 'A', () => anon().auth.resetPasswordForEmail(env.EMAIL_PW, { redirectTo: env.CALLBACK })],
		['resetPasswordForEmail: unknown email', 'A', () => anon().auth.resetPasswordForEmail(addr('nobody'), { redirectTo: env.CALLBACK })],
		['verifyOtp recovery', 'A', async () => {
			const m = await mail(env.EMAIL_PW);
			return anon().auth.verifyOtp({ email: env.EMAIL_PW, token: m.code ?? '000000', type: 'recovery' });
		}],
		['signInAnonymously', 'A', () => anon().auth.signInAnonymously()],
		['signInWithOAuth github', 'A', async () => {
			const r = await anon().auth.signInWithOAuth({ provider: 'github', options: { skipBrowserRedirect: true, redirectTo: env.CALLBACK } });
			return r.data?.url ? recording(r.data.url, { redirect: 'manual' }) : r;
		}],
		['signInWithIdToken google', 'A', () =>
			anon().auth.signInWithIdToken({ provider: 'google', token: 'eyJhbGciOiJSUzI1NiJ9.eyJzdWIiOiIxIn0.c2ln' })],
		['admin.createUser', 'A', async () => {
			const r = await admin.auth.admin.createUser({
				email: addr('admin'),
				password: env.PASSWORD,
				email_confirm: true,
				user_metadata: { name: 'Admin Made' }
			});
			ctx.made = r.data?.user?.id;
			return r;
		}],
		['admin.createUser: existing email', 'A', () =>
			admin.auth.admin.createUser({ email: addr('admin'), password: env.PASSWORD, email_confirm: true })],
		['admin.listUsers', 'A', () => admin.auth.admin.listUsers({ page: 1, perPage: 50 })],
		['admin.getUserById', 'A', () => admin.auth.admin.getUserById(ctx.made ?? '00000000-0000-0000-0000-000000000000')],
		['admin.updateUserById', 'A', () =>
			admin.auth.admin.updateUserById(ctx.made ?? '00000000-0000-0000-0000-000000000000', {
				app_metadata: { plan: 'pro' },
				user_metadata: { name: 'Renamed' }
			})],
		['admin.generateLink magiclink', 'A', () => admin.auth.admin.generateLink({ type: 'magiclink', email: addr('admin') })],
		['admin.inviteUserByEmail', 'A', () => admin.auth.admin.inviteUserByEmail(addr('invited'), { redirectTo: env.CALLBACK })],
		['admin.signOut', 'A', async () => {
			const s = await anon().auth.signInWithPassword({ email: addr('admin'), password: env.PASSWORD });
			return admin.auth.admin.signOut(s.data?.session?.access_token ?? 'x.y.z', 'global');
		}],
		['admin.deleteUser', 'A', () => admin.auth.admin.deleteUser(ctx.made ?? '00000000-0000-0000-0000-000000000000')],
		['admin with the public key', 'A', () => anon().auth.admin.listUsers()],
		['admin.customProviders.listProviders', 'A', () => admin.auth.admin.customProviders.listProviders()],

		// ---- phase B
		['mfa.enroll totp', 'B', async () => {
			const made = { email: addr('mfa'), password: env.PASSWORD, email_confirm: true };
			await quietly(() => admin.auth.admin.createUser(made));
			ctx.mfa = await withPassword();
			const r = await ctx.mfa.auth.mfa.enroll({ factorType: 'totp', friendlyName: 'phone' });
			ctx.phone = r.data;
			return r;
		}],
		['mfa.enroll: a name it has', 'B', () => ctx.mfa.auth.mfa.enroll({ factorType: 'totp', friendlyName: 'phone' })],
		['mfa.enroll phone', 'B', () => ctx.mfa.auth.mfa.enroll({ factorType: 'phone', phone: '+15555550100' })],
		['mfa.challenge', 'B', () => ctx.mfa.auth.mfa.challenge({ factorId: ctx.phone?.id ?? NIL })],
		['mfa.challenge: unknown factor', 'B', () => ctx.mfa.auth.mfa.challenge({ factorId: NIL })],
		['mfa.verify: wrong code', 'B', () => answer(ctx.mfa, ctx.phone, noCode(ctx.phone?.totp?.secret))],
		['mfa.verify: unknown challenge', 'B', () =>
			ctx.mfa.auth.mfa.verify({ factorId: ctx.phone?.id ?? NIL, challengeId: NIL, code: '000000' })],
		['mfa.unenroll: unknown factor', 'B', () => ctx.mfa.auth.mfa.unenroll({ factorId: NIL })],
		['mfa.verify', 'B', async () => {
			const r = await answer(ctx.mfa, ctx.phone, totp(ctx.phone?.totp?.secret, -1));
			ctx.passed = r.data;
			return r;
		}],
		['token claims: second step', 'B', async () => ({ note: claimsOf(ctx.passed?.access_token) })],
		['mfa level: passed', 'B', () => level(ctx.mfa)],
		['mfa.listFactors', 'B', () => ctx.mfa.auth.mfa.listFactors()],
		['refreshSession: second step', 'B', () => ctx.mfa.auth.refreshSession()],
		['mfa level: refreshed', 'B', () => level(ctx.mfa)],
		// Somebody who has the password only.
		['mfa level: password only', 'B', async () => {
			ctx.half = await withPassword();
			return level(ctx.half);
		}],
		['updateUser password: password only', 'B', () => ctx.half.auth.updateUser({ password: `${env.PASSWORD} two` })],
		['updateUser email: password only', 'B', () => ctx.half.auth.updateUser({ email: addr('elsewhere') })],
		['updateUser data: password only', 'B', () => ctx.half.auth.updateUser({ data: { theme: 'dark' } })],
		['mfa.enroll: password only', 'B', () => ctx.half.auth.mfa.enroll({ factorType: 'totp', friendlyName: 'other' })],
		['mfa.unenroll: password only', 'B', () => ctx.half.auth.mfa.unenroll({ factorId: ctx.phone?.id ?? NIL })],
		['mfa.recoveryCodes.generate: password only', 'B', () => ctx.half.auth.mfa.recoveryCodes.generate()],
		['passkey.startRegistration: password only', 'B', () => ctx.half.auth.passkey.startRegistration()],
		['mfa.verify: another session', 'B', () => answer(ctx.half, ctx.phone, totp(ctx.phone?.totp?.secret, 0))],
		['mfa.recoveryCodes.getStatus: none', 'B', () => ctx.mfa.auth.mfa.recoveryCodes.getStatus()],
		['mfa.recoveryCodes.generate', 'B', async () => {
			const r = await ctx.mfa.auth.mfa.recoveryCodes.generate();
			ctx.codes = r.data?.codes;
			return r;
		}],
		['mfa.recoveryCodes.generate: there are some', 'B', () => ctx.mfa.auth.mfa.recoveryCodes.generate()],
		['mfa.recoveryCodes.getStatus', 'B', () => ctx.mfa.auth.mfa.recoveryCodes.getStatus()],
		['mfa.recoveryCodes.verify: wrong code', 'B', async () => {
			ctx.lost = await withPassword();
			return ctx.lost.auth.mfa.recoveryCodes.verify({ code: 'aaaa-bbbb-cccc-dddd' });
		}],
		['mfa.recoveryCodes.verify', 'B', () => ctx.lost.auth.mfa.recoveryCodes.verify({ code: ctx.codes?.[0] ?? '' })],
		['mfa level: recovery code', 'B', () => level(ctx.lost)],
		['mfa.recoveryCodes.verify: used code', 'B', async () =>
			(await withPassword()).auth.mfa.recoveryCodes.verify({ code: ctx.codes?.[0] ?? '' })],
		['mfa.recoveryCodes.unenroll: in use', 'B', () => ctx.lost.auth.mfa.recoveryCodes.unenroll()],
		['mfa.recoveryCodes.regenerate', 'B', () => ctx.mfa.auth.mfa.recoveryCodes.regenerate()],
		['mfa.recoveryCodes.unenroll', 'B', () => ctx.mfa.auth.mfa.recoveryCodes.unenroll()],
		['mfa.unenroll', 'B', async () => {
			const tablet = await quietly(() => ctx.mfa.auth.mfa.enroll({ factorType: 'totp', friendlyName: 'tablet' }));
			await quietly(() => answer(ctx.mfa, tablet.data, totp(tablet.data?.totp?.secret)));
			return ctx.mfa.auth.mfa.unenroll({ factorId: tablet.data?.id ?? NIL });
		}],
		['mfa level: its factor removed', 'B', async () => {
			await quietly(() => ctx.mfa.auth.refreshSession());
			return level(ctx.mfa);
		}],
		['admin.mfa.listFactors', 'B', () => admin.auth.admin.mfa.listFactors({ userId: ctx.passed?.user?.id ?? NIL })],
		['admin.mfa.deleteFactor: unknown factor', 'B', () =>
			admin.auth.admin.mfa.deleteFactor({ userId: ctx.passed?.user?.id ?? NIL, id: NIL })],
		['admin.mfa.deleteFactor', 'B', () =>
			admin.auth.admin.mfa.deleteFactor({ userId: ctx.passed?.user?.id ?? NIL, id: ctx.phone?.id ?? NIL })],
		['getUser: an admin took the factor', 'B', () => ctx.half.auth.getUser()],
		['passkey.startRegistration', 'B', async () => {
			const made = { email: addr('passkey'), password: env.PASSWORD, email_confirm: true };
			ctx.holder = (await quietly(() => admin.auth.admin.createUser(made))).data?.user?.id;
			ctx.keys = anon();
			await quietly(() => ctx.keys.auth.signInWithPassword({ email: made.email, password: made.password }));
			const r = await ctx.keys.auth.passkey.startRegistration();
			ctx.adding = r.data;
			return r;
		}],
		['passkey.verifyRegistration: another question', 'B', async () => {
			const other = (await quietly(() => ctx.keys.auth.passkey.startRegistration())).data;
			return ctx.keys.auth.passkey.verifyRegistration({ ...makes(ctx.adding), challengeId: other?.challenge_id ?? NIL });
		}],
		['passkey.verifyRegistration', 'B', async () => {
			const r = await ctx.keys.auth.passkey.verifyRegistration(makes(ctx.adding));
			ctx.passkey = r.data?.id ?? NIL;
			return r;
		}],
		['passkey.verifyRegistration: used challenge', 'B', () =>
			ctx.keys.auth.passkey.verifyRegistration(makes(ctx.adding))],
		['passkey.startRegistration: there is one', 'B', () => ctx.keys.auth.passkey.startRegistration()],
		['passkey.update', 'B', () => ctx.keys.auth.passkey.update({ passkeyId: ctx.passkey, friendlyName: 'phone' })],
		['passkey.update: a long name', 'B', () =>
			ctx.keys.auth.passkey.update({ passkeyId: ctx.passkey, friendlyName: 'p'.repeat(121) })],
		['passkey.update: unknown passkey', 'B', () =>
			ctx.keys.auth.passkey.update({ passkeyId: NIL, friendlyName: 'phone' })],
		['passkey.startAuthentication', 'B', async () => {
			const r = await anon().auth.passkey.startAuthentication();
			ctx.asked = r.data;
			return r;
		}],
		['passkey.verifyAuthentication', 'B', async () => {
			ctx.entered = anon();
			const r = await ctx.entered.auth.passkey.verifyAuthentication(signs(ctx.asked));
			ctx.came = r.data?.session;
			return r;
		}],
		['token claims: passkey', 'B', async () => ({ note: claimsOf(ctx.came?.access_token) })],
		['mfa level: passkey', 'B', () => level(ctx.entered)],
		['passkey.list', 'B', () => ctx.entered.auth.passkey.list()],
		['passkey.verifyAuthentication: used challenge', 'B', () =>
			anon().auth.passkey.verifyAuthentication(signs(ctx.asked))],
		['passkey.verifyAuthentication: unknown challenge', 'B', async () =>
			anon().auth.passkey.verifyAuthentication({ ...signs(await question()), challengeId: NIL })],
		['passkey.verifyAuthentication: a wrong signature', 'B', async () => {
			const answer = signs(await question());
			answer.credential.response.signature = signs(await question()).credential.response.signature;
			return anon().auth.passkey.verifyAuthentication(answer);
		}],
		['passkey.verifyAuthentication: unknown passkey', 'B', async () => {
			const other = new Device(new URL(env.CALLBACK).origin);
			makes(ctx.adding, other);
			return anon().auth.passkey.verifyAuthentication(signs(await question(), other));
		}],
		['passkey.delete: unknown passkey', 'B', () => ctx.keys.auth.passkey.delete({ passkeyId: NIL })],
		['passkey.delete', 'B', () => ctx.keys.auth.passkey.delete({ passkeyId: ctx.passkey })],
		['passkey.list: none', 'B', () => ctx.keys.auth.passkey.list()],
		['passkey.verifyAuthentication: a removed passkey', 'B', async () =>
			anon().auth.passkey.verifyAuthentication(signs(await question()))],
		['admin.passkey.listPasskeys', 'B', async () => {
			const asked = (await quietly(() => ctx.keys.auth.passkey.startRegistration())).data;
			ctx.passkey = (await quietly(() => ctx.keys.auth.passkey.verifyRegistration(makes(asked)))).data?.id ?? NIL;
			return admin.auth.admin.passkey.listPasskeys({ userId: ctx.holder ?? NIL });
		}],
		['admin.passkey.deletePasskey: unknown passkey', 'B', () =>
			admin.auth.admin.passkey.deletePasskey({ userId: ctx.holder ?? NIL, passkeyId: NIL })],
		['admin.passkey.deletePasskey', 'B', () =>
			admin.auth.admin.passkey.deletePasskey({ userId: ctx.holder ?? NIL, passkeyId: ctx.passkey })],
		['getUser: an admin took the passkey', 'B', () => ctx.keys.auth.getUser()],

		// ---- phases C and D
		['otp: phone', 'C', () => anon().auth.signInWithOtp({ phone: '+15555550100' })],
		['signInWithSSO', 'D', () => anon().auth.signInWithSSO({ domain: 'example.test' })]
	];

	for (const [name, phase, fn] of STEPS) {
		current = { step: name, phase, exchanges: [] };
		try {
			const r = await fn();
			if (r && typeof r === 'object' && !(r instanceof Response)) {
				if (r.error) current.error = { name: r.error.name ?? null, status: r.error.status ?? null, code: r.error.code ?? null };
				if ('note' in r) current.note = shape(r.note);
			}
		} catch (err) {
			current.thrown = String(err?.name ?? 'Error');
		}
		steps.push(current);
		current = null;
	}
	const out = JSON.stringify({ target, supabase_js: '2.121.0', steps }, null, 1) + '\n';
	if (env.OUT) writeFileSync(env.OUT, out);
	else process.stdout.write(out);
}

// ------------------------------------------------------------------ comparing

/** Every difference between two recordings, as { step, field, gotrue, ours }. */
export function differences(base, ours) {
	const diffs = [];
	const byName = new Map(ours.steps.map((s) => [s.step, s]));
	for (const b of base.steps) {
		const o = byName.get(b.step);
		const add = (field, g, x) => diffs.push({ step: b.step, phase: b.phase, field, gotrue: g, ours: x });
		if (!o) {
			add('step', 'present', 'missing');
			continue;
		}
		for (const key of ['thrown']) if ((b[key] ?? null) !== (o[key] ?? null)) add(key, b[key] ?? null, o[key] ?? null);
		for (const key of ['status', 'code', 'name']) {
			const g = b.error?.[key] ?? null;
			const x = o.error?.[key] ?? null;
			if (g !== x) add(`error.${key}`, g, x);
		}
		compareShapes(b.note, o.note, 'note', add);
		if (b.exchanges.length !== o.exchanges.length) add('exchanges', b.exchanges.length, o.exchanges.length);
		b.exchanges.forEach((g, i) => {
			const x = o.exchanges[i];
			if (!x) return;
			for (const key of ['call', 'status', 'code', 'api_version']) if (g[key] !== x[key]) add(`${i}.${key}`, g[key], x[key]);
			compareShapes(g.shape, x.shape, `${i}.body`, add);
		});
	}
	return diffs;
}

function compareShapes(g, x, prefix, add) {
	if (g === undefined && x === undefined) return;
	const a = flatten(g ?? 'null');
	const b = flatten(x ?? 'null');
	for (const k of new Set([...Object.keys(a), ...Object.keys(b)])) {
		if (a[k] !== b[k]) add(`${prefix}:${k}`, a[k] ?? 'absent', b[k] ?? 'absent');
	}
}

const glob = (pattern, text) =>
	new RegExp('^' + pattern.replace(/[.+^${}()|[\]\\]/g, '\\$&').replaceAll('*', '.*').replaceAll('?', '.') + '$').test(text);

function compare(basePath, oursPath, knownPath) {
	const base = JSON.parse(readFileSync(basePath, 'utf8'));
	const ours = JSON.parse(readFileSync(oursPath, 'utf8'));
	const known = knownPath ? JSON.parse(readFileSync(knownPath, 'utf8')).differences : [];
	const used = new Set();
	const unknown = [];
	for (const d of differences(base, ours)) {
		const i = known.findIndex(
			(k) => (!k.phase || k.phase === d.phase) && glob(k.step ?? '*', d.step) && glob(k.field ?? '*', d.field)
		);
		if (i >= 0) used.add(i);
		else unknown.push(d);
	}
	const unused = known.filter((_, i) => !used.has(i));
	const steps = base.steps.length;
	const same = base.steps.filter((b) => !differences({ steps: [b] }, ours).length).length;
	console.log(JSON.stringify({ steps, identical: same, unknown, no_longer_needed: unused.map((k) => `${k.phase ?? '*'} | ${k.step ?? '*'} | ${k.field ?? '*'}`) }, null, 1));
	// An entry nothing needs any more fails too: the list is public evidence of what differs.
	process.exit(unknown.length || unused.length ? 1 : 0);
}

if (process.argv[2] === '--compare') compare(process.argv[3], process.argv[4], process.argv[5]);
else if (import.meta.url === `file://${process.argv[1]}`) await record();
