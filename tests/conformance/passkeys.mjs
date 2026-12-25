// Passkeys in Chrome, with its own device in software: the script of the hosted pages (src/enduser/passkey.js) at the
// sign-in and on /account, then supabase-js in a page of an app. The other tests write what a browser would send; here
// one sends it (tests/api_passkeys.rs starts this).
//
//   SERVER     the auth runtime, over http; the browser gets it over https, for passkeys need that
//   SIGN_IN    where the app sends its visitors
//   PAGE       the app's origin, whose name has the passkeys of its accounts
//   API, KEY   the project's API and its public key
//   EMAIL, PASSWORD   of somebody with an account at the app
//   PICTURES   a folder for pictures of the pages; without it none are taken
import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { createHash, X509Certificate } from 'node:crypto';
import { mkdirSync, mkdtempSync, readFileSync, rmSync } from 'node:fs';
import { request } from 'node:http';
import { createServer } from 'node:https';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { chromium } from 'playwright-core';

const { SERVER, SIGN_IN, PAGE, API, KEY, EMAIL, PASSWORD, PICTURES } = process.env;

// ------------------------------------------------------------------ https for every name

const folder = mkdtempSync(join(tmpdir(), 'passkeys-'));
const [keyFile, certFile] = ['key.pem', 'cert.pem'].map((name) => join(folder, name));
const curve = ['-newkey', 'ec', '-pkeyopt', 'ec_paramgen_curve:P-256', '-nodes'];
execFileSync('openssl', ['req', '-x509', ...curve, '-subj', '/CN=passkeys', '-keyout', keyFile, '-out', certFile], {
	stdio: 'ignore'
});
const [key, cert] = [readFileSync(keyFile), readFileSync(certFile)];
rmSync(folder, { recursive: true });

const library = readFileSync(new URL('node_modules/@supabase/supabase-js/dist/umd/supabase.js', import.meta.url));
/** The app: a page with supabase-js on it, whatever is asked for. */
function theApp(path, answer) {
	const script = path === '/supabase.js';
	answer.writeHead(200, { 'content-type': script ? 'text/javascript' : 'text/html' });
	answer.end(script ? library : '<!doctype html><title>The app</title><script src="/supabase.js"></script>');
}
const server = createServer({ key, cert }, (asked, answer) => {
	if (asked.headers.host === new URL(PAGE).host) return theApp(asked.url, answer);
	const onward = request(SERVER + asked.url, { method: asked.method, headers: asked.headers }, (said) => {
		answer.writeHead(said.statusCode, said.headers);
		said.pipe(answer);
	});
	asked.pipe(onward);
});
await new Promise((ready) => server.listen(0, '127.0.0.1', ready));

// ------------------------------------------------------------------ the browser

const spki = new X509Certificate(cert).publicKey.export({ type: 'spki', format: 'der' });
const browser = await chromium.launch({
	channel: 'chrome',
	args: [
		`--host-resolver-rules=MAP * 127.0.0.1:${server.address().port}`,
		// Chrome has no passkeys for a page that it shows in spite of its certificate.
		`--ignore-certificate-errors-spki-list=${createHash('sha256').update(spki).digest('base64')}`
	]
});
const context = await browser.newContext({ locale: 'en-US', reducedMotion: 'reduce' });
const page = await context.newPage();
page.setDefaultTimeout(20_000);
const errors = [];
page.on('pageerror', (error) => errors.push(error.message));
page.on('console', (message) => {
	// A refusal is an answer with 4xx, which Chrome lists too.
	if (message.type() === 'error' && !message.text().startsWith('Failed to load resource')) errors.push(message.text());
});

// The device: somebody is there, and it has looked who.
const devtools = await context.newCDPSession(page);
await devtools.send('WebAuthn.enable');
await devtools.send('WebAuthn.addVirtualAuthenticator', {
	options: {
		protocol: 'ctap2',
		transport: 'internal',
		hasResidentKey: true,
		hasUserVerification: true,
		isUserVerified: true,
		automaticPresenceSimulation: true
	}
});

const button = (name, within = page) => within.getByRole('button', { name, exact: true });
const press = (name, within) => Promise.all([page.waitForNavigation(), button(name, within).click()]);
const submit = () => Promise.all([page.waitForNavigation(), page.locator('main button').first().click()]);
const visible = async (place, what) => assert.ok(await place.isVisible(), `${what}, at ${page.url().split('?')[0]}`);
const atTheApp = () => page.waitForURL((url) => url.origin === PAGE);
const account = () => page.goto(new URL('/account', SIGN_IN).href);
/** The rows of the person's passkeys: only these can be renamed. */
const passkeys = page.locator('li', { has: page.locator('details') });

/** The page as somebody sees it: wide and narrow, light and dark. */
let pictures = 0;
async function look(name) {
	if (!PICTURES) return;
	mkdirSync(PICTURES, { recursive: true });
	pictures += 1;
	for (const [size, width, height] of [['wide', 1440, 900], ['narrow', 390, 844]]) {
		await page.setViewportSize({ width, height });
		for (const colorScheme of ['light', 'dark']) {
			await page.emulateMedia({ colorScheme });
			const file = `${String(pictures).padStart(2, '0')}-${name}-${size}-${colorScheme}.jpg`;
			await page.screenshot({ path: join(PICTURES, file), type: 'jpeg', quality: 80, fullPage: true });
		}
	}
	await page.emulateMedia({ colorScheme: 'light' });
}
async function signOut() {
	await account();
	await Promise.all([page.waitForNavigation(), page.getByRole('link', { name: 'Sign out', exact: true }).click()]);
	if (await page.locator('main button').count()) await submit();
}

// ------------------------------------------------------------------ on the hosted pages

const SIGN_IN_WITH_ONE = 'Sign in with a passkey';
await page.goto(SIGN_IN);
await visible(button(SIGN_IN_WITH_ONE), 'a button for passkeys');
await look('sign-in');
await button(SIGN_IN_WITH_ONE).click();
await page.getByText('No passkey was used.').waitFor();
assert.ok(await button(SIGN_IN_WITH_ONE).isEnabled(), 'they can try again');
await look('no-passkey');
console.log('a device without a passkey: the page says so');

await page.getByLabel('Email', { exact: true }).fill(EMAIL);
await press('Email me a code');
const { code } = await (await fetch(`${SERVER}/__test/mail?to=${encodeURIComponent(EMAIL)}`)).json();
await page.getByLabel('Code', { exact: true }).fill(code);
await submit();
await atTheApp();
await account();
await look('account-none');
await press('Add a passkey');
await visible(page.getByRole('status'), 'a word that it was added');
assert.equal(await passkeys.count(), 1);
await passkeys.getByText('Rename', { exact: true }).click();
await look('account-name');
await passkeys.getByLabel('Name of the passkey', { exact: true }).fill('Work computer');
await press('Save', passkeys);
assert.match(await passkeys.innerText(), /Work computer/);
await look('account-one');
await button('Add a passkey').click();
await page.getByText('This device has a passkey for this account already.').waitFor();
await look('account-known');
console.log('added on the account page, and once');

await signOut();
await page.goto(SIGN_IN);
await press(SIGN_IN_WITH_ONE);
await atTheApp();
await account();
assert.match(await passkeys.innerText(), /Last used/);
console.log('signed in with it');

const plain = await browser.newContext({ javaScriptEnabled: false, locale: 'en-US' });
const without = await plain.newPage();
await without.goto(SIGN_IN);
assert.ok(await button('Sign in', without).isVisible(), 'without scripts the page is there');
assert.equal(await without.getByText(SIGN_IN_WITH_ONE).isVisible(), false, 'and has no button that does nothing');
await plain.close();

await press('Remove', passkeys);
assert.equal(await passkeys.count(), 0);
await signOut();
await page.goto(SIGN_IN);
await press(SIGN_IN_WITH_ONE);
await visible(page.getByRole('alert'), 'a word that it does not count');
await visible(button('Sign in'), 'the other way in');
await look('refused');
console.log('removed: it signs nobody in');

// ------------------------------------------------------------------ in the app, with supabase-js

await page.goto(PAGE);
const said = await page.evaluate(
	async ({ API, KEY, email, password }) => {
		const { auth } = window.supabase.createClient(API, KEY);
		// What a test can compare: supabase-js puts the browser's own error into `originalError`.
		const tell = ({ data, error }) => (error ? { error: error.code ?? error.name, said: error.message } : { data });
		const out = {};
		out.password = tell(await auth.signInWithPassword({ email, password })).error ?? 'in';
		out.added = tell(await auth.registerPasskey());
		out.again = tell(await auth.registerPasskey());
		const passkeyId = out.added.data?.id;
		out.named = tell(await auth.passkey.update({ passkeyId, friendlyName: 'Work computer' }));
		out.list = tell(await auth.passkey.list());
		out.left = tell(await auth.signOut()).error ?? 'out';
		out.entered = tell(await auth.signInWithPasskey()).error ?? 'in';
		out.level = tell(await auth.mfa.getAuthenticatorAssuranceLevel());
		out.removed = tell(await auth.passkey.delete({ passkeyId })).error ?? 'gone';
		await auth.signOut();
		out.refused = tell(await auth.signInWithPasskey());
		return out;
	},
	{ API, KEY, email: EMAIL, password: PASSWORD }
);
console.log(JSON.stringify(said, null, 1));
assert.deepEqual([said.password, said.left, said.entered, said.removed], ['in', 'out', 'in', 'gone']);
assert.equal(said.again.error, 'ERROR_AUTHENTICATOR_PREVIOUSLY_REGISTERED');
assert.equal(said.named.data.friendly_name, 'Work computer');
const listed = said.list.data.map((passkey) => `${passkey.id} ${passkey.friendly_name}`);
assert.deepEqual(listed, [`${said.added.data.id} Work computer`]);
const { currentLevel, nextLevel, currentAuthenticationMethods } = said.level.data;
assert.deepEqual([currentLevel, nextLevel, currentAuthenticationMethods[0].method], ['aal2', 'aal2', 'passkey']);
assert.equal(said.refused.error, 'webauthn_verification_failed');

assert.deepEqual(errors, [], 'errors in the browser');
await browser.close();
server.close();
