// The same clients against `/realtime/v1` of this service and Supabase's own server: node compare.mjs <dir with servers.json>
//
// What `realtime-js` and plain sockets are told, step for step, has to be the same. A difference that is known stands in
// known-differences.json with both sides and its reason; one that is not listed fails the run, and so does an entry that
// no difference needs any more.

import { request } from 'node:http';
import { readFileSync, writeFileSync } from 'node:fs';
import { isDeepStrictEqual } from 'node:util';
import { RealtimeClient } from '@supabase/realtime-js';

const [dir] = process.argv.slice(2);
/** Nothing more is said once it was quiet for so long. Supabase's server is told to tell of who is there every 100 ms. */
const QUIET_MS = 700;
const PATIENCE_MS = 12_000;

const sleep = (ms, value) => new Promise((resolve) => setTimeout(resolve, ms, value));
const UUID = /[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}/gi;
const text = (value) => value.replace(UUID, '<uuid>').replace(/\d+ seconds ago/, '<n> seconds ago');

/** What tells apart who has one key, by the server's name for it and the client's. */
const REFERENCE = /^(phx_ref|phx_ref_prev|presence_ref)$/;

/** Without what is different every time, and with its fields in order. */
function plain(value) {
	if (typeof value === 'string') return text(value);
	if (Array.isArray(value)) return value.map(plain);
	if (!value || typeof value !== 'object') return value ?? null;
	const fields = Object.keys(value).sort();
	return Object.fromEntries(fields.map((name) => [text(name), REFERENCE.test(name) ? '<ref>' : plain(value[name])]));
}

/**
 * What somebody heard in a step. Supabase's server tells every 100 ms who came and who left, whatever else it says at
 * that moment, so that comes last.
 */
function ordered(heard) {
	const later = ([, , , event]) => event === 'presence_diff';
	const message = (one) => (Array.isArray(one) ? one : []);
	return [...heard.filter((one) => !later(message(one))), ...heard.filter((one) => later(message(one)))];
}

/** A message as JSON. The binary form: 4, three lengths and whether its payload is JSON; then the texts and the payload. */
function read(data) {
	if (typeof data === 'string') return JSON.parse(data);
	const bytes = Buffer.from(data);
	const [kind, topic, event, metadata, json] = bytes;
	let at = 5;
	const next = (length) => bytes.toString('utf8', at, (at += length));
	const told = { binary: kind, topic: next(topic), event: next(event), metadata: next(metadata) };
	return { ...told, payload: json === 1 ? JSON.parse(next(bytes.length)) : bytes.toString('hex', at) };
}

class Run {
	steps = [];
	#heard = {};
	#last = 0;

	constructor(server) {
		this.server = server;
	}

	#listen(name, socket) {
		const note = (what) => {
			this.#last = Date.now();
			(this.#heard[name] ??= []).push(plain(what));
		};
		socket.binaryType = 'arraybuffer';
		socket.addEventListener('message', ({ data }) => note(read(data)));
		socket.addEventListener('close', ({ code }) => note({ closed: code }));
	}

	/** Does something, waits until all is quiet, and keeps what came of it and what everybody heard meanwhile. */
	async step(name, work) {
		const result = await Promise.race([work(), sleep(PATIENCE_MS, 'nothing came of it')]);
		do await sleep(QUIET_MS);
		while (Date.now() - this.#last < QUIET_MS);
		const heard = Object.entries(this.#heard).map(([who, all]) => [who, ordered(all)]);
		this.steps.push({ name, result: plain(result), heard: Object.fromEntries(heard) });
		this.#heard = {};
	}

	/** A client as an app has it. */
	client(name, options = {}) {
		const listen = (socket) => this.#listen(name, socket);
		class Transport extends WebSocket {
			constructor(...all) {
				super(...all);
				listen(this);
			}
		}
		const params = { apikey: this.server.key };
		return new RealtimeClient(this.server.socket, { params, transport: Transport, heartbeatIntervalMs: 60_000, ...options });
	}

	/** A socket that says what no client of theirs would say. */
	async socket(name, query = {}) {
		const all = new URLSearchParams({ apikey: this.server.key, vsn: '2.0.0', ...query });
		const socket = new WebSocket(`${this.server.socket}/websocket?${all}`);
		this.#listen(name, socket);
		await new Promise((resolve, reject) => Object.assign(socket, { onopen: resolve, onerror: reject }));
		return { say: async (message) => socket.send(typeof message === 'string' ? message : JSON.stringify(message)) };
	}

	/** The status and the body of an answer to a handshake. */
	async handshake(query, headers = {}) {
		const all = {
			connection: 'Upgrade',
			upgrade: 'websocket',
			'sec-websocket-key': 'dGhlIHNhbXBsZSBub25jZQ==',
			'sec-websocket-version': '13',
			...headers
		};
		const url = `${this.server.socket.replace('ws:', 'http:')}/websocket?${new URLSearchParams(query)}`;
		return new Promise((resolve, reject) => {
			const asked = request(url, { headers: all });
			asked.on('upgrade', (answer, socket) => resolve([answer.statusCode, socket.destroy() && null]));
			asked.on('response', async (answer) => resolve([answer.statusCode, body(await Array.fromAsync(answer))]));
			asked.on('error', reject);
			asked.end();
		});
	}

	async post(path, content, headers = {}) {
		const answer = await fetch(`${this.server.http}/api/broadcast${path}`, {
			method: 'POST',
			headers: { apikey: this.server.key, 'content-type': 'application/json', ...headers },
			body: typeof content === 'string' || content instanceof Uint8Array ? content : JSON.stringify(content)
		});
		return [answer.status, body([Buffer.from(await answer.arrayBuffer())])];
	}
}

function body(pieces) {
	const said = Buffer.concat(pieces).toString();
	try {
		return said === '' ? null : JSON.parse(said);
	} catch {
		return said;
	}
}

/** Until the client says how it went. */
const joined = (channel) => new Promise((resolve) => channel.subscribe((status, error) => resolve([status, error?.message ?? null])));
const broadcast = (event, payload) => ({ type: 'broadcast', event, payload });

const CHECKS = {
	async 'a broadcast'(run) {
		const [two, one, other] = [run.client('two'), run.client('one', { vsn: '1.0.0' }), run.client('other')];
		const room = two.channel('room', { config: { broadcast: { ack: true } } });
		const same = one.channel('room', { config: { broadcast: { self: true } } });
		await run.step('the first joins', () => joined(room));
		await run.step('the second joins', () => joined(same));
		await run.step('a third joins another', () => joined(other.channel('room 2')));
		await run.step('JSON', () => room.send(broadcast('moved', { x: 1.5, y: 'é', z: null, more: [1, { a: '' }] })));
		await run.step('JSON of version 1', () => same.send(broadcast('moved', { x: 2 })));
		await run.step('without a payload', () => room.send({ type: 'broadcast', event: 'ping' }));
		await run.step('bytes', () => room.send(broadcast('drawn', new Uint8Array([0, 159, 146]).buffer)));
		await run.step('a heartbeat', () => two.sendHeartbeat());
		await run.step('over HTTP', () => room.httpSend('moved', { x: 3 }));
		await run.step('bytes over HTTP', () => room.httpSend('drawn', new Uint8Array([1, 0, 255])));
		await run.step('the first leaves', () => room.unsubscribe());
		await run.step('the second is alone', () => same.send(broadcast('moved', { x: 4 })));
		await run.step('all go', async () => [two, one, other].map((client) => client.disconnect()) && null);
	},

	async 'who is there'(run) {
		const [ayu, budi, watcher] = [run.client('ayu'), run.client('budi'), run.client('watcher', { vsn: '1.0.0' })];
		const there = (client, key) => {
			const channel = client.channel('room', { config: { presence: { key } } });
			return channel.on('presence', { event: 'sync' }, () => {});
		};
		const [a, b, w] = [there(ayu, 'ayu'), there(budi, 'budi'), there(watcher, '')];
		await run.step('one joins', () => joined(a));
		await run.step('and says so', () => a.track({ at: 1, 'phx_ref_of': 'mine' }));
		await run.step('another joins', () => joined(b));
		await run.step('and says so too', () => b.track({ at: 2 }));
		await run.step('what the first knows', async () => a.presenceState());
		await run.step('a change', () => a.track({ at: 3 }));
		await run.step('the same again', () => a.track({ at: 3 }));
		await run.step('a third watches', () => joined(w));
		await run.step('one is not there any more', () => a.untrack());
		await run.step('what the others know', async () => [b.presenceState(), w.presenceState()]);
		await run.step('another leaves', () => b.unsubscribe());
		await run.step('all go', async () => [ayu, budi, watcher].map((client) => client.disconnect()) && null);
	},

	async 'one key for two'(run) {
		const [first, second] = [await run.socket('first'), await run.socket('second')];
		const config = { config: { presence: { enabled: true, key: 'same' } } };
		const track = (at) => ['1', '2', 'realtime:room', 'presence', { type: 'presence', event: 'track', payload: { at } }];
		await run.step('the first joins', () => first.say(['1', '1', 'realtime:room', 'phx_join', config]));
		await run.step('the second joins', () => second.say(['1', '1', 'realtime:room', 'phx_join', config]));
		await run.step('the first is there', () => first.say(track(1)));
		await run.step('the second is there', () => second.say(track(2)));
		await run.step('the first leaves', () => first.say(['1', '3', 'realtime:room', 'phx_leave', {}]));
	},

	async 'presence that nobody asked for'(run) {
		const socket = await run.socket('socket');
		const say = (payload) => run.step(JSON.stringify(payload), () => socket.say(['1', '2', 'realtime:room', 'presence', payload]));
		await run.step('joins', () => socket.say(['1', '1', 'realtime:room', 'phx_join', { config: {} }]));
		await say({ type: 'presence', event: 'track', payload: { at: 1 } });
		await say({ type: 'presence', event: 'untrack' });
		await say({ type: 'presence', event: 'dance' });
		await say({ type: 'presence' });
	},

	async 'channels'(run) {
		const socket = await run.socket('socket');
		const say = (name, ...message) => run.step(name, () => socket.say(message));
		await say('a heartbeat', null, '1', 'phoenix', 'heartbeat', {});
		await say('a broadcast before it is joined', '1', '2', 'realtime:room', 'broadcast', broadcast('e', {}));
		await say('leaves before it is joined', '1', '3', 'realtime:room', 'phx_leave', {});
		await say('another topic', '1', '4', 'room', 'phx_join', {});
		await say('joins', '5', '5', 'realtime:room', 'phx_join', { config: {} });
		await say('an unknown event', '5', '6', 'realtime:room', 'dance', {});
		await say('a broadcast without an event', '5', '7', 'realtime:room', 'broadcast', {});
		await say('joins again', '8', '8', 'realtime:room', 'phx_join', { config: { broadcast: { ack: 'true', self: 'true' } } });
		await say('a broadcast', '8', '9', 'realtime:room', 'broadcast', broadcast('e', { a: 1 }));
		await say('a broadcast in the name of the old one', '5', '10', 'realtime:room', 'broadcast', broadcast('e', { a: 2 }));
		await say('leaves the old one', '5', '11', 'realtime:room', 'phx_leave', {});
		await say('leaves', '8', '12', 'realtime:room', 'phx_leave', {});
		await say('numbers as references', 13, 13, 'realtime:room', 'phx_join', { config: {} });
		await say('no reference', null, '13', 'realtime:room', 'broadcast', broadcast('e', {}));
		await say('no name', '14', '14', 'realtime:', 'phx_join', { config: {} });
		await say('a config of the wrong kind', '15', '15', 'realtime:odd', 'phx_join', { config: { broadcast: 7, presence: [] } });
		for (const wrong of ['', '[]', '{}', 'hello', '["1","1","realtime:room"]']) {
			await run.step(`what is no message: ${wrong}`, () => socket.say(wrong));
		}
		await say('and it is still there', null, '16', 'phoenix', 'heartbeat', {});
	},

	async 'tokens'(run) {
		const { user, other, expired, foreign } = run.server.tokens;
		const socket = await run.socket('socket');
		let ref = 0;
		const say = (name, topic, event, payload) =>
			run.step(name, () => socket.say(['1', String(++ref), `realtime:${topic}`, event, payload]));
		await say('a good one', 'mine', 'phx_join', { config: {}, access_token: user });
		await say('none', 'all', 'phx_join', { config: {}, access_token: null });
		await say('no token at all', 'x', 'phx_join', { config: {}, access_token: 'nonsense' });
		await say('of somebody else', 'x', 'phx_join', { config: {}, access_token: foreign });
		await say('an old one', 'x', 'phx_join', { config: {}, access_token: expired });
		await say('a private channel', 'x', 'phx_join', { config: { private: true }, access_token: user });
		await say('a new one', 'mine', 'access_token', { access_token: other });
		await say('the same again', 'mine', 'access_token', { access_token: other });
		await say('no new one', 'mine', 'access_token', { access_token: null });
		await say('it is still there', 'mine', 'presence', {});
		await say('nonsense later', 'all', 'access_token', { access_token: 'nonsense' });
		await say('it is not there any more', 'all', 'presence', {});
		await say('another channel', 'more', 'phx_join', { config: {}, access_token: user });
		await say('an old one later', 'more', 'access_token', { access_token: expired });
	},

	async 'handshakes'(run) {
		const { key: apikey, tokens } = run.server;
		const say = (name, query, headers) => run.step(name, () => run.handshake(query, headers));
		await say('a good one', { apikey, vsn: '2.0.0' });
		await say('without a version', { apikey });
		await say('the key in a header', {}, { 'x-api-key': apikey });
		await say('without a key', { vsn: '2.0.0' });
		await say('an unknown key', { apikey: 'nonsense' });
		await say('a token of somebody else', { apikey: tokens.foreign });
		await say('an unknown version', { apikey, vsn: '3.0.0' });
	},

	async 'messages over HTTP'(run) {
		const socket = await run.socket('socket');
		const one = { topic: 'room', event: 'moved', payload: { x: 1 } };
		const say = (name, ...message) => run.step(name, () => run.post(...message));
		await run.step('joins', () => socket.say(['1', '1', 'realtime:room', 'phx_join', { config: {} }]));
		await say('one', '', { messages: [one] });
		await say('two', '', { messages: [one, { ...one, event: 'again' }] });
		await say('a private one', '', { messages: [{ ...one, private: true }] });
		await say('none', '', { messages: [] });
		await say('nothing', '', {});
		await say('fields that are not there', '', { messages: [one, { topic: 'room' }] });
		await say('fields of the wrong kind', '', { messages: [{ topic: 1, event: {}, payload: 'text' }] });
		await say('messages of the wrong kind', '', { messages: 'text' });
		await say('no key', '', { messages: [one] }, { apikey: '' });
		await say('one by its address', '/room/events/moved', { x: 2 });
		await say('a text', '/room/events/moved', '"text"');
		await say('bytes', '/room/events/drawn', new Uint8Array([1, 0, 255]), { 'content-type': 'application/octet-stream' });
		await say('another kind', '/room/events/moved', 'text', { 'content-type': 'text/plain' });
		await say('private by its address', '/room/events/moved?private=true', { x: 3 });
	}
};

const servers = JSON.parse(readFileSync(`${dir}/servers.json`, 'utf8'));
const { differences } = JSON.parse(readFileSync(new URL('known-differences.json', import.meta.url), 'utf8'));
const unused = new Set(differences.map(({ step }) => step));
const found = [];
let steps = 0;
for (const [check, work] of Object.entries(CHECKS)) {
	const run = async (server) => {
		const one = new Run(server);
		await work(one).catch((error) => one.steps.push({ name: 'it ended', result: String(error), heard: {} }));
		return one.steps;
	};
	const [ours, theirs] = await Promise.all([run(servers.ours), run(servers.theirs)]);
	for (let at = 0; at < Math.max(ours.length, theirs.length); at += 1) {
		const step = `${check}: ${(ours[at] ?? theirs[at]).name}`;
		steps += 1;
		if (isDeepStrictEqual(ours[at], theirs[at])) continue;
		const { name: _, ...mine } = ours[at] ?? {};
		const { name: __, ...original } = theirs[at] ?? {};
		const known = differences.find((one) => one.step === step);
		if (known && isDeepStrictEqual([known.ours, known.theirs], [mine, original])) unused.delete(step);
		else found.push({ step, ours: mine, theirs: original });
	}
}
writeFileSync(`${dir}/differences.json`, `${JSON.stringify(found, null, 2)}\n`);
for (const { step, ours, theirs } of found) {
	console.log(`DIFFERENT ${step}\n  ours   ${JSON.stringify(ours)}\n  theirs ${JSON.stringify(theirs)}`);
}
for (const step of unused) console.log(`NOT NEEDED ${step}`);
console.log(`${steps} steps, ${found.length} different and not known, ${differences.length - unused.size} known`);
process.exit(found.length + unused.size === 0 ? 0 : 1);
