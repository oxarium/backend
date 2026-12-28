// The same clients against `/realtime/v1` of this service and Supabase's own server:
// node compare.mjs <dir with servers.json> [only these checks…]
//
// What `realtime-js` and plain sockets are told, step for step, has to be the same, also of what changes in the tables of
// tables.sql, and in the private channels of policies.sql, which both have. A difference that is known stands in
// known-differences.json with both sides and its reason; one that is not listed fails the run, and so does an entry that
// no difference needs any more.

import { execFile } from 'node:child_process';
import { request } from 'node:http';
import { readFileSync, writeFileSync } from 'node:fs';
import { isDeepStrictEqual, promisify } from 'node:util';
import { RealtimeClient } from '@supabase/realtime-js';

const [dir, ...only] = process.argv.slice(2);
/** Nothing more is said once it was quiet for so long. Supabase's server is told to tell of who is there every 100 ms. */
const QUIET_MS = 700;
const PATIENCE_MS = 12_000;
/** Supabase's server gets ready for the changes of tables when somebody listens for the first time. */
const FIRST_MS = 90_000;

const sleep = (ms, value) => new Promise((resolve) => setTimeout(resolve, ms, value));
const UUID = /[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}/gi;
/** When something was committed: it has to look the same. */
const COMMITTED = /^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d(\.\d+)?Z$/;
function text(value) {
	if (value.length > 1000) return `<${value.length} characters>`;
	if (COMMITTED.test(value)) return value.replace(/\d/g, '0');
	return value.replace(UUID, '<uuid>').replace(/\d+ seconds ago/, '<n> seconds ago');
}

/** What tells apart who has one key, by the server's name for it and the client's. */
const REFERENCE = /^(phx_ref|phx_ref_prev|presence_ref)$/;

/** The columns of a row, which are always written like this. */
const isColumn = (one) => one && Object.keys(one).sort().join() === 'name,type';

/** Without what is different every time, and with its fields in order. */
function plain(value) {
	if (typeof value === 'string') return text(value);
	if (Array.isArray(value)) {
		const columns = value.length > 0 && value.every(isColumn);
		return columns ? value.map(({ name, type }) => `${name} ${type}`).join(', ') : value.map(plain);
	}
	if (!value || typeof value !== 'object') return value ?? null;
	const fields = Object.keys(value).sort();
	// Of a row with many columns: how many it has, and those that say something.
	const said = fields.length > 20 ? fields.filter((name) => value[name] !== null) : fields;
	const plainly = said.map((name) => [text(name), REFERENCE.test(name) ? '<ref>' : plain(value[name])]);
	return Object.fromEntries(said === fields ? plainly : [['<fields>', fields.length], ...plainly]);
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

/** Who hears of the last change of each step, which is noted nowhere. */
const WATCHER = 'the watcher';

class Run {
	steps = [];
	#heard = {};
	#last = 0;
	/** What the numbers stand for that a server gives to what somebody wants to hear of. */
	#wanted = new Map();
	#awaited = new Set();

	constructor(server) {
		this.server = server;
	}

	/** With what they stand for instead of the numbers. */
	#named(message) {
		const [event, payload] = Array.isArray(message) ? message.slice(3) : [message.event, message.payload];
		const wanted = event === 'phx_reply' && payload.response?.postgres_changes;
		if (Array.isArray(wanted)) {
			payload.response.postgres_changes = wanted.map(({ id, ...one }) => {
				this.#wanted.set(id, Object.keys(one).sort().map((name) => one[name]).join(' '));
				return { ...one, id: typeof id };
			});
		}
		// A client looks for its numbers in there: one that is there twice says no more.
		if (event === 'postgres_changes') payload.ids = [...new Set(payload.ids.map((id) => this.#wanted.get(id) ?? 'of nobody'))].sort();
		// The original says which kind of error it was before the sentence.
		if (event === 'system') payload.message = payload.message.replace(/ERROR \w{5} \(\w+\) /, '');
		return message;
	}

	#listen(name, socket) {
		const note = (what) => {
			for (const one of this.#awaited) if (one.name === name) one.look(what);
			if (name === WATCHER) return;
			this.#last = Date.now();
			(this.#heard[name] ??= []).push(plain(this.#named(what)));
		};
		socket.binaryType = 'arraybuffer';
		socket.addEventListener('message', ({ data }) => note(read(data)));
		socket.addEventListener('close', ({ code }) => note({ closed: code }));
	}

	/** The first message to somebody that is one of these. */
	#until(name, is) {
		return new Promise((resolve) => {
			const one = { name, look: (message) => is(message) && this.#awaited.delete(one) && resolve(message) };
			this.#awaited.add(one);
		});
	}

	/** Each of these in a transaction of its own, by the project's own programs. */
	async sql(...all) {
		const commands = all.flatMap((sql) => ['-c', sql]);
		await promisify(execFile)('psql', ['-qXv', 'ON_ERROR_STOP=1', '-d', this.server.database, ...commands]);
	}

	/** What everybody hears of what these do to the tables. */
	async changes(name, ...all) {
		await this.step(name, async () => {
			const id = (this.server.steps = (this.server.steps ?? 0) + 1);
			const told = this.#until(WATCHER, (message) => message[4]?.data?.record?.id === id);
			await this.sql(...all, `INSERT INTO done VALUES (${id})`);
			await told;
			return null;
		});
	}

	/** Has somebody hear of the last change of each step. */
	async watches() {
		await this.sql('TRUNCATE news, notes, things, kinds, pairs, "Odd names", whole, long, bare, closed, partly');
		const listens = this.#until(WATCHER, (message) => message[3] === 'system' && message[4].status === 'ok');
		await this.joins(WATCHER, [{ event: 'INSERT', schema: 'public', table: 'done' }]);
		const never = sleep(FIRST_MS).then(() => Promise.reject(new Error('nobody can listen')));
		await Promise.race([listens, never]);
		await this.changes('nothing');
	}

	/** What everybody hears of what these send to channels. */
	async messages(name, ...all) {
		await this.step(name, async () => {
			const id = (this.server.steps = (this.server.steps ?? 0) + 1);
			const told = this.#until(WATCHER, ({ event, payload }) => event === 'done' && payload.step === id);
			await this.sql(...all, `SELECT realtime.send('{"step": ${id}}', 'done', 'watched', false)`);
			await told;
			return null;
		});
	}

	/** Has somebody hear of the last message of each step. */
	async receives() {
		const [until, watcher] = [Date.now() + FIRST_MS, await this.socket(WATCHER)];
		await watcher.say(['1', '1', 'realtime:watched', 'phx_join', { config: {} }]);
		let heard = false;
		const told = this.#until(WATCHER, ({ event }) => event === 'ready').then(() => (heard = true));
		while (!heard) {
			if (Date.now() > until) throw new Error('nobody hears of a message');
			await this.sql("SELECT realtime.send('{}', 'ready', 'watched', false)");
			await Promise.race([told, sleep(500)]);
		}
		await this.messages('nothing');
	}

	/** Until somebody hears whether they are told of changes. */
	said(name) {
		return this.#until(name, (message) => (message[3] ?? message.event) === 'system' || message[4]?.status === 'error');
	}

	/** Somebody wants to hear of these changes. */
	async joins(name, wanted, token) {
		const socket = await this.socket(name);
		const config = { postgres_changes: wanted };
		await socket.say(['1', '1', 'realtime:changes', 'phx_join', { config, ...(token && { access_token: token }) }]);
		return socket;
	}

	/** Several who want to hear of changes, and hear whether they do: what each of them wants, by their names. */
	async listeners(step, wanted, token) {
		const sockets = {};
		await this.step(step, async () => {
			const all = Object.entries(wanted).map(async ([name, wanted]) => {
				const said = this.said(name);
				sockets[name] = await this.joins(name, [wanted].flat(), token);
				await said;
			});
			await Promise.all(all);
			return null;
		});
		return sockets;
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
		return {
			say: async (message) => socket.send(typeof message === 'string' ? message : JSON.stringify(message)),
			leave: async () => socket.close()
		};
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
const moved = (x) => broadcast('moved', { x });
/** What somebody joins a private channel with. */
const closed = (access_token, more) => ({
	config: { private: true, broadcast: { ack: true }, ...more },
	...(access_token && { access_token })
});
/** Whoever says something in a channel, as a step. */
function talk(run) {
	let ref = 0;
	return (step, socket, topic, event, payload) =>
		run.step(step, () => socket.say(['1', String(++ref), `realtime:${topic}`, event, payload]));
}

/** What somebody wants to hear of a table. */
const of = (table, more) => ({ event: '*', schema: 'public', table, ...more });
/** The people of `tokens`. */
const [ONE, TWO] = [1, 2].map((n) => `'00000000-0000-4000-8000-00000000000${n}'`);

const FILTERS = [
	...['id=eq.2', 'id=neq.2', 'id=lt.3', 'id=lte.3', 'id=gt.2', 'id=gte.2', 'id=eq.-5', 'id=in.(1,4,9)', 'id=not.in.(1,4,9)'],
	...['id=not.eq.2', 'id=not.gt.2', 'id=is.null', 'id=eq.1,id=eq.2', 'id=gt.1,name=like.%e%', 'id=gte.1,id=lte.4,price=lt.5'],
	...['price=eq.1.5', 'price=gt.9.99', 'price=gte.9.99', 'price=in.(10,1.500)', 'size=gt.1', 'size=eq.1e10', 'size=lt.1e11'],
	...['name=eq.pen', 'name=neq.pen', 'name=eq.', 'name=eq.null', 'name=in.(pen,pencil)', 'name=gt.p', 'name=eq."a, \\"b\\""'],
	...['name=in.(pen,"a, \\"b\\"")', 'name=like.pen%', 'name=not.like.pen%', 'name=ilike.PEN_IL', 'name=match.^pen(cil)?$'],
	...['name=imatch.^PENC', 'name=not.match.^pen', 'name=is.null', 'name=not.is.null', 'name=isdistinct.pen'],
	...['nick=eq.pencil', 'nick=like.pen%', 'nick=in.(x,PEN)', 'code=eq.A1', 'code=eq.', 'code=in.("1,2",a1)', 'pad=eq.ab', 'pad=eq."(a)"'],
	...['open=is.true', 'open=is.false', 'open=is.unknown', 'open=not.is.true', 'open=eq.false', 'open=eq.true', 'open=neq.true'],
	...['mood=eq.sad', 'mood=gt.sad', 'mood=in.(sad,happy)', 'day=eq.2026-01-01', 'day=lt.2026-06-02', 'at=gt.2026-06-01T00:00:00Z'],
	...['at=lt.2026-06-01T02:00:01+02:00', 'owner=eq.00000000-0000-4000-8000-000000000001', 'owner=neq.00000000-0000-4000-8000-000000000001']
];

/** Of table `things`. */
const WRONG = [
	...['', 'id', 'id=', 'id=eq', 'id=1', 'id=is.1', 'id=dance.1', 'id=eq.one', 'id=eq.', 'id=eq.1.5', 'id=in.1', 'id=in.()', 'id=in.(1,x)'],
	...['nobody=eq.1', 'id=like.1%', 'id=match.1', 'name=match.a(', 'name=is.true', 'name=is.nothing', 'open=eq.maybe', 'mood=eq.angry'],
	...['at=eq.yesterday noon', 'owner=eq.1', 'id=eq.99999999999999999999', 'ID=eq.1', ' id=eq.1', 'id=eq.1,', 'id=eq.1,name', 'id=not.1'],
	`id=in.(${Array.from({ length: 101 }, (_, n) => n)})`
];

/** Of the columns of table `kinds`. */
const VALUES = {
	small: ['-3'],
	large: ['-1', '9007199254740993'],
	exact: ['1.5', '-0.001'],
	any_number: ['1.50', '12345678901234567890.123456789', "'NaN'", '0.00000001'],
	single: ['1.1', "'Infinity'", '1e-20'],
	float: ['0.1', "'NaN'", "'-Infinity'", '1e300', '100000'],
	yes: ['true', 'false'],
	pad: ["'ab'", "''"],
	code: ["'abc'", "'ab  '"],
	words: ["''", "'null'", "E'a\\nb\\t\"\\\\ é 😀'", "'{}'"],
	uid: ["'A0EEBC99-9C0B-4EF8-BB6D-6BB9BD380A11'"],
	bytes: ["'\\x00ff'", "''"],
	day: ["'2026-02-28'", "'infinity'", "'0044-03-15 BC'"],
	hour: ["'12:34:56.789'", "'24:00'"],
	hour_there: ["'12:34:56+07'"],
	at: ["'2026-02-28 12:34:56.123456'", "'2026-02-28'", "'infinity'"],
	at_there: ["'2026-02-28 12:34:56.1+07'", "'2026-02-28Z'", "'-infinity'"],
	long: ["'1 year 2 mons 3 days 04:05:06.5'", "'-1 day'"],
	doc: [`'{"b": 1, "a": [1,  2.50, null], "b": 2}'`, "'null'", "'\"text\"'"],
	docb: [`'{"b": 1, "a": [1,  2.50, null], "b": 2}'`, "'null'", "'[]'"],
	host: ["'10.0.0.1'", "'10.0.0.0/8'", "'::1'"],
	net: ["'10.0.0.0/8'"],
	tags: ["'{}'", `ARRAY['a', NULL, 'NULL', '', 'b,"c', '{}']`],
	numbers: ["'{1,NULL,3}'"],
	deep: ["'{{1,2},{3,4}}'"],
	mood: ["'happy'"],
	moods: ["'{sad,happy}'"],
	short: ["'abc'"],
	address: ["('a street', 12345)"],
	span: ["'[1,5)'", "'empty'"],
	bits: ["B'101'"],
	nick: ["'Pen'"]
};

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
	},

	async 'private channels'(run) {
		const { user, other } = run.server.tokens;
		const [one, two, visitor, open] = await Promise.all(['one', 'two', 'visitor', 'open'].map((name) => run.socket(name)));
		const server = await run.socket('server', { apikey: run.server.secret });
		const say = talk(run);
		await say('one who may do everything', one, 'hall', 'phx_join', closed(user));
		await say('one who may hear', two, 'hall', 'phx_join', closed(other));
		await say('a visitor', visitor, 'hall', 'phx_join', closed());
		await say('a visitor where everybody hears', visitor, 'square', 'phx_join', closed());
		await say('the server', server, 'hall', 'phx_join', closed());
		await say('the public one of that name', open, 'hall', 'phx_join', { config: { broadcast: { self: true } } });
		await say('a message', one, 'hall', 'broadcast', moved(1));
		await say('one of somebody who may not', two, 'hall', 'broadcast', moved(2));
		await say('another one', two, 'hall', 'broadcast', moved(3));
		await say('one of the server', server, 'hall', 'broadcast', moved(4));
		await say('one of a visitor', visitor, 'square', 'broadcast', moved(5));
		await say('one in the public one', open, 'hall', 'broadcast', moved(6));
		await say('leaves', one, 'hall', 'phx_leave', {});
		await say('and hears nothing', server, 'hall', 'broadcast', moved(7));
		await say('comes again without waiting for answers', one, 'hall', 'phx_join', closed(user, { broadcast: {} }));
		await say('a message without an answer', one, 'hall', 'broadcast', moved(8));
		await say('to a room without an answer', two, 'square', 'phx_join', closed(other, { broadcast: {} }));
		await say('one that may not, without an answer', two, 'square', 'broadcast', moved(9));
		await say('a room without a policy', one, 'nowhere', 'phx_join', closed(user));
		await say('a policy that fails', one, 'broken', 'phx_join', closed(user));
		await say('only who is there may be seen', one, 'desk', 'phx_join', closed(user));
	},

	async 'who is there in private channels'(run) {
		const { user, other } = run.server.tokens;
		const [one, two, late, server] = await Promise.all(['one', 'two', 'late', 'server'].map((name) =>
			run.socket(name, name === 'server' ? { apikey: run.server.secret } : {})));
		const say = talk(run);
		const sees = (key) => ({ presence: { enabled: true, key } });
		const track = (at) => ({ type: 'presence', event: 'track', payload: { at } });
		await say('one joins', one, 'hall', 'phx_join', closed(user, sees('one')));
		await say('one who may only hear', two, 'hall', 'phx_join', closed(other, sees('two')));
		await say('one is there', one, 'hall', 'presence', track(1));
		await say('one who may not be', two, 'hall', 'presence', track(2));
		await say('nor again', two, 'hall', 'presence', track(3));
		await say('and is not', two, 'hall', 'presence', { type: 'presence', event: 'untrack' });
		await say('one who has not asked for it', late, 'hall', 'phx_join', closed(user, { presence: { key: 'late' } }));
		await say('is there', late, 'hall', 'presence', track(4));
		await say('the server watches', server, 'hall', 'phx_join', closed(null, sees('server')));
		await say('the server is there', server, 'hall', 'presence', track(5));
		await say('one is not there any more', one, 'hall', 'presence', { type: 'presence', event: 'untrack' });
		await say('a room without messages', two, 'desk', 'phx_join', closed(other, sees('two')));
		await say('in which one is', one, 'desk', 'phx_join', closed(user, sees('one')));
		await say('and says so', one, 'desk', 'presence', track(6));
		await say('and says something', one, 'desk', 'broadcast', moved(1));
		await say('the other may not be there', two, 'desk', 'presence', track(7));
		await say('nor in the public one of that name', late, 'desk', 'phx_join', { config: sees('late') });
	},

	async 'another token in a private channel'(run) {
		const { user, other, expired } = run.server.tokens;
		const socket = await run.socket('socket');
		const say = talk(run);
		const token = (step, topic, access_token) => say(step, socket, topic, 'access_token', { access_token });
		const sees = { presence: { enabled: true, key: 'me' } };
		await say('joins', socket, 'hall', 'phx_join', closed(user));
		await say('a message', socket, 'hall', 'broadcast', moved(1));
		await token('of one who may only hear', 'hall', other);
		await say('a message after it', socket, 'hall', 'broadcast', moved(2));
		await token('the same again', 'hall', other);
		await token('the first one', 'hall', user);
		await say('a message again', socket, 'hall', 'broadcast', moved(3));
		await token('none', 'hall', null);
		await say('it is still there', socket, 'hall', 'broadcast', moved(4));
		await token('the key', 'hall', run.server.key);
		await say('joins again', socket, 'hall', 'phx_join', closed(user, sees));
		await token('of one who may not see who is there', 'hall', other);
		await say('joins as the other one', socket, 'hall', 'phx_join', closed(other, sees));
		await token('of one who may see who is there', 'hall', user);
		await token('an old one', 'hall', expired);
		await say('joins their own', socket, 'own', 'phx_join', closed(user));
		await token('of somebody else', 'own', other);
	},

	async 'private messages over HTTP'(run) {
		const { user, other } = run.server.tokens;
		const [one, open] = [await run.socket('one'), await run.socket('open')];
		const say = talk(run);
		await say('one joins', one, 'hall', 'phx_join', closed(user));
		await say('the public one of that name', open, 'hall', 'phx_join', { config: {} });
		const of = (token) => ({ authorization: `Bearer ${token}` });
		const people = { visitor: {}, one: of(user), 'one who may not': of(other), server: { apikey: run.server.secret } };
		const message = (x, more) => ({ topic: 'hall', event: 'moved', payload: { x }, private: true, ...more });
		for (const [name, headers] of Object.entries(people)) {
			const messages = [message(1), message(2, { private: false }), message(3), message(4, { topic: 'nowhere' })];
			await run.step(`several of ${name}`, () => run.post('', { messages }, headers));
			await run.step(`one of ${name}`, () => run.post('/hall/events/moved?private=true', { x: 5 }, headers));
		}
		await run.step('to a policy that fails', () => run.post('/broken/events/moved?private=true', { x: 6 }, people.one));
		await run.step('several to a policy that fails', () => run.post('', { messages: [message(7, { topic: 'broken' })] }, people.one));
	},

	async 'messages from the database'(run) {
		const { user } = run.server.tokens;
		await run.receives();
		const [two, one, open] = [await run.socket('two'), await run.socket('one', { vsn: '1.0.0' }), await run.socket('open')];
		const say = talk(run);
		await say('two joins', two, 'hall', 'phx_join', closed(user));
		const older = { topic: 'realtime:hall', event: 'phx_join', payload: closed(user), ref: '1', join_ref: '1' };
		await run.step('one joins', () => one.say(older));
		await say('the public one of that name', open, 'hall', 'phx_join', { config: {} });
		const send = (step, payload, more = "'moved', 'hall'") => run.messages(step, `SELECT realtime.send(${payload}, ${more})`);
		await send('an object', `'{"x": 1, "y": {"é": [1.50, null]}}'`);
		await send('an object with an id', `'{"id": 7}'`);
		await send('a list', `'[1, "a"]'`);
		await send('a text', `'"é \\"x\\""'`);
		await send('a number', `'1.50'`);
		await send('null', `'null'`);
		await send('nothing', 'NULL');
		await send('to the public one', `'{"x": 2}'`, "'moved', 'hall', false");
		await send('to neither', `'{"x": 3}'`, "'moved', 'hall', NULL");
		await send('an odd name', `'{"x": 4}'`, `'é "x" y', 'hall'`);
		await send('without a name', `'{"x": 5}'`, "'', 'hall'");
		await send('with no name', `'{"x": 6}'`, "NULL, 'hall'");
		await send('without a topic', `'{"x": 7}'`, "'moved', NULL");
		await run.messages('three at once', "SELECT realtime.send(jsonb_build_object('x', n), 'moved', 'hall') FROM generate_series(1, 3) n");
		await run.messages('one that is taken back', `BEGIN; SELECT realtime.send('{"x": 8}', 'moved', 'hall'); ROLLBACK`);
		await run.messages('bytes', "SELECT realtime.send_binary('\\x009fff', 'drawn', 'hall')");
		await run.messages('no bytes', "SELECT realtime.send_binary('', 'drawn', 'hall')");
		await run.messages('bytes to the public one', "SELECT realtime.send_binary('\\x01', 'drawn', 'hall', false)");
		const insert = (step, columns, values) => {
			const into = `INSERT INTO realtime.messages (topic, extension, ${columns})`;
			return run.messages(step, `${into} VALUES ('hall', 'broadcast', ${values})`);
		};
		await insert('a row', 'event, payload, private', `'moved', '{"x": 9}', true`);
		await insert('a row that says less', 'event, payload', `'moved', '{"x": 10}'`);
		await insert('a row without an event', 'payload, private', `'{"x": 11}', true`);
		await insert('a row without a payload', 'event, private', "'moved', true");
		await insert('a row that is not sent', 'event, payload, private, skip_broadcast', `'moved', '{"x": 13}', true, true`);
		await send('a long one', "jsonb_build_object('x', repeat('x', 200000))");
		await send('a longer one', "jsonb_build_object('x', repeat('x', 300000))");
		const letter = "1, 'hall', 'é \"x\"', '2026-12-28T01:02:03.5Z', '{a,NULL}'";
		await run.messages('a row that comes', `INSERT INTO letters VALUES (${letter})`);
		await run.messages('a row that changes', 'UPDATE letters SET title = NULL');
		await run.messages('a row that goes', 'DELETE FROM letters');
		const refused = (step, sql) => run.step(step, () => run.sql(sql).catch(({ stderr }) => stderr.match(/constraint .*|function .*/)[0]));
		const both = "(topic, extension, event, payload, binary_payload) VALUES ('hall', 'broadcast', 'moved', '1', '\\x01')";
		await refused('a row with both payloads', `INSERT INTO realtime.messages ${both}`);
		const none = "'INSERT', 'letters', 'public', NULL::letters, NULL::letters, 'STATEMENT'";
		await refused('not for a statement', `SELECT realtime.broadcast_changes('hall', 'e', ${none})`);
		await say('the last ones once more', two, 'hall', 'phx_join', closed(user, { broadcast: { replay: { since: 0, limit: 2 } } }));
		await run.step('they go', async () => [one, two, open].map((socket) => socket.leave()) && null);
		await run.messages('to nobody', `SELECT realtime.send('{"x": 14}', 'moved', 'hall')`);
	},

	async 'the app in a private channel'(run) {
		const { user, other } = run.server.tokens;
		await run.receives();
		const [ayu, budi] = [run.client('ayu'), run.client('budi', { vsn: '1.0.0' })];
		const given = [];
		const config = { private: true, broadcast: { ack: true } };
		const [a, b] = [ayu, budi].map((client) => client.channel('hall', { config }));
		b.on('broadcast', { event: '*' }, (message) => given.push(message));
		await run.step('they sign in', () => Promise.all([ayu.setAuth(user), budi.setAuth(other)]) && null);
		await run.step('one joins', () => joined(a));
		await run.step('another joins', () => joined(b));
		await run.step('a message', () => a.send(moved(1)));
		await run.step('bytes', () => a.send(broadcast('drawn', new Uint8Array([0, 159, 146]).buffer)));
		await run.step('of one who may not', () => b.send(moved(2)));
		await run.step('over HTTP', () => a.httpSend('moved', { x: 3 }));
		await run.step('over HTTP of one who may not', () => b.httpSend('moved', { x: 4 }).catch(String));
		await run.messages('from the database', `SELECT realtime.send('{"x": 5}', 'moved', 'hall')`);
		await run.step('what they are given', async () => given.splice(0));
		await run.step('one who may not join', async () => {
			const refused = await joined(budi.channel('own', { config }));
			budi.disconnect();
			return refused;
		});
		await run.step('one signs out', () => ayu.setAuth(run.server.key));
		await run.step('and goes', async () => ayu.disconnect() ?? null);
	},

	async 'what a change says'(run) {
		await run.watches();
		await run.listeners('somebody listens', { visitor: of('news') });
		await run.changes('an insert', `INSERT INTO news VALUES (1, 'é "x"', '2026-12-28')`);
		await run.changes('an update', 'UPDATE news SET title = NULL');
		await run.changes('an update of nothing', 'UPDATE news SET title = title');
		await run.changes('another key', 'UPDATE news SET id = 2');
		await run.changes('a delete', 'DELETE FROM news');
		await run.changes('three rows', "INSERT INTO news SELECT n, 'title ' || n FROM generate_series(10, 12) n");
		await run.changes('a row that was there', "INSERT INTO news VALUES (10, 'x') ON CONFLICT (id) DO UPDATE SET title = excluded.title");
		await run.changes('what is taken back', 'BEGIN; INSERT INTO news VALUES (30); ROLLBACK');
		await run.changes('an insert and an update at once', "INSERT INTO news VALUES (40, 'a'); UPDATE news SET title = 'b' WHERE id = 40");
		await run.changes('an insert and a delete at once', 'INSERT INTO news VALUES (41); DELETE FROM news WHERE id = 41');
		await run.changes('no row of it', 'UPDATE news SET title = NULL WHERE id = 0');
		await run.changes('all rows at once', 'TRUNCATE news');
		await run.changes('another table', "INSERT INTO pairs VALUES (1, 'b', 'c')");
	},

	async 'who asks for what'(run) {
		await run.watches();
		await run.listeners('they listen', {
			inserts: of('news', { event: 'INSERT' }),
			updates: of('news', { event: 'UPDATE' }),
			deletes: of('news', { event: 'DELETE' }),
			'small letters': of('news', { event: 'insert' }),
			several: [of('news'), of('news', { event: 'INSERT' }), of('pairs'), of('news', { filter: 'id=gt.1' })],
			'the same twice': [of('news'), of('news')],
			'a schema': { event: '*', schema: 'public' },
			'all tables': of('*'),
			'one column': of('news', { select: ['title'] }),
			'one column by its name': of('news', { select: 'title' }),
			'an unknown field': of('news', { color: 'red' }),
			nothing: []
		});
		await run.changes('an insert', "INSERT INTO news VALUES (1, 'a', '2026-01-01')");
		await run.changes('another', "INSERT INTO news VALUES (2, 'b', '2026-01-02')");
		await run.changes('an update', "UPDATE news SET title = 'c' WHERE id = 2");
		await run.changes('a delete', 'DELETE FROM news');
		await run.changes('a key of two columns', "INSERT INTO pairs VALUES (1, 'b', 'c')");
		await run.changes('one of them changes', 'UPDATE pairs SET a = 2');
		await run.changes('that row goes', 'DELETE FROM pairs');
	},

	async 'what cannot be followed'(run) {
		await run.watches();
		const wrong = {
			'no such table': of('nothing'),
			'not in the publication': of('silent'),
			'no such schema': of('news', { schema: 'nowhere' }),
			'no schema': { event: '*', table: 'news' },
			'only an event': { event: '*' },
			'no event': { schema: 'public', table: 'news' },
			'an unknown event': of('news', { event: 'DANCE' }),
			'no key': of('bare'),
			'one of two': [of('news'), of('nothing')],
			'an unknown column': of('news', { select: ['nobody'] }),
			'no column': of('news', { select: [] })
		};
		for (const filter of WRONG) wrong[filter] = of('things', { filter });
		const sockets = await run.listeners('what is said of it', wrong);
		await run.changes('who hears of an insert', 'INSERT INTO news VALUES (1)');
		await run.changes('who hears of a delete', 'DELETE FROM news');
		await run.changes('a table without a key', 'INSERT INTO bare VALUES (1)');
		await run.step('all go', async () => Object.values(sockets).map((socket) => socket.leave()) && null);
	},

	async 'filters'(run) {
		await run.watches();
		await run.listeners('they listen', Object.fromEntries(FILTERS.map((filter) => [filter, of('things', { filter })])));
		const things = [
			`(1, 'pen', 'Pen', 1.50, 1.5, true, 'sad', '2026-01-01Z', '2026-01-01', ${ONE}, 'A1', 'ab')`,
			`(2, 'a, "b"', 'X', 10, -1.25, false, 'ok', '2026-06-01Z', '2026-06-01', ${TWO}, 'a1', 'AB')`,
			`(3)`,
			`(4, 'pencil', 'PENCIL', 9.99, 1e10, NULL, NULL, '2027-01-01Z', NULL, NULL, '', '')`,
			`(-5, 'null', 'true', 0, 0, true, 'happy', 'infinity', '-infinity', ${ONE}, '1,2', '(a)')`
		];
		for (const row of things) await run.changes(`the row ${row}`, `INSERT INTO things VALUES ${row}`);
		await run.changes('updates', "UPDATE things SET name = 'pen', price = 10 WHERE id > 1");
		await run.changes('deletes', 'DELETE FROM things');
	},

	async 'kinds of values'(run) {
		await run.watches();
		await run.listeners('somebody listens', {
			visitor: ['kinds', 'Odd names', 'whole', 'long'].map((table) => of(table)),
			'no number': of('kinds', { filter: 'float=eq.NaN' })
		});
		await run.changes('nothing', 'INSERT INTO kinds (id) VALUES (1)');
		for (const [column, values] of Object.entries(VALUES)) {
			const rows = values.map((value, n) => `(${n + 10}, ${value})`).join(', ');
			await run.changes(column, 'TRUNCATE kinds', `INSERT INTO kinds (id, ${column}) VALUES ${rows}`);
		}
		await run.changes('odd names', `INSERT INTO "Odd names" VALUES (1, 'x', 'y', 'z')`);
		await run.changes('an odd key', `UPDATE "Odd names" SET "Id" = 2`);
		await run.changes('a row of which all is written down', "INSERT INTO whole VALUES (1, 'a')");
		await run.changes('its update', "UPDATE whole SET title = 'b'");
		await run.changes('its delete', 'DELETE FROM whole');
		await run.changes('a long row', "INSERT INTO long VALUES (1, 'title', repeat('x', 100000))");
		await run.changes('a long column that stays', "UPDATE long SET title = 'other'");
		await run.changes('a longer row', "INSERT INTO long VALUES (2, 'title', repeat('x', 500000))");
		await run.changes('a row that is too long', "INSERT INTO long VALUES (3, 'title', repeat('x', 1100000))");
	},

	async 'who may read what'(run) {
		const { user, other } = run.server.tokens;
		await run.watches();
		const { one } = await run.listeners('one person', { one: of('notes') }, user);
		await run.listeners('another', { other: of('notes') }, other);
		await run.listeners('visitors', { visitor: of('notes'), closed: of('closed'), partly: of('partly') });
		await run.changes('a row of the one', `INSERT INTO notes VALUES (1, ${ONE}, 'mine', 's')`);
		await run.changes('an open row of the other', `INSERT INTO notes VALUES (2, ${TWO}, 'open to all', 's')`);
		await run.changes('a row of nobody', "INSERT INTO notes VALUES (3, NULL, 'x', 's')");
		await run.changes('the other has it now', `UPDATE notes SET owner = ${TWO} WHERE id = 1`);
		await run.changes('a table that is closed', "INSERT INTO closed VALUES (1, 'a')");
		await run.changes('a table that is partly closed', "INSERT INTO partly VALUES (1, 'a', 's')");
		await run.changes('a delete there', 'DELETE FROM partly');
		await run.step('the one becomes the other', async () => {
			await one.say(['1', '2', 'realtime:changes', 'access_token', { access_token: other }]);
			await sleep(5000);
			return null;
		});
		await run.changes('a row of the other', `INSERT INTO notes VALUES (4, ${TWO}, 'mine', 's')`);
		await run.changes('deletes', 'DELETE FROM notes');
	},

	async 'as an app hears of changes'(run) {
		await run.watches();
		const [app, old] = [run.client('app'), run.client('old', { vsn: '1.0.0' })];
		const given = [];
		const wants = (channel, more) => channel.on('postgres_changes', of('news', more), (change) => given.push(change));
		const room = wants(wants(app.channel('changes'), { event: 'INSERT' }), { filter: 'id=gt.1' });
		const same = wants(old.channel('changes', { config: { broadcast: { self: true } } }), {});
		const listens = async (name, channel) => {
			const said = run.said(name);
			const how = await joined(channel);
			await said;
			return how;
		};
		await run.step('the app listens', () => listens('app', room));
		await run.step('an older one listens', () => listens('old', same));
		await run.changes('an insert', "INSERT INTO news VALUES (1, 'a', '2026-01-01'), (2, 'b', NULL)");
		await run.step('what they are given', async () => given.splice(0).sort((a, b) => a.new.id - b.new.id));
		await run.changes('an update', "UPDATE news SET title = 'c' WHERE id = 2");
		await run.changes('a delete', 'DELETE FROM news WHERE id = 2');
		await run.step('what they are given of that', async () => given.splice(0).map((change) => change.eventType).sort());
		await run.step('a broadcast in the same room', () => same.send(broadcast('moved', { x: 1 })));
		await run.step('the app goes', () => room.unsubscribe());
		await run.changes('an insert without it', 'INSERT INTO news VALUES (3)');
	}
};

/** Of a step only what is not the same: those who hear something else, and what came of it. */
function apart(ours, theirs) {
	const same = (name) => isDeepStrictEqual(ours.heard[name], theirs.heard[name]);
	return [ours, theirs].map(({ result, heard }) => {
		return { result, heard: Object.fromEntries(Object.entries(heard).filter(([name]) => !same(name))) };
	});
}

const servers = JSON.parse(readFileSync(`${dir}/servers.json`, 'utf8'));
const { differences } = JSON.parse(readFileSync(new URL('known-differences.json', import.meta.url), 'utf8'));
const unused = new Set(differences.map(({ step }) => step));
const found = [];
let [steps, listed] = [0, 0];
const said = [];
for (const [check, work] of Object.entries(CHECKS)) {
	if (only.length > 0 && !only.includes(check)) continue;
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
		const never = { result: 'never came to it', heard: {} };
		const [mine, original] = apart(ours[at] ?? never, theirs[at] ?? never);
		const known = differences.find((one) => one.step === step);
		if (known && isDeepStrictEqual([known.ours, known.theirs], [mine, original])) {
			unused.delete(step);
			listed += 1;
		} else found.push({ step, ours: mine, theirs: original });
	}
}
writeFileSync(`${dir}/differences.json`, `${JSON.stringify(found, null, 2)}\n`);
for (const { step, ours, theirs } of found) {
	said.push(`DIFFERENT ${step}`, `  ours   ${JSON.stringify(ours)}`, `  theirs ${JSON.stringify(theirs)}`);
}
if (only.length > 0) unused.clear();
for (const step of unused) said.push(`NOT NEEDED ${step}`);
said.push(`${steps} steps, ${found.length} different and not known, ${listed} known`);
await new Promise((resolve) => process.stdout.write(`${said.join('\n')}\n`, resolve));
process.exit(found.length + unused.size === 0 ? 0 : 1);
