// A device that keeps a passkey, in software, with the browser before it: what `navigator.credentials` gives a page, as
// `toJSON()` writes it. For run.mjs, which has no browser.
import { createHash, generateKeyPairSync, randomBytes, sign } from 'node:crypto';

// What a device says in one bit each: somebody is there, it has looked who, and it copies its passkeys to others.
const PRESENT = 1;
const VERIFIED = 4;
const COPIED = 8 | 16;
const WITH_KEY = 64;

const sha256 = (data) => createHash('sha256').update(data).digest();
const base64url = (data) => Buffer.from(data).toString('base64url');

/** CBOR, as far as a device needs it: whole numbers, texts, bytes, and maps of these. */
function cbor(value) {
	const head = (kind, n) => {
		if (n < 24) return Buffer.from([(kind << 5) | n]);
		if (n < 256) return Buffer.from([(kind << 5) | 24, n]);
		return Buffer.from([(kind << 5) | 25, n >> 8, n & 255]);
	};
	if (typeof value === 'number') return value < 0 ? head(1, -1 - value) : head(0, value);
	if (typeof value === 'string') return Buffer.concat([head(3, value.length), Buffer.from(value)]);
	if (Buffer.isBuffer(value)) return Buffer.concat([head(2, value.length), value]);
	return Buffer.concat([head(5, value.size), ...[...value].flat().map(cbor)]);
}

export class Device {
	/** One before which somebody sits on a page of `origin`. */
	constructor(origin) {
		this.origin = origin;
		this.id = randomBytes(32);
		const { publicKey, privateKey } = generateKeyPairSync('ec', { namedCurve: 'P-256' });
		const { x, y } = publicKey.export({ format: 'jwk' });
		this.privateKey = privateKey;
		const point = [x, y].map((part) => Buffer.from(part, 'base64url'));
		this.publicKey = cbor(new Map([[1, 2], [3, -7], [-1, 1], [-2, point[0]], [-3, point[1]]]));
	}

	#says(type, challenge) {
		return Buffer.from(JSON.stringify({ type, challenge, origin: this.origin, crossOrigin: false }));
	}

	#data(name, flags) {
		// It does not count its uses, like every one that copies its passkeys.
		return Buffer.concat([sha256(name), Buffer.from([flags | PRESENT | VERIFIED | COPIED, 0, 0, 0, 0])]);
	}

	#answer(response) {
		const id = base64url(this.id);
		const answer = { id, rawId: id, type: 'public-key', authenticatorAttachment: 'platform' };
		return { ...answer, clientExtensionResults: {}, response };
	}

	/** `navigator.credentials.create({ publicKey: options })`. */
	create(options) {
		this.name = options.rp.id;
		this.handle = options.user.id;
		const length = Buffer.from([0, this.id.length]);
		const data = Buffer.concat([this.#data(this.name, WITH_KEY), Buffer.alloc(16), length, this.id, this.publicKey]);
		return this.#answer({
			clientDataJSON: base64url(this.#says('webauthn.create', options.challenge)),
			attestationObject: base64url(cbor(new Map([['fmt', 'none'], ['attStmt', new Map()], ['authData', data]]))),
			transports: ['internal', 'hybrid']
		});
	}

	/** `navigator.credentials.get({ publicKey: options })`. */
	get(options) {
		const client = this.#says('webauthn.get', options.challenge);
		const data = this.#data(this.name, 0);
		return this.#answer({
			clientDataJSON: base64url(client),
			authenticatorData: base64url(data),
			signature: base64url(sign('sha256', Buffer.concat([data, sha256(client)]), this.privateKey)),
			userHandle: this.handle
		});
	}
}
