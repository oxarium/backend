// The keys of one comparison: node keys.mjs <dir>
//
// Both servers check tokens with <dir>/jwks.json. <dir>/servers.json has what the clients come with: the service of this
// repository knows a project by its publishable key and its server by a secret one, Supabase's by tokens for `anon` and
// `service_role`.

import { generateKeyPairSync, sign } from 'node:crypto';
import { writeFileSync } from 'node:fs';

const [dir] = process.argv.slice(2);
const pair = () => generateKeyPairSync('ec', { namedCurve: 'P-256' });
const known = pair();
const now = Math.floor(Date.now() / 1000);

function token(claims, { privateKey } = known) {
	const text = (value) => Buffer.from(JSON.stringify(value)).toString('base64url');
	const signed = `${text({ alg: 'ES256', typ: 'JWT', kid: 'k1' })}.${text({ iat: now - 60, exp: now + 3600, ...claims })}`;
	return `${signed}.${sign('sha256', Buffer.from(signed), { key: privateKey, dsaEncoding: 'ieee-p1363' }).toString('base64url')}`;
}

const user = (n) => ({
	iss: 'https://bench.local/auth/v1',
	aud: 'authenticated',
	role: 'authenticated',
	sub: `00000000-0000-4000-8000-00000000000${n}`,
	session_id: `00000000-0000-4000-8000-0000000000a${n}`
});
const { x, y } = known.publicKey.export({ format: 'jwk' });
const tokens = {
	user: token(user(1)),
	other: token(user(2)),
	expired: token({ ...user(1), exp: now - 100 }),
	foreign: token(user(1), pair())
};
const save = (name, value) => writeFileSync(`${dir}/${name}`, JSON.stringify(value));
save('jwks.json', { keys: [{ kid: 'k1', kty: 'EC', crv: 'P-256', alg: 'ES256', use: 'sig', x, y }] });
save('servers.json', {
	ours: {
		socket: 'ws://bench.local:8080/realtime/v1',
		http: 'http://bench.local:8080/realtime/v1',
		database: 'postgres://postgres@127.0.0.1:5432/postgres',
		key: 'bench',
		secret: 'oxs_bench',
		tokens
	},
	theirs: {
		socket: 'ws://realtime-dev.localhost:4000/socket',
		http: 'http://realtime-dev.localhost:4000',
		database: 'postgres://supabase_admin:postgres@127.0.0.1:5433/postgres',
		key: token({ role: 'anon', iss: 'supabase' }),
		secret: token({ role: 'service_role', iss: 'supabase' }),
		tokens
	}
});
