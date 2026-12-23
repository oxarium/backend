// A mail sink for the GoTrue side of the conformance suite: plain SMTP on
// SMTP_PORT (no TLS, no auth) and, on HTTP_PORT, `GET /mail?to=` answering
// `{ code, link, count }` for the newest mail to that address, the same
// interface as the sign-in host's test route. Keeps mail in memory only.
import net from 'node:net';
import http from 'node:http';

const SMTP_PORT = Number(process.env.SMTP_PORT ?? 2525);
const HTTP_PORT = Number(process.env.HTTP_PORT ?? 8025);
const mails = [];

function decode(raw) {
	const [head, ...rest] = raw.split(/\r?\n\r?\n/);
	let body = rest.join('\n\n');
	if (/content-transfer-encoding:\s*quoted-printable/i.test(raw)) {
		body = body.replace(/=\r?\n/g, '').replace(/=([0-9A-F]{2})/gi, (_, h) => String.fromCharCode(parseInt(h, 16)));
	}
	if (/content-transfer-encoding:\s*base64/i.test(head)) body = Buffer.from(body.replace(/\s+/g, ''), 'base64').toString();
	return body.replaceAll('&amp;', '&');
}

net
	.createServer((socket) => {
		let data = false;
		let buffer = '';
		let rcpt = [];
		const say = (line) => socket.write(`${line}\r\n`);
		say('220 sink ESMTP');
		socket.on('data', (chunk) => {
			buffer += chunk.toString('latin1');
			for (;;) {
				if (data) {
					const end = buffer.indexOf('\r\n.\r\n');
					if (end < 0) return;
					const body = decode(buffer.slice(0, end));
					buffer = buffer.slice(end + 5);
					for (const to of rcpt) mails.push({ to, body });
					rcpt = [];
					data = false;
					say('250 queued');
					continue;
				}
				const nl = buffer.indexOf('\r\n');
				if (nl < 0) return;
				const line = buffer.slice(0, nl);
				buffer = buffer.slice(nl + 2);
				const verb = line.slice(0, 4).toUpperCase();
				if (verb === 'EHLO' || verb === 'HELO') say('250 sink');
				else if (verb === 'RCPT') {
					rcpt.push(line.match(/<([^>]*)>/)?.[1]?.toLowerCase() ?? '');
					say('250 ok');
				} else if (verb === 'DATA') {
					data = true;
					say('354 go on');
				} else if (verb === 'QUIT') {
					say('221 bye');
					socket.end();
					return;
				} else say('250 ok');
			}
		});
		socket.on('error', () => {});
	})
	.listen(SMTP_PORT, '0.0.0.0');

http
	.createServer((req, res) => {
		const url = new URL(req.url, 'http://sink');
		if (url.pathname === '/template') {
			// A magic-link mail with the code as well, as projects that sign in
			// by code configure it (GoTrue's default mail has the link only).
			res.setHeader('content-type', 'text/html');
			res.end('<p>{{ .Token }}</p><p><a href="{{ .ConfirmationURL }}">Log in</a></p>');
			return;
		}
		const to = url.searchParams.get('to')?.toLowerCase();
		const all = mails.filter((m) => m.to === to);
		const last = all.at(-1)?.body ?? '';
		const link = last.match(/https?:\/\/[^\s"'<>]*token=[^\s"'<>]*/)?.[0] ?? null;
		const code = last.replace(/https?:\/\/[^\s"'<>]*/g, '').match(/\b(\d{6})\b/)?.[1] ?? null;
		res.setHeader('content-type', 'application/json');
		res.end(JSON.stringify({ code, link, count: all.length }));
	})
	.listen(HTTP_PORT, '0.0.0.0');
