// The device's part of a passkey (auth.md "Phase B: passkeys"). A page has a form for it, which is hidden until this
// script finds that the browser knows passkeys. The button asks the device, what it says goes into the form, and the
// form is sent like every other one.
(() => {
	'use strict';
	if (!window.PublicKeyCredential || !navigator.credentials) return;

	const decode = (text) => {
		const binary = atob(text.replace(/-/g, '+').replace(/_/g, '/'));
		return Uint8Array.from(binary, (char) => char.charCodeAt(0));
	};
	// Whatever this kind of answer does not have stays out of the JSON.
	const encode = (buffer) => {
		if (!buffer) return undefined;
		const binary = Array.from(new Uint8Array(buffer), (byte) => String.fromCharCode(byte)).join('');
		return btoa(binary).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
	};

	for (const form of document.querySelectorAll('form[data-passkey]')) {
		const { passkey: call, options, unused, known } = form.dataset;
		const button = form.querySelector('button');
		const error = form.querySelector('.error');

		const publicKey = JSON.parse(options);
		publicKey.challenge = decode(publicKey.challenge);
		if (publicKey.user) publicKey.user.id = decode(publicKey.user.id);
		for (const passkey of publicKey.excludeCredentials || []) passkey.id = decode(passkey.id);

		form.addEventListener('submit', async (event) => {
			event.preventDefault();
			button.disabled = true;
			error.hidden = true;
			try {
				const { id, rawId, type, response } = await navigator.credentials[call]({ publicKey });
				form.elements.credential.value = JSON.stringify({
					id,
					rawId: encode(rawId),
					type,
					response: {
						clientDataJSON: encode(response.clientDataJSON),
						attestationObject: encode(response.attestationObject),
						authenticatorData: encode(response.authenticatorData),
						signature: encode(response.signature),
						userHandle: encode(response.userHandle),
						transports: response.getTransports ? response.getTransports() : undefined,
					},
				});
				form.submit();
			} catch (reason) {
				// The browser says no more than that nothing came of it, except that the device has one already.
				error.textContent = (reason.name === 'InvalidStateError' && known) || unused;
				error.hidden = false;
				button.disabled = false;
			}
		});
		// Also when somebody comes back to the page.
		window.addEventListener('pageshow', () => {
			button.disabled = false;
		});
		form.hidden = false;
	}
})();
