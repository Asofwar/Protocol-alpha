'use strict';
'require view';
'require rpc';

const profiles = rpc.declare({ object: 'luci.alpha', method: 'profiles', reject: true });
const issue = rpc.declare({ object: 'luci.alpha', method: 'issue', params: ['interface', 'name', 'transport', 'access'], reject: true });
const revoke = rpc.declare({ object: 'luci.alpha', method: 'revoke', params: ['interface', 'id'], reject: true });
const transports = { https: _('HTTPS'), udp: _('UDP'), auto: _('Automatic') };
const reconnect = _('Creating or revoking a profile will briefly reconnect clients on this Alpha server.');
const checkList = _('Refresh this page and check the list before retrying. If you lost the file, revoke the profile and create another one.');
const errors = {
	BAD_REQUEST: _('Check the profile settings.'),
	INVALID_NAME: _('Use up to 48 characters, including a letter or digit. Spaces, dots, underscores and hyphens are allowed.'),
	NAME_TAKEN: _('This name is already in use. Choose another one.'),
	NO_ADDRESS: _('No free addresses on this server.'),
	NOT_CONFIGURED: _('Set up a server in /etc/config/alpha_profiles. See docs/openwrt.md.'),
	NOT_FOUND: _('Profile not found. Refresh this page.'),
	BUSY: _('The server is busy. Try again shortly.'),
	PENDING: _('Apply or discard pending changes in LuCI first.'),
	ACCESS_DENIED: _('You need write permission to create or revoke profiles.'),
	PROFILE_FAILED: _('Could not generate the profile. Check the server settings.'),
	APPLY_FAILED: _('Could not apply the changes. Check the server status.'),
	ROLLBACK_FAILED: _('Could not restore the previous settings. Check the server before making more changes.')
};

function restriction() {
	const { protocol, hostname } = window.location;
	if (protocol !== 'https:' && !(protocol === 'http:' && ['localhost', '127.0.0.1', '[::1]'].includes(hostname)))
		return _('Open LuCI over HTTPS or use an SSH tunnel to localhost to manage profiles.');
	return L.hasViewPermission() ? '' : errors.ACCESS_DENIED;
}

function message(code) {
	return typeof code === 'string' && Object.hasOwn(errors, code) ? errors[code] : checkList;
}

function text(value) {
	return document.createTextNode(String(value));
}

function qrCanvas(encoded, size) {
	if (!Number.isInteger(size) || size < 21 || size > 177 || size % 4 !== 1 || typeof encoded !== 'string')
		return null;
	const bytes = Math.ceil(size * size / 8);
	if (encoded.length !== 4 * Math.ceil(bytes / 3)) return null;
	const matrix = atob(encoded);
	if (matrix.length !== bytes) return null;
	const canvas = E('canvas', {
		role: 'img', 'aria-label': _('Profile QR code'),
		style: 'display:block;width:100%;max-width:23rem;margin:1rem auto;image-rendering:pixelated'
	});
	const scale = 6;
	canvas.width = canvas.height = (size + 8) * scale;
	const ctx = canvas.getContext('2d');
	ctx.fillStyle = '#fff';
	ctx.fillRect(0, 0, canvas.width, canvas.height);
	ctx.fillStyle = '#000';
	for (let i = 0; i < size * size; i++)
		if (matrix.charCodeAt(i >> 3) & (128 >> (i & 7)))
			ctx.fillRect((i % size + 4) * scale, (Math.floor(i / size) + 4) * scale, scale, scale);
	return canvas;
}

function showProfile(result) {
	const base = 'Alpha-' + (result.name.match(/[\p{L}\p{N}]+/gu) || ['profile']).join('-');
	const actions = E('div', { style: 'display:flex;flex-wrap:wrap;gap:.6rem;justify-content:center' });
	const notice = E('p', { role: 'status' });
	const dialog = E('dialog', {
		'aria-labelledby': 'alpha-issued',
		style: 'margin:auto;width:min(92vw,29rem);box-sizing:border-box;border:0;border-radius:1.25rem;padding:1.2rem;color-scheme:light dark;background:Canvas;color:CanvasText;text-align:center;overflow-wrap:anywhere'
	});
	const links = [];
	let file, canvas;
	function download(blob, extension, label) {
		const href = URL.createObjectURL(blob);
		links.push(href);
		actions.append(E('a', { 'class': 'cbi-button cbi-button-action', href, download: base + extension }, [text(label)]));
	}
	function clear() {
		window.removeEventListener('pagehide', clear);
		file = null;
		if (canvas) canvas.width = 0;
		links.splice(0).forEach(url => URL.revokeObjectURL(url));
		dialog.replaceChildren();
		dialog.remove();
	}
	async function share(event) {
		if (!file || !event.isTrusted || navigator.userActivation?.isActive === false || this.disabled) return;
		this.disabled = true;
		try {
			await navigator.share({ files: [file] });
		} catch (err) {
			if (err?.name !== 'AbortError') notice.textContent = _('Could not share the file. Download the TOML instead.');
		} finally {
			this.disabled = false;
		}
	}

	const profile = new Blob([result.profile], { type: 'application/toml' });
	download(profile, '.toml', _('Download TOML'));
	try {
		if (window.File && navigator.share && navigator.canShare) {
			file = new window.File([profile], base + '.toml', { type: profile.type });
			if (navigator.canShare({ files: [file] }))
				actions.append(E('button', { type: 'button', 'class': 'cbi-button', click: share }, _('Share TOML')));
		}
	} catch { file = null; }
	try { canvas = qrCanvas(result.qr, result.size); } catch { canvas = null; }
	dialog.append(
		E('h3', { id: 'alpha-issued' }, [text(result.name)]),
		E('p', {}, _('Save the profile now. You can only see it once. The file and QR code contain a private key.')),
		canvas || E('p', {}, _('QR code unavailable. Import the TOML file.')), actions, notice,
		E('button', { type: 'button', 'class': 'cbi-button', click: () => dialog.close() }, _('Close'))
	);
	dialog.addEventListener('close', clear, { once: true });
	window.addEventListener('pagehide', clear);
	document.body.append(dialog);
	try {
		dialog.showModal();
	} catch (err) {
		clear();
		throw err;
	}
	if (canvas?.toBlob) canvas.toBlob(blob => {
		if (blob && dialog.open && links.length) download(blob, '.png', _('Download QR (PNG)'));
	}, 'image/png');
}

const inputStyle = 'width:100%;min-width:0;min-height:2.5rem;box-sizing:border-box;border-radius:.6rem';

function field(label, control) {
	return E('label', { style: 'display:grid;gap:.35rem;min-width:0' }, [text(label), control]);
}

return view.extend({
	async load() {
		return profiles().catch(() => null);
	},

	render(data) {
		const root = E('div', {}, [E('h2', {}, _('Alpha profiles'))]);
		if (!data?.servers?.length) {
			root.append(E('p', { role: 'alert' }, [text(data?.servers ? errors.NOT_CONFIGURED : message(data?.error))]));
			return root;
		}

		const picker = E('select', { id: 'alpha-server', style: inputStyle, change: renderServer },
			data.servers.map(s => E('option', { value: s.interface }, [text(s.interface)])));
		const area = E('fieldset', { style: 'min-width:0;border:0;padding:0;margin:0' });
		const content = E('div'), status = E('p', { role: 'status' });
		if (data.servers.length > 1) area.append(field(_('Server'), picker));
		area.append(content);
		root.append(area);
		let away = false;
		window.addEventListener('pagehide', () => { away = true; }, { once: true });
		window.addEventListener('pageshow', ev => { if (ev.persisted) window.location.reload(); });

		async function change(request, apply) {
			if (area.disabled || away || restriction()) return;
			area.disabled = true;
			status.textContent = _('Applying changes…');
			try {
				const result = await request();
				if (away) return;
				if (!result || result.error) {
					status.textContent = message(result?.error);
					return;
				}
				apply(result);
				renderServer();
			} catch {
				status.textContent = checkList;
			} finally {
				area.disabled = false;
			}
		}

		function renderServer() {
			status.textContent = '';
			const server = data.servers.find(s => s.interface === picker.value);
			const blocked = restriction();
			const choices = Object.keys(transports).filter(t => server.transports.includes(t));
			const name = E('input', { id: 'alpha-name', type: 'text', autocomplete: 'off', style: inputStyle });
			const mode = E('select', { id: 'alpha-transport', style: inputStyle },
				choices.map(t => E('option', { value: t }, [text(transports[t])])));
			const home = E('input', { id: 'alpha-home', type: 'checkbox', autocomplete: 'off' });

			function create(event) {
				event.preventDefault();
				const label = name.value.trim(), transport = mode.value;
				const access = server.lan && home.checked ? 'home' : 'internet';
				if (!/^[\p{L}\p{N} _.-]{1,48}$/u.test(label) || !/[\p{L}\p{N}]/u.test(label)) {
					status.textContent = errors.INVALID_NAME;
					return name.focus();
				}
				return change(() => issue(server.interface, label, transport, access), result => {
					if (typeof result.profile !== 'string' || !result.profile || !result.id || !result.name) throw new Error();
					const { id, name, address } = result;
					server.clients.push({ id, name, address, transport, access });
					showProfile(result);
				});
			}

			function row(client) {
				function remove() {
					if (area.disabled || restriction() || !window.confirm(_('Revoke this profile?') + '\n' + client.name + ' · ' + client.address + '\n' + reconnect)) return;
					return change(() => revoke(server.interface, client.id), result => {
						if (!result.ok) throw new Error();
						server.clients = server.clients.filter(c => c.id !== client.id);
					});
				}
				const access = client.access === 'home' ? _('Internet and home network') : _('Internet only');
				return E('div', { style: 'display:flex;align-items:center;flex-wrap:wrap;gap:.6rem;padding:.75rem 0' }, [
					E('div', { style: 'flex:1 1 14rem;overflow-wrap:anywhere' }, [
						E('strong', {}, [text(client.name)]),
						E('div', {}, [text([client.address, transports[client.transport], access].join(' · '))])
					]),
					blocked ? null : E('button', {
						type: 'button', 'class': 'cbi-button cbi-button-remove', 'aria-label': _('Revoke') + ' ' + client.name, click: remove
					}, _('Revoke'))
				]);
			}

			content.replaceChildren(
				E('div', { 'class': 'cbi-section' }, [
					blocked ? E('p', {}, [text(blocked)]) : E('form', { submit: create, style: 'display:grid;gap:.85rem' }, [
						E('div', { style: 'display:grid;grid-template-columns:repeat(auto-fit,minmax(min(100%,13rem),1fr));gap:.8rem' }, [
							field(_('Name'), name), field(_('Transport'), mode)
						]),
						server.lan ? E('label', {}, [home, text(' ' + _('Allow access to home devices') + ' (' + server.lan + ')')]) : null,
						E('div', {}, [text(reconnect)]),
						E('button', { type: 'submit', 'class': 'cbi-button cbi-button-add', style: 'min-height:2.7rem;border-radius:.7rem' }, _('Create profile'))
					])
				]),
				status,
				E('div', { 'class': 'cbi-section' }, [
					E('h3', {}, _('Issued profiles')),
					...(server.clients.length ? server.clients.map(row) : [E('p', {}, _('No profiles issued here yet.'))])
				])
			);
		}
		renderServer();
		return root;
	},

	handleSaveApply: null,
	handleSave: null,
	handleReset: null
});
