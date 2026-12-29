'use strict';
'require form';
'require network';
'require rpc';
'require uci';
'require ui';
'require tools.widgets as widgets';

const storeKey = rpc.declare({ object: 'luci.alpha', method: 'store', params: [ 'kind', 'value' ], reject: true });
const getPublic = rpc.declare({ object: 'luci.alpha', method: 'public', params: [ 'id' ], reject: true });
const newPsk = rpc.declare({ object: 'luci.alpha', method: 'psk', reject: true });
const importProfile = rpc.declare({ object: 'luci.alpha', method: 'import', params: [ 'profile' ], reject: true });

network.registerErrorCode('ALPHA_CONFIG', _('Check the Protocol Alpha keys, addresses and peers.'));
network.registerErrorCode('ALPHA_DEVICE', _('A device with this name already exists. Choose another interface name.'));
network.registerErrorCode('ALPHA_PORT', _('The configured port is in use. Choose another port or free it, then restart the interface.'));
network.registerErrorCode('ALPHA_START', _('Check the uplink, server address, port and TUN module.'));

function keySize(value, bytes) {
	try {
		return !value || (value.length == 4 * Math.ceil(bytes / 3) && atob(value).length == bytes);
	}
	catch (_) { return false; }
}

function filename(section, value) {
	return !value || /^[a-zA-Z0-9_-][a-zA-Z0-9._-]*$/.test(value) ||
		_('Enter a filename from /etc/alpha/tls without a directory.');
}

function button(label, action, disabled) {
	return E('button', {
		'type': 'button', 'class': 'cbi-button cbi-button-action',
		'disabled': disabled || null, 'click': ui.createHandlerFn(null, action)
	}, label);
}

// Only the opaque reference participates in LuCI's Save, Apply and rollback.
// Secret inputs live outside the form model and are cleared immediately.
const Secret = form.Value.extend({
	renderWidget(sid, index, current) {
		const node = this.super('renderWidget', [ sid, index, current ]);
		const ref = node.querySelector('input');
		ref.readOnly = true;
		ref.placeholder = _('Not set');
		const pair = this.kind == 'x25519' || this.kind == 'pq';
		const disabled = this.map.readonly;
		const input = E('input', {
			type: 'password', autocomplete: 'new-password', spellcheck: 'false',
			'style': 'width:100%;min-width:0;box-sizing:border-box',
			'aria-label': this.title, placeholder: this.kind == 'path' ? '/path' : _('Paste a base64 key')
		});
		const error = E('div', { role: 'alert', 'class': 'error' });
		const pub = E('textarea', {
			'readonly': '', rows: this.kind == 'pq' ? 3 : 2, 'aria-label': _('Public key'),
			'style': 'width:100%;min-width:0;font-family:monospace;overflow-wrap:anywhere',
			'focus': ev => ev.target.select()
		});
		const output = E('div', {}, [ E('small', _('Public key')), pub ]);
		const refresh = async () => {
			const id = ref.value;
			output.hidden = true;
			pub.value = '';
			error.textContent = '';
			if (pair && id) {
				const reply = await getPublic(id).catch(() => null);
				if (ref.value != id) return;
				if (reply?.public_key) {
					pub.value = reply.public_key;
					output.hidden = false;
				} else {
					error.textContent = _('Key unavailable. Check the key file and access rights.');
				}
			}
		};
		const resetEditor = () => {
			input.value = '';
			input.type = 'password';
			editor.hidden = true;
		};
		const change = id => {
			ref.value = id;
			ref.dispatchEvent(new Event('change', { bubbles: true }));
			this.map.checkDepends();
		};
		const save = async generate => {
			const value = input.value.trim();
			if (!generate && !value) { input.focus(); return; }
			const result = await storeKey(this.kind, generate ? '' : value).catch(() => null);
			if (!result?.id) {
				error.textContent = _('Could not save. Check the value and free space on the router.');
				return;
			}
			change(result.id);
		};
		const store = button(_('Store'), () => save(false), disabled);
		const cancel = () => { resetEditor(); ref.focus(); };
		const editor = E('div', { 'hidden': '', 'style': 'margin-top:.5em' }, [
			input, ' ', store, ' ', button(_('Cancel'), cancel, disabled)
		]);
		input.addEventListener('keydown', ev => {
			if (ev.key != 'Enter' && ev.key != 'Escape') return;
			ev.preventDefault();
			ev.stopPropagation();
			if (ev.key == 'Escape') cancel();
			else store.click();
		});
		ref.addEventListener('change', () => { resetEditor(); refresh(); });
		refresh();
		const actions = E('div', { 'style': 'display:flex;gap:.4em;flex-wrap:wrap;margin-top:.4em' });
		if (pair)
			actions.append(button(_('Generate'), () => save(true), disabled));
		if (this.kind == 'psk') {
			actions.append(button(_('Generate'), async () => {
				const result = await newPsk().catch(() => null);
				if (!result?.psk) {
					error.textContent = _('Could not generate a PSK.');
					return;
				}
				input.type = 'text';
				input.value = result.psk;
				editor.hidden = false;
				input.select();
			}, disabled));
			editor.append(E('p', _('Copy the new PSK to the other device before storing it.')));
		}
		actions.append(button(_('Enter manually'), () => {
			input.type = 'password';
			input.value = '';
			editor.hidden = false;
			input.focus();
		}, disabled));
		if (this.rmempty)
			actions.append(button(_('Detach'), () => change(''), disabled));
		return E('div', { 'style': 'max-width:34em;min-width:0' }, [ node, actions, editor, error, output ]);
	}
});

// Store the public DER in this section's form value. Show its effect on
// trust, not a long base64 string or an editable copy of the certificate.
const ProfileCA = form.Value.extend({
	renderWidget(sid, index, current) {
		const node = this.super('renderWidget', [ sid, index, current ]);
		const input = node.querySelector('input');
		node.hidden = true;
		const status = E('span', { role: 'status' });
		const detach = button(_('Use public CAs'), () => {
			input.value = '';
			input.dispatchEvent(new Event('change', { bubbles: true }));
			this.map.checkDepends();
		}, this.map.readonly);
		const refresh = () => {
			status.textContent = input.value ? _('Only the root certificate from this profile is trusted.') : _('Not set');
			detach.hidden = !input.value;
		};
		input.addEventListener('change', refresh);
		refresh();
		return E('div', {}, [ node, status, detach ]);
	}
});

function applyProfile(s, data) {
	const fields = {
		role: 'client', addresses: [], dns: [], mtu: '', padding: 'bucket', key_id: '', pq_id: '',
		transport: 'udp', endpoint: '', https_endpoint: '', https_framing: 'auto', ca_file: '', https_ca_der: '',
		public_key: '', pq_public_key: '', allowed_ips: [], keepalive: '', psk_id: '', path_id: ''
	};
	for (const [name, fallback] of Object.entries(fields)) {
		const elem = s.getUIElement(s.section, name);
		const value = data[name] ?? fallback;
		if (Array.isArray(value)) {
			// DynamicList.setValue() replaces the chips, but getValue() also
			// returns any unfinished entry in its separate text field.
			const pending = elem.node.querySelector('.add-item > input[type="text"]');
			if (pending) pending.value = '';
		}
		elem.setValue(Array.isArray(value) ? value : String(value));
		if (name.endsWith('_id') || name == 'https_ca_der')
			elem.node.querySelector('input').dispatchEvent(new Event('change', { bubbles: true }));
	}
	// Each imported client starts with the router's default TCP settings.
	s.getUIElement(s.section, 'https_tcp_bbr').setValue('0');
	s.map.checkDepends();
}

function importer(s) {
	const input = E('textarea', {
		rows: 6, spellcheck: 'false', autocomplete: 'off', 'aria-label': _('Application profile'),
		disabled: s.map.readonly || null, placeholder: '[interface]\n…\n[[peer]]',
		'style': 'width:100%;min-width:0;box-sizing:border-box'
	});
	const note = E('div', { role: 'status' });
	const file = E('input', {
		type: 'file', accept: '.toml,.conf,text/plain', 'aria-label': _('Application profile'),
		disabled: s.map.readonly || null, 'style': 'max-width:100%;min-width:0',
		'change': async ev => {
			const f = ev.target.files[0];
			if (f) input.value = f.size <= 65536 ? await f.text() : '';
			note.textContent = f?.size > 65536 ? _('The profile exceeds 64 KiB.') : '';
		}
	});
	const submit = button(_('Load into form'), async () => {
		if (!input.value.trim()) { input.focus(); return; }
		if (new TextEncoder().encode(input.value).length > 65536) {
			note.textContent = _('The profile exceeds 64 KiB.');
			return;
		}
		const result = await importProfile(input.value).catch(() => null);
		if (!result?.settings) {
			note.textContent = _('Cannot import. Use a client app profile with inline keys and no app filters.');
			return;
		}
		applyProfile(s, result.settings);
		file.value = input.value = '';
		note.textContent = _('Profile loaded. Review routes and DNS before applying.');
	}, s.map.readonly);
	return E('details', { 'style': 'max-width:34em' }, [
		E('summary', { 'style': 'cursor:pointer' }, _('Import a client profile')),
		E('p', _('Choose a TOML file or paste the profile. This replaces the client fields in this form.')),
		file, input, submit, note
	]);
}

function peerKeys(add, local) {
	let o = add(form.Value, 'public_key', _('Peer public key'));
	o.rmempty = false;
	o.validate = (sid, v) => keySize(v, 32) || _('Expected a base64 X25519 public key.');
	o = add(form.Value, 'pq_public_key', _('Peer ML-KEM public key'), _('Use both ML-KEM keys to enable handshake v0.2.'));
	o.validate = (sid, v) => !v || (keySize(v, 1184) ?
		(!!local() || _('Set the local ML-KEM key first.')) : _('Expected a base64 ML-KEM-768 public key.'));
	o = add(Secret, 'psk_id', _('Preshared key (PSK)'));
	o.kind = 'psk';
	o = add(form.DynamicList, 'allowed_ips', _('Allowed IPs'), _('Use 0.0.0.0/0 for all IPv4 traffic and ::/0 for all IPv6 traffic.'));
	o.datatype = 'ipaddr';
	o.rmempty = false;
	o = add(form.Value, 'keepalive', _('Keepalive interval (seconds)'));
	o.placeholder = '25';
	o.datatype = 'range(0,65535)';
}

function serverPeers(s) {
	if (!s.tabs?.alpha_peers)
		s.tab('alpha_peers', _('Clients'));
	const group = s.taboption('alpha_peers', form.SectionValue, '_alpha_peers', form.GridSection, 'alpha_' + s.section);
	group.depends('role', 'server');
	const peers = group.subsection;
	peers.anonymous = true;
	peers.addremove = true;
	peers.nodescriptions = true;
	peers.addbtntitle = _('Add client');
	peers.modaltitle = _('Protocol Alpha client');

	// netifd compares interface options, not the separate peer sections.
	const changed = () => uci.set('network', s.section, 'peer_revision', String(Date.now()));
	const add = (type, name, title, desc) => {
		const opt = peers.option(type, name, title, desc);
		opt.modalonly = ![ 'description', 'allowed_ips', 'disabled' ].includes(name);
		opt.write = function(id, value) {
			uci.set('network', id, name, value);
			changed();
		};
		opt.remove = function(id) {
			if (uci.get('network', id, name) != null) {
				uci.unset('network', id, name);
				changed();
			}
		};
		return opt;
	};
	peers.handleRemove = function(id) {
		uci.remove('network', id);
		changed();
		return this.map.save(null, true);
	};
	const desc = add(form.Value, 'description', _('Name'));
	desc.datatype = 'maxlength(64)';
	add(form.Flag, 'disabled', _('Disabled'));
	peerKeys(add, () => s.formvalue(s.section, 'pq_id') || uci.get('network', s.section, 'pq_id'));
}

return network.registerProtocol('alpha', {
	getI18n() { return 'Protocol Alpha'; },
	getIfname() { return this._ubus('l3_device') || this.sid; },
	getPackageName() { return 'luci-proto-alpha'; },
	isFloating() { return true; },
	isVirtual() { return true; },
	getDevices() { return null; },
	containsDevice(name) { return network.getIfnameOf(name) == this.getIfname(); },

	deleteConfiguration() {
		uci.sections('network', 'alpha_' + this.sid, p => uci.remove('network', p['.name']));
	},

	renderFormOptions(s) {
		const general = (...args) => s.taboption('general', ...args);
		const advanced = (...args) => s.taboption('advanced', ...args);
		const client = (type, name, title, desc) => {
			const auth = [ 'psk_id', 'pq_public_key' ].includes(name);
			const add = auth ? keys : name == 'keepalive' ? advanced : general;
			const opt = add(type, name, title, desc);
			opt.depends('role', 'client');
			return opt;
		};
		const useTls = opt => {
			opt.depends({ role: 'client', transport: 'https' });
			opt.depends({ role: 'client', transport: 'auto' });
		};
		if (!s.tabs?.alpha_keys)
			s.tab('alpha_keys', _('Keys'), _('Private keys stay on the router. Share only public keys.'));
		const keys = (...args) => s.taboption('alpha_keys', ...args);

		let o = general(form.ListValue, 'role', _('Role'));
		o.value('client', _('Client'));
		o.value('server', _('Server'));
		o.default = 'client';
		o.rmempty = false;
		o = client(form.DummyValue, '_import', _('Application profile'));
		o.renderWidget = () => importer(s);
		o = general(form.DynamicList, 'addresses', _('Tunnel addresses'));
		o.placeholder = '10.77.0.2/32';
		o.datatype = 'ipaddr';
		o.rmempty = false;
		o = general(Secret, 'key_id', _('Local X25519 key'));
		o.kind = 'x25519';
		o.rmempty = false;
		o = keys(Secret, 'pq_id', _('Local ML-KEM key'));
		o.kind = 'pq';

		o = client(form.ListValue, 'transport', _('Transport'));
		o.value('udp', 'UDP');
		o.value('https', 'HTTPS');
		o.value('auto', _('UDP with HTTPS fallback'));
		o.default = uci.get('network', s.section, 'https_endpoint')
			? (uci.get('network', s.section, 'endpoint') ? 'auto' : 'https') : 'udp';
		o.rmempty = false;
		o = general(form.Value, 'endpoint', _('UDP endpoint'));
		o.datatype = 'ipaddrport(1)';
		o.placeholder = '203.0.113.10:51820';
		o.rmempty = false;
		o.depends({ role: 'client', transport: 'udp' });
		o.depends({ role: 'client', transport: 'auto' });
		o = general(form.Value, 'https_endpoint', _('HTTPS endpoint'));
		o.placeholder = 'alpha.example.org:443';
		o.datatype = 'or(host,hostport,ipaddrport(1))';
		o.rmempty = false;
		useTls(o);
		peerKeys(client, () => s.formvalue(s.section, 'pq_id'));

		o = general(form.Value, 'listen_port', _('UDP listen port'));
		o.depends('role', 'server');
		o.datatype = 'range(1,65535)';
		o.placeholder = '51820';
		o = general(form.Flag, 'tls', _('Accept HTTPS connections'));
		o.depends('role', 'server');
		o = general(form.Value, 'https_listen', _('HTTPS listen address'), _('Choose a free TCP port. LuCI may already use port 443.'));
		o.depends({ role: 'server', tls: '1' });
		o.datatype = 'ipaddrport(1)';
		o.placeholder = '0.0.0.0:443';
		for (const [name, label] of [ [ 'cert_file', _('TLS certificate chain') ], [ 'key_file', _('TLS private key file') ] ]) {
			o = general(form.Value, name, label, _('PEM filename in /etc/alpha/tls.'));
			o.depends({ role: 'server', tls: '1' });
			o.rmempty = false;
			o.validate = filename;
		}
		o = advanced(form.Flag, 'http2', _('Allow HTTP/2'));
		o.default = '1';
		o.depends({ role: 'server', tls: '1' });
		o = advanced(form.Flag, 'tcp_bbr', _('Use BBR for HTTPS'), _('If BBR is unavailable, the server keeps the system TCP settings.'));
		o.default = '0';
		o.depends({ role: 'server', tls: '1' });
		o = advanced(form.ListValue, 'https_framing', _('HTTPS framing'));
		o.value('auto', _('Automatic'));
		o.value('h2', 'HTTP/2');
		o.value('websocket', 'WebSocket');
		o.default = 'auto';
		useTls(o);
		o = advanced(form.Flag, 'https_tcp_bbr', _('Use BBR for HTTPS'), _('If BBR is unavailable, the client keeps the system TCP settings.'));
		o.default = '0';
		useTls(o);
		// Keep the value across transport changes. Importing a UDP-only
		// profile still needs to clear a previous client's certificate.
		o = advanced(ProfileCA, 'https_ca_der', _('HTTPS root certificate from profile'));
		o.depends('role', 'client');
		o.retain = true;
		o = advanced(form.Value, 'ca_file', _('Additional trusted CA'), _('PEM filename in /etc/alpha/tls.'));
		o.validate = (sid, value) => value && s.formvalue(sid, 'https_ca_der') ?
			_('Detach the profile certificate before adding a CA file.') : filename(sid, value);
		useTls(o);
		o = keys(Secret, 'path_id', _('Custom HTTPS path'), _('Leave empty to derive the default path from the server key.'));
		o.kind = 'path';
		o.depends({ role: 'server', tls: '1' });
		useTls(o);
		o = advanced(form.Value, 'mtu', _('MTU'));
		o.placeholder = '1380';
		o.datatype = 'range(576,65477)';
		o.validate = (sid, value) => {
			const tls = s.formvalue(sid, 'role') == 'server' ? s.formvalue(sid, 'tls') == '1'
				: s.formvalue(sid, 'transport') != 'udp';
			return !tls || +value <= 2018 || _('HTTPS requires an MTU of 2018 or less.');
		};
		o = advanced(form.ListValue, 'padding', _('Packet padding'));
		o.value('bucket', _('Round up to 128 bytes'));
		o.value('random', _('Random'));
		o.value('none', _('None'));
		o.default = 'bucket';
		o = advanced(form.Flag, 'route_allowed_ips', _('Route allowed IPs'), _('Disable to manage routes separately, for example with policy-based routing.'));
		o.default = '1';
		o = advanced(widgets.NetworkSelect, 'tunlink', _('Uplink interface'));
		o.depends('role', 'client');
		o.exclude = s.section;
		o.nocreate = true;
		o.optional = true;
		serverPeers(s);
	}
});
