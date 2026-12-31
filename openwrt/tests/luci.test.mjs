// Exercise the LuCI module entry points without a DOM or a running router.
import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { File } from 'node:buffer';
import { isIP } from 'node:net';

function load(file, globals) {
	const src = readFileSync(new URL('../files/www/luci-static/resources/' + file, import.meta.url), 'utf8');
	return Function(...Object.keys(globals), src)(...Object.values(globals));
}

function protocol(overrides = {}) {
	const removed = [], errors = {};
	const modules = {
		_: s => s,
		widgets: {},
		rpc: { declare: () => () => {} },
		form: { Value: { extend: obj => obj }, Flag: { isFlag: true } },
		uci: {
			get() {},
			sections: (conf, type, cb) => {
				if (type === 'alpha_test')
					cb({ '.name': 'test_client' });
			},
			remove: (conf, name) => removed.push(name)
		},
		network: {
			registerErrorCode(code, message) { errors[code] = message; },
			getIfnameOf: x => x,
			registerProtocol: (name, proto) => ({ ...proto, sid: 'test', name, _ubus: () => null })
		}
	};
	return { proto: load('protocol/alpha.js', { ...modules, ...overrides }), removed, errors };
}

function formFields(proto, props = {}) {
	const fields = {}, peers = {};
	function option(bucket, type, name) {
		return bucket[name] = {
			...type, option: name, conditions: [], value() {},
			depends(condition) { this.conditions.push(condition); },
			subsection: { option: (...args) => option(peers, ...args) }
		};
	}
	proto.renderFormOptions({
		section: 'test', tab() {}, taboption: (tab, ...args) => option(fields, ...args),
		formvalue: () => 'client', ...props
	});
	return { fields, peers };
}

test('a port conflict explains how to restart the server', () => {
	const { errors } = protocol();
	assert.match(errors.ALPHA_PORT, /port.+in use/i);
	assert.doesNotMatch(errors.ALPHA_PORT, /server/i);
	assert.match(errors.ALPHA_PORT, /restart/i);
	assert.notEqual(errors.ALPHA_PORT, errors.ALPHA_START);
});

test('virtual interface follows the TUN name and removes only its own peers', () => {
	const { proto, removed } = protocol();
	assert.equal(proto.name, 'alpha');
	assert.ok(proto.isVirtual() && proto.isFloating());
	assert.ok(proto.containsDevice('test'));
	assert.equal(proto.containsDevice('wan'), false);
	proto.deleteConfiguration();
	assert.deepEqual(removed, ['test_client']);
});

test('form rejects malformed keys and TLS filenames before applying', () => {
	const { proto } = protocol();
	const { fields, peers } = formFields(proto);
	assert.notEqual(fields.public_key.validate('test', 'no'), true);
	assert.equal(fields.public_key.validate('test', 'A'.repeat(43) + '='), true);
	assert.notEqual(peers.public_key.validate('id', 'bad'), true);
	assert.notEqual(fields.pq_public_key.validate('test', 'B'.repeat(42)), true);
	assert.notEqual(fields.cert_file.validate('test', '../etc/shadow'), true);
	assert.equal(fields.cert_file.validate('test', 'server.pem'), true);
});

test('TCP BBR is opt-in and only visible for an HTTPS server', () => {
	const { proto } = protocol();
	const { fields } = formFields(proto);
	assert.equal(fields.tcp_bbr.default, '0');
	assert.deepEqual(fields.tcp_bbr.conditions, [ { role: 'server', tls: '1' } ]);
});

test('client BBR is opt-in for HTTPS and automatic fallback only', () => {
	const { fields } = formFields(protocol().proto);
	assert.equal(fields.https_tcp_bbr.isFlag, true);
	assert.equal(fields.https_tcp_bbr.default, '0');
	assert.deepEqual(fields.https_tcp_bbr.conditions, [
		{ role: 'client', transport: 'https' }, { role: 'client', transport: 'auto' }
	]);
});

test('the form infers HTTPS and automatic mode for interfaces saved without transport', () => {
	for (const [endpoint, https_endpoint, mode] of [
		['192.0.2.10:443', null, 'udp'], [null, 'vpn.test', 'https'], ['192.0.2.10:443', 'vpn.test', 'auto']
	]) {
		const { proto } = protocol({ uci: { get: (c, id, opt) => ({ endpoint, https_endpoint })[opt] } });
		assert.equal(formFields(proto).fields.transport.default, mode);
	}
});

test('import replaces stale lists, clears secrets and leaves changes in the form', async () => {
	const values = {}, changed = [], drafts = {};
	const settings = { key_id: 'x25519-1234567890abcdef', addresses: [ '10.7.0.2/32' ],
		allowed_ips: [ '10.0.0.0/8' ], transport: 'https', https_endpoint: 'vpn.test', keepalive: 0,
		https_ca_der: 'first-anchor' };
	const { proto } = protocol({
		E: (tag, attrs, children) => ({ tag, attrs, children }),
		ui: { createHandlerFn: (ctx, action) => action },
		rpc: { declare: opt => async value => opt.method == 'import' && value == 'valid' ? { settings } : {} }
	});
	const { fields } = formFields(proto, {
		map: { checkDepends() {} },
		getUIElement: (id, name) => ({
			node: { querySelector: selector => selector == 'input'
				? { dispatchEvent: () => changed.push(name) }
				: (drafts[name] = { value: 'old' }) },
			setValue: value => { values[name] = value; }
		})
	});
	const [ , , , input, submit, note ] = fields._import.renderWidget().children;
	input.value = 'broken';
	await submit.attrs.click();
	assert.match(note.textContent, /Cannot import/);
	assert.deepEqual(values, {});
	values.ca_file = 'old.pem';
	values.https_tcp_bbr = values.tcp_bbr = '1';
	input.value = 'valid';
	await submit.attrs.click();
	assert.equal(input.value, '');
	assert.equal(values.keepalive, '0');
	assert.equal(values.key_id, settings.key_id);
	assert.equal(values.psk_id, '');
	assert.equal(values.pq_id, '');
	assert.equal(values.endpoint, '');
	assert.equal(values.https_endpoint, 'vpn.test');
	assert.equal(values.https_tcp_bbr, '0');
	assert.equal(values.tcp_bbr, '1');
	assert.deepEqual(values.dns, []);
	assert.deepEqual(values.allowed_ips, settings.allowed_ips);
	assert.equal(drafts.dns.value, '');
	assert.equal(values.ca_file, '');
	assert.equal(values.https_ca_der, 'first-anchor');
	assert.deepEqual(changed.sort(), [ 'https_ca_der', 'key_id', 'path_id', 'pq_id', 'psk_id' ]);

	input.value = 'broken';
	await submit.attrs.click();
	assert.equal(values.https_ca_der, 'first-anchor');
	settings.https_ca_der = 'replacement';
	input.value = 'valid';
	await submit.attrs.click();
	assert.equal(values.https_ca_der, 'replacement');
	delete settings.https_ca_der;
	delete settings.https_endpoint;
	settings.transport = 'udp';
	input.value = 'valid';
	await submit.attrs.click();
	assert.equal(values.https_ca_der, '');
	assert.equal(values.https_endpoint, '');
	assert.equal(values.tcp_bbr, '1');
});

test('the imported HTTPS root is kept in the form until explicitly detached', () => {
	const { proto } = protocol({
		E: (tag, attrs, children) => ({ tag, attrs, children }),
		ui: { createHandlerFn: (ctx, action) => action }
	});
	const input = Object.assign(new EventTarget(), { value: 'test-anchor' });
	const { fields } = formFields(proto, {
		formvalue: (sid, name) => name == 'https_ca_der' ? input.value : null
	});
	const root = fields.https_ca_der;
	root.map = { checkDepends() {} };
	root.super = () => ({ querySelector: () => input });
	const [node, status, detach] = root.renderWidget('test', 0, input.value).children;
	assert.equal(node.hidden, true);
	assert.equal(input.value, 'test-anchor');
	assert.ok(status.textContent && !status.textContent.includes(input.value));
	assert.notEqual(fields.ca_file.validate('test', 'extra.pem'), true);
	assert.equal(fields.ca_file.validate('test', ''), true);
	detach.attrs.click();
	assert.equal(input.value, '');
	assert.equal(detach.hidden, true);
	assert.equal(fields.ca_file.validate('test', 'extra.pem'), true);
	assert.notEqual(fields.ca_file.validate('test', '../etc/shadow'), true);
	input.value = 'other-anchor';
	input.dispatchEvent(new Event('change'));
	assert.equal(detach.hidden, false);
	assert.notEqual(fields.ca_file.validate('test', 'extra.pem'), true);
});

test('editing and removing a server peer updates only the owning interface revision', () => {
	const ops = [];
	const { proto } = protocol({
		uci: {
			get: (config, sid, key) => sid == 'p1' && key == 'psk_id' ? 'old' : null,
			set: (config, sid, key) => ops.push([sid, key]),
			unset: (config, sid, key) => ops.push([sid, key])
		}
	});
	const { peers } = formFields(proto);
	peers.allowed_ips.write('p1', [ '10.7.0.1/32' ]);
	peers.psk_id.remove('p1');
	assert.deepEqual(ops, [ ['p1', 'allowed_ips'], ['test', 'peer_revision'], ['p1', 'psk_id'], ['test', 'peer_revision'] ]);
});

test('a running interface without authentication is not called connected', () => {
	const page = load('view/status/alpha.js', {
		_: s => s, view: { extend: v => v }, rpc: { declare: () => () => {} }
	});
	assert.equal(page.peerState({ connected: false, attempts: 0 }), 'Waiting for traffic');
	assert.equal(page.peerState({ connected: false, attempts: 2 }), 'Negotiating');
	assert.equal(page.peerState({ connected: true, attempts: 0 }), 'Connected');
});

test('secret editor cancels on Escape, submits on Enter and retains the old reference on failure', async () => {
	const calls = [];
	let focused, submitted;
	function element(tag, attrs, children = []) {
		return Object.assign(new EventTarget(), {
			tag, attrs, children, value: '', hidden: attrs?.hidden != null,
			append(child) { this.children.push(child); },
			focus() { focused = this; },
			click() { submitted = this.attrs.click(); }
		});
	}
	const { proto } = protocol({
		E: element,
		ui: { createHandlerFn: (ctx, action) => action },
		rpc: { declare: ({method}) => async (kind, value) => {
			calls.push([method, kind]);
			return value == 'test-value' ? { id: 'psk-0123456789abcdef' } : { error: 'INVALID_KEY' };
		} }
	});
	const field = formFields(proto).fields.psk_id;
	const ref = element('input');
	ref.value = 'psk-fedcba9876543210';
	field.super = () => ({ querySelector: () => ref });
	field.map = { checkDepends() {} };
	const [, actions, editor, error] = field.renderWidget('test').children;
	const input = editor.children[0];
	function press(key) {
		const event = Object.assign(new Event('keydown', { cancelable: true }), { key });
		input.dispatchEvent(event);
		assert.ok(event.defaultPrevented);
	}
	actions.children.find(button => button.children == 'Enter manually').click();
	assert.equal(focused, input);
	input.value = 'discard';
	press('Escape');
	assert.equal(focused, ref);
	assert.ok(editor.hidden);
	assert.equal(input.value, '');
	assert.deepEqual(calls, []);
	actions.children.find(button => button.children == 'Enter manually').click();
	input.value = 'invalid';
	press('Enter');
	await submitted;
	assert.equal(ref.value, 'psk-fedcba9876543210');
	assert.match(error.textContent, /Could not save/);
	input.value = 'test-value';
	press('Enter');
	await submitted;
	assert.equal(ref.value, 'psk-0123456789abcdef');
	assert.equal(input.value, '');
	assert.ok(editor.hidden);
	assert.equal(error.textContent, '');
	assert.deepEqual(calls, [ ['store', 'psk'], ['store', 'psk'] ]);
});

test('a failed RPC still shows only Alpha interfaces and reports missing session data', async () => {
	const net = {
		getProtocol: () => 'alpha', getL3Device: () => null, getErrors: () => [],
		isUp: () => true, isPending: () => false
	};
	const page = load('view/status/alpha.js', {
		_: s => s, view: { extend: v => v }, document: { createTextNode: String },
		E: (tag, attrs, children) => ({ tag, children }),
		network: { getNetworks: async () => [ { getProtocol: () => 'dhcp' }, net ] },
		rpc: { declare: () => async () => { throw new Error('Unavailable'); } }
	});
	assert.deepEqual(await page.load(), [ [net], null ]);
	assert.deepEqual(page.details(net).children, [ 'Session data unavailable' ]);
});

test('only LuCI network administrators can ask a client to check its public IP', () => {
	const acl = JSON.parse(readFileSync(new URL('../files/usr/share/rpcd/acl.d/luci-proto-alpha.json', import.meta.url)));
	assert.deepEqual(Object.entries(acl).flatMap(([group, rule]) =>
		['read', 'write'].filter(mode => rule[mode].ubus['luci.alpha'].includes('check_exit')).map(mode => [group, mode])
	), [['luci-proto-alpha', 'write']]);
});

async function statusPage(check, overrides = {}) {
	const state = { name: 'alpha0', write: true, up: true, role: 'client', connected: true, uptime: 50, ...overrides };
	const calls = [], window = new EventTarget();
	let refresh;
	function E(tag, attrs = {}, children = []) {
		return {
			tag, attrs, children: [children].flat().filter(Boolean), dataset: {},
			append(...nodes) { this.children.push(...nodes); },
			remove() { this.removed = true; },
			click(isTrusted = true) { return attrs.click({ isTrusted }); }
		};
	}
	const page = load('view/status/alpha.js', {
		_: String, E, window, view: { extend: v => v }, document: { createTextNode: String },
		validation: { parseIPv4: ip => isIP(ip) == 4, parseIPv6: ip => isIP(ip) == 6 },
		fs: { exec: () => state.stop() },
		L: { hasViewPermission: () => state.write, url: String },
		ui: { createHandlerFn: (ctx, action) => action }, poll: { add(fn) { refresh = fn; } },
		dom: { content(node, children) { node.children = [children].flat().filter(Boolean); } },
		network: { flushCache() {}, getNetworks: async () => state.name ? [{
			getProtocol: () => 'alpha', getName: () => state.name, get: key => state[key],
			getL3Device: () => null, isUp: () => state.up, isPending: () => state.pending,
			getErrors: () => state.errors || [], getUptime: () => state.uptime
		}] : [] },
		rpc: { declare(opts) {
			if (opts.method == 'status') return async () => {
				const reply = state.unavailable ? null : {
					[state.name]: { peers: [{ connected: state.connected, endpoint: 'udp://192.0.2.3:2345' }] }
				};
				await state.hold;
				return reply;
			};
			assert.equal(opts.object, 'luci.alpha');
			assert.equal(opts.method, 'check_exit');
			assert.deepEqual(opts.params, ['interface', 'family']);
			assert.ok(opts.reject && opts.nobatch);
			return async (...args) => { calls.push(args); return check(...args); };
		} }
	});
	const root = page.render(await page.load());
	const walk = el => el.hidden || el.removed ? [] : [el, ...(el.children || []).flatMap(walk)];
	const text = el => el.hidden || el.removed ? '' : el.textContent ?? (el.children ? el.children.map(text).join(' ') : el);
	const button = family => walk(root).find(el => el.tag == 'button' && text(el).includes(family));
	return { state, calls, button, window, refresh, text: () => text(root) };
}

test('public IP is an explicit choice on a connected client with write access', async () => {
	for (const opts of [{ write: false }, { up: false }, { pending: true }, { errors: ['error'] },
		{ role: 'server' }, { connected: false }, { unavailable: true }, { transit_port: '1234' }]) {
		const p = await statusPage(null, opts);
		assert.ok(!p.button('IPv4') && !p.button('IPv6'));
		assert.deepEqual(p.calls, []);
	}
	const p = await statusPage(() => ({ ip: '2001:db8::7', country: 'DE' }));
	assert.match(p.text(), /Cloudflare/);
	assert.match(p.text(), /router/i);
	assert.match(p.text(), /LAN/);
	await p.refresh();
	await p.button('IPv4').click(false);
	assert.deepEqual(p.calls, []);
	await p.button('IPv6').click();
	assert.deepEqual(p.calls, [['alpha0', 'v6']]);
	assert.match(p.text(), /2001:db8::7.*DE/);
	p.state.write = false;
	await p.button('IPv4').click();
	await p.refresh();
	assert.equal(p.calls.length, 1);
	assert.doesNotMatch(p.text(), /2001:db8::7/);
});

test('a slow check survives polling, cannot overlap and expires with its session', async () => {
	let finish;
	const p = await statusPage(() => new Promise(resolve => { finish = resolve; }));
	const pending = p.button('IPv4').click();
	p.state.uptime += 5;
	await p.refresh();
	assert.ok(p.button('IPv4').disabled && p.button('IPv6').disabled);
	await p.button('IPv6').click();
	assert.deepEqual(p.calls, [['alpha0', 'v4']]);
	finish({ ip: '192.0.2.8', country: 'NL' });
	await pending;
	await p.refresh();
	assert.match(p.text(), /192\.0\.2\.8.*NL/);
	assert.ok(!p.button('IPv6').disabled);
	const second = p.button('IPv6').click();
	assert.doesNotMatch(p.text(), /192\.0\.2\.8/);
	p.state.connected = false;
	await p.refresh();
	p.state.connected = true;
	await p.refresh();
	finish({ ip: '2001:db8::2', country: 'NL' });
	await second;
	assert.doesNotMatch(p.text(), /2001:db8::2/);
	assert.ok(!p.button('IPv6').disabled);
});

test('neither an old poll nor a pending stop can bring back a stale check', async () => {
	let release, stopped;
	const p = await statusPage(() => ({ ip: '192.0.2.22', country: 'FR' }), {
		stop: () => new Promise(resolve => { stopped = resolve; })
	});
	p.state.hold = new Promise(resolve => { release = resolve; });
	const old = p.refresh();
	await Promise.resolve();
	p.state.hold = null;
	p.state.connected = false;
	await p.refresh();
	release();
	await old;
	assert.ok(!p.button('IPv4'));
	p.state.connected = true;
	await p.refresh();
	await p.button('IPv4').click();
	const stop = p.button('Stop').click();
	await p.refresh();
	assert.ok(!p.button('IPv4'));
	assert.doesNotMatch(p.text(), /192\.0\.2\.22/);
	stopped({ code: 0 });
	await stop;
});

test('a restarted or removed interface and pagehide discard late responses', async () => {
	for (const change of [p => { p.state.uptime = 1; }, p => { p.state.name = ''; },
		p => { p.state.role = 'server'; }, p => p.window.dispatchEvent(new Event('pagehide'))]) {
		let finish;
		const p = await statusPage(() => new Promise(resolve => { finish = resolve; }));
		const pending = p.button('IPv4').click();
		change(p);
		await p.refresh();
		finish({ ip: '192.0.2.44', country: 'NL' });
		await pending;
		assert.doesNotMatch(p.text(), /192\.0\.2\.44/);
	}
});

test('old rpcd, invalid replies and wrong address family do not show raw data or retry', async () => {
	for (const result of [null, {}, { error: 'EXIT_UNAVAILABLE' }, { ip: '2001:db8::42', country: 'NL' },
		{ ip: '<bad>', country: 'NL' }, { ip: '192.0.2.20', country: '<bad>' }, new Error('secret')]) {
		const p = await statusPage(() => { if (result instanceof Error) throw result; return result; });
		await p.button('IPv4').click();
		await p.refresh();
		assert.match(p.text(), /unavailable|could not/i);
		assert.doesNotMatch(p.text(), /secret|<bad>|2001:db8|192\.0\.2\.20/);
		assert.ok(!p.button('IPv4').disabled);
		assert.deepEqual(p.calls, [['alpha0', 'v4']]);
	}
});

const profilesPath = 'view/network/alpha-profiles.js';
const peer = { id: 'ap1234567890123456', name: 'Анна', address: '10.7.0.6', transport: 'https', access: 'internet' };
const issued = { ...peer, id: 'apfedcba9876543210', name: 'Лена', address: '10.7.0.7', profile: 'secret TOML' };

async function profilePage(overrides = {}) {
	const server = { interface: 'srv', transports: ['udp', 'auto', 'https'], lan: '192.168.1.0/24', clients: [peer] };
	const calls = [], fills = [], objects = new Map();
	const window = Object.assign(new EventTarget(), {
		location: new URL('https://router/'), confirm: () => true, File, ...overrides.window
	});
	const events = { isTrusted: true, preventDefault() {} };
	function E(tag, attrs = {}, children = []) {
		return Object.assign(new EventTarget(), {
			tag, attrs, children: [children].flat().filter(Boolean), value: attrs.value ?? children[0]?.value ?? '',
			append(...items) { this.children.push(...items); },
			replaceChildren(...items) { this.children = items; },
			remove() { body.children = body.children.filter(x => x !== this); },
			showModal() { if (overrides.modalError) throw Error('blocked'); this.open = true; },
			close() { this.open = false; this.dispatchEvent(new Event('close')); },
			focus() {},
			click(trusted = true) { return attrs.click({ ...events, isTrusted: trusted }); },
			getContext() { return { fillRect(...rect) { fills.push([this.fillStyle, ...rect]); } }; },
			toBlob(fn) { fn(new Blob(['PNG'], { type: 'image/png' })); }
		});
	}
	const body = E('body');
	const page = load(profilesPath, {
		_: String, E, window, navigator: overrides.navigator || {}, document: { body, createTextNode: String },
		view: { extend: v => v }, L: { hasViewPermission: () => overrides.write !== false },
		URL: {
			createObjectURL(file) { const key = 'blob:' + objects.size; objects.set(key, file); return key; },
			revokeObjectURL(url) { objects.delete(url); }
		},
		rpc: { declare: ({ object, method, params, reject }) => {
			assert.equal(object, 'luci.alpha');
			assert.equal(reject, true);
			assert.deepEqual(params ?? [], {
				profiles: [], issue: ['interface', 'name', 'transport', 'access'], revoke: ['interface', 'id']
			}[method]);
			return async (...args) => {
				calls.push([method, ...args]);
				return overrides[method] ? overrides[method](...args) : { servers: [server] };
			};
		} }
	});
	const data = await page.load();
	body.append(page.render(data));
	const walk = el => [el, ...(el.children || []).flatMap(walk)];
	const text = el => el.textContent ?? (el.children ? el.children.map(text).join(' ') : el);
	const find = (tag, label) => walk(body).find(el => (el.tag === tag || el.attrs?.id === tag) && (!label || text(el) === label));
	const submit = (name = issued.name) => {
		find('alpha-name').value = name;
		return find('form').attrs.submit(events);
	};
	return { body, calls, data, fills, objects, window, find, text: () => text(body), submit };
}

test('profile menu uses its own ACL and all view strings have a Russian translation', () => {
	const read = path => readFileSync(new URL('../' + path, import.meta.url), 'utf8');
	const item = JSON.parse(read('files/usr/share/luci/menu.d/luci-proto-alpha.json'))['admin/network/alpha-profiles'];
	assert.equal(item.title, 'Alpha profiles');
	assert.deepEqual(item.action, { type: 'view', path: 'network/alpha-profiles' });
	assert.deepEqual(item.depends.acl, ['luci-alpha-profiles']);
	const po = read('po/ru/alpha.po');
	const view = read('files/www/luci-static/resources/' + profilesPath);
	assert.doesNotMatch(view, /innerHTML|localStorage|sessionStorage|fetch\(|console\./);
	const statusView = read('files/www/luci-static/resources/view/status/alpha.js');
	for (const [, msg] of (view + statusView).matchAll(/_\('([^']+)'\)/g))
		assert.equal(po.split('msgid "' + msg + '"\nmsgstr "').length, 2, msg);
});

test('insecure or read-only LuCI lists clients without issuing or revoking', async () => {
	for (const options of [{ write: false }, { window: { location: new URL('http://localhost.example/') } }]) {
		const p = await profilePage(options);
		assert.match(p.text(), /Анна/);
		assert.match(p.text(), options.write === false ? /permission/i : /HTTPS/);
		assert.equal(p.find('form'), undefined);
		assert.equal(p.find('button', 'Revoke'), undefined);
		assert.deepEqual(p.calls, [['profiles']]);
	}
	const empty = await profilePage({ profiles: () => ({ servers: [] }) });
	assert.match(empty.text(), /\/etc\/config\/alpha_profiles/);
	assert.equal(empty.find('form'), undefined);
});

test('a name must include a letter or digit before asking the server to write', async () => {
	const p = await profilePage({ issue: () => ({ error: 'INVALID_NAME' }) });
	for (const name of ['  ', '---', '._. ', 'x'.repeat(49)]) {
		await p.submit(name);
		assert.equal(p.calls.length, 1);
	}
	await p.submit('Ник-42');
	assert.deepEqual(p.calls[1], ['issue', 'srv', 'Ник-42', 'https', 'internet']);
});

test('HTTPS is preferred, access is opt-in and only one RPC runs per submission', async () => {
	let complete;
	const p = await profilePage({ issue: () => new Promise(resolve => { complete = resolve; }), window: { location: new URL('http://[::1]:8080') } });
	assert.match(p.text(), /If the client list cannot be updated in place, this Alpha server will restart/);
	assert.equal(p.find('alpha-transport').value, 'https');
	assert.ok(!p.find('alpha-home').checked);
	await p.submit('bad/name');
	assert.equal(p.calls.length, 1);
	p.find('alpha-home').checked = true;
	const submitted = p.submit();
	await p.submit();
	assert.deepEqual(p.calls.slice(1), [['issue', 'srv', issued.name, 'https', 'home']]);
	complete(issued);
	await submitted;
	assert.ok(!p.find('alpha-home').checked);
	assert.ok(p.find('dialog').open);
	assert.ok(!p.find('canvas'));
	assert.doesNotMatch(JSON.stringify(p.data) + p.text(), /secret TOML/);
	const toml = p.find('a', 'Download TOML');
	assert.equal(toml.attrs.download, 'Alpha-Лена.toml');
	assert.equal(await p.objects.get(toml.attrs.href).text(), issued.profile);
	assert.ok(!p.find('button', 'Share TOML'));
	p.find('dialog').close();
	assert.equal(p.objects.size, 0);
	assert.ok(!p.find('dialog'));
});

test('changing server drops LAN permission and offers only configured transports', async () => {
	const servers = ['a', 'b'].map((name, i) => ({
		interface: name, transports: i ? ['udp'] : ['auto'], lan: i ? '' : '10.0.0.0/24', clients: []
	}));
	const p = await profilePage({ profiles: () => ({ servers }), issue: () => ({ error: 'NAME_TAKEN' }) });
	p.find('alpha-home').checked = true;
	const select = p.find('alpha-server');
	select.value = 'b';
	select.attrs.change();
	assert.ok(!p.find('alpha-home'));
	await p.submit();
	assert.deepEqual(p.calls[1], ['issue', 'b', issued.name, 'udp', 'internet']);
	assert.match(p.text(), /already/);
});

test('QR uses MSB-first continuous rows, a four-module margin and releases both downloads on pagehide', async () => {
	const bits = Buffer.alloc(Math.ceil(21 * 21 / 8));
	bits[0] = 128; bits[2] = 4; bits[bits.length - 1] = 128;
	const p = await profilePage({ issue: () => ({ ...issued, qr: bits.toString('base64'), size: 21 }) });
	await p.submit();
	const canvas = p.find('canvas');
	const m = canvas.width / 29;
	assert.ok(Number.isInteger(m) && m > 0);
	assert.deepEqual(p.fills, [
		['#fff', 0, 0, 29*m, 29*m], ['#000', 4*m, 4*m, m, m],
		['#000', 4*m, 5*m, m, m], ['#000', 24*m, 24*m, m, m]
	]);
	assert.equal(p.objects.get(p.find('a', 'Download QR (PNG)').attrs.href).type, 'image/png');
	p.window.dispatchEvent(new Event('pagehide'));
	assert.equal(canvas.width, 0);
	assert.equal(p.objects.size, 0);
});

test('file sharing requires a real click, a malformed QR or cancelled share keeps TOML available', async () => {
	const files = [];
	const p = await profilePage({
		issue: () => ({ ...issued, qr: 'bad', size: 21 }),
		navigator: { canShare: data => data.files[0].name.endsWith('.toml'), share: async data => {
			files.push(data.files[0]);
			throw new DOMException('secret TOML', files.length === 1 ? 'AbortError' : 'TypeError');
		} }
	});
	await p.submit();
	assert.ok(!p.find('canvas'));
	const button = p.find('button', 'Share TOML');
	await button.click(false);
	assert.equal(files.length, 0);
	await button.click();
	assert.equal(await files[0].text(), issued.profile);
	assert.doesNotMatch(p.text(), /Could not share|secret TOML/);
	await button.click();
	assert.match(p.text(), /Could not share/);
	assert.doesNotMatch(p.text(), /secret TOML/);
	assert.ok(p.find('a', 'Download TOML'));
});

test('only a confirmed revoke removes a client and failed RPCs reveal no server text', async () => {
	let confirmed = false;
	const p = await profilePage({
		window: { confirm: message => {
			assert.match(message, /If the client list cannot be updated in place, this Alpha server will restart/);
			return confirmed;
		} }, revoke: () => ({ ok: true }),
		issue: () => { throw Error('secret TOML'); }
	});
	const revoke = p.find('button', 'Revoke');
	await revoke.click();
	assert.equal(p.calls.length, 1);
	confirmed = true;
	await revoke.click();
	assert.deepEqual(p.calls[1], ['revoke', 'srv', peer.id]);
	assert.doesNotMatch(p.text(), /Анна/);
	await p.submit();
	assert.match(p.text(), /check the list/i);
	assert.doesNotMatch(p.text(), /secret TOML/);
});

test('a delayed reply after leaving LuCI never opens a dialog or creates download URLs', async () => {
	const p = await profilePage({ issue: () => issued });
	const pending = p.submit();
	p.window.dispatchEvent(new Event('pagehide'));
	await pending;
	assert.equal(p.objects.size, 0);
	assert.ok(!p.find('dialog'));
});

test('permission changes are checked again before either write and a failed revoke keeps the client', async () => {
	const opts = { revoke: () => ({ error: 'ROLLBACK_FAILED' }) };
	const p = await profilePage(opts);
	opts.write = false;
	await p.submit();
	await p.find('button', 'Revoke').click();
	assert.equal(p.calls.length, 1);
	opts.write = true;
	await p.find('button', 'Revoke').click();
	assert.match(p.text(), /restore the previous settings/);
	assert.match(p.text(), /Анна/);
});

test('a blocked dialog never leaves a private file attached to the page', async () => {
	const p = await profilePage({ issue: () => issued, modalError: true });
	await p.submit();
	assert.equal(p.objects.size, 0);
	assert.ok(!p.find('dialog'));
	assert.match(p.text(), /check the list/i);
});
