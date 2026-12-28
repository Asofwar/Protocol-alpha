// Exercise the LuCI module entry points without a DOM or a running router.
import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';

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
