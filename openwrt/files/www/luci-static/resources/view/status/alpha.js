'use strict';
'require view';
'require dom';
'require network';
'require fs';
'require rpc';
'require ui';
'require poll';
'require validation';

const status = rpc.declare({ object: 'luci.alpha', method: 'status', reject: true, expect: { interfaces: {} } });
// Do not hold a five-second status poll behind a check that can take twelve seconds.
const checkExit = rpc.declare({
	object: 'luci.alpha', method: 'check_exit', params: [ 'interface', 'family' ], reject: true, nobatch: true
});

function text(value) {
	return document.createTextNode(String(value));
}

function cell(title, value) {
	return E('td', { 'class': 'td', 'data-title': title, 'style': 'overflow-wrap:anywhere' }, [ text(value) ]);
}

function clearExit(panel) {
	panel.exit?.remove();
	panel.exit = null;
}

function exitControls(panel, name) {
	const result = E('span', { role: 'status', 'style': 'overflow-wrap:anywhere' });
	const buttons = [ 'v4', 'v6' ].map(family => E('button', {
		type: 'button', 'class': 'cbi-button cbi-button-action',
		click: async event => {
			if (!event.isTrusted || panel.exit !== controls || buttons[0].disabled || !L.hasViewPermission()) return;
			for (const button of buttons) button.disabled = true;
			result.textContent = _('Checking…');
			const reply = await checkExit(name, family).catch(() => null);
			if (panel.exit !== controls) return;
			if (!L.hasViewPermission()) return clearExit(panel);
			const valid = !reply?.error && typeof reply?.ip == 'string' && typeof reply.country == 'string'
				&& /^[A-Z]{2}$/.test(reply.country)
				&& (family == 'v4' ? validation.parseIPv4(reply.ip) : validation.parseIPv6(reply.ip));
			result.textContent = valid ? 'IP' + family + ' · ' + reply.ip + ' · ' + reply.country
				: _('Check unavailable. Verify the connection, IP family and Alpha version.');
			for (const button of buttons) button.disabled = false;
		}
	}, family == 'v4' ? _('Check IPv4') : _('Check IPv6')));
	const controls = E('div', {}, [
		E('p', {}, _('Cloudflare will see the public IP of this tunnel. This checks the router. LAN devices may use a different route.')),
		E('div', { 'style': 'display:flex;flex-wrap:wrap;align-items:center;gap:.5em' }, [ ...buttons, result ])
	]);
	return controls;
}

return view.extend({
	peerState(peer) {
		if (peer.connected) return _('Connected');
		return peer.attempts ? _('Negotiating') : _('Waiting for traffic');
	},

	async load() {
		const [ nets, sessions ] = await Promise.all([ network.getNetworks(), status().catch(() => null) ]);
		return [ nets.filter(net => net.getProtocol() == 'alpha'), sessions ];
	},

	details(net, peers) {
		const values = [];
		const dev = net.getL3Device();
		if (dev && net.isUp()) {
			values.push(_('Uptime') + ' ' + '%t'.format(net.getUptime()));
			values.push('RX ' + '%.2mB'.format(dev.getRXBytes()), 'TX ' + '%.2mB'.format(dev.getTXBytes()));
		}
		const errors = net.getErrors();
		const message = errors?.length ? errors.join(' ') : net.isPending() ? _('Starting…')
			: !net.isUp() ? _('Stopped') : !peers ? _('Session data unavailable') : null;
		if (message) return E('p', {}, [ text(message) ]);

		const titles = [ _('Peer'), _('Session'), _('Transport'), _('Handshake') ];
		return E('div', {}, [
			E('p', { 'style': 'font-variant-numeric:tabular-nums' }, [ text(values.join(' · ')) ]),
			E('table', { 'class': 'table' }, [
				E('tr', { 'class': 'tr table-titles' }, titles.map(h => E('th', { 'class': 'th' }, h))),
				...peers.map((p, i) => E('tr', { 'class': 'tr' }, [
					cell(titles[0], p.name || (net.get('role') == 'server' ? '#' + (i + 1) : _('Server'))),
					cell(titles[1], this.peerState(p) + (!p.connected && p.attempts ? ' (' + p.attempts + ')' : '')),
					cell(titles[2], p.endpoint || '—'),
					cell(titles[3], p.pq ? 'v0.2 · ML-KEM' : 'v0.1')
				]))
			])
		]);
	},

	render(data) {
		const body = E('div');
		const empty = E('p', {}, _('No Protocol Alpha interfaces. Add one under Network → Interfaces.'));
		const panels = new Map();
		let revision = 0;
		window.addEventListener('pagehide', () => {
			revision++;
			panels.forEach(clearExit);
		});
		const update = ([ nets, sessions ]) => {
			empty.hidden = nets.length != 0;
			for (const [name, panel] of panels) {
				if (!nets.some(n => n.getName() == name)) {
					clearExit(panel);
					panel.node.remove();
					panels.delete(name);
				}
			}
			for (const net of nets) {
				const name = net.getName();
				if (!panels.has(name)) {
					const details = E('div');
					const toggle = E('button', {
						type: 'button', 'class': 'cbi-button cbi-button-action',
						'click': ui.createHandlerFn(this, async () => {
							panel.changing = true;
							clearExit(panel);
							const command = toggle.dataset.up == '1' ? '/sbin/ifdown' : '/sbin/ifup';
							const result = await fs.exec(command, [ name ]).catch(() => null);
							panel.changing = false;
							revision++;
							if (!result || result.code)
								ui.addNotification(null, E('p', _('Interface action failed. Check the system log.')));
						})
					});
					const node = E('div', { 'class': 'cbi-section' }, [
						E('h3', {}, [ text(name) ]), details, L.hasViewPermission() ? toggle : null
					]);
					body.append(node);
					panels.set(name, { node, details, toggle });
				}
				const panel = panels.get(name);
				const running = net.isUp() || net.isPending();
				panel.toggle.dataset.up = running ? '1' : '0';
				panel.toggle.textContent = running ? _('Stop') : _('Start');
				const peers = sessions?.[name]?.peers;
				dom.content(panel.details, this.details(net, peers));
				const ready = !panel.changing && L.hasViewPermission() && net.isUp() && !net.isPending() && !net.getErrors()?.length
					&& (net.get('role') ?? 'client') == 'client' && !net.get('transit_port')
					&& peers?.length == 1 && peers[0].connected;
				// Keep controls outside the refreshed details. A new session gets a fresh node,
				// so an old RPC response cannot populate it even after a quick reconnect.
				if (!ready || panel.uptime > net.getUptime() || panel.endpoint !== peers[0].endpoint)
					clearExit(panel);
				if (ready && !panel.exit) {
					panel.exit = exitControls(panel, name);
					panel.node.append(panel.exit);
				}
				panel.uptime = net.getUptime();
				panel.endpoint = peers?.[0]?.endpoint;
			}
		};
		update(data);
		poll.add(async () => {
			const current = ++revision;
			await network.flushCache();
			const latest = await this.load();
			if (current == revision) update(latest);
		}, 5);
		return E('div', {}, [
			E('h2', {}, 'Protocol Alpha'), empty, body,
			E('div', { 'class': 'cbi-page-actions' }, E('a', {
				'class': 'cbi-button cbi-button-action', href: L.url('admin/network/network')
			}, _('Configure interfaces')))
		]);
	},

	handleSaveApply: null,
	handleSave: null,
	handleReset: null
});
