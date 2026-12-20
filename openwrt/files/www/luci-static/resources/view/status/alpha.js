'use strict';
'require view';
'require dom';
'require network';
'require fs';
'require rpc';
'require ui';
'require poll';

const status = rpc.declare({ object: 'luci.alpha', method: 'status', reject: true, expect: { interfaces: {} } });

function text(value) {
	return document.createTextNode(String(value));
}

function cell(title, value) {
	return E('td', { 'class': 'td', 'data-title': title, 'style': 'overflow-wrap:anywhere' }, [ text(value) ]);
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
		const update = ([ nets, sessions ]) => {
			empty.hidden = nets.length != 0;
			for (const [name, panel] of panels) {
				if (!nets.some(n => n.getName() == name)) {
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
							const command = toggle.dataset.up == '1' ? '/sbin/ifdown' : '/sbin/ifup';
							const result = await fs.exec(command, [ name ]).catch(() => null);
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
				dom.content(panel.details, this.details(net, sessions?.[name]?.peers));
			}
		};
		update(data);
		poll.add(async () => {
			await network.flushCache();
			update(await this.load());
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
