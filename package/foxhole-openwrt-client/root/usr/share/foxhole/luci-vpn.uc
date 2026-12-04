'use strict';

import * as uci from 'uci';
import * as ubus from 'ubus';

const iface = 'FoxHoleVPN';
const tun = 'foxhole0';
const zone = 'fox_link';

function list(value) {
	return type(value) == 'array' ? value : split(value || '', ' ');
};

function create(cursor, config, section, kind, fields) {
	if (!cursor.set(config, section, kind)) return false;
	for (let option, value in fields)
		if (!cursor.set(config, section, option, value)) return false;
	return cursor.commit(config);
};

// Registration is advisory. Leave user-managed network and firewall bindings
// intact even when they use the same name or match the TUN through a wildcard.
export function register() {
	let cursor = uci.cursor(), conflict = false;
	try {
		for (let config in ['network','firewall']) {
			let changes = cursor.changes(config);
			if (changes == null || length(keys(changes))) return false;
		}
		let net = cursor.get_all('network', iface), fw = cursor.get_all('firewall', zone);
		if (net && (net.foxhole_owner != '1' || net.proto != 'none' || net.device != tun) ||
		    fw && (fw.foxhole_owner != '1' || fw.name != zone)) return false;
		cursor.foreach('network', 'interface', row => {
			if (row['.name'] != iface && (row.device == tun || index(list(row.ifname), tun) >= 0)) conflict = true;
		});
		cursor.foreach('firewall', 'zone', row => {
			if (row['.name'] == zone) return;
			if (row.name == zone || index(list(row.network), iface) >= 0) conflict = true;
			for (let pattern in list(row.device))
				if (pattern == tun || match(pattern, /[+*!?]/)) conflict = true;
		});
		if (conflict) return false;
		if (!net && !create(cursor, 'network', iface, 'interface', {
			proto: 'none', device: tun, delegate: '0', defaultroute: '0', peerdns: '0', foxhole_owner: '1'
		})) return false;
		if (!fw) {
			let output = cursor.get('firewall', '@defaults[0]', 'output');
			if (index(['ACCEPT','DROP','REJECT'], output) < 0) output = 'REJECT';
			if (!create(cursor, 'firewall', zone, 'zone', { name: zone, network: [iface],
				input: 'REJECT', output, forward: 'REJECT', foxhole_owner: '1' })) return false;
		}
		let connection = ubus.connect(null, 1);
		if (connection) {
			if (!connection.call('network.interface.' + iface, 'status', {}))
				connection.call('network', 'add_dynamic', { name: iface, proto: 'none', device: tun,
					delegate: false, defaultroute: false, peerdns: false });
			connection.disconnect();
		}
		return true;
	} catch (_) { return false; }
};
