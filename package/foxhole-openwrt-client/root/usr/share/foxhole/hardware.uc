'use strict';

import * as fs from 'fs';
import * as ubus from 'ubus';
import * as uci from 'uci';

function string_value(value, max_length) {
	return type(value) == 'string' && length(value) && length(value) <= max_length &&
		!match(value, /[[:cntrl:]]/) ? value : null;
};

function device(value) {
	return type(value) == 'string' && match(value, /^[a-zA-Z0-9_-][a-zA-Z0-9_.-]{0,14}$/) ? value : null;
};

function integer_file(path) {
	let raw = trim(fs.readfile(path, 32) || '');
	return match(raw, /^-?[0-9]{1,12}$/) ? int(raw) : null;
};

let timeout_at;
function bus(connection, name, method, args) {
	if (time() >= timeout_at) return null;
	try { return connection?.call(name, method, args || {}); } catch (_) { return null; }
};

function zones() {
	let result = {}, cursor = uci.cursor();
	try {
		cursor.foreach('firewall', 'zone', zone => {
			let name = string_value(zone.name, 32);
			for (let network in type(zone.network) == 'array' ? zone.network : split(zone.network || '', ' '))
				if (name && device(network)) result[network] = name;
		});
	} catch (_) {}
	cursor.unload('firewall');
	return result;
};

function bridge_leases() {
	let raw = fs.readfile('/tmp/dhcp.leases', 262145);
	if (raw == null || length(raw) > 262144) return null;
	let leases = {}, now = time();
	for (let line in split(raw, '\n')) {
		let fields = split(trim(line), /[ \t]+/);
		if (length(fields) >= 3 && match(fields[0], /^[0-9]+$/) &&
		    (+fields[0] == 0 || +fields[0] > now) && match(fields[1], /^([0-9a-fA-F]{2}:){5}[0-9a-fA-F]{2}$/))
			leases[lc(fields[1])] = true;
	}
	return leases;
};

function bridge_counts(bridge, leases) {
	if (!device(bridge) || leases == null) return null;
	let raw = fs.readfile('/sys/class/net/' + bridge + '/brforward', 65537);
	if (raw == null || length(raw) > 65536 || length(raw) % 16) return null;
	let counts = {}, seen = {};
	// Linux bridge FDB ABI: six MAC bytes, port low, local flag, age, port high.
	for (let i = 0; i < length(raw); i += 16) {
		if (ord(raw, i + 7)) continue;
		let mac = sprintf('%02x:%02x:%02x:%02x:%02x:%02x', ord(raw,i), ord(raw,i+1),
			ord(raw,i+2), ord(raw,i+3), ord(raw,i+4), ord(raw,i+5));
		if (!leases[mac] || seen[mac]) continue;
		seen[mac] = true;
		let port = ord(raw, i + 6) + 256 * ord(raw, i + 12);
		counts[port] = (counts[port] || 0) + 1;
	}
	return counts;
};

function port_network(interfaces, name, role, wan_device) {
	let best = null, best_rank = -1, tied = false;
	for (let net in interfaces) {
		let dev = device(net?.device);
		if (!dev || (dev != name && !fs.stat('/sys/class/net/' + dev + '/brif/' + name))) continue;
		let rank = (net.up == true ? 32 : 0) +
			(role == 'wan' && wan_device && net.l3_device == wan_device ? 16 : 0) +
			(length(net['ipv4-address'] || []) ? 8 : 0) +
			(net.interface == role ? 4 : 0) + (dev == name ? 2 : 0);
		if (rank > best_rank) {
			best_rank = rank; best = net; tied = false;
		} else if (rank == best_rank) { tied = true; }
	}
	return tied ? null : best;
};

function ports(connection, sample, leases) {
	let raw = fs.readfile('/etc/board.json', 65537);
	if (!raw || length(raw) > 65536) return [];
	let layout = json(raw)?.network, result = [], seen = {}, firewall = zones(), by_bridge = {};
	let interfaces = bus(connection, 'network.interface', 'dump')?.interface;
	if (type(interfaces) != 'array' || length(interfaces) > 128) interfaces = [];
	for (let role in ['wan','lan']) {
		let layout_row = layout?.[role], names = layout_row?.ports;
		if (type(names) != 'array') names = [layout_row?.device];
		if (length(names) > 32) continue;
		for (let name in names) {
			if (!device(name) || seen[name] || !fs.stat('/sys/class/net/' + name)) continue;
			let base = '/sys/class/net/' + name;
			if (fs.stat(base + '/bridge') || fs.stat(base + '/wireless')) continue;
			let carrier = integer_file(base + '/carrier'), speed = integer_file(base + '/speed');
			let bridge_port = trim(fs.readfile(base + '/brport/port_no', 16) || '');
			let network = port_network(interfaces, name, role, sample?.wan?.device);
			let bridge = role == 'lan' ? device(network?.device) : null;
			let in_bridge = bridge && fs.stat('/sys/class/net/' + bridge + '/brif/' + name);
			if (in_bridge && !(bridge in by_bridge)) by_bridge[bridge] = bridge_counts(bridge, leases);
			let counts = in_bridge ? by_bridge[bridge] : null;
			let up = network?.up == true && carrier == 1;
			let ip = up ? network?.['ipv4-address']?.[0]?.address || network?.['ipv6-address']?.[0]?.address : null;
			let country = up && role == 'wan' && network.l3_device == sample.wan.device ? sample.wan.country : null;
			push(result, { id: name, name, role, connected: carrier == null ? null : carrier == 1,
				speedMbps: carrier == 1 && speed > 0 ? speed : null,
				firewallZone: network?.interface ? firewall[network.interface] || null : null,
				protocol: up && role == 'wan' ? string_value(network.proto, 24) : null,
				address: ip && iptoarr(ip) ? ip : null, country,
				uptimeSeconds: up && role == 'wan' && type(network.uptime) == 'int' ? network.uptime : null,
				dhcpClients: carrier == 1 && in_bridge && counts && match(bridge_port, /^0x[0-9a-f]+$/i)
					? counts[int(bridge_port, 16)] || 0 : null });
			seen[name] = true;
		}
	}
	return result;
};

function radios(connection) {
	let wireless = bus(connection, 'network.wireless', 'status'), result = [];
	if (type(wireless) != 'object' || length(keys(wireless)) > 16) return result;
	for (let id in sort(keys(wireless))) {
		let radio = wireless[id], interfaces = radio.interfaces || [];
		if (!device(id) || type(interfaces) != 'array' || length(interfaces) > 16) continue;
		for (let iface in interfaces) {
			let name = device(iface.ifname);
			if (!name) continue;
			let active = radio.up == true && fs.stat('/sys/class/net/' + name) != null;
			let ap = active ? bus(connection, 'hostapd.' + name, 'get_clients') : null;
			let clients = null, total = 0, measured = 0;
			if (type(ap?.clients) == 'object' && length(keys(ap.clients)) <= 2048) {
				clients = 0;
				for (let mac, station in ap.clients) {
					if (station.assoc != true) continue;
					clients++;
					let signal = station.signal;
					if (type(signal) != 'int') continue;
					if (signal >= 4294967169 && signal <= 4294967295) signal -= 4294967296;
					if (signal < 0 && signal >= -127) { total += signal; measured++; }
				}
			}
			let freq = ap?.freq, band = freq >= 5925 ? '6 GHz' : freq >= 4900 ? '5 GHz' : freq >= 2400 ? '2.4 GHz' : null;
			push(result, { id: name, name: id, ssid: string_value(iface.config?.ssid, 32), active,
				signalDbm: measured ? int(total / measured) : null,
				encryption: string_value(iface.config?.encryption, 64), band: band || string_value(radio.config?.band, 12), clients });
			if (length(result) >= 16) return result;
		}
	}
	return result;
};

function temperature() {
	for (let path in slice(fs.glob('/sys/class/thermal/thermal_zone*') || [], 0, 16)) {
		let name = trim(fs.readfile(path + '/type', 64) || '');
		if (!match(name, /^(cpu|soc|cpu[-_]thermal|soc[-_]thermal|cpu-thermal-zone)$/i)) continue;
		let value = integer_file(path + '/temp');
		if (value != null && value >= 0 && value <= 150000) return int((value + 500) / 1000);
	}
	return null;
};

function flash_used(connection) {
	let root = bus(connection, 'system', 'info')?.root;
	if (type(root?.total) != 'int' || root.total <= 0 || type(root.used) != 'int' ||
	    root.used < 0 || root.used > root.total) return null;
	return int((100 * root.used + root.total / 2) / root.total);
};

let cached, sampled;
export function snapshot(sample) {
	let now = time();
	if (cached && now >= sampled && now - sampled < 4) return cached;
	let connection;
	timeout_at = now + 3;
	try { connection = ubus.connect(null, 1); } catch (_) {}
	let leases = bridge_leases();
	let result = { schema: 1, ports: [], radios: [], temperatureC: temperature(), flashUsedPercent: flash_used(connection),
		dhcpClients: leases == null ? null : length(keys(leases)) };
	try { result.ports = ports(connection, sample, leases); } catch (_) {}
	try { result.radios = radios(connection); } catch (_) {}
	if (connection) connection.disconnect();
	cached = result; sampled = now;
	return result;
};
