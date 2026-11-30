import * as model from './model.uc';
import * as fs from 'fs';
import * as digest from 'digest';

const TUN_NAME = 'foxhole0';
const ROUTE_TABLE = 201;
const RULE_PRIORITY = 10000;
const MARK = '0x40000000';
const MARK_MASK = '0x40000000';
const PROXY_LISTEN = '127.0.0.1:17890';
const GAME_CATALOG = '/usr/share/foxhole/game-routing.json';
const GAME_CATALOG_SHA256 = '0cb765f45be0108c90a222741627aa02c50a70e3009838c46573eafbc5f03d36';
const CLIENT_QUIC_RECEIVE_DEFAULTS = {
 initStreamReceiveWindow: 1048576,
 maxStreamReceiveWindow: 2097152,
 initConnReceiveWindow: 2097152,
 maxConnReceiveWindow: 8388608
};


const BYPASS4 = [
	'0.0.0.0/8', '10.0.0.0/8', '100.64.0.0/10',
	'127.0.0.0/8', '169.254.0.0/16', '172.16.0.0/12',
	'192.0.0.0/24', '192.0.2.0/24', '192.168.0.0/16',
	'198.18.0.0/15', '198.51.100.0/24', '203.0.113.0/24',
	'224.0.0.0/4', '240.0.0.0/4'
];

const BYPASS6 = [
	'::/128', '::1/128', '100::/64', '2001:db8::/32',
	'fc00::/7', 'fe80::/10', 'ff00::/8'
];

function fail(code) {
	die(code);
};

function unique(values) {
	let result = [], seen = {};
	for (let value in values || []) {
		if (type(value) != 'string' || seen[value]) continue;
		seen[value] = true;
		push(result, value);
	}
	return result;
};

function quote(value) {
	if (type(value) != 'string' ||
	    !match(value, /^[a-zA-Z0-9_.:-]{1,32}$/))
		fail('invalid_interface');
	return '"' + value + '"';
};

function set_text(name, kind, values, dynamic) {
	let lines = [
		'\tset ' + name + ' {',
		'\t\ttype ' + kind,
		'\t\tflags interval',
		'\t\tauto-merge'
	];
	if (length(values || []))
		push(lines, '\t\telements = { ' + join(', ', values) + ' }');
	if (dynamic) push(lines, '\t\tcomment "FoxHole DNS set"');
	push(lines, '\t}');
	return join('\n', lines);
};

function rule(lines, value) {
	push(lines, '\t\t' + value);
};

export function constants() {
	return { tunName: TUN_NAME, routeTable: ROUTE_TABLE,
		rulePriority: RULE_PRIORITY, mark: MARK, markMask: MARK_MASK,
		proxyListen: PROXY_LISTEN };
};

export function runtime_fingerprint(state) {
	return sprintf('%J', {
		activeServerId: state.activeServerId || null,
		settings: {
			localRules: state.settings.localRules,
			localScope: state.settings.localScope,
			gamesDirect: state.settings.gamesDirect,
			killSwitch: state.settings.killSwitch
		},
		countries: state.countries,
		devices: state.devices,
		sites: state.sites,
		servers: state.servers
	});
};

export function active_server(state) {
	let id = state.activeServerId || null;
	if (!id) return null;
	for (let server in state.servers)
		if (server.id == id) return server;
	return null;
};

function client_quic_defaults(config) {
 let quic = config.quic;
 if (quic != null && type(quic) != 'object') return;
 quic ??= {};
 for (let key in keys(CLIENT_QUIC_RECEIVE_DEFAULTS))
  if (exists(quic, key) && !(type(quic[key]) == 'int' && quic[key] == 0)) return;
 config.quic = { ...quic, ...CLIENT_QUIC_RECEIVE_DEFAULTS };
};

export function hysteria_config(state, resolved, options) {
	let server = active_server(state);
	if (!server) fail('server_not_found');
	let parsed = model.parse_config(server.config);
	let config = json(sprintf('%J', parsed.config));
	client_quic_defaults(config);
	if (!options?.preserveSocks || !config.socks5)
		config.socks5 = { listen: '127.0.0.1:17891' };
	delete config.http;
	if (resolved?.server) config.server = resolved.server;
	if (resolved?.sni) {
		config.tls ??= {};
		config.tls.sni ??= resolved.sni;
	}
	config.tun = {
		name: TUN_NAME,
		mtu: options?.mtu ?? 1500,
		timeout: '5m',
		address: {
			ipv4: '198.18.0.1/30',
			ipv6: 'fdfe:dcba:9876::1/126'
		}
	};
	config.http = { listen: PROXY_LISTEN };
	if (type(config.tun.mtu) != 'int' || config.tun.mtu < 1280 ||
	    config.tun.mtu > 1500) fail('invalid_interface');
	return { server, config };
};

export function games_enabled(state) {
 return state.settings.localRules == true && state.settings.localScope == 'all' &&
  state.settings.gamesDirect == true && length(filter(state.countries || [], row => row.route == 'direct')) > 0;
};

function udp_targets(networks, ports) {
 let result = [];
 for (let network in networks)
  for (let range in ports) push(result, network + ' . ' + range[0] + '-' + range[1]);
 return result;
};

export function game_targets() {
 let info = fs.lstat(GAME_CATALOG);
 if (info?.type != 'file' || info.uid != 0 || info.nlink != 1 || (info.mode & 0o022) ||
  info.size < 1 || info.size > 32768) return null;
 let raw = fs.readfile(GAME_CATALOG, 32769);
 if (raw == null || length(raw) != info.size || digest.sha256(raw) != GAME_CATALOG_SHA256) return null;
 let value;
 try { value = json(raw); } catch (_) { return null; }
 if (value?.schema != 1) return null;
 return { sdr: map(value.sdrIpv4Udp, row => row[0] + ' . ' + row[1] + (row[1] == row[2] ? '' : '-' + row[2])),
  riot4: udp_targets(value.riotDirect.ipv4, value.riotDirect.udpPorts),
  riot6: udp_targets(value.riotDirect.ipv6, value.riotDirect.udpPorts),
  latency: value.epicFortnite.latencyHosts };
};

export function dnsmasq_config(sites, game_latency, tunnel_dns) {
	let lines = [ '# Managed by FoxHole.' ];
	// WAN resolvers may only answer queries from the ISP network.
	if (tunnel_dns) push(lines, 'no-resolv', 'server=1.1.1.1', 'server=9.9.9.9');
	for (let item in sites || []) {
		let pattern = item.pattern;
		if (match(pattern, /[?]/) ||
		    (index(pattern, '*') >= 0 && !match(pattern, /^\*\.[^*]+$/)))
			fail('site_pattern_unsupported');
		let name = item.route == 'vpn' ? 'site_vpn' : 'site_direct';
		push(lines, 'nftset=/' + pattern + '/4#inet#foxhole#' +
			name + '4,6#inet#foxhole#' + name + '6');
	}
	for (let host in game_latency || [])
		push(lines, 'nftset=/' + host + '/4#inet#foxhole#game_ping4,6#inet#foxhole#game_ping6');
	return join('\n', lines) + '\n';
};

function game_udp_set(lines, name, address_type, values) {
 push(lines, '\tset ' + name + ' {', '\t\ttype ' + address_type + ' . inet_service', '\t\tflags interval',
  '\t\telements = { ' + join(', ', values) + ' }', '\t}');
};

export function nft_config(state, options) {
	let interfaces = unique(options.interfaces || []);
	if (!length(interfaces)) fail('invalid_interface');
	let country4 = unique(options.country4 || []);
	let country6 = unique(options.country6 || []);
	let games = options.connected == true && !options.bootstrap && games_enabled(state) ? options.games : null;
	let game_sdr = length(games?.sdr || []) > 0, game_ping = length(games?.latency || []) > 0;
	let riot4 = length(games?.riot4 || []) > 0, riot6 = length(games?.riot6 || []) > 0;
	let dnsUid = options.dnsUid;
	if (type(dnsUid) != 'int' || dnsUid < 1 || dnsUid > 65535)
		fail('invalid_dns_uid');
	let lines = [
		'add table inet foxhole',
		'delete table inet foxhole',
		'table inet foxhole {'
	];
	push(lines, set_text('bypass4', 'ipv4_addr', BYPASS4));
	push(lines, set_text('bypass6', 'ipv6_addr', BYPASS6));
	push(lines, set_text('country_direct4', 'ipv4_addr', country4));
	push(lines, set_text('country_direct6', 'ipv6_addr', country6));
	for (let name in ['site_direct4', 'site_vpn4'])
		push(lines, set_text(name, 'ipv4_addr', [], true));
	for (let name in ['site_direct6', 'site_vpn6'])
		push(lines, set_text(name, 'ipv6_addr', [], true));
	if (game_sdr) game_udp_set(lines, 'game_sdr4', 'ipv4_addr', games.sdr);
	if (riot4) game_udp_set(lines, 'game_riot4', 'ipv4_addr', games.riot4);
	if (riot6) game_udp_set(lines, 'game_riot6', 'ipv6_addr', games.riot6);
	if (game_ping) {
		push(lines, '\tset game_ping4 { type ipv4_addr; flags timeout; timeout 1h; }');
		push(lines, '\tset game_ping6 { type ipv6_addr; flags timeout; timeout 1h; }');
	}

	push(lines, '\tchain mark_vpn {');
	rule(lines, 'meta mark set meta mark | ' + MARK);
	rule(lines, 'accept');
	push(lines, '\t}');

	push(lines, '\tchain mark_direct {');
	rule(lines, 'meta mark set meta mark | 0x20000000');
	rule(lines, 'counter accept');
	push(lines, '\t}');

	push(lines, '\tchain scoped_rules {');
	rule(lines, 'ip daddr @site_vpn4 jump mark_vpn');
	rule(lines, 'ip6 daddr @site_vpn6 jump mark_vpn');
	rule(lines, 'ip daddr @site_direct4 jump mark_direct');
	rule(lines, 'ip6 daddr @site_direct6 jump mark_direct');
	rule(lines, 'ip daddr @country_direct4 jump mark_direct');
	rule(lines, 'ip6 daddr @country_direct6 jump mark_direct');
	rule(lines, 'return');
	push(lines, '\t}');

	push(lines, '\tchain selected_rules {');
	rule(lines, 'jump scoped_rules');
	rule(lines, 'jump mark_vpn');
	push(lines, '\t}');

	push(lines, '\tchain classify {');
	// Only the owned, expiring provider lease sets this reserved bit.
	rule(lines, 'meta mark & 0x08000000 != 0 meta mark set ' +
		'(meta mark & 0xb7ffffff) | 0x20000000 counter accept');
	rule(lines, 'ip daddr @bypass4 accept');
	rule(lines, 'ip6 daddr @bypass6 accept');
	if (state.settings.localRules) {
		for (let item in state.devices) {
			let identity = item.bindMac ? 'ether saddr ' + item.mac :
				(length(iptoarr(split(item.address, '/')[0])) == 4 ?
					'ip saddr ' : 'ip6 saddr ') + item.address;
			rule(lines, identity + (item.route == 'direct' ?
				' goto mark_direct' : ' goto selected_rules'));
		}
		if (state.settings.localScope == 'all') {
			rule(lines, 'jump scoped_rules');
			if (game_sdr) rule(lines, 'ip daddr . udp dport @game_sdr4 jump mark_direct');
			if (riot4) rule(lines, 'ip daddr . udp dport @game_riot4 jump mark_direct');
			if (riot6) rule(lines, 'ip6 daddr . udp dport @game_riot6 jump mark_direct');
			if (game_ping) {
				rule(lines, 'ip daddr @game_ping4 icmp type echo-request jump mark_direct');
				rule(lines, 'ip6 daddr @game_ping6 icmpv6 type echo-request jump mark_direct');
			}
		}
	}
	rule(lines, 'jump mark_vpn');
	push(lines, '\t}');

	push(lines, '\tchain prerouting {');
	rule(lines, 'type filter hook prerouting priority mangle - 5; ' +
		'policy accept;');
	rule(lines, 'iifname { ' + join(', ', map(interfaces, quote)) +
		' } jump classify');
	push(lines, '\t}');

	push(lines, '\tchain output {');
	rule(lines, 'type route hook output priority mangle - 5; policy accept;');
	if (!options.bootstrap && options.dnsViaTunnel != false)
		rule(lines, 'meta skuid ' + dnsUid + ' meta l4proto { tcp, udp } ' +
			'th dport 53 jump mark_vpn');
	push(lines, '\t}');
	if (options.bootstrap) {
		push(lines, '\tchain bootstrap_dns {');
		rule(lines, 'type filter hook input priority filter - 5; ' +
			'policy accept;');
		rule(lines, 'iifname { ' + join(', ', map(interfaces, quote)) +
			' } meta l4proto { tcp, udp } th dport 53 counter drop');
		push(lines, '\t}');
	}
	// Output rerouting finishes after the local output hook.
	push(lines, '\tchain guard_egress {');
	rule(lines, 'type filter hook postrouting priority filter - 5; ' +
		'policy accept;');
	if (options.bootstrap)
		rule(lines, 'meta mark & 0x50000000 == 0x40000000 counter drop');
	rule(lines, 'meta mark & ' + MARK + ' != 0 oifname != "' +
		TUN_NAME + '" counter drop');
	push(lines, '\t}');
	push(lines, '}');
	return join('\n', lines) + '\n';
};

export function route_commands(connected) {
	let route = connected ? [ 'default', 'dev', TUN_NAME ] :
		[ 'prohibit', 'default' ];
	let selector = [ 'pref', '' + RULE_PRIORITY,
		'fwmark', MARK + '/' + MARK_MASK,
		'lookup', '' + ROUTE_TABLE ];
	return {
		delete4: [ '-4', 'rule', 'del', ...selector ],
		delete6: [ '-6', 'rule', 'del', ...selector ],
		flush4: [ '-4', 'route', 'flush', 'table', '' + ROUTE_TABLE ],
		flush6: [ '-6', 'route', 'flush', 'table', '' + ROUTE_TABLE ],
		route4: [ '-4', 'route', 'replace', ...route,
			'table', '' + ROUTE_TABLE ],
		route6: [ '-6', 'route', 'replace', ...route,
			'table', '' + ROUTE_TABLE ],
		rule4: [ '-4', 'rule', 'add', ...selector ],
		rule6: [ '-6', 'rule', 'add', ...selector ]
	};
};
