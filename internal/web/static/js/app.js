// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 dap <mail@davidalvarezp.com> - https://github.com/davidalvarezp/vixia
// Additional terms (AGPL-3.0 section 7): keep the "Vixia | By dap" attribution - see NOTICE.
// Vixia web UI entry point.
import { h, $, icon, clear, state, GET, POST, toast, errToast, drawer, route, renderRoute, navigate, onCleanup, storage, badge, fmtTime, errBox, confirmDialog, modal, loading } from './core.js';
import { buildForm } from './ui.js';
import { terminalPage } from './terminal.js';
import * as dash from './pages/dashboard.js';
import * as net from './pages/network.js';
import * as pol from './pages/policy.js';
import * as vpn from './pages/vpn.js';
import * as mon from './pages/monitor.js';
import * as sys from './pages/system.js';

const NAV = [
  { id: 'dashboard', label: 'Dashboard', icon: 'dashboard', path: '/dashboard' },
  { id: 'network', label: 'Network', icon: 'network', items: [
    ['/network/interfaces', 'Interfaces'], ['/network/zones', 'Zones'], ['/network/routes', 'Static Routes'],
    ['/network/dhcp', 'DHCP Server'], ['/network/dns', 'DNS Server'], ['/network/dns-filter', 'DNS Filtering']] },
  { id: 'policy', label: 'Policy & Objects', icon: 'shield', items: [
    ['/policy/firewall', 'Firewall Policy'], ['/policy/dnat', 'Port Forwarding'], ['/policy/snat', 'Source NAT'],
    ['/policy/addresses', 'Addresses'], ['/policy/address-groups', 'Address Groups'], ['/policy/services', 'Services'],
    ['/policy/service-groups', 'Service Groups'], ['/policy/schedules', 'Schedules'], ['/policy/lookup', 'Policy Lookup'], ['/policy/analyzer', 'Rule Analyzer']] },
  { id: 'vpn', label: 'VPN', icon: 'lock', items: [['/vpn/wireguard', 'WireGuard'], ['/vpn/openvpn', 'OpenVPN'], ['/vpn/ipsec', 'IPsec'], ['/vpn/status', 'VPN Status']] },
  { id: 'monitor', label: 'Monitoring', icon: 'activity', items: [
    ['/monitor/overview', 'Overview'], ['/monitor/traffic', 'Interface Traffic'], ['/monitor/sessions', 'Sessions'], ['/monitor/talkers', 'Top Talkers'],
    ['/monitor/firewall-log', 'Firewall Log'], ['/monitor/dns', 'DNS Analytics'], ['/monitor/health', 'System Health'], ['/monitor/gateways', 'WAN Gateways'],
    ['/monitor/alerts', 'Alerts'], ['/monitor/events', 'Events & Audit'], ['/monitor/explorer', 'Metrics Explorer'], ['/monitor/exporters', 'Exporters & Notifications']] },
  { id: 'system', label: 'System', icon: 'settings', items: [
    ['/system/settings', 'Settings'], ['/system/admins', 'Administrators'], ['/system/versions', 'Configuration Versions'],
    ['/system/backup', 'Backup & Restore'], ['/system/services', 'Services'], ['/system/diagnostics', 'Diagnostics'], ['/system/about', 'About']] },
  { id: 'terminal', label: 'CLI Console', icon: 'terminal', path: '/terminal' },
];
