/**
 * @package @zurdai/n8n-nodes-zsec
 * @node ZurdAISecurityNode
 * @displayName ZurdAI Security Scanner
 * @version 2.0.0
 * @author ZurdAI
 *
 * Advanced Security Scanner for UniFi Network Controllers
 * Performs comprehensive threat detection and risk analysis
 *
 * Compatible with n8n 1.120+
 */
import type {
	IExecuteFunctions,
	INodeExecutionData,
	INodeType,
	INodeTypeDescription,
	IHttpRequestOptions,
	IHttpRequestMethods,
	IDataObject,
} from 'n8n-workflow';
import { NodeOperationError } from 'n8n-workflow';

/** Risk level enum for device classification */
type RiskLevel = 'LOW' | 'MEDIUM' | 'HIGH' | 'CRITICAL';

/** Threat category types */
type ThreatCategory =
	| 'MALWARE_DOMAIN'
	| 'C2_COMMUNICATION'
	| 'DATA_EXFILTRATION'
	| 'DNS_TUNNELING'
	| 'PORT_SCAN'
	| 'BRUTE_FORCE'
	| 'LATERAL_MOVEMENT'
	| 'ROGUE_DEVICE'
	| 'MAC_SPOOFING'
	| 'ARP_SPOOFING'
	| 'NIGHT_ACTIVITY'
	| 'BANDWIDTH_ABUSE'
	| 'CRYPTO_MINING'
	| 'TOR_USAGE'
	| 'VPN_TUNNELING'
	| 'IOT_COMPROMISE'
	| 'UNAUTHORIZED_DNS'
	| 'DHCP_ANOMALY';

/** Security finding structure */
interface SecurityFinding {
	category: ThreatCategory;
	severity: RiskLevel;
	description: string;
	evidence: string;
	recommendation: string;
	mitre_attack_id?: string;
}

/** Output structure for each analyzed device */
interface DeviceSecurityReport extends IDataObject {
	mac: string;
	ip: string;
	hostname: string;
	oui_vendor: string;
	device_type: string;
	risk: RiskLevel;
	risk_score: number;
	findings: SecurityFinding[];
	online: boolean;
	first_seen: string;
	last_seen: string;
	total_tx_bytes: number;
	total_rx_bytes: number;
	connection_type: string;
	network_segment: string;
}

/** Network summary statistics */
interface NetworkSecuritySummary extends IDataObject {
	scan_timestamp: string;
	total_devices: number;
	critical_risk_devices: number;
	high_risk_devices: number;
	medium_risk_devices: number;
	low_risk_devices: number;
	total_findings: number;
	top_threats: string[];
	rogue_devices_detected: number;
	anomalies_detected: number;
}

/** UniFi client record */
interface UniFiClient {
	mac?: string;
	ip?: string;
	hostname?: string;
	name?: string;
	oui?: string;
	last_seen?: number;
	first_seen?: number;
	tx_bytes?: number;
	rx_bytes?: number;
	is_wired?: boolean;
	is_guest?: boolean;
	network?: string;
	network_id?: string;
	usergroup_id?: string;
	noted?: boolean;
	fingerprint_source?: number;
	dev_cat?: number;
	dev_family?: number;
	dev_vendor?: number;
	dev_id?: number;
	os_name?: string;
	fw_version?: string;
	score?: number;
	satisfaction?: number;
	[key: string]: unknown;
}

/** UniFi DPI record */
interface UniFiDPIRecord {
	mac?: string;
	src_ip?: string;
	dst_ip?: string;
	host?: string;
	hostname?: string;
	domain?: string;
	port?: number;
	dst_port?: number;
	protocol?: string;
	app?: string;
	cat?: string;
	tx_bytes?: number;
	rx_bytes?: number;
	ts?: number;
	[key: string]: unknown;
}

/** UniFi API response */
interface UniFiAPIResponse<T> {
	data?: T[];
	meta?: { rc: string; msg?: string };
}

/** Credentials structure */
interface UniFiCredentials {
	controllerUrl: string;
	username: string;
	password: string;
	ignoreSslIssues?: boolean;
}

// ============================================================================
// THREAT INTELLIGENCE DATA
// ============================================================================

/** Known malicious domain patterns - comprehensive list */
const MALICIOUS_DOMAIN_PATTERNS: Array<{ pattern: string; category: ThreatCategory; severity: RiskLevel }> = [
	// C2 and Malware Infrastructure
	{ pattern: 'c2', category: 'C2_COMMUNICATION', severity: 'CRITICAL' },
	{ pattern: 'command-and-control', category: 'C2_COMMUNICATION', severity: 'CRITICAL' },
	{ pattern: 'malware', category: 'MALWARE_DOMAIN', severity: 'CRITICAL' },
	{ pattern: 'botnet', category: 'MALWARE_DOMAIN', severity: 'CRITICAL' },
	{ pattern: 'ransomware', category: 'MALWARE_DOMAIN', severity: 'CRITICAL' },
	{ pattern: 'trojan', category: 'MALWARE_DOMAIN', severity: 'CRITICAL' },
	{ pattern: 'backdoor', category: 'MALWARE_DOMAIN', severity: 'CRITICAL' },
	{ pattern: 'rootkit', category: 'MALWARE_DOMAIN', severity: 'CRITICAL' },
	{ pattern: 'keylogger', category: 'MALWARE_DOMAIN', severity: 'CRITICAL' },
	{ pattern: 'spyware', category: 'MALWARE_DOMAIN', severity: 'CRITICAL' },
	{ pattern: 'exploit', category: 'MALWARE_DOMAIN', severity: 'HIGH' },
	{ pattern: 'payload', category: 'MALWARE_DOMAIN', severity: 'HIGH' },

	// Known Threat Feeds
	{ pattern: 'feodo', category: 'MALWARE_DOMAIN', severity: 'CRITICAL' },
	{ pattern: 'emotet', category: 'MALWARE_DOMAIN', severity: 'CRITICAL' },
	{ pattern: 'trickbot', category: 'MALWARE_DOMAIN', severity: 'CRITICAL' },
	{ pattern: 'dridex', category: 'MALWARE_DOMAIN', severity: 'CRITICAL' },
	{ pattern: 'qakbot', category: 'MALWARE_DOMAIN', severity: 'CRITICAL' },
	{ pattern: 'qbot', category: 'MALWARE_DOMAIN', severity: 'CRITICAL' },
	{ pattern: 'icedid', category: 'MALWARE_DOMAIN', severity: 'CRITICAL' },
	{ pattern: 'bazarloader', category: 'MALWARE_DOMAIN', severity: 'CRITICAL' },
	{ pattern: 'cobalt', category: 'C2_COMMUNICATION', severity: 'CRITICAL' },
	{ pattern: 'cobaltstrike', category: 'C2_COMMUNICATION', severity: 'CRITICAL' },
	{ pattern: 'metasploit', category: 'C2_COMMUNICATION', severity: 'CRITICAL' },
	{ pattern: 'meterpreter', category: 'C2_COMMUNICATION', severity: 'CRITICAL' },

	// Abuse and Phishing
	{ pattern: 'abuse', category: 'MALWARE_DOMAIN', severity: 'HIGH' },
	{ pattern: 'phish', category: 'MALWARE_DOMAIN', severity: 'HIGH' },
	{ pattern: 'phishing', category: 'MALWARE_DOMAIN', severity: 'HIGH' },
	{ pattern: 'scam', category: 'MALWARE_DOMAIN', severity: 'MEDIUM' },
	{ pattern: 'fraud', category: 'MALWARE_DOMAIN', severity: 'MEDIUM' },

	// Crypto Mining
	{ pattern: 'coinhive', category: 'CRYPTO_MINING', severity: 'HIGH' },
	{ pattern: 'cryptoloot', category: 'CRYPTO_MINING', severity: 'HIGH' },
	{ pattern: 'coin-hive', category: 'CRYPTO_MINING', severity: 'HIGH' },
	{ pattern: 'minero', category: 'CRYPTO_MINING', severity: 'HIGH' },
	{ pattern: 'cryptonight', category: 'CRYPTO_MINING', severity: 'HIGH' },
	{ pattern: 'xmrig', category: 'CRYPTO_MINING', severity: 'HIGH' },
	{ pattern: 'minergate', category: 'CRYPTO_MINING', severity: 'MEDIUM' },

	// Anonymization (suspicious but not always malicious)
	{ pattern: '.onion.', category: 'TOR_USAGE', severity: 'MEDIUM' },
	{ pattern: 'torproject', category: 'TOR_USAGE', severity: 'LOW' },
	{ pattern: 'tor2web', category: 'TOR_USAGE', severity: 'MEDIUM' },

	// Dynamic DNS (often used by attackers)
	{ pattern: 'no-ip.', category: 'C2_COMMUNICATION', severity: 'MEDIUM' },
	{ pattern: 'dyndns.', category: 'C2_COMMUNICATION', severity: 'MEDIUM' },
	{ pattern: 'dynu.', category: 'C2_COMMUNICATION', severity: 'MEDIUM' },
	{ pattern: 'duckdns.', category: 'C2_COMMUNICATION', severity: 'MEDIUM' },
	{ pattern: 'freedns.', category: 'C2_COMMUNICATION', severity: 'MEDIUM' },
	{ pattern: 'hopto.org', category: 'C2_COMMUNICATION', severity: 'MEDIUM' },
	{ pattern: 'zapto.org', category: 'C2_COMMUNICATION', severity: 'MEDIUM' },
	{ pattern: 'serveftp.', category: 'C2_COMMUNICATION', severity: 'MEDIUM' },
	{ pattern: 'servehttp.', category: 'C2_COMMUNICATION', severity: 'MEDIUM' },

	// Suspicious TLDs
	{ pattern: '.xyz', category: 'MALWARE_DOMAIN', severity: 'LOW' },
	{ pattern: '.top', category: 'MALWARE_DOMAIN', severity: 'LOW' },
	{ pattern: '.win', category: 'MALWARE_DOMAIN', severity: 'LOW' },
	{ pattern: '.tk', category: 'MALWARE_DOMAIN', severity: 'LOW' },
	{ pattern: '.ml', category: 'MALWARE_DOMAIN', severity: 'LOW' },
	{ pattern: '.ga', category: 'MALWARE_DOMAIN', severity: 'LOW' },
	{ pattern: '.cf', category: 'MALWARE_DOMAIN', severity: 'LOW' },
	{ pattern: '.gq', category: 'MALWARE_DOMAIN', severity: 'LOW' },
];

/** Known suspicious ports */
const SUSPICIOUS_PORTS: Array<{ port: number; description: string; severity: RiskLevel }> = [
	{ port: 4444, description: 'Metasploit default', severity: 'CRITICAL' },
	{ port: 5555, description: 'Android Debug Bridge (ADB)', severity: 'HIGH' },
	{ port: 6666, description: 'IRC (often C2)', severity: 'HIGH' },
	{ port: 6667, description: 'IRC (often C2)', severity: 'HIGH' },
	{ port: 6697, description: 'IRC SSL (often C2)', severity: 'HIGH' },
	{ port: 1337, description: 'Hacker culture port', severity: 'MEDIUM' },
	{ port: 31337, description: 'Back Orifice', severity: 'CRITICAL' },
	{ port: 12345, description: 'NetBus trojan', severity: 'CRITICAL' },
	{ port: 27374, description: 'SubSeven trojan', severity: 'CRITICAL' },
	{ port: 20000, description: 'Millennium trojan', severity: 'HIGH' },
	{ port: 1234, description: 'Common backdoor', severity: 'MEDIUM' },
	{ port: 8080, description: 'HTTP Proxy (check context)', severity: 'LOW' },
	{ port: 8888, description: 'Alternate HTTP', severity: 'LOW' },
	{ port: 9001, description: 'Tor default OR port', severity: 'MEDIUM' },
	{ port: 9050, description: 'Tor SOCKS proxy', severity: 'MEDIUM' },
	{ port: 9150, description: 'Tor Browser Bundle', severity: 'MEDIUM' },
	{ port: 3389, description: 'RDP (lateral movement)', severity: 'MEDIUM' },
	{ port: 5900, description: 'VNC', severity: 'MEDIUM' },
	{ port: 5901, description: 'VNC', severity: 'MEDIUM' },
	{ port: 22, description: 'SSH (check if authorized)', severity: 'LOW' },
	{ port: 23, description: 'Telnet (insecure)', severity: 'HIGH' },
	{ port: 2323, description: 'Telnet alternate', severity: 'HIGH' },
	{ port: 445, description: 'SMB (check for EternalBlue)', severity: 'MEDIUM' },
	{ port: 139, description: 'NetBIOS', severity: 'MEDIUM' },
	{ port: 1433, description: 'MSSQL', severity: 'MEDIUM' },
	{ port: 3306, description: 'MySQL', severity: 'MEDIUM' },
	{ port: 5432, description: 'PostgreSQL', severity: 'MEDIUM' },
	{ port: 27017, description: 'MongoDB', severity: 'MEDIUM' },
	{ port: 6379, description: 'Redis', severity: 'MEDIUM' },
	{ port: 11211, description: 'Memcached', severity: 'MEDIUM' },
];

/** Known OUI prefixes for IoT devices (often vulnerable) */
const IOT_OUI_PREFIXES: string[] = [
	'00:17:88', // Philips Hue
	'b8:27:eb', // Raspberry Pi
	'dc:a6:32', // Raspberry Pi
	'e4:5f:01', // Raspberry Pi
	'28:cd:c1', // Raspberry Pi
	'00:1a:22', // Amazon
	'40:b4:cd', // Amazon
	'68:54:fd', // Amazon
	'44:65:0d', // Amazon
	'fc:a1:83', // Amazon
	'a4:08:ea', // Amazon
	'00:04:20', // Logitech
	'18:b4:30', // Nest Labs
	'64:16:66', // Nest Labs
	'18:b7:9e', // Nest Labs
	'00:0c:43', // Axis (cameras)
	'ac:cc:8e', // Axis (cameras)
	'00:1e:06', // WIBRAIN (IoT)
	'50:c7:bf', // TP-Link IoT
	'60:32:b1', // TP-Link IoT
	'98:da:c4', // TP-Link IoT
	'b0:4e:26', // TP-Link IoT
	'b4:75:0e', // Belkin
	'c0:56:27', // Belkin
	'94:10:3e', // Belkin
	'24:f5:a2', // Belkin
	'd8:0d:17', // TP-Link Smart Home
	'50:c7:bf', // TP-Link Kasa
	'68:ff:7b', // TP-Link Kasa
];

/** Known legitimate vendor prefixes (for comparison) */
const KNOWN_VENDOR_OUIS: Record<string, string> = {
	'00:00:0c': 'Cisco',
	'00:1a:2f': 'Cisco',
	'00:50:56': 'VMware',
	'00:0c:29': 'VMware',
	'00:15:5d': 'Hyper-V',
	'08:00:27': 'VirtualBox',
	'00:03:93': 'Apple',
	'00:0a:95': 'Apple',
	'00:1c:b3': 'Apple',
	'00:1e:c2': 'Apple',
	'00:26:08': 'Apple',
	'00:26:bb': 'Apple',
	'3c:e0:72': 'Apple',
	'ac:de:48': 'Apple',
	'a4:d1:8c': 'Apple',
	'14:99:e2': 'Apple',
	'54:26:96': 'Apple',
	'98:01:a7': 'Apple',
	'00:1a:11': 'Google',
	'00:1a:92': 'Samsung',
	'00:26:37': 'Samsung',
	'50:01:bb': 'Samsung',
	'94:b8:6d': 'Samsung',
	'00:17:c4': 'Dell',
	'00:21:9b': 'Dell',
	'14:fe:b5': 'Dell',
	'00:1c:c4': 'HP',
	'00:25:64': 'HP',
	'3c:d9:2b': 'HP',
	'00:1c:23': 'Lenovo',
	'00:1e:4f': 'Lenovo',
};

// ============================================================================
// MAIN NODE IMPLEMENTATION
// ============================================================================

export class ZurdAISecurityNode implements INodeType {
	description: INodeTypeDescription = {
		displayName: 'ZurdAI Security Scanner',
		name: 'ZurdAISecurityNode',
		icon: 'file:shield.svg',
		group: ['transform'],
		version: 1,
		subtitle: '={{$parameter["action"]}}',
		description: 'Advanced security scanner for UniFi networks - detects threats, anomalies, and compromised devices',
		defaults: {
			name: 'ZurdAI Security Scanner',
		},
		inputs: ['main'],
		outputs: ['main'],
		credentials: [
			{
				name: 'uniFiApi',
				required: true,
			},
		],
		properties: [
			{
				displayName: 'Action',
				name: 'action',
				type: 'options',
				noDataExpression: true,
				options: [
					{
						name: 'Full Security Scan',
						value: 'fullScan',
						description: 'Complete security analysis with all checks enabled',
						action: 'Perform full security scan',
					},
					{
						name: 'Quick Scan',
						value: 'quickScan',
						description: 'Fast scan for critical threats only',
						action: 'Perform quick security scan',
					},
					{
						name: 'Threat Hunt',
						value: 'threatHunt',
						description: 'Active threat hunting with advanced detection',
						action: 'Hunt for active threats',
					},
					{
						name: 'Network Summary',
						value: 'networkSummary',
						description: 'Get security summary statistics',
						action: 'Generate network security summary',
					},
				],
				default: 'fullScan',
				description: 'The security operation to perform',
			},
			{
				displayName: 'Site',
				name: 'site',
				type: 'string',
				default: 'default',
				description: 'UniFi site name',
			},
			{
				displayName: 'Scan Options',
				name: 'scanOptions',
				type: 'collection',
				placeholder: 'Add Option',
				default: {},
				options: [
					{
						displayName: 'Enable Malware Domain Detection',
						name: 'detectMalwareDomains',
						type: 'boolean',
						default: true,
						description: 'Whether to check for known malicious domains',
					},
					{
						displayName: 'Enable C2 Detection',
						name: 'detectC2',
						type: 'boolean',
						default: true,
						description: 'Whether to detect Command & Control communication',
					},
					{
						displayName: 'Enable Port Scan Detection',
						name: 'detectPortScans',
						type: 'boolean',
						default: true,
						description: 'Whether to detect suspicious port activity',
					},
					{
						displayName: 'Enable Data Exfiltration Detection',
						name: 'detectExfiltration',
						type: 'boolean',
						default: true,
						description: 'Whether to detect large data transfers',
					},
					{
						displayName: 'Enable DNS Tunneling Detection',
						name: 'detectDNSTunneling',
						type: 'boolean',
						default: true,
						description: 'Whether to detect DNS-based covert channels',
					},
					{
						displayName: 'Enable Rogue Device Detection',
						name: 'detectRogueDevices',
						type: 'boolean',
						default: true,
						description: 'Whether to detect unauthorized devices',
					},
					{
						displayName: 'Enable MAC Spoofing Detection',
						name: 'detectMACSpoofing',
						type: 'boolean',
						default: true,
						description: 'Whether to detect MAC address spoofing',
					},
					{
						displayName: 'Enable Lateral Movement Detection',
						name: 'detectLateralMovement',
						type: 'boolean',
						default: true,
						description: 'Whether to detect internal network reconnaissance',
					},
					{
						displayName: 'Enable Crypto Mining Detection',
						name: 'detectCryptoMining',
						type: 'boolean',
						default: true,
						description: 'Whether to detect cryptocurrency mining activity',
					},
					{
						displayName: 'Enable IoT Vulnerability Check',
						name: 'checkIoTDevices',
						type: 'boolean',
						default: true,
						description: 'Whether to flag potentially vulnerable IoT devices',
					},
					{
						displayName: 'Enable Night Activity Detection',
						name: 'detectNightActivity',
						type: 'boolean',
						default: true,
						description: 'Whether to flag unusual night-time activity',
					},
					{
						displayName: 'Night Hours Start',
						name: 'nightStart',
						type: 'number',
						default: 0,
						description: 'Start hour for night activity (0-23)',
					},
					{
						displayName: 'Night Hours End',
						name: 'nightEnd',
						type: 'number',
						default: 5,
						description: 'End hour for night activity (0-23)',
					},
					{
						displayName: 'Data Exfiltration Threshold (MB)',
						name: 'exfiltrationThresholdMB',
						type: 'number',
						default: 100,
						description: 'Upload threshold in MB to flag as potential exfiltration',
					},
					{
						displayName: 'Custom Malicious Domains',
						name: 'customMaliciousDomains',
						type: 'string',
						default: '',
						description: 'Additional comma-separated domains to flag as malicious',
					},
					{
						displayName: 'Allowed MAC Addresses',
						name: 'allowedMACs',
						type: 'string',
						default: '',
						description: 'Comma-separated list of known/allowed MAC addresses (devices not in this list will be flagged)',
					},
					{
						displayName: 'Only Show Threats',
						name: 'onlyShowThreats',
						type: 'boolean',
						default: false,
						description: 'Whether to only return devices with findings',
					},
					{
						displayName: 'Minimum Risk Level',
						name: 'minRiskLevel',
						type: 'options',
						options: [
							{ name: 'All', value: 'ALL' },
							{ name: 'Low and Above', value: 'LOW' },
							{ name: 'Medium and Above', value: 'MEDIUM' },
							{ name: 'High and Above', value: 'HIGH' },
							{ name: 'Critical Only', value: 'CRITICAL' },
						],
						default: 'ALL',
						description: 'Minimum risk level to include in results',
					},
				],
			},
		],
	};

	async execute(this: IExecuteFunctions): Promise<INodeExecutionData[][]> {
		const items = this.getInputData();
		const returnData: INodeExecutionData[] = [];

		// Get credentials
		const credentials = await this.getCredentials('uniFiApi') as unknown as UniFiCredentials;

		if (!credentials) {
			throw new NodeOperationError(this.getNode(), 'No credentials provided');
		}

		const controllerUrl = String(credentials.controllerUrl || '').replace(/\/+$/, '');
		const username = String(credentials.username || '');
		const password = String(credentials.password || '');
		const ignoreSslIssues = credentials.ignoreSslIssues !== false;

		if (!controllerUrl || !username || !password) {
			throw new NodeOperationError(this.getNode(), 'Missing required credentials');
		}

		// Session management
		let sessionCookies: string[] = [];
		let isAuthenticated = false;

		// ========================================================================
		// HELPER FUNCTIONS
		// ========================================================================

		const normalizeMac = (mac?: string): string => {
			return (mac || '').toLowerCase().replace(/[^a-f0-9]/g, '');
		};

		const formatMac = (mac: string): string => {
			const normalized = normalizeMac(mac);
			return normalized.match(/.{1,2}/g)?.join(':') || mac;
		};

		const getOuiVendor = (mac: string): string => {
			const prefix = formatMac(mac).substring(0, 8).toUpperCase();
			return KNOWN_VENDOR_OUIS[prefix.toLowerCase()] || 'Unknown';
		};

		const isIoTDevice = (mac: string): boolean => {
			const macFormatted = formatMac(mac).toLowerCase();
			return IOT_OUI_PREFIXES.some(prefix => macFormatted.startsWith(prefix.toLowerCase()));
		};

		const extractField = <T>(obj: Record<string, unknown>, ...fields: string[]): T | undefined => {
			for (const field of fields) {
				if (obj[field] !== undefined && obj[field] !== null) {
					return obj[field] as T;
				}
			}
			return undefined;
		};

		const getRiskScore = (findings: SecurityFinding[]): number => {
			let score = 0;
			for (const finding of findings) {
				switch (finding.severity) {
					case 'CRITICAL': score += 40; break;
					case 'HIGH': score += 25; break;
					case 'MEDIUM': score += 10; break;
					case 'LOW': score += 3; break;
				}
			}
			return Math.min(100, score);
		};

		const getRiskLevel = (score: number): RiskLevel => {
			if (score >= 70) return 'CRITICAL';
			if (score >= 40) return 'HIGH';
			if (score >= 15) return 'MEDIUM';
			return 'LOW';
		};

		const riskLevelToNumber = (level: RiskLevel): number => {
			switch (level) {
				case 'CRITICAL': return 4;
				case 'HIGH': return 3;
				case 'MEDIUM': return 2;
				case 'LOW': return 1;
				default: return 0;
			}
		};

		// ========================================================================
		// API REQUEST FUNCTION
		// ========================================================================

		const makeRequest = async <T>(
			method: IHttpRequestMethods,
			endpoint: string,
			body?: Record<string, unknown>,
		): Promise<T> => {
			const options: IHttpRequestOptions = {
				method,
				url: `${controllerUrl}${endpoint}`,
				headers: {
					'Content-Type': 'application/json',
					Accept: 'application/json',
				},
				json: true,
				returnFullResponse: true,
				ignoreHttpStatusErrors: true,
				skipSslCertificateValidation: ignoreSslIssues,
			};

			if (sessionCookies.length > 0) {
				options.headers = { ...options.headers, Cookie: sessionCookies.join('; ') };
			}

			if (body && method === 'POST') {
				options.body = body;
			}

			const response = await this.helpers.httpRequest(options) as {
				statusCode?: number;
				headers?: Record<string, string | string[]>;
				body?: unknown;
			};

			// Extract cookies
			if (response.headers?.['set-cookie']) {
				const cookies = response.headers['set-cookie'];
				const cookieArray = Array.isArray(cookies) ? cookies : [cookies];
				for (const cookie of cookieArray) {
					const cookiePart = cookie.split(';')[0];
					if (cookiePart) {
						const cookieName = cookiePart.split('=')[0];
						sessionCookies = sessionCookies.filter(c => !c.startsWith(`${cookieName}=`));
						sessionCookies.push(cookiePart);
					}
				}
			}

			const statusCode = response.statusCode || 200;
			if (statusCode >= 400) {
				const errorBody = response.body as Record<string, unknown> | string | undefined;
				let errorMessage = `HTTP ${statusCode}`;
				if (errorBody) {
					if (typeof errorBody === 'string') {
						errorMessage += `: ${errorBody}`;
					} else if ((errorBody as { meta?: { msg?: string } }).meta?.msg) {
						errorMessage += `: ${(errorBody as { meta: { msg: string } }).meta.msg}`;
					}
				}
				throw new Error(errorMessage);
			}

			return response.body as T;
		};

		const authenticate = async (): Promise<void> => {
			if (isAuthenticated) return;
			try {
				await makeRequest<unknown>('POST', '/api/auth/login', { username, password });
				isAuthenticated = true;
			} catch (error) {
				const msg = error instanceof Error ? error.message : String(error);
				throw new NodeOperationError(this.getNode(), `Authentication failed: ${msg}`);
			}
		};

		const fetchClients = async (site: string): Promise<UniFiClient[]> => {
			const response = await makeRequest<UniFiAPIResponse<UniFiClient> | UniFiClient[]>(
				'GET', `/proxy/network/api/s/${site}/stat/sta`
			);
			if (Array.isArray(response)) return response;
			return response?.data || [];
		};

		const fetchDPI = async (site: string): Promise<UniFiDPIRecord[]> => {
			const response = await makeRequest<UniFiAPIResponse<UniFiDPIRecord> | UniFiDPIRecord[]>(
				'GET', `/proxy/network/api/s/${site}/stat/dpi`
			);
			if (Array.isArray(response)) return response;
			return response?.data || [];
		};

		// ========================================================================
		// SECURITY ANALYSIS FUNCTIONS
		// ========================================================================

		const analyzeDevice = (
			client: UniFiClient,
			dpiRecords: UniFiDPIRecord[],
			options: Record<string, unknown>,
			allClients: UniFiClient[],
		): DeviceSecurityReport => {
			const findings: SecurityFinding[] = [];
			const mac = formatMac(extractField<string>(client, 'mac') || '');
			const ip = extractField<string>(client, 'ip') || '';
			const hostname = extractField<string>(client, 'hostname', 'name') || '';
			const oui_vendor = getOuiVendor(mac);
			const txBytes = extractField<number>(client, 'tx_bytes') || 0;
			const rxBytes = extractField<number>(client, 'rx_bytes') || 0;
			const lastSeen = extractField<number>(client, 'last_seen') || 0;
			const firstSeen = extractField<number>(client, 'first_seen') || 0;
			const isWired = extractField<boolean>(client, 'is_wired') || false;
			const network = extractField<string>(client, 'network') || 'default';

			const nowSeconds = Math.floor(Date.now() / 1000);
			const online = lastSeen > 0 ? nowSeconds - lastSeen < 300 : false;

			// Determine device type
			let device_type = 'Unknown';
			if (isIoTDevice(mac)) device_type = 'IoT Device';
			else if (client.os_name) device_type = String(client.os_name);
			else if (oui_vendor !== 'Unknown') device_type = `${oui_vendor} Device`;

			// ================================================================
			// SECURITY CHECKS
			// ================================================================

			// 1. Malware Domain Detection
			if (options.detectMalwareDomains !== false) {
				const customDomains = String(options.customMaliciousDomains || '').split(',').filter(d => d.trim());

				for (const record of dpiRecords) {
					const host = extractField<string>(record, 'host', 'hostname', 'domain') || '';
					if (!host) continue;
					const lowerHost = host.toLowerCase();

					// Check against patterns
					for (const pattern of MALICIOUS_DOMAIN_PATTERNS) {
						if (lowerHost.includes(pattern.pattern)) {
							findings.push({
								category: pattern.category,
								severity: pattern.severity,
								description: `Connection to suspicious domain detected`,
								evidence: `Domain: ${host}, Pattern: ${pattern.pattern}`,
								recommendation: 'Investigate device for malware infection. Isolate if confirmed.',
								mitre_attack_id: 'T1071',
							});
							break;
						}
					}

					// Check custom domains
					for (const customDomain of customDomains) {
						if (lowerHost.includes(customDomain.trim().toLowerCase())) {
							findings.push({
								category: 'MALWARE_DOMAIN',
								severity: 'HIGH',
								description: 'Connection to custom blacklisted domain',
								evidence: `Domain: ${host}`,
								recommendation: 'Review and investigate this connection.',
							});
						}
					}
				}
			}

			// 2. Suspicious Port Detection
			if (options.detectPortScans !== false) {
				const portsUsed = new Set<number>();
				for (const record of dpiRecords) {
					const port = extractField<number>(record, 'port', 'dst_port');
					if (port) portsUsed.add(port);
				}

				for (const portInfo of SUSPICIOUS_PORTS) {
					if (portsUsed.has(portInfo.port)) {
						findings.push({
							category: 'PORT_SCAN',
							severity: portInfo.severity,
							description: `Suspicious port activity detected`,
							evidence: `Port ${portInfo.port}: ${portInfo.description}`,
							recommendation: 'Verify if this port usage is legitimate for this device.',
							mitre_attack_id: 'T1046',
						});
					}
				}
			}

			// 3. Data Exfiltration Detection
			if (options.detectExfiltration !== false) {
				const thresholdBytes = (Number(options.exfiltrationThresholdMB) || 100) * 1024 * 1024;
				if (txBytes >= thresholdBytes) {
					const txMB = Math.round(txBytes / (1024 * 1024));
					findings.push({
						category: 'DATA_EXFILTRATION',
						severity: txBytes >= thresholdBytes * 2 ? 'CRITICAL' : 'HIGH',
						description: 'High outbound data transfer detected',
						evidence: `Uploaded ${txMB}MB of data`,
						recommendation: 'Investigate what data is being transferred and to where.',
						mitre_attack_id: 'T1048',
					});
				}
			}

			// 4. DNS Tunneling Detection
			if (options.detectDNSTunneling !== false) {
				const dnsQueries = dpiRecords.filter(r =>
					extractField<number>(r, 'port', 'dst_port') === 53 ||
					String(extractField<string>(r, 'app') || '').toLowerCase() === 'dns'
				);

				// Check for unusually long hostnames (potential DNS tunneling)
				for (const record of dnsQueries) {
					const host = extractField<string>(record, 'host', 'hostname', 'domain') || '';
					if (host.length > 50) {
						findings.push({
							category: 'DNS_TUNNELING',
							severity: 'HIGH',
							description: 'Potential DNS tunneling detected',
							evidence: `Unusually long DNS query: ${host.substring(0, 50)}...`,
							recommendation: 'Investigate for DNS-based data exfiltration or C2.',
							mitre_attack_id: 'T1071.004',
						});
						break;
					}
				}

				// High volume of DNS queries
				if (dnsQueries.length > 1000) {
					findings.push({
						category: 'DNS_TUNNELING',
						severity: 'MEDIUM',
						description: 'High volume of DNS queries',
						evidence: `${dnsQueries.length} DNS queries detected`,
						recommendation: 'Review for potential DNS tunneling or beaconing behavior.',
						mitre_attack_id: 'T1071.004',
					});
				}
			}

			// 5. Rogue Device Detection
			if (options.detectRogueDevices !== false) {
				const allowedMACs = String(options.allowedMACs || '').split(',')
					.map(m => normalizeMac(m.trim()))
					.filter(m => m.length > 0);

				if (allowedMACs.length > 0 && !allowedMACs.includes(normalizeMac(mac))) {
					findings.push({
						category: 'ROGUE_DEVICE',
						severity: 'HIGH',
						description: 'Unauthorized device detected',
						evidence: `MAC ${mac} is not in the allowed list`,
						recommendation: 'Verify if this device should be on the network.',
						mitre_attack_id: 'T1200',
					});
				}

				// New device detection (first seen in last 24 hours)
				if (firstSeen > 0 && nowSeconds - firstSeen < 86400) {
					findings.push({
						category: 'ROGUE_DEVICE',
						severity: 'LOW',
						description: 'New device on network',
						evidence: `First seen ${Math.round((nowSeconds - firstSeen) / 3600)} hours ago`,
						recommendation: 'Verify this new device is authorized.',
					});
				}
			}

			// 6. MAC Spoofing Detection
			if (options.detectMACSpoofing !== false) {
				// Check for randomized MAC (locally administered bit)
				const macBytes = normalizeMac(mac);
				if (macBytes.length >= 2) {
					const secondChar = parseInt(macBytes[1], 16);
					if ((secondChar & 0x2) !== 0) {
						findings.push({
							category: 'MAC_SPOOFING',
							severity: 'MEDIUM',
							description: 'Randomized/spoofed MAC address detected',
							evidence: `MAC ${mac} has locally administered bit set`,
							recommendation: 'This could be privacy feature or potential spoofing.',
						});
					}
				}

				// Check for duplicate IPs with different MACs
				const sameIpDevices = allClients.filter(c =>
					extractField<string>(c, 'ip') === ip &&
					normalizeMac(extractField<string>(c, 'mac') || '') !== normalizeMac(mac)
				);
				if (sameIpDevices.length > 0) {
					findings.push({
						category: 'ARP_SPOOFING',
						severity: 'CRITICAL',
						description: 'Potential ARP spoofing detected',
						evidence: `Multiple MACs using IP ${ip}`,
						recommendation: 'Investigate for ARP spoofing attack immediately.',
						mitre_attack_id: 'T1557.002',
					});
				}
			}

			// 7. Lateral Movement Detection
			if (options.detectLateralMovement !== false) {
				const internalConnections = dpiRecords.filter(r => {
					const dstIp = extractField<string>(r, 'dst_ip') || '';
					return dstIp.startsWith('192.168.') ||
						   dstIp.startsWith('10.') ||
						   dstIp.startsWith('172.16.') ||
						   dstIp.startsWith('172.17.') ||
						   dstIp.startsWith('172.18.');
				});

				const uniqueInternalTargets = new Set(
					internalConnections.map(r => extractField<string>(r, 'dst_ip'))
				);

				if (uniqueInternalTargets.size > 20) {
					findings.push({
						category: 'LATERAL_MOVEMENT',
						severity: 'HIGH',
						description: 'Potential network reconnaissance detected',
						evidence: `Device contacted ${uniqueInternalTargets.size} internal IPs`,
						recommendation: 'Investigate for lateral movement or network scanning.',
						mitre_attack_id: 'T1018',
					});
				}

				// Check for RDP/SSH to multiple hosts
				const rdpSshPorts = [22, 3389, 5900, 5901];
				const adminConnections = internalConnections.filter(r => {
					const port = extractField<number>(r, 'port', 'dst_port');
					return port && rdpSshPorts.includes(port);
				});

				const uniqueAdminTargets = new Set(
					adminConnections.map(r => extractField<string>(r, 'dst_ip'))
				);

				if (uniqueAdminTargets.size > 3) {
					findings.push({
						category: 'LATERAL_MOVEMENT',
						severity: 'HIGH',
						description: 'Multiple remote admin connections detected',
						evidence: `RDP/SSH/VNC to ${uniqueAdminTargets.size} internal hosts`,
						recommendation: 'Verify if this administrative access is authorized.',
						mitre_attack_id: 'T1021',
					});
				}
			}

			// 8. Crypto Mining Detection
			if (options.detectCryptoMining !== false) {
				// Already handled in malware domains, but check for mining pool ports
				const miningPorts = [3333, 4444, 5555, 7777, 8888, 9999, 14444, 14433];
				for (const record of dpiRecords) {
					const port = extractField<number>(record, 'port', 'dst_port');
					if (port && miningPorts.includes(port)) {
						const host = extractField<string>(record, 'host', 'dst_ip') || 'unknown';
						findings.push({
							category: 'CRYPTO_MINING',
							severity: 'HIGH',
							description: 'Potential crypto mining activity',
							evidence: `Connection to ${host}:${port}`,
							recommendation: 'Check for unauthorized mining software.',
							mitre_attack_id: 'T1496',
						});
						break;
					}
				}
			}

			// 9. IoT Vulnerability Check
			if (options.checkIoTDevices !== false && isIoTDevice(mac)) {
				findings.push({
					category: 'IOT_COMPROMISE',
					severity: 'LOW',
					description: 'IoT device detected',
					evidence: `Device vendor: ${oui_vendor}`,
					recommendation: 'Ensure IoT device firmware is up to date and properly segmented.',
				});

				// Check if IoT device is making unusual connections
				const externalConnections = dpiRecords.filter(r => {
					const dstIp = extractField<string>(r, 'dst_ip') || '';
					return !dstIp.startsWith('192.168.') &&
						   !dstIp.startsWith('10.') &&
						   !dstIp.startsWith('172.');
				});

				if (externalConnections.length > 100) {
					findings.push({
						category: 'IOT_COMPROMISE',
						severity: 'HIGH',
						description: 'IoT device with excessive external connections',
						evidence: `${externalConnections.length} connections to external hosts`,
						recommendation: 'IoT devices should have limited external access. Investigate.',
						mitre_attack_id: 'T1584',
					});
				}
			}

			// 10. Night Activity Detection
			if (options.detectNightActivity !== false) {
				const nightStart = Number(options.nightStart) || 0;
				const nightEnd = Number(options.nightEnd) || 5;

				if (lastSeen > 0) {
					const lastSeenDate = new Date(lastSeen * 1000);
					const hour = lastSeenDate.getHours();
					if (hour >= nightStart && hour < nightEnd) {
						findings.push({
							category: 'NIGHT_ACTIVITY',
							severity: 'LOW',
							description: 'Device active during night hours',
							evidence: `Last seen at ${lastSeenDate.toLocaleTimeString()}`,
							recommendation: 'Verify if night-time activity is expected for this device.',
						});
					}
				}
			}

			// Calculate risk score and level
			const risk_score = getRiskScore(findings);
			const risk = getRiskLevel(risk_score);

			return {
				mac,
				ip,
				hostname,
				oui_vendor,
				device_type,
				risk,
				risk_score,
				findings,
				online,
				first_seen: firstSeen > 0 ? new Date(firstSeen * 1000).toISOString() : '',
				last_seen: lastSeen > 0 ? new Date(lastSeen * 1000).toISOString() : '',
				total_tx_bytes: txBytes,
				total_rx_bytes: rxBytes,
				connection_type: isWired ? 'Wired' : 'Wireless',
				network_segment: network,
			};
		};

		// ========================================================================
		// MAIN EXECUTION
		// ========================================================================

		for (let itemIndex = 0; itemIndex < items.length; itemIndex++) {
			try {
				const action = this.getNodeParameter('action', itemIndex) as string;
				const site = this.getNodeParameter('site', itemIndex, 'default') as string;
				const scanOptions = this.getNodeParameter('scanOptions', itemIndex, {}) as Record<string, unknown>;

				await authenticate();

				const [clients, dpiData] = await Promise.all([
					fetchClients(site),
					fetchDPI(site),
				]);

				// Build DPI lookup
				const dpiByMac: Record<string, UniFiDPIRecord[]> = {};
				for (const record of dpiData) {
					const mac = normalizeMac(extractField<string>(record, 'mac'));
					if (mac) {
						if (!dpiByMac[mac]) dpiByMac[mac] = [];
						dpiByMac[mac].push(record);
					}
				}

				// Quick scan only checks critical threats
				const effectiveOptions = action === 'quickScan' ? {
					...scanOptions,
					detectMalwareDomains: true,
					detectC2: true,
					detectExfiltration: true,
					detectNightActivity: false,
					checkIoTDevices: false,
				} : scanOptions;

				// Analyze all devices
				const reports: DeviceSecurityReport[] = [];
				for (const client of clients) {
					const clientMac = normalizeMac(extractField<string>(client, 'mac'));
					const clientDPI = dpiByMac[clientMac] || [];
					const report = analyzeDevice(client, clientDPI, effectiveOptions, clients);
					reports.push(report);
				}

				// Filter results based on options
				let filteredReports = reports;

				if (scanOptions.onlyShowThreats) {
					filteredReports = reports.filter(r => r.findings.length > 0);
				}

				const minLevel = String(scanOptions.minRiskLevel || 'ALL');
				if (minLevel !== 'ALL') {
					const minLevelNum = riskLevelToNumber(minLevel as RiskLevel);
					filteredReports = filteredReports.filter(r =>
						riskLevelToNumber(r.risk as RiskLevel) >= minLevelNum
					);
				}

				// Sort by risk score descending
				filteredReports.sort((a, b) => (b.risk_score as number) - (a.risk_score as number));

				if (action === 'networkSummary') {
					// Return summary instead of individual reports
					const summary: NetworkSecuritySummary = {
						scan_timestamp: new Date().toISOString(),
						total_devices: reports.length,
						critical_risk_devices: reports.filter(r => r.risk === 'CRITICAL').length,
						high_risk_devices: reports.filter(r => r.risk === 'HIGH').length,
						medium_risk_devices: reports.filter(r => r.risk === 'MEDIUM').length,
						low_risk_devices: reports.filter(r => r.risk === 'LOW').length,
						total_findings: reports.reduce((sum, r) => sum + r.findings.length, 0),
						top_threats: [...new Set(
							reports.flatMap(r => r.findings.map(f => f.category))
						)].slice(0, 10),
						rogue_devices_detected: reports.filter(r =>
							r.findings.some(f => f.category === 'ROGUE_DEVICE')
						).length,
						anomalies_detected: reports.filter(r => r.risk_score > 0).length,
					};

					returnData.push({
						json: summary,
						pairedItem: { item: itemIndex },
					});
				} else {
					// Return individual device reports
					for (const report of filteredReports) {
						returnData.push({
							json: report,
							pairedItem: { item: itemIndex },
						});
					}
				}

			} catch (error) {
				if (this.continueOnFail()) {
					returnData.push({
						json: { error: error instanceof Error ? error.message : String(error) },
						pairedItem: { item: itemIndex },
					});
					continue;
				}
				throw error;
			}
		}

		return [returnData];
	}
}

export default ZurdAISecurityNode;
