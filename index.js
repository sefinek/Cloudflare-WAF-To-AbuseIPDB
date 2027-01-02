//   Copyright 2024-2026 © by Sefinek. All Rights Reserved.
//                   https://sefinek.net

const { CronJob } = require('cron');
const { MAIN, GENERATE_COMMENT } = require('./config.js');
require('./scripts/validations/index.js')(MAIN);
const banner = require('./scripts/banners/cloudflare.js');
const { repoSlug, repoUrl } = require('./scripts/core/repo.js');
const { axiosService, axiosCloudflare } = require('./scripts/services/axios.js');
const { refreshServerIPs, getServerIPs } = require('./scripts/services/ipFetcher.js');
const { saveBufferToFile, loadBufferFromFile, sendBulkReport, BULK_REPORT_BUFFER } = require('./scripts/services/bulk.js');
const ABUSE_STATE = require('./scripts/services/state.js');
const reportApi = require('./scripts/services/reportApi.js');
const { truncateComment } = require('./scripts/reporting/comment.js');
const PAYLOAD = require('./scripts/integrations/cloudflare/generateFirewallQuery.js');
const SefinekAPI = require('./scripts/integrations/cloudflare/reportToSefinek.js');
const { logToCSV, readReportedIPs } = require('./scripts/integrations/cloudflare/csv.js');
const getFilters = require('./scripts/integrations/cloudflare/getFilterRules.js');
const isSpecialPurposeIP = require('./scripts/ip/isSpecialPurposeIP.js');
const { initWhitelist, isWhitelisted } = require('./scripts/services/whitelist.js');
require('./scripts/core/cliHelp.js');
const logger = require('./scripts/core/logger.js');

const RATE_LIMIT_LOG_INTERVAL = 10 * 60 * 1000;
const BUFFER_STATS_INTERVAL = 5 * 60 * 1000;
const MAX_BUFFER_SIZE = 100000;
let cycleId = 1;

const nextRateLimitReset = () => {
	const now = new Date();
	return new Date(Date.UTC(now.getUTCFullYear(), now.getUTCMonth(), now.getUTCDate() + 1, 0, 1));
};

let LAST_RATELIMIT_LOG = 0, LAST_STATS_LOG = 0, RATELIMIT_RESET = nextRateLimitReset();

const checkRateLimit = async () => {
	const now = Date.now();
	if (now - LAST_STATS_LOG >= BUFFER_STATS_INTERVAL && BULK_REPORT_BUFFER.size > 0) LAST_STATS_LOG = now;

	if (ABUSE_STATE.isLimited) {
		if (now >= RATELIMIT_RESET.getTime()) {
			ABUSE_STATE.isLimited = false;
			ABUSE_STATE.isBuffering = false;
			if (reportApi.supportsBulk && !ABUSE_STATE.sentBulk && BULK_REPORT_BUFFER.size > 0) await sendBulkReport();
			RATELIMIT_RESET = nextRateLimitReset();
			ABUSE_STATE.sentBulk = false;
			logger.success(`Rate limit reset. Next reset scheduled at \`${RATELIMIT_RESET.toISOString()}\`.`, { discord: true });
		} else if (now - LAST_RATELIMIT_LOG >= RATE_LIMIT_LOG_INTERVAL) {
			const minutesLeft = Math.ceil((RATELIMIT_RESET.getTime() - now) / 60000);
			logger.info(`Rate limit is still active, collected ${BULK_REPORT_BUFFER.size} IPs. Waiting for reset in ${minutesLeft} minute(s) (${RATELIMIT_RESET.toISOString()})...`);
			LAST_RATELIMIT_LOG = now;
		}
	}
};

const fetchCloudflareEvents = async whitelist => {
	if (MAIN.CLOUDFLARE_ZONE_IDS && MAIN.CLOUDFLARE_ZONE_ID) {
		logger.warn('Both CLOUDFLARE_ZONE_IDS and deprecated CLOUDFLARE_ZONE_ID are defined. Using CLOUDFLARE_ZONE_IDS.', { discord: true });
	}

	const rawZoneIds = MAIN.CLOUDFLARE_ZONE_IDS || MAIN.CLOUDFLARE_ZONE_ID;
	const zoneIds = Array.isArray(rawZoneIds) ? rawZoneIds : [rawZoneIds];
	const allEvents = [];

	for (const zoneId of zoneIds) {
		try {
			const { data, status } = await axiosCloudflare.post('/graphql', PAYLOAD(zoneId));

			const events = data?.data?.viewer?.zones?.[0]?.firewallEventsAdaptive;
			if (!events) throw new Error(`Failed to retrieve data from Cloudflare (status ${status}): ${JSON.stringify(data?.errors)}`);

			allEvents.push(...events);
		} catch (err) {
			logger.error(err.response?.data ? `${err.response.status} HTTP ERROR for zone ${zoneId}: ${JSON.stringify(err.response.data, null, 2)}` : `Unknown error for zone ${zoneId}: ${err.message}`);
		}
	}

	const isEventWhitelisted = event =>
		getServerIPs().includes(event.clientIP) ||
		whitelist.userAgents?.some(ua => event.userAgent?.includes(ua)) ||
		whitelist.imgExtensions?.some(ext => event.clientRequestPath?.endsWith(ext)) ||
		whitelist.domains?.some(domain => event.clientRequestHTTPHost?.includes(domain)) ||
		whitelist.endpoints?.some(endpoint => event.clientRequestPath?.includes(endpoint));

	const allowAllSources = !Array.isArray(MAIN.ALLOWED_SOURCES) || !MAIN.ALLOWED_SOURCES.length;
	const allowedSources = allowAllSources ? null : new Set(MAIN.ALLOWED_SOURCES.map(s => String(s).toLowerCase()));

	const filtered = allEvents.filter(event => {
		const src = String(event.source || '').toLowerCase();
		if (!allowAllSources && !allowedSources.has(src)) return false;
		return src === 'l7ddos' ? true : !isEventWhitelisted(event);
	});

	const stats = allEvents.reduce((acc, ev) => {
		const src = String(ev.source || '').toLowerCase();
		const isAllowed = allowAllSources || allowedSources?.has(src);
		acc[isAllowed ? src : `${src} (ignored)`] = (acc[isAllowed ? src : `${src} (ignored)`] || 0) + 1;
		return acc;
	}, {});
	const statsStr = Object.entries(stats).map(([src, cnt]) => `${src}: ${cnt}`).join(', ');

	logger.success(`Fetched ${allEvents.length} Cloudflare events [${filtered.length} matching filter criteria]${allowAllSources ? ' [no source filtering]' : ''} [${statsStr}]`);
	return filtered;
};

const reportIP = async (event, categories, comment) => {
	comment = truncateComment(comment);
	await checkRateLimit();

	if (ABUSE_STATE.isBuffering) {
		// Without a bulk API there is nowhere to send buffered reports, so reporting is paused until the reset
		if (!reportApi.supportsBulk) return { success: false, code: 'DAILY_LIMIT_REACHED' };

		if (BULK_REPORT_BUFFER.has(event.clientIP)) return { success: false, code: 'ALREADY_IN_BUFFER' };

		// Check buffer size limit to prevent memory overflow
		if (BULK_REPORT_BUFFER.size >= MAX_BUFFER_SIZE) {
			logger.warn(`Buffer full (${MAX_BUFFER_SIZE} IPs). Skipping ${event.clientIP} to prevent memory overflow.`);
			return { success: false, code: 'BUFFER_IS_FULL' };
		}

		BULK_REPORT_BUFFER.set(event.clientIP, { categories, timestamp: event.datetime, comment });
		await saveBufferToFile();
		logger.success(`Queued ${event.clientIP} for bulk report | Collected ${BULK_REPORT_BUFFER.size} IPs | Source: ${event.source}`);
		return { success: false, code: 'READY_FOR_BULK_REPORT' };
	}

	try {
		await axiosService.post('/report', {
			ip: event.clientIP,
			categories,
			comment,
			timestamp: event.datetime,
		});

		logger.success(`Reported ${event.clientIP}; ${event.clientRequestPath}; Source: ${event.source.toUpperCase()}`);
		return { success: true, code: 'REPORTED' };
	} catch (err) {
		const status = err.response?.status;
		if (reportApi.isDailyLimit(err)) {
			if (!ABUSE_STATE.isLimited) {
				ABUSE_STATE.isLimited = true;
				ABUSE_STATE.isBuffering = true;
				ABUSE_STATE.sentBulk = false;
				LAST_RATELIMIT_LOG = Date.now();
				RATELIMIT_RESET = nextRateLimitReset();
				const plan = reportApi.supportsBulk ? 'Reports will be buffered and sent as a bulk report after the reset' : `${reportApi.name} has no bulk report API, so reports are paused until the reset`;
				logger.info(`Daily ${reportApi.name} report limit reached. ${plan} (\`${RATELIMIT_RESET.toLocaleString()}\`).`, { discord: true });
			}

			if (!reportApi.supportsBulk) return { success: false, code: 'DAILY_LIMIT_REACHED' };
			if (BULK_REPORT_BUFFER.has(event.clientIP)) return { success: false, code: 'ALREADY_IN_BUFFER' };

			if (BULK_REPORT_BUFFER.size >= MAX_BUFFER_SIZE) {
				logger.warn(`Buffer full (${MAX_BUFFER_SIZE} IPs). Skipping ${event.clientIP} to prevent memory overflow.`);
				return { success: false, code: 'BUFFER_IS_FULL' };
			}

			BULK_REPORT_BUFFER.set(event.clientIP, { timestamp: event.datetime, categories, comment });
			await saveBufferToFile();
			logger.success(`Queued ${event.clientIP} for bulk report due to rate limit`);
			return { success: false, code: 'RL_BULK_REPORT' };
		}

		const failureMsg = `Error ${event.clientIP} >> ${reportApi.formatError(err)}`;
		status === 429 ? logger.info(failureMsg) : logger.error(failureMsg);
		return { success: false, code: 'FAILED' };
	}
};

const knownStatuses = new Set(['REPORTED', 'READY_FOR_BULK_REPORT', 'RL_BULK_REPORT']);
const isIPReportedRecently = (event, reportedIPs) => {
	const now = Date.now();
	return reportedIPs.some(entry =>
		(entry.ip === event.clientIP || entry.rayId === event.rayName) &&
		knownStatuses.has(entry.status) &&
		((now - entry.timestamp) < MAIN.IP_REPORT_COOLDOWN || Date.parse(event.datetime) <= entry.timestamp)
	) ? { recentlyReported: true } : { recentlyReported: false };
};

const processData = async () => {
	logger.info(`====================== STARTING REPORTING CYCLE #${cycleId} ======================`);

	// IP refresh
	await refreshServerIPs();
	const ips = getServerIPs();
	if (!Array.isArray(ips)) return logger.error(`getServerIPs() returned an invalid result: ${ips}`);

	// Cache
	let whitelist, reportedIPs;
	try {
		[whitelist, reportedIPs] = await Promise.all([
			getFilters(),
			readReportedIPs(),
		]);
	} catch (err) {
		return logger.error(`${err.message}. Skipping this cycle.`);
	}

	// Fetch events
	const attemptedIPs = new Set();
	const events = await fetchCloudflareEvents(whitelist);
	if (!events?.length) {
		return logger.info('No events fetched from Cloudflare. Skipping this cycle.');
	}

	// Report IPs
	let cycleErrorCounts = 0, cycleProcessedCount = 0, cycleReportedCount = 0, cycleSkippedCount = 0;
	for (const event of events) {
		cycleProcessedCount++;

		const { clientIP, clientRequestPath } = event;
		if (
			ips.includes(clientIP) ||
			isWhitelisted(clientIP) ||
			isSpecialPurposeIP(clientIP).is ||
			whitelist.endpoints.includes(clientRequestPath) ||
			clientRequestPath.length > MAIN.MAX_URL_LENGTH ||
			attemptedIPs.has(clientIP) ||
			isIPReportedRecently(event, reportedIPs).recentlyReported
		) {
			cycleSkippedCount++;
			continue;
		}

		const categories = event.source === 'l7ddos' ? '4,19' : '19';
		const result = await reportIP(event, categories, GENERATE_COMMENT(event));

		attemptedIPs.add(clientIP);

		await logToCSV(event, result.code);

		if (result.success) {
			cycleReportedCount++;
			await new Promise(res => setTimeout(res, MAIN.SUCCESS_COOLDOWN));
			continue;
		}

		if (result.code === 'FAILED' || !['ALREADY_IN_BUFFER', 'READY_FOR_BULK_REPORT', 'RL_BULK_REPORT', 'DAILY_LIMIT_REACHED'].includes(result.code)) cycleErrorCounts++;
	}

	logger.info(`Summary » Processed: ${cycleProcessedCount}; Reported: ${cycleReportedCount}; Skipped: ${cycleSkippedCount}; Errors: ${cycleErrorCounts}`);
	logger.info(`====================== REPORTING CYCLE #${cycleId} COMPLETED ======================`);
	cycleId++;
};

(async () => {
	banner();

	// Version check
	require('./scripts/services/version.js');

	// Fetch IPs
	await refreshServerIPs();

	// Whitelist
	initWhitelist();

	// Bulk Report
	await loadBufferFromFile();
	if (reportApi.supportsBulk && BULK_REPORT_BUFFER.size > 0 && !ABUSE_STATE.isLimited) {
		logger.info(`Found ${BULK_REPORT_BUFFER.size} IPs in buffer after restart. Sending bulk report...`);
		await sendBulkReport();
	}

	// Sefinek API
	if (MAIN.SEFIN_API_REPORTING && MAIN.SEFIN_API_SECRET_TOKEN && MAIN.SEFIN_API_REPORT_SCHEDULE) {
		CronJob.from({ cronTime: MAIN.SEFIN_API_REPORT_SCHEDULE, onTick: SefinekAPI, start: true, waitForCompletion: true });
	}

	const runSefinekAPI = process.argv.includes('--report-to-sapi');
	if (runSefinekAPI) await SefinekAPI();

	// Report Schedule
	CronJob.from({ cronTime: MAIN.REPORT_SCHEDULE, onTick: processData, start: true, waitForCompletion: true });

	// Ready
	await logger.webhook(`[${repoSlug}](${repoUrl}) was successfully started!`, 0x59D267);
	logger.success(`All set! ${MAIN.RUN_ON_START ? 'Starting first cycle shortly' : 'Waiting for the first scheduled cycle'}...`);
	process.send?.('ready');

	// Run on start?
	if (MAIN.RUN_ON_START || process.argv.includes('--run-on-start')) await processData();
})();

const gracefulShutdown = async signal => {
	logger.info(`Received ${signal}, flushing pending writes...`);
	try {
		await saveBufferToFile();
	} catch (err) {
		logger.error(`Error during shutdown flush: ${err.message}`);
	}
	process.exit(0);
};

process.on('SIGINT', () => gracefulShutdown('SIGINT'));
process.on('SIGTERM', () => gracefulShutdown('SIGTERM'));