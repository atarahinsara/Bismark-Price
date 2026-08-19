const { buildQueries } = require('./product-matcher');

const TOROB_BASE_URL = process.env.TOROB_BASE_URL || 'https://torob.com';

function buildTorobSearchUrl(query) {
  return `${TOROB_BASE_URL}/search/?query=${encodeURIComponent(query)}`;
}

async function searchTorob(query, fetchImpl = fetch) {
  const url = buildTorobSearchUrl(query);
  const response = await fetchImpl(url, {
    headers: {
      'accept': 'text/html,application/xhtml+xml',
      'user-agent': process.env.TOROB_USER_AGENT || 'BismarkPrice/1.0',
    },
  });
  if (!response.ok) throw new Error(`Torob search failed: HTTP ${response.status}`);
  return { url, status: response.status, html: await response.text() };
}

async function searchTorobQueries(parsedQuery, fetchImpl = fetch) {
  const queries = buildQueries(parsedQuery);
  const results = [];
  for (const query of queries) {
    results.push({ query, ...(await searchTorob(query, fetchImpl)) });
  }
  return results;
}

module.exports = { buildTorobSearchUrl, searchTorob, searchTorobQueries };
