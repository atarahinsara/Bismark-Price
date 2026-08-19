const BRAND_ALIASES = {
  bismark: ['bismark', 'bismark', 'بیسمارک', 'بیست مارک', 'بیسمارک'],
};

const PERSIAN_DIGITS = '۰۱۲۳۴۵۶۷۸۹';
const ARABIC_DIGITS = '٠١٢٣٤٥٦٧٨٩';

function normalizeDigits(value) {
  return String(value ?? '')
    .replace(/[۰-۹]/g, d => String(PERSIAN_DIGITS.indexOf(d)))
    .replace(/[٠-٩]/g, d => String(ARABIC_DIGITS.indexOf(d)));
}

function normalizeText(value) {
  return normalizeDigits(value)
    .toLowerCase()
    .replace(/[يى]/g, 'ی')
    .replace(/[ك]/g, 'ک')
    .replace(/\u200c/g, ' ')
    .replace(/[ًٌٍَُِّْـ]/g, '')
    .replace(/[^\p{L}\p{N}\s.-]/gu, ' ')
    .replace(/\s+/g, ' ')
    .trim();
}

function canonicalBrand(value) {
  const text = normalizeText(value);
  for (const [canonical, aliases] of Object.entries(BRAND_ALIASES)) {
    if (aliases.some(alias => text.includes(normalizeText(alias)))) return canonical;
  }
  return text;
}

function extractModel(text) {
  const value = normalizeText(text);
  const match = value.match(/\b([a-z]{0,3}[- ]?\d{3,6}[a-z]?|[a-z]{1,4}[- ]?\d{2,5})\b/i);
  return match ? match[1].replace(/\s+/g, '').toUpperCase() : null;
}

function extractCapacity(text) {
  const value = normalizeText(text);
  const match = value.match(/(\d+(?:\.\d+)?)\s*(?:نفر|فوت|لیتر|l|liter|litre|کیلو|kg|کیلوگرم)/i);
  return match ? { value: Number(match[1]), unit: match[2] } : null;
}

function detectCategory(text) {
  const value = normalizeText(text);
  const categories = [
    ['همزن کاسه دار', ['همزن کاسه دار', 'همزن کاسه‌دار', 'stand mixer']],
    ['یخچال فریزر دوقلو', ['یخچال فریزر دوقلو', 'یخچال دوقلو', 'فریزر دوقلو']],
    ['همزن', ['همزن']],
    ['یخچال', ['یخچال']],
    ['فریزر', ['فریزر']],
  ];
  for (const [canonical, aliases] of categories) {
    if (aliases.some(alias => value.includes(normalizeText(alias)))) return canonical;
  }
  return null;
}

function parseQuery(query) {
  const normalized = normalizeText(query);
  const model = extractModel(normalized);
  const capacity = extractCapacity(normalized);
  const category = detectCategory(normalized);
  return {
    raw: query,
    normalized,
    brand: canonicalBrand(normalized) === 'bismark' ? 'bismark' : null,
    category,
    model,
    capacity,
    tokens: normalized.split(' ').filter(Boolean),
  };
}

function normalizeProductText(value) {
  return normalizeText(value).replace(/-/g, '').replace(/\s+/g, '');
}

function tokenSimilarity(a, b) {
  const aa = new Set(normalizeText(a).split(' ').filter(Boolean));
  const bb = new Set(normalizeText(b).split(' ').filter(Boolean));
  if (!aa.size || !bb.size) return 0;
  let intersection = 0;
  for (const token of aa) if (bb.has(token)) intersection++;
  return intersection / Math.max(aa.size, bb.size);
}

function scoreProduct(parsed, product) {
  const title = product.title || '';
  const normalizedTitle = normalizeText(title);
  let score = 0;
  const reasons = [];

  if (parsed.brand) {
    const brandMatch = normalizedTitle.includes('بیسمارک') || normalizedTitle.includes('bismark') || normalizedTitle.includes('bismark');
    if (brandMatch) { score += 25; reasons.push('brand'); }
  }

  if (parsed.model) {
    const wanted = normalizeProductText(parsed.model);
    const candidate = normalizeProductText(extractModel(title) || '');
    if (candidate && candidate === wanted) { score += 40; reasons.push('model-exact'); }
    else if (candidate && (candidate.includes(wanted) || wanted.includes(candidate))) { score += 20; reasons.push('model-partial'); }
  }

  if (parsed.category && normalizedTitle.includes(normalizeText(parsed.category))) {
    score += 15; reasons.push('category');
  } else if (parsed.category) {
    const similarity = tokenSimilarity(parsed.category, title);
    if (similarity >= 0.5) { score += 8; reasons.push('category-similar'); }
  }

  if (parsed.capacity) {
    const candidateCapacity = extractCapacity(title);
    if (candidateCapacity && candidateCapacity.value === parsed.capacity.value && candidateCapacity.unit === parsed.capacity.unit) {
      score += 10; reasons.push('capacity');
    }
  }

  const titleSimilarity = tokenSimilarity(parsed.normalized, title);
  const titlePoints = Math.round(titleSimilarity * 10);
  score += titlePoints;
  if (titlePoints) reasons.push('title-similarity');

  let classification = 'mismatch';
  if (score >= 80) classification = 'exact';
  else if (score >= 45) classification = 'possible';

  return { score: Math.min(score, 100), classification, reasons };
}

function buildQueries(parsed) {
  const queries = [];
  if (parsed.model) queries.push(`${parsed.category || ''} bismark ${parsed.model}`.trim());
  if (parsed.brand && parsed.model) queries.push(`Bismark ${parsed.model}`);
  if (parsed.model) queries.push(parsed.model);
  if (!queries.length) queries.push(parsed.normalized);
  return [...new Set(queries)];
}

module.exports = { parseQuery, scoreProduct, buildQueries, normalizeText, extractModel, extractCapacity };
