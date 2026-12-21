/**
 * Security Headers Middleware
 *
 * Adds security headers to all API responses to protect against common web vulnerabilities.
 * These headers complement the frontend Nginx security headers.
 *
 * Reconciled policy (see docs/security-headers.md):
 * - The public edge (Nginx / load balancer) is the single source of truth for
 *   Strict-Transport-Security. The application never sets it, so the edge value
 *   is not duplicated or overwritten.
 * - The application sets the remaining headers on every response class it can
 *   produce (JSON payloads, error responses, redirects, and health checks) so
 *   that responses served directly by the backend still carry the policy.
 * - Where the edge also sets a header, the values are identical, so duplicate
 *   headers are harmless and never conflicting.
 */

const SECURITY_HEADERS = Object.freeze({
  // Prevent MIME type sniffing
  'X-Content-Type-Options': 'nosniff',
  // Prevent clickjacking by disallowing embedding in frames
  'X-Frame-Options': 'DENY',
  // Control referrer information
  'Referrer-Policy': 'strict-origin-when-cross-origin',
  // Legacy XSS protection for older browsers (modern browsers ignore it)
  'X-XSS-Protection': '1; mode=block',
  // Content Security Policy for API responses - restrictive since API only returns JSON
  'Content-Security-Policy': "default-src 'none'; frame-ancestors 'none'",
  // Permissions Policy - Disable all browser features for API
  'Permissions-Policy': 'geolocation=(), microphone=(), camera=(), payment=(), usb=()',
  // Prevent caching of API responses that may contain sensitive data
  'Cache-Control': 'no-store',
});

/**
 * Apply the reconciled security headers to a response.
 *
 * Uses setHeader (not append) so repeated invocation is idempotent and never
 * produces duplicate values.
 *
 * @param {Object} res - Express response object
 */
function applySecurityHeaders(res) {
  if (!res || typeof res.setHeader !== 'function') {
    return;
  }

  for (const [name, value] of Object.entries(SECURITY_HEADERS)) {
    res.setHeader(name, value);
  }

  // Note: HSTS (Strict-Transport-Security) is intentionally NOT set here.
  // It is owned by the public edge (reverse proxy / load balancer) so that a
  // single, consistent value is served for HTML, API, error, redirect and
  // health responses. Setting it in both places risks conflicting values.
}

/**
 * Middleware to set security headers on API responses.
 *
 * Headers are applied immediately and again on the response 'finish'/'close'
 * lifecycle via writeHead wrapping, so redirects (res.redirect), error
 * responses (next(err) / res.status(...).json(...)) and health endpoints all
 * receive the same policy.
 *
 * @param {Object} req - Express request object
 * @param {Object} res - Express response object
 * @param {Function} next - Express next middleware function
 */
function securityHeaders(req, res, next) {
  applySecurityHeaders(res);

  // Ensure headers are present even if a downstream handler replaces them
  // (e.g. res.redirect() or an error handler that resets headers).
  if (typeof res.writeHead === 'function' && !res.__securityHeadersWrapped) {
    const originalWriteHead = res.writeHead.bind(res);
    res.writeHead = function writeHeadWithSecurityHeaders(...args) {
      applySecurityHeaders(res);
      return originalWriteHead(...args);
    };
    res.__securityHeadersWrapped = true;
  }

  next();
}

securityHeaders.applySecurityHeaders = applySecurityHeaders;
securityHeaders.SECURITY_HEADERS = SECURITY_HEADERS;

module.exports = securityHeaders;
