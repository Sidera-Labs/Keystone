import { urlencoded } from 'express';
import { csrfTokenMatches, issueCsrfToken, readCsrfCookie, setCsrfCookie } from './csrf.js';
import { createThrottle, loginKeys } from './throttle.js';
import { verifyUser } from './users.js';
import { errorPage, loginPage } from './views.js';

const body = urlencoded({ extended: false });

function setNoCache(_req, res, next) {
  res.set('cache-control', 'no-store');
  next();
}

export function registerInteractionRoutes(app, provider, { throttle = createThrottle() } = {}) {
  const secureCookies = String(provider.issuer || '').startsWith('https:');

  app.get('/interaction/:uid', setNoCache, async (req, res, next) => {
    try {
      const { prompt, uid } = await provider.interactionDetails(req, res);
      if (prompt.name === 'login') {
        const csrfToken = issueCsrfToken();
        setCsrfCookie(res, csrfToken, { secure: secureCookies });
        return res.status(200).type('html').send(loginPage({ uid, csrfToken }));
      }

      const result = {
        error: 'access_denied',
        error_description: `Unsupported interaction: ${prompt.name}`,
      };
      return provider.interactionFinished(req, res, result, { mergeWithLastSubmission: false });
    } catch (err) {
      return next(err);
    }
  });

  app.post('/interaction/:uid/login', setNoCache, body, async (req, res, next) => {
    try {
      const { prompt } = await provider.interactionDetails(req, res);
      if (prompt.name !== 'login') {
        return res.status(400).type('html').send(errorPage('This sign-in session is not waiting for login.'));
      }

      const csrfToken = issueCsrfToken();
      const retry = (status, error) => {
        setCsrfCookie(res, csrfToken, { secure: secureCookies });
        return res.status(status).type('html').send(loginPage({
          uid: req.params.uid,
          csrfToken,
          error,
        }));
      };

      if (!csrfTokenMatches(readCsrfCookie(req), req.body.csrf_token)) {
        return retry(403, 'This form expired. Try signing in again.');
      }

      const keys = loginKeys({ ip: req.ip, username: req.body.username });
      const { allowed, retryAfterSec } = throttle.check(keys);
      if (!allowed) {
        res.set('retry-after', String(retryAfterSec));
        return retry(429, `Too many failed sign-in attempts. Try again in ${Math.ceil(retryAfterSec / 60)} minute(s).`);
      }

      const user = await verifyUser(req.body.username, req.body.password);
      if (!user) {
        throttle.recordFailure(keys);
        // One message for a bad username and a bad password alike.
        return retry(401, 'Invalid username or password');
      }

      throttle.reset(keys);
      return provider.interactionFinished(req, res, {
        login: { accountId: user.id },
      }, { mergeWithLastSubmission: false });
    } catch (err) {
      return next(err);
    }
  });
}

/**
 * Must be registered after the provider is mounted: Express only routes errors
 * to handlers that sit below the middleware that threw.
 */
export function registerErrorHandler(app) {
  app.use((err, _req, res, next) => {
    if (res.headersSent) return next(err);
    const status = err.status || err.statusCode || 500;
    return res.status(status).type('html').send(errorPage(err.message || 'Unexpected error'));
  });
}
