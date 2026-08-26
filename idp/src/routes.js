import { urlencoded } from 'express';
import { verifyUser } from './users.js';
import { errorPage, loginPage } from './views.js';

const body = urlencoded({ extended: false });

function setNoCache(_req, res, next) {
  res.set('cache-control', 'no-store');
  next();
}

export function registerInteractionRoutes(app, provider) {
  app.get('/interaction/:uid', setNoCache, async (req, res, next) => {
    try {
      const { prompt, uid } = await provider.interactionDetails(req, res);
      if (prompt.name === 'login') {
        return res.status(200).type('html').send(loginPage({ uid }));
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

      const user = await verifyUser(req.body.username, req.body.password);
      if (!user) {
        return res.status(401).type('html').send(loginPage({
          uid: req.params.uid,
          error: 'Invalid username or password',
        }));
      }

      return provider.interactionFinished(req, res, {
        login: { accountId: user.id },
      }, { mergeWithLastSubmission: false });
    } catch (err) {
      return next(err);
    }
  });

  app.use((err, req, res, next) => {
    if (res.headersSent) return next(err);
    const status = err.status || err.statusCode || 500;
    res.status(status).type('html').send(errorPage(err.message || 'Unexpected error'));
  });
}
