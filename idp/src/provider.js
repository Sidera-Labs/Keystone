import { findUserById } from './users.js';

export function createProvider({ oidc, issuer, jwks, cookieKeys, clientSecret }) {
  const clientId = process.env.DEMO_CLIENT_ID || 'keystone-demo';
  const secret = clientSecret || process.env.DEMO_CLIENT_SECRET;
  const redirectUri = process.env.DEMO_REDIRECT_URI || 'http://localhost:8080/callback';
  const postLogout = process.env.DEMO_POST_LOGOUT_URI || 'http://localhost:8080/';

  return new oidc.Provider(issuer, {
    clients: [
      {
        client_id: clientId,
        client_secret: secret,
        client_name: 'Keystone Demo App',
        grant_types: ['authorization_code'],
        response_types: ['code'],
        redirect_uris: [redirectUri],
        post_logout_redirect_uris: [postLogout],
        token_endpoint_auth_method: 'client_secret_basic',
        scope: 'openid profile email',
      },
    ],
    cookies: {
      keys: cookieKeys,
      short: { httpOnly: true, sameSite: 'lax', signed: true },
      long: { httpOnly: true, sameSite: 'lax', signed: true },
    },
    jwks,
    claims: {
      openid: ['sub'],
      email: ['email', 'email_verified'],
      profile: ['name', 'preferred_username'],
    },
    conformIdTokenClaims: false,
    features: {
      devInteractions: { enabled: false },
      userinfo: { enabled: true },
      rpInitiatedLogout: { enabled: true },
      revocation: { enabled: true },
    },
    interactions: {
      url(_ctx, interaction) {
        return `/interaction/${interaction.uid}`;
      },
    },
    async findAccount(_ctx, id) {
      const user = findUserById(id);
      if (!user) return undefined;
      return {
        accountId: user.id,
        async claims() {
          return {
            sub: user.id,
            name: user.name,
            preferred_username: user.username,
            email: user.email,
            email_verified: user.email_verified,
          };
        },
      };
    },
    async loadExistingGrant(ctx) {
      const accountId = ctx.oidc.session?.accountId;
      if (!accountId) return undefined;

      const grantId = ctx.oidc.result?.consent?.grantId
        || ctx.oidc.session.grantIdFor(ctx.oidc.client.clientId);
      if (grantId) {
        return ctx.oidc.provider.Grant.find(grantId);
      }

      const grant = new ctx.oidc.provider.Grant({
        clientId: ctx.oidc.client.clientId,
        accountId,
      });
      grant.addOIDCScope('openid profile email');
      await grant.save();
      return grant;
    },
    ttl: {
      AccessToken: 3600,
      AuthorizationCode: 600,
      IdToken: 3600,
      Grant: 14 * 24 * 60 * 60,
      Interaction: 3600,
      Session: 14 * 24 * 60 * 60,
    },
  });
}
