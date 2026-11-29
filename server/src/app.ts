import express from 'express';
import helmet from 'helmet';
import cors from 'cors';
import cookieParser from 'cookie-parser';
import session from 'express-session';
import connectPgSimple from 'connect-pg-simple';
import path from 'path';
import { readFileSync } from 'fs';
import { join } from 'path';

// Read server version from package.json at startup.
// process.cwd() is the server directory in both dev (npx tsx) and Docker (WORKDIR /app/server).
let serverVersion = 'dev';
try {
  const pkg = JSON.parse(readFileSync(join(process.cwd(), 'package.json'), 'utf-8')) as { version: string };
  serverVersion = pkg.version;
} catch { /* ignore */ }
import { config, sessionSecretError } from './config';
import { errorHandler } from './middleware/errorHandler';
import { apiLimiter } from './middleware/rateLimiter';
import { captureStepUpProof } from './middleware/captureStepUpProof';
import { sessionUserGuard } from './middleware/sessionUserGuard';
import { deviceKeySession } from './middleware/deviceKeySession';
import { force2faGate } from './middleware/force2fa';
import { dbContextBase } from './middleware/dbContext';
import { routes } from './routes';
import { createDdmRelayRouter } from './apple/ddm/relay';
import { createAppleDeviceSurface } from './apple/enrollment';
import { createAndroidByodSurface } from './android/byod/surface';
import { createAndroidSigninSurface } from './android/signin/surface';
import { createLegacyAgentSurface } from './legacyAgent/surface';
import { createMcpRouter } from './mcp/router';
import { createObliwatchRouter } from './integrations/obliwatch/router';
import { obliwatchIntegrationEnabled } from './integrations/obliwatch/config';
import { OBLIWATCH_API_BASE } from '@obligarth/shared';
import { createNoticePublicSurface } from './privacy/notice/surface';
import { jobs } from './jobs';
import { httpMetricsMiddleware } from './ops/http';
import { readiness } from './ops/ready';
import { logger } from './utils/logger';

const PgSession = connectPgSimple(session);

// The SAME session middleware is shared with Socket.io (socket.ts): the
// socket handshake is authenticated by the httpOnly session cookie, never by
// identifiers the client puts in `handshake.auth`.
let sessionMiddleware: express.RequestHandler | null = null;
export function getSessionMiddleware(): express.RequestHandler | null {
  return sessionMiddleware;
}

export function createApp() {
  const app = express();

  // Trust the first hop only (the client container's nginx): X-Forwarded-Proto
  // for the `secure` session cookie, and req.ip = the address that nginx saw
  // (behind an edge proxy, the proxy's, shared by every user). The client's
  // real address (audit, 2FA "trust this IP", and the key of the anonymous
  // rate limits: limiterClientKey, middleware/rateLimiter.ts) comes from
  // clientAddress(req) (utils/clientIp.ts), which walks further through
  // TRUSTED_PROXIES and at most TRUSTED_PROXY_HOPS hops. Only a client that
  // reaches the client container from a trusted range can steer that walk:
  // for a limiter it then only spreads itself over more buckets; a relay
  // address falls back on req.ip's shared bucket.
  app.set('trust proxy', 1);

  // HTTP metrics (P0-13 T8, ops/http.ts): every response counted by the pattern of the route that answered, never
  // its path; first of the chain, so that the device surfaces and the refusals of the middlewares count too.
  app.use(httpMetricsMiddleware);

  // DDM relay of apple-edge (POST /internal/apple-edge/ddm, HMAC-signed both ways), before the whole chain of
  // the console: its own raw body parser (the signature covers the bytes), no session, no cookie, no limiter of
  // the API. Nothing else is served under /internal. Reachable from the internal networks only: the console's
  // nginx and the edge proxy do not relay this path.
  app.use(createDdmRelayRouter());

  // Security headers
  app.use(
    helmet({
      // ObliTools desktop app embeds this app in an iframe — must allow framing
      frameguard: false,
      contentSecurityPolicy: {
        directives: {
          defaultSrc: ["'self'"],
          scriptSrc: ["'self'"],
          styleSrc: ["'self'", "'unsafe-inline'"],  // Tailwind injects inline styles
          imgSrc: ["'self'", "data:", "blob:"],
          connectSrc: ["'self'", "wss:", "ws:"],     // Socket.io WebSocket
          fontSrc: ["'self'"],
          objectSrc: ["'none'"],
          baseUri: ["'self'"],
          formAction: ["'self'"],
          // frame-ancestors not set — allows ObliTools iframe embedding
        },
      },
      hsts: { maxAge: 31536000, includeSubDomains: true },
      referrerPolicy: { policy: 'strict-origin-when-cross-origin' },
      permittedCrossDomainPolicies: { permittedPolicies: 'none' },
    }),
  );
  // Device surface of the brain (/t/<key>/enroll…: enrollment pages and profiles; integration-apple-edge §10.8,
  // I5): right after helmet, before cors, the parsers, the cookies, the session, the API limiter and
  // deviceKeySession: its own parsers, limits and limiters, no session, no cookie; it sets its own CSP on its
  // pages. Reached through the edge proxy (mdm.<domain>) only.
  // The public page of the employee notice (/t/<key>/notice; P0-13 T6, D6) first: it serves the Android notice too,
  // while the Apple surface answers nothing with APPLE_EDGE_MODE off. Its own limiter and CSP, no session, no cookie.
  app.use('/t/:key/notice', createNoticePublicSurface());
  app.use('/t/:key', createAppleDeviceSurface());
  // The Android pages of the same surface (android-amapi §10.5, lot AN-A2): the notice and the code of a BYOD
  // invitation (/a/<key>/byod), the sign-in URL (/a/<key>/signin…), each router with its own parsers, limiters, CSP
  // and the same bodiless 404; nothing is served while ANDROID_MODE is off.
  const androidByod = createAndroidByodSurface();
  const androidSignin = createAndroidSigninSurface();
  app.use('/a/:key', (req, res, next) => (req.path === '/signin' || req.path.startsWith('/signin/') ? androidSignin : androidByod)(req, res, next));
  // Surface of the Android bridge agents (/agent/v1/…; agent-pont-android §4, PB4): mounted like /t/:key, its own
  // body reader (the signatures cover the exact bytes), limits and limiters; no session, no cookie. Reached through
  // the edge proxy (mdm.<domain>) only.
  app.use('/agent/v1', createLegacyAgentSurface());
  // The MCP server (/mcp; docs: specs mcp-server §3.1): AI agents through personal access keys. Before cors, the
  // parsers, the cookies, the session and the console's database context: no session exists here, nothing can write
  // one nor set a cookie; its own no-store, IP gate, Origin guard, JSON parser and key authentication.
  app.use('/mcp', createMcpRouter());
  // The read API of Obliwatch (/api/integrations/obliwatch/v1; brief GTH-03, GTH-07), only with OBLIWATCH_INTEGRATION=on:
  // mounted like /mcp, before cors, the parsers, the cookies, the session and the console's database context. Obliwatch
  // calls it server to server with an app token of Obligate (sub app:obliwatch); no session exists here, nothing can
  // write one nor set a cookie; its own no-store, JSON parser, token authentication, single-use jti, rate limit and
  // per-tenant consent (integrations/obliwatch/router.ts). Off (the console's setting, read per request): the path falls
  // through to the API's JSON 404.
  const obliwatchRouter = createObliwatchRouter();
  app.use(OBLIWATCH_API_BASE, (req, res, next) => (obliwatchIntegrationEnabled() ? obliwatchRouter(req, res, next) : next()));
  app.use(
    cors({
      origin: config.clientOrigin,
      credentials: true,
    }),
  );

  // Parsing — cookieParser must come before session (session reads the cookie).
  app.use(express.json({ limit: '1mb' }));
  app.use(cookieParser());

  // Sessions — stored in PostgreSQL via connect-pg-simple.
  // MUST be set up before apiLimiter so that req.session.userId is available
  // in the limiter's skip() function (authenticated users are excluded from
  // rate limiting to avoid shared-IP false positives behind a reverse proxy).
  // Log errors so we can diagnose DB connection drops that would otherwise
  // silently cause "Invalid username or password" on the login page.
  // Its own small pool, without database context: the table `session` is a
  // technical table, outside the row level security (rls-tenant §5.2).
  const sessionStore = new PgSession({
    conString: config.databaseUrl,
    schemaName: 'obligarth',
    tableName: 'session',
    createTableIfMissing: false,
  });
  sessionStore.on('error', (err: Error) => {
    logger.error(err, 'Session store error — sessions may fail until DB connection recovers');
  });

  // SECURITY: sessions signed with a known secret are trivially forgeable by
  // anyone who reads the open-source repo. Only an explicit
  // NODE_ENV=development keeps the built-in secret; anywhere else
  // SESSION_SECRET must be set, 32+ characters and not a placeholder
  // (config.ts). index.ts checks it before the migrations; this guard keeps
  // createApp() safe on its own.
  const secretError = sessionSecretError();
  if (secretError) {
    logger.fatal(`${secretError} Refusing to start.`);
    process.exit(1);
  }

  sessionMiddleware = session({
      // Own cookie name, not connect.sid (see config.sessionCookieName).
      name: config.sessionCookieName,
      store: sessionStore,
      secret: config.sessionSecret,
      resave: false,
      saveUninitialized: false,
      cookie: {
        // `secure` was previously tied only to FORCE_HTTPS, which
        // meant a production install behind a TLS-terminating proxy
        // (typical) could ship cookies in clear if the operator
        // forgot the env flag. We now key off NODE_ENV: production →
        // always require HTTPS; dev → still allow HTTP for local
        // workflows.
        secure: config.nodeEnv === 'production' ? true : config.forceHttps,
        httpOnly: true,
        maxAge: 7 * 24 * 60 * 60 * 1000,
        sameSite: 'lax',
      },
    });
  app.use(sessionMiddleware);

  // Database context of the request (rls-tenant §7.4): 'none', actor = the
  // session's user (or anonymous), request id. requireTenant, the global
  // view and the identity paths narrow or switch it.
  app.use(dbContextBase);

  // Step-up proofs (twoFactorCode, trustIp, …) are MOVED out of req.body into
  // req.stepUpProof before any router: validate() can no longer strip them,
  // and they never reach logs, approval payloads or `...req.body` inserts.
  // See middleware/captureStepUpProof.ts.
  app.use(captureStepUpProof);

  // The session's user is re-read (is_active, role — cached a few seconds):
  // a session of a disabled user dies, a demoted admin's session loses the
  // role, even if an in-flight request saved the row back after
  // killSessionsForUser deleted it (P6). See middleware/sessionUserGuard.ts.
  app.use(sessionUserGuard);

  // Rate limiting — runs after session so authenticated users can be skipped.
  // Only unauthenticated endpoints (login page, public health, etc.) are limited.
  app.use(apiLimiter);

  // Device-bound 2FA (docs/mobile/device-bound-2fa.md §6.4): binds the
  // session to the X-Obli-Device-Key of an active key of its user, and kills
  // a session bound to a key that is no longer usable (401 deviceKeyStatus
  // 'revoked'). API only: static assets never answer 401 JSON. AFTER the
  // limiter: an unauthenticated request refused by it never reaches the
  // key lookup (no database query before the rate limit).
  app.use('/api', deviceKeySession);

  // "Force 2FA" enforced here, not only announced to the console: a local
  // account without a second factor reaches its profile, the 2FA set-up and
  // the sign-in routes only (403 twoFactorSetupRequired elsewhere). Never an
  // Obligate SSO account. See middleware/force2fa.ts.
  app.use('/api', force2faGate);

  // Obligate SSO callback (browser redirect, NOT under /api)
  const obligateCallback = require('./routes/obligateCallback.routes').default;
  app.use('/auth', obligateCallback);

  // API routes
  app.use('/api', routes);
  // An /api path no router answered (unknown, or a dormant module whose
  // router is not mounted): a JSON 404, never the web client's index.html
  // below, nor a 500 where the client build is absent (server image).
  app.use('/api', (_req, res) => {
    res.status(404).json({ success: false, error: 'Not found' });
  });

  // Health check (public — also used by login page to display server version).
  // `app` names the application behind this URL: a client of a sibling Obli*
  // app (its Android app, say) sees it is not talking to its own server.
  app.get('/health', (_req, res) => {
    res.json({ status: 'ok', app: 'obligarth', version: serverVersion, timestamp: new Date().toISOString() });
  });

  // Heartbeat of the scheduler (public, no detail; jobs/health.ts): 200 while
  // the durable jobs run, 503 when the scheduler or the workers stopped, or
  // in JOBS_MODE=paused. Watched from outside the instance (Obliview).
  app.get('/health/jobs', jobs.healthHandler());

  // Readiness of the instance (public, no detail; P0-13 T8, ops/ready.ts): 200 when the database, its schema, the
  // vault and apple-edge (when on) are ready, 503 otherwise; cached 10 s. The detail is GET /api/admin/ops/status
  // (platform administrators). Watched from outside the instance (Obliview). The metrics themselves are served
  // on an internal listener of their own (METRICS_PORT), never here.
  app.get('/health/ready', readiness.handler());

  // Serve static client build in production. The server image ships no
  // client build (nginx of the client image serves it): an unknown path then
  // answers 404, not a 500 from a missing index.html.
  if (!config.isDev) {
    const clientDist = path.join(__dirname, '../../client/dist');
    app.use(express.static(clientDist));
    app.get('*', (_req, res) => {
      res.sendFile(path.join(clientDist, 'index.html'), (err) => {
        if (err && !res.headersSent) res.status(404).json({ success: false, error: 'Not found' });
      });
    });
  }

  // Error handling
  app.use(errorHandler);

  return app;
}
