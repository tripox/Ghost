import type { Frame } from '@tryghost/api-framework';
import type { NextFunction, Request, Response } from 'express';
import * as errors from '@tryghost/errors';
import logging from '@tryghost/logging';
import tpl from '@tryghost/tpl';
import type { SpamPrevention } from '../../web/shared/middleware/api/spam-prevention';
import urlUtils from '../../../shared/url-utils';
import type { Req } from '../../auth/session/session-service';

const passkeys = require('../../services/passkeys').default;
const {
  authenticationRequestSchema,
  passkeyIdParamsSchema,
  registrationRequestSchema,
} = require('../../services/passkeys/schema');
import { getBetterAuth } from '../../../legacy-registry/better-auth';

const models = require('../../models');
const auth = require('../../auth');
const api = require('./index');
const spamPrevention: SpamPrevention = require('../../web/shared/middleware/api/spam-prevention');

// Chosen once at load, as in auth/authenticate.ts
const isBetterAuth = auth.isBetterAuth;

type BetterAuthSession = ReturnType<
  typeof import('../../auth/better-auth/session-controller').createSessionController
>;

/** Clears this request's IP count and its email's count, as a successful sign-in does. */
const resetLoginLimits = (req: Request) =>
  Promise.all([
    spamPrevention.userLogin().resetRequest(req),
    spamPrevention.userLoginEmail().resetRequest(req),
  ]);

// Better Auth loads only under its engine
let betterAuthSession: BetterAuthSession | undefined;
function getBetterAuthSession(): BetterAuthSession {
  if (!betterAuthSession) {
    const { createSessionController } = require('../../auth/better-auth/session-controller');

    betterAuthSession = createSessionController({
      getAuth: () => getBetterAuth().api,
      getOriginOfRequest: auth.session.getOriginOfRequest,
      getAdminOrigin: () => urlUtils.getAdminOrigin(),
      resetUserLogin: resetLoginLimits,
    }) as BetterAuthSession;
  }
  return betterAuthSession;
}

const messages = {
  accessDenied: 'Access Denied.',
};

type SessionFrame = Frame<{ data: { username?: string; password?: string; token?: string } }>;

type SessionRequest = Request & { user?: unknown; skipVerification?: boolean };

type SessionMiddleware = (req: SessionRequest, res: Response, next: NextFunction) => unknown;

type PasskeyStaffRequest = Req & {
  user: { id: string; get(key: string): string };
};

// Its methods are single functions, which the pipeline runs with none of its stages, only the
// refusal of apps on methods that check no standard permission
const controller = {
  docName: 'session',

  add(frame: SessionFrame): Promise<SessionMiddleware> {
    const object = frame.data;

    if (!object || !object.username || !object.password) {
      return Promise.reject(
        new errors.UnauthorizedError({
          message: tpl(messages.accessDenied),
        }),
      );
    }

    if (isBetterAuth) {
      const credentials = {
        email: object.username,
        password: object.password,
        token: typeof object.token === 'string' ? object.token : undefined,
      };
      return Promise.resolve(function betterAuthSignInMw(
        req: Request,
        res: Response,
        next: NextFunction,
      ) {
        getBetterAuthSession().signIn(req, res, next, credentials);
      });
    }

    let skipVerification = false;

    return models.User.getByEmail(object.username)
      .then((user: { hasLoggedIn(): boolean; isLocked(): boolean } | null) => {
        if (user && !user.hasLoggedIn()) {
          skipVerification = true;
        }

        // A locked user's password was replaced, so any attempt emails a reset
        // link, as in Better Auth's sign-in. Not awaited, and check() fails with
        // the same error as for anyone else, so neither reveals the status
        if (user?.isLocked()) {
          api.authentication
            .generateResetToken(
              { password_reset: [{ email: object.username }] },
              frame.options.context,
            )
            .catch((err: unknown) => logging.error(err));
        }

        return models.User.check({
          email: object.username,
          password: object.password,
        });
      })
      .then((user: unknown) => {
        return Promise.resolve(function sessionMiddleware(
          req: SessionRequest,
          res: Response,
          next: NextFunction,
        ) {
          return resetLoginLimits(req).then(() => {
            req.user = user;
            req.skipVerification = skipVerification;

            auth.session.createSession(req, res, next);
          }, next);
        });
      })
      .catch((err: Error) => {
        if (!errors.utils.isGhostError(err)) {
          throw new errors.UnauthorizedError({
            message: tpl(messages.accessDenied),
            err,
          });
        }

        throw err;
      });
  },
  delete(): Promise<SessionMiddleware> {
    if (isBetterAuth) {
      return Promise.resolve(function betterAuthSignOutMw(
        req: Request,
        res: Response,
        next: NextFunction,
      ) {
        getBetterAuthSession().signOut(req, res, next);
      });
    }

    return Promise.resolve(function logoutSessionMw(
      req: Request,
      res: Response,
      next: NextFunction,
    ) {
      auth.session.logout(req, res, next);
    });
  },
  passkeys() {
    return Promise.resolve(async function listPasskeysMw(
      req: PasskeyStaffRequest,
      res: Response,
      next: NextFunction,
    ) {
      try {
        const origin = urlUtils.getAdminOrigin();
        const credentials = await passkeys.service.list({
          userId: req.user.id,
          rpID: new URL(origin).hostname,
        });
        res.json({ passkeys: credentials });
      } catch (error) {
        next(error);
      }
    });
  },
  beginPasskeyRegistration() {
    return Promise.resolve(async function beginPasskeyRegistrationMw(
      req: PasskeyStaffRequest,
      res: Response,
      next: NextFunction,
    ) {
      try {
        const origin = urlUtils.getAdminOrigin();
        const { options } = await passkeys.service.registrationOptions({
          userId: req.user.id,
          email: req.user.get('email'),
          name: req.user.get('name'),
          origin,
        });
        req.session.passkey_registration_ceremony = passkeys.service.createCeremonyToken({
          challenge: options.challenge,
          purpose: 'staff-registration',
          subjectId: req.user.id,
        });
        res.json(options);
      } catch (error) {
        next(error);
      }
    });
  },
  finishPasskeyRegistration() {
    return Promise.resolve(async function finishPasskeyRegistrationMw(
      req: PasskeyStaffRequest,
      res: Response,
      next: NextFunction,
    ) {
      try {
        const request = registrationRequestSchema.safeParse(req.body);
        if (!request.success) {
          throw new errors.BadRequestError({
            message: 'Invalid passkey registration request.',
          });
        }
        const ceremonyToken = req.session.passkey_registration_ceremony;
        req.session.passkey_registration_ceremony = undefined;
        const ceremony = ceremonyToken
          ? passkeys.service.verifyCeremonyToken(ceremonyToken, {
              purpose: 'staff-registration',
              subjectId: req.user.id,
            })
          : null;
        if (!ceremony) {
          throw new errors.BadRequestError({
            message: 'Passkey registration challenge expired.',
          });
        }
        const origin = urlUtils.getAdminOrigin();
        const credential = await passkeys.service.register({
          userId: req.user.id,
          origin,
          expectedChallenge: ceremony.challenge,
          response: request.data.response,
          name: request.data.name,
          ceremonyId: ceremony.id,
          ceremonyExpires: ceremony.expires,
        });
        if (!credential) {
          throw new errors.BadRequestError({
            message: 'Passkey registration failed.',
          });
        }
        res.status(201).json({ passkeys: [credential] });
      } catch (error) {
        next(error);
      }
    });
  },
  removePasskey() {
    return Promise.resolve(async function removePasskeyMw(
      req: PasskeyStaffRequest,
      res: Response,
      next: NextFunction,
    ) {
      try {
        const params = passkeyIdParamsSchema.safeParse(req.params);
        if (!params.success) {
          throw new errors.NotFoundError({ message: 'Passkey not found.' });
        }
        const origin = urlUtils.getAdminOrigin();
        const removed = await passkeys.service.remove({
          id: params.data.id,
          userId: req.user.id,
          rpID: new URL(origin).hostname,
        });
        if (!removed) {
          throw new errors.NotFoundError({ message: 'Passkey not found.' });
        }
        res.sendStatus(204);
      } catch (error) {
        next(error);
      }
    });
  },
  beginPasskeyAuthentication() {
    return Promise.resolve(async function beginPasskeyAuthenticationMw(
      req: Req,
      res: Response,
      next: NextFunction,
    ) {
      try {
        const user = isBetterAuth
          ? null
          : await auth.session.sessionService.getUserForSession(req, res);
        const origin = urlUtils.getAdminOrigin();
        const { options } = await passkeys.service.authenticationOptions({
          userId: user?.id,
          origin,
        });
        const ceremony = passkeys.service.createCeremonyToken({
          challenge: options.challenge,
          purpose: 'staff-authentication',
          subjectId: user?.id,
        });
        res.json({ ...options, ceremony });
      } catch (error) {
        next(error);
      }
    });
  },
  finishPasskeyAuthentication() {
    return Promise.resolve(async function finishPasskeyAuthenticationMw(
      req: Req,
      res: Response,
      next: NextFunction,
    ) {
      try {
        const request = authenticationRequestSchema.safeParse(req.body);
        if (!request.success || !request.data.ceremony) {
          throw new errors.UnauthorizedError({
            message: 'Passkey authentication failed.',
          });
        }
        const user = isBetterAuth
          ? null
          : await auth.session.sessionService.getUserForSession(req, res);
        const ceremony = passkeys.service.verifyCeremonyToken(request.data.ceremony, {
          purpose: 'staff-authentication',
          subjectId: user?.id,
        });
        if (!ceremony) {
          throw new errors.UnauthorizedError({
            message: 'Passkey authentication challenge expired.',
          });
        }
        const origin = urlUtils.getAdminOrigin();
        const result = await passkeys.service.authenticate({
          origin,
          expectedChallenge: ceremony.challenge,
          response: request.data.response,
          audience: 'staff',
          ceremonyId: ceremony.id,
          ceremonyExpires: ceremony.expires,
        });
        if (
          !result ||
          (user && result.userId !== user.id) ||
          (ceremony.subjectId && result.userId !== ceremony.subjectId)
        ) {
          throw new errors.UnauthorizedError({
            message: 'Passkey authentication failed.',
          });
        }

        if (user) {
          await auth.session.sessionService.verifySession(req, res);
          res.sendStatus(200);
          return;
        }

        const passkeyUser = await models.User.findOne({
          id: result.userId,
          status: 'all',
        });
        if (!passkeyUser || !passkeyUser.isActive()) {
          throw new errors.UnauthorizedError({
            message: 'Passkey authentication failed.',
          });
        }
        if (isBetterAuth) {
          const getStaffSessions = require('../../auth/better-auth/staff-sessions').default;
          const cookies = await getStaffSessions().createVerifiedSession(passkeyUser.id, {
            ipAddress: req.ip,
            userAgent: req.get('user-agent'),
          });
          res.append('Set-Cookie', cookies);
        } else {
          await auth.session.sessionService.createVerifiedSessionForUser(req, res, passkeyUser);
        }
        res.sendStatus(201);
      } catch (error) {
        next(error);
      }
    });
  },

  sendVerification(): Promise<SessionMiddleware> {
    if (isBetterAuth) {
      return Promise.resolve(function betterAuthSendVerificationMw(
        req: Request,
        res: Response,
        next: NextFunction,
      ) {
        getBetterAuthSession().sendVerification(req, res, next);
      });
    }

    return Promise.resolve(function sendAuthCodeMw(
      req: Request,
      res: Response,
      next: NextFunction,
    ) {
      auth.session.sendAuthCode(req, res, next);
    });
  },
  verify(): Promise<SessionMiddleware> {
    if (isBetterAuth) {
      return Promise.resolve(function betterAuthVerifyMw(
        req: Request,
        res: Response,
        next: NextFunction,
      ) {
        getBetterAuthSession().verify(req, res, next);
      });
    }

    return Promise.resolve(function verifyAuthCodeMw(
      req: Request,
      res: Response,
      next: NextFunction,
    ) {
      auth.session.verifyAuthCode(req, res, next);
    });
  },
};

// module.exports (not export): api/endpoints/index.js loads controllers via require().
module.exports = controller;
