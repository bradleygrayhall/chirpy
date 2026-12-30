import { getUserByEmail } from "../db/queries/users.js";
import { checkPasswordHash, getBearerToken, makeJWT, makeRefreshToken } from "../auth.js";
import { respondWithJSON } from "./json.js";
import { UserNotAuthenticatedError } from "./errors.js";

import type { Request, Response } from "express";
import type { UserResponse } from "./users.js";
import { config } from "../config.js";
import { createToken, revokeRefreshToken, userForRefreshToken } from "../db/queries/refresh.js";

type LoginResponse = UserResponse & {
  token: string;
  refreshToken: string;
};
type RefreshResponse = { token: string };

export async function handlerLogin(req: Request, res: Response) {
  type parameters = {
    password: string;
    email: string;

  };

  const params: parameters = req.body;

  const user = await getUserByEmail(params.email);
  if (!user) {
    throw new UserNotAuthenticatedError("incorrect email or password");
  }

  const matching = await checkPasswordHash(
    params.password,
    user.hashedPassword,
  );
  if (!matching) {
    throw new UserNotAuthenticatedError("incorrect email or password");
  }


  const accessToken = makeJWT(user.id, 60*60, config.jwt.secret);
  const refreshToken = makeRefreshToken();
  await createToken({
    token: refreshToken,
    userId: user.id,
    expiresAt: new Date(Date.now() + 60 * 24 * 60 * 60 * 1000),
    revokedAt: null,
  })
  respondWithJSON(res, 200, {
    id: user.id,
    email: user.email,
    createdAt: user.createdAt,
    updatedAt: user.updatedAt,
    isChirpyRed: user.isChirpyRed,
    token: accessToken,
    refreshToken: refreshToken,
  } satisfies LoginResponse);
}

export async function handlerRefreshLookup(req: Request, res: Response) {
  const bearerToken = getBearerToken(req);
  const result = await userForRefreshToken(bearerToken);
  if (!result) {
    throw new UserNotAuthenticatedError("Session Not Valid");
  }
  const { user } = result;
  const accessToken = makeJWT(user.id,60*60, config.jwt.secret);
  respondWithJSON(res, 200, {
    token: accessToken
  } satisfies RefreshResponse);
}

export async function handlerRevoke(req: Request, res: Response) {
  const bearerToken = getBearerToken(req);
  await revokeRefreshToken(bearerToken);
  res.status(204).send();
}