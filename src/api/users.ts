import type { Request, Response } from "express";

import { createUser, updateUser } from "../db/queries/users.js";
import { BadRequestError } from "./errors.js";
import { respondWithJSON } from "./json.js";
import { NewUser } from "../db/schema.js";
import { getBearerToken, hashPassword, validateJWT } from "../auth.js";
import { config } from "../config.js"

export type UserResponse = Omit<NewUser, "hashedPassword"> & {isChirpyRed: boolean};
export   type parameters = {
    email: string;
    password: string;
  };


export async function handlerUsersCreate(req: Request, res: Response) {

  const params: parameters = req.body;

  if (!params.password || !params.email) {
    throw new BadRequestError("Missing required fields");
  }

  const hashedPassword = await hashPassword(params.password);

  const user = await createUser({
    email: params.email,
    hashedPassword,
  } satisfies NewUser);

  if (!user) {
    throw new Error("Could not create user");
  }

  respondWithJSON(res, 201, {
    id: user.id,
    email: user.email,
    createdAt: user.createdAt,
    updatedAt: user.updatedAt,
    isChirpyRed: user.isChirpyRed, 
  } satisfies UserResponse);
}

export async function handlerUpdateUserAuth(req: Request, res: Response) {
  const user = validateJWT(getBearerToken(req),config.jwt.secret);
  const params : parameters = req.body;

  if (!params.password || !params.email) {
    throw new BadRequestError("Missing required fields");
  }
  const hashedPassword = await hashPassword(params.password);
  const updatedUser = await updateUser(user,params.email,hashedPassword);
  respondWithJSON(res,200, {
    id: updatedUser.id,
    email: updatedUser.email,
    createdAt: updatedUser.createdAt,
    updatedAt: updatedUser.updatedAt,
    isChirpyRed: updatedUser.isChirpyRed
  } satisfies UserResponse);
}