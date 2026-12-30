import type { Request, Response } from "express";
import { updateIsChirpyRed } from "../../db/queries/users.js";
import { getAPIKey } from "../../auth.js";
import { config } from "../../config.js"
import { UserNotAuthenticatedError } from "../errors.js";

type WebhookParams = {
  event: string;
  data: {
    userId: string;
  };
};



export async function handlerPolkaWebhook(req: Request, res: Response) {
    const apikey = getAPIKey(req);
    if (apikey !== config.api.polkaApiKey) {
        throw new UserNotAuthenticatedError("Incorrect key")
    }
    const params: WebhookParams = req.body;
    const event = params.event;
    const userId = params.data.userId;
    if (event !== "user.upgraded") {
        res.status(204).end()
        return;
    }
    const updatedUser = await updateIsChirpyRed(userId);
    if (!updatedUser) {
        res.status(404).end();
        return
    }
    res.status(204).end()
}
