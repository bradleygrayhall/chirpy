import { db } from "../index.js";
import { NewToken, refresh_tokens } from "../schema.js";

export async function createToken(token: NewToken) {
    const [result] = await db
        .insert(refresh_tokens)
        .values(token)
        .returning();
    return result;
}