import { eq, isNull, and, gt } from "drizzle-orm"
import { db } from "../index.js";
import { NewToken, refresh_tokens, users } from "../schema.js";

export async function createToken(token: NewToken) {
    const [result] = await db
        .insert(refresh_tokens)
        .values(token)
        .returning();
    return result;
}

export async function userForRefreshToken(token: string) {
    const rows = await db.select({user: users}).from(users).innerJoin(refresh_tokens, eq(users.id, refresh_tokens.userId)).where(and(eq(refresh_tokens.token, token), isNull(refresh_tokens.revokedAt),gt(refresh_tokens.expiresAt, new Date())))
    if (rows.length === 0) {
        return;
    }
    return rows[0];
}

export async function revokeRefreshToken(token: string) {
 await db
  .update(refresh_tokens)
  .set({ revokedAt: new Date(), updatedAt: new Date() })
  .where(eq(refresh_tokens.token, token));
}