import { DynamoDBClient } from "@aws-sdk/client-dynamodb";
import {
  DeleteCommand,
  DynamoDBDocumentClient,
  GetCommand,
  PutCommand,
  UpdateCommand,
} from "@aws-sdk/lib-dynamodb";

export function createDynamoStore({
  usersTable = process.env.USERS_TABLE,
  sessionsTable = process.env.SESSIONS_TABLE,
  client = DynamoDBDocumentClient.from(new DynamoDBClient({})),
} = {}) {
  const update = (username, expression, values, extra = {}) =>
    client.send(
      new UpdateCommand({
        TableName: usersTable,
        Key: { username },
        UpdateExpression: expression,
        ExpressionAttributeValues: values,
        ...extra,
      }),
    );

  return {
    async getUser(username) {
      const r = await client.send(new GetCommand({ TableName: usersTable, Key: { username } }));
      return r.Item ?? null;
    },
    async clearFailures(username) {
      await update(username, "SET failed_count = :z, locked_until = :z", { ":z": 0 });
    },
    async recordFailure(username) {
      const r = await update(username, "ADD failed_count :one", { ":one": 1 }, { ReturnValues: "UPDATED_NEW" });
      return r.Attributes.failed_count;
    },
    async lock(username, until) {
      await update(username, "SET locked_until = :u", { ":u": until });
    },
    async setPassword(username, pwHash, t, mustChange = false) {
      await update(
        username,
        "SET pw_hash = :h, pw_changed_at = :t, must_change_password = :m, failed_count = :z, locked_until = :z",
        { ":h": pwHash, ":t": t, ":m": mustChange, ":z": 0 },
      );
    },
    async putSession(item) {
      await client.send(new PutCommand({ TableName: sessionsTable, Item: item }));
    },
    async getSession(sidHash) {
      const r = await client.send(new GetCommand({ TableName: sessionsTable, Key: { sid_hash: sidHash } }));
      return r.Item ?? null;
    },
    async deleteSession(sidHash) {
      await client.send(new DeleteCommand({ TableName: sessionsTable, Key: { sid_hash: sidHash } }));
    },
  };
}
