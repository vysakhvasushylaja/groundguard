import { execFileSync } from "node:child_process";

const [username, role] = process.argv.slice(2);
if (!username || !["L1", "L2", "L3"].includes(role)) {
  console.error("usage: node set-role.mjs <username> <L1|L2|L3>");
  process.exit(1);
}
execFileSync(
  "aws",
  [
    "dynamodb", "update-item",
    "--table-name", "groundguard-console-users",
    "--key", JSON.stringify({ username: { S: username } }),
    "--update-expression", "SET #r = :r",
    "--condition-expression", "attribute_exists(username)",
    "--expression-attribute-names", JSON.stringify({ "#r": "role" }),
    "--expression-attribute-values", JSON.stringify({ ":r": { S: role } }),
    "--profile", "groundguard",
  ],
  { stdio: "inherit" },
);
console.log(`Role of '${username}' set to ${role}.`);
