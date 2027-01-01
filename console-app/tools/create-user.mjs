import { execFileSync, execSync } from "node:child_process";
import readline from "node:readline";
import { hashPassword } from "../api/auth.mjs";

const TABLE = "groundguard-console-users";
const PROFILE = "groundguard";

function ask(question, hidden = false) {
  const rl = readline.createInterface({ input: process.stdin, output: process.stdout });
  return new Promise((resolve) => {
    if (hidden) execSync("stty -echo", { stdio: "inherit" });
    rl.question(question, (answer) => {
      if (hidden) {
        execSync("stty echo", { stdio: "inherit" });
        process.stdout.write("\n");
      }
      rl.close();
      resolve(answer);
    });
  });
}

function fail(message) {
  console.error("Error: " + message);
  process.exit(1);
}

const username = (await ask("Username (3-64 chars, a-z 0-9 . _ -): ")).trim().toLowerCase();
if (!/^[a-z0-9._-]{3,64}$/.test(username)) fail("invalid username");

const pw1 = await ask("Password (at least 14 characters): ", true);
const pw2 = await ask("Repeat password: ", true);
if (pw1 !== pw2) fail("passwords do not match");
if (pw1.length < 14 || pw1.length > 256) fail("password must be 14-256 characters");
if (pw1.toLowerCase().includes(username)) fail("password must not contain the username");

const item = {
  username: { S: username },
  pw_hash: { S: await hashPassword(pw1) },
  failed_count: { N: "0" },
  locked_until: { N: "0" },
  created_at: { N: String(Math.floor(Date.now() / 1000)) },
};

execFileSync(
  "aws",
  [
    "dynamodb", "put-item",
    "--table-name", TABLE,
    "--item", JSON.stringify(item),
    "--condition-expression", "attribute_not_exists(username)",
    "--profile", PROFILE,
  ],
  { stdio: "inherit" },
);
console.log("User '" + username + "' created.");
