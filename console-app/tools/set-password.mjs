import { execFileSync } from "node:child_process";
import { hashPassword } from "../api/auth.mjs";

function ask(label) {
  return new Promise((resolve) => {
    process.stdout.write(label);
    const stdin = process.stdin;
    stdin.setRawMode(true);
    stdin.resume();
    stdin.setEncoding("utf8");
    let value = "";
    const onData = (chunk) => {
      for (const c of chunk) {
        if (c === "\u0003") {
          process.stdout.write("\n");
          process.exit(130);
        }
        if (c === "\r" || c === "\n") {
          stdin.setRawMode(false);
          stdin.pause();
          stdin.removeListener("data", onData);
          process.stdout.write("\n");
          resolve(value);
          return;
        }
        if (c === "\u007f" || c === "\b") value = value.slice(0, -1);
        else value += c;
      }
    };
    stdin.on("data", onData);
  });
}

const username = (process.argv[2] ?? "").toLowerCase();
if (!username) {
  console.error("usage: node set-password.mjs <username>");
  process.exit(1);
}
const one = await ask("New password (at least 14 characters): ");
const two = await ask("Repeat new password: ");
if (one !== two) throw new Error("passwords differ");
if (one.length < 14) throw new Error("too short");
if (one.toLowerCase().includes(username)) throw new Error("must not contain the username");

const hash = await hashPassword(one);
const args = [
  "dynamodb", "update-item",
  "--table-name", "groundguard-console-users",
  "--key", JSON.stringify({ username: { S: username } }),
  "--update-expression", "SET pw_hash = :h, failed_count = :z, locked_until = :z",
  "--condition-expression", "attribute_exists(username)",
  "--expression-attribute-values", JSON.stringify({ ":h": { S: hash }, ":z": { N: "0" } }),
  "--profile", "groundguard",
];
execFileSync("aws", args, { stdio: "inherit" });
console.log(`Password for '${username}' updated.`);
