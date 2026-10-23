// Runs each area's WSTG demo routes in turn; the first that answers wins.
import { handle as injection } from "./injection.mjs";
import { handle as client } from "./client.mjs";
import { handle as session } from "./session.mjs";
import { handle as authn } from "./authn.mjs";
import { handle as authz } from "./authz.mjs";
import { handle as logic } from "./logic.mjs";
import { handle as crypto } from "./crypto.mjs";
import { handle as errors } from "./errors.mjs";

const HANDLERS = [injection, client, session, authn, authz, logic, crypto, errors];

export async function wstgDemo(req, res, url, h) {
  for (const fn of HANDLERS) {
    if (await fn(req, res, url, h)) return true;
  }
  return false;
}
