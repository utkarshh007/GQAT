// Collects every area's WSTG e2e defect expectations.
import type { Defect } from "../defects.ts";
import { injectionDefects } from "./injection.ts";
import { clientDefects } from "./client.ts";
import { sessionDefects } from "./session.ts";
import { authnDefects } from "./authn.ts";
import { authzDefects } from "./authz.ts";
import { logicDefects } from "./logic.ts";
import { cryptoDefects } from "./crypto.ts";
import { errorsDefects } from "./errors.ts";

export const WSTG_DEFECTS: Defect[] = [...injectionDefects, ...clientDefects, ...sessionDefects, ...authnDefects, ...authzDefects, ...logicDefects, ...cryptoDefects, ...errorsDefects];
