// Collects every area's WSTG security tests into one list, in WSTG family order.
import type { SecTest } from "../registry.ts";
import { injectionTests } from "./injection.ts";
import { clientTests } from "./client.ts";
import { sessionTests } from "./session.ts";
import { authnTests } from "./authn.ts";
import { authzTests } from "./authz.ts";
import { logicTests } from "./logic.ts";
import { cryptoTests } from "./crypto.ts";
import { errorTests } from "./errors.ts";

export const SEC_TESTS: SecTest[] = [...injectionTests, ...clientTests, ...sessionTests, ...authnTests, ...authzTests, ...logicTests, ...cryptoTests, ...errorTests];
