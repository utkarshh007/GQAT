// Collects the WSTG deep-security knowledge (one file per area) into one map, merged into KNOWLEDGE in knowledge.ts.
import type { Knowledge } from "../knowledge.ts";
import { injectionKnowledge } from "./injection.ts";
import { clientKnowledge } from "./client.ts";
import { sessionKnowledge } from "./session.ts";
import { authnKnowledge } from "./authn.ts";
import { authzKnowledge } from "./authz.ts";
import { logicKnowledge } from "./logic.ts";
import { cryptoKnowledge } from "./crypto.ts";
import { errorKnowledge } from "./errors.ts";

export const WSTG_KNOWLEDGE: Record<string, Knowledge> = {
  ...injectionKnowledge,
  ...clientKnowledge,
  ...sessionKnowledge,
  ...authnKnowledge,
  ...authzKnowledge,
  ...logicKnowledge,
  ...cryptoKnowledge,
  ...errorKnowledge,
};
