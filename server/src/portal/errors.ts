// The portal's error type and its shorthands, in their own module so every layer (business rules, settings, HTTP)
// can throw the same thing without importing portal.ts.

export class PortalError extends Error {
  readonly status: number;
  readonly code: string;
  constructor(status: number, code: string, message: string) {
    super(message);
    this.status = status;
    this.code = code;
  }
}

export const notFound = (what = "resource") => new PortalError(404, "not_found", `${what} not found`);
export const forbidden = (msg = "you do not have permission to do this") => new PortalError(403, "forbidden", msg);
export const invalid = (msg: string) => new PortalError(400, "invalid_request", msg);
export const conflict = (code: string, msg: string) => new PortalError(409, code, msg);
