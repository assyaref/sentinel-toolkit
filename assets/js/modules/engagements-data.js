/* Engagement specs — single source of truth lives in engagements.data.json,
 * shared byte-for-byte with the CLI `sentinel playbook` command.
 * Loaded once here (top-level await) and re-exported for the web modules.
 * {T} in a command is replaced by the target the user enters.
 * These are references for AUTHORIZED engagements — nothing runs in the browser. */
const DATA = await fetch(new URL('./engagements.data.json', import.meta.url)).then(r => r.json());

export const NETWORK = DATA.NETWORK;
export const WEBAPP = DATA.WEBAPP;
export const MOBILE = DATA.MOBILE;
export const CLOUD = DATA.CLOUD;
export const ALL = [NETWORK, WEBAPP, MOBILE, CLOUD];
