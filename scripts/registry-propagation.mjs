const NPM_ERROR_CODE_LINE_PATTERN = /^npm error code (?<code>E[A-Z0-9]+)\r?$/gmu;

export const REGISTRY_PROPAGATION_RETRY_DELAYS_MS = Object.freeze([
  3_000,
  6_000,
  12_000,
  24_000,
  30_000,
  30_000,
]);
export const REGISTRY_PROPAGATION_MAX_WAIT_MS = 105_000;
export const REGISTRY_PROPAGATION_FETCH_TIMEOUT_MS = 8_000;
export const REGISTRY_PROPAGATION_PROCESS_TIMEOUT_MS = 10_000;
export const REGISTRY_PROPAGATION_MAX_ELAPSED_MS = 180_000;

export function registryPropagationViewArgs(viewArgs) {
  if (
    !Array.isArray(viewArgs) ||
    viewArgs.length === 0 ||
    viewArgs.some(
      (value) =>
        typeof value !== "string" ||
        value.startsWith("--fetch-retries") ||
        value.startsWith("--fetch-timeout"),
    )
  ) {
    throw new TypeError("registry propagation view arguments are invalid");
  }
  return Object.freeze([
    ...viewArgs,
    "--fetch-retries=0",
    `--fetch-timeout=${REGISTRY_PROPAGATION_FETCH_TIMEOUT_MS}`,
  ]);
}

export function isRegistryPropagationNotFound(error) {
  if (!error || typeof error !== "object") return false;
  if (error.signal) return false;

  const codes = [];
  if (typeof error.code === "string") codes.push(error.code);
  const stdout = boundedText(error.stdout);
  const jsonCode = npmJsonErrorCode(stdout);
  if (jsonCode) codes.push(jsonCode);
  const stderr = boundedText(error.stderr);
  for (const match of stderr.matchAll(NPM_ERROR_CODE_LINE_PATTERN)) {
    if (match.groups?.code) codes.push(match.groups.code);
  }
  return codes.length > 0 && codes.every((code) => code === "E404");
}

export async function readRegistryMetadataWithPropagation({
  read,
  now = defaultNow,
  retryDelaysMs = REGISTRY_PROPAGATION_RETRY_DELAYS_MS,
  sleep = defaultSleep,
}) {
  if (
    typeof read !== "function" ||
    typeof now !== "function" ||
    typeof sleep !== "function"
  ) {
    throw new TypeError("registry propagation adapters are required");
  }
  if (
    !Array.isArray(retryDelaysMs) ||
    retryDelaysMs.length > REGISTRY_PROPAGATION_RETRY_DELAYS_MS.length ||
    retryDelaysMs.some(
      (delay) => !Number.isSafeInteger(delay) || delay < 0 || delay > 30_000,
    ) ||
    retryDelaysMs.reduce((total, delay) => total + delay, 0) >
      REGISTRY_PROPAGATION_MAX_WAIT_MS
  ) {
    throw new TypeError("registry propagation retry schedule is invalid");
  }

  const startedAtMs = now();
  if (!Number.isFinite(startedAtMs)) {
    throw new TypeError("registry propagation clock is invalid");
  }
  let waitedMs = 0;
  for (let attempt = 1; attempt <= retryDelaysMs.length + 1; attempt += 1) {
    try {
      const metadata = await read();
      const elapsedMs = checkedElapsedMs(now, startedAtMs);
      return {
        attempts: attempt,
        elapsedMs,
        metadata,
        waitedMs,
      };
    } catch (error) {
      checkedElapsedMs(now, startedAtMs);
      if (!isRegistryPropagationNotFound(error)) throw error;
      const delay = retryDelaysMs[attempt - 1];
      if (delay === undefined) {
        throw new Error(
          `published package remained unavailable after ${attempt} registry reads`,
          { cause: error },
        );
      }
      await sleep(delay);
      waitedMs += delay;
      checkedElapsedMs(now, startedAtMs);
    }
  }
  throw new Error("unreachable registry propagation state");
}

function boundedText(value) {
  if (typeof value === "string") return value.slice(0, 16_384);
  if (Buffer.isBuffer(value)) return value.toString("utf8", 0, 16_384);
  return "";
}

function npmJsonErrorCode(value) {
  if (!value) return null;
  try {
    const parsed = JSON.parse(value);
    const code = parsed?.error?.code;
    return typeof code === "string" && /^E[A-Z0-9]+$/u.test(code)
      ? code
      : null;
  } catch {
    return null;
  }
}

function defaultSleep(delayMs) {
  return new Promise((resolve) => setTimeout(resolve, delayMs));
}

function defaultNow() {
  return performance.now();
}

function checkedElapsedMs(now, startedAtMs) {
  const current = now();
  if (!Number.isFinite(current) || current < startedAtMs) {
    throw new TypeError("registry propagation clock is invalid");
  }
  const elapsedMs = Math.ceil(current - startedAtMs);
  if (elapsedMs > REGISTRY_PROPAGATION_MAX_ELAPSED_MS) {
    throw new Error("registry propagation exceeded the reviewed elapsed-time bound");
  }
  return elapsedMs;
}
